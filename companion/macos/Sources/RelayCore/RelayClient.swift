import Foundation

public enum RelayState: Sendable, Equatable {
    case unpaired
    case paused
    case connecting(String)
    /// Connected to this gateway origin, which the open socket belongs to.
    case connected(String)
    case waitingForApproval
    case notPaired
    case offline(String)
}

public struct PairingResult: Sendable, Equatable {
    public let origin: String
    public let connection: String
    public let code: String
}

/// Submits this device's key to a gateway pairing address. Nothing is
/// trusted until the owner compares the code and approves on the dashboard.
public func pair(address: String, identity: RelayIdentity, session: URLSession = .shared) async throws -> PairingResult {
    guard let url = URL(string: address.trimmingCharacters(in: .whitespacesAndNewlines)),
        let origin = RelayProtocol.origin(of: url),
        url.pathComponents.count >= 4,
        url.pathComponents.suffix(3).dropLast().elementsEqual(["relay", "pair"])
    else { throw RelayError.invalidAddress }
    let token = url.lastPathComponent
    var request = URLRequest(url: url)
    request.httpMethod = "POST"
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    request.httpBody = try JSONSerialization.data(withJSONObject: [
        "public_key": identity.publicKey,
        "signature": try identity.sign(action: "pair", origin: origin, value: token),
    ])
    let (data, response) = try await session.data(for: request)
    let body = (try? JSONSerialization.jsonObject(with: data)) as? [String: String] ?? [:]
    guard (response as? HTTPURLResponse)?.statusCode == 200 else {
        throw RelayError.gateway(body["message"] ?? "The gateway refused the pairing request.")
    }
    guard body["code"] == identity.code, let connection = body["connection"] else {
        throw RelayError.gateway("The gateway reported a different device code. Do not approve it.")
    }
    return PairingResult(origin: origin, connection: connection, code: identity.code)
}

/// Keeps one outbound WebSocket to the paired gateway and serves its MCP
/// sessions. It never listens for connections. Pausing closes the socket.
public actor RelayClient {
    private let identity: RelayIdentity
    private let settings: RelaySettings
    private let tools: ToolProvider
    private let onState: @Sendable (RelayState) -> Void
    private let session: URLSession
    private var loop: Task<Void, Never>?
    private var socket: URLSessionWebSocketTask?
    /// The gateway the open socket belongs to.
    private var socketOrigin: String?
    private var state: RelayState?
    private var wake = false

    public init(identity: RelayIdentity, settings: RelaySettings, tools: ToolProvider, session: URLSession = URLSession(configuration: .ephemeral), onState: @escaping @Sendable (RelayState) -> Void) {
        self.identity = identity
        self.settings = settings
        self.tools = SwitchedTools(provider: tools, settings: settings)
        self.session = session
        self.onState = onState
    }

    public func start() {
        guard loop == nil else { return }
        settings.onChange { [weak self] in Task { await self?.settingsChanged() } }
        loop = Task { await run() }
    }

    public func stop() {
        loop?.cancel()
        loop = nil
        socket?.cancel(with: .goingAway, reason: nil)
    }

    /// Skips the current retry delay, such as after pairing.
    public func reconnectNow() { wake = true }

    /// Pause, unpair or pairing with another gateway closes the current socket
    /// at once, so the previous gateway loses access immediately.
    func settingsChanged() {
        if settings.paused || settings.gatewayOrigin != socketOrigin, let socket {
            socket.cancel(with: .goingAway, reason: nil)
            // Forget the socket, so a handshake finishing late cannot report it connected.
            self.socket = nil
            socketOrigin = nil
            set(settings.paused ? .paused : settings.gatewayOrigin.map(RelayState.connecting) ?? .unpaired)
        }
    }

    private func set(_ next: RelayState) {
        guard next != state else { return }
        state = next
        onState(next)
    }

    private func run() async {
        var backoff: Double = 1
        while !Task.isCancelled {
            guard let origin = settings.gatewayOrigin else {
                set(.unpaired)
                await pause(seconds: 1)
                continue
            }
            if settings.paused {
                set(.paused)
                await pause(seconds: 0.5)
                continue
            }
            if state != .waitingForApproval { set(.connecting(origin)) }
            var delay = backoff
            do {
                try await connect(origin: origin) {
                    backoff = 1
                }
            } catch where settings.paused || settings.gatewayOrigin != origin || Task.isCancelled {
                // A superseded socket says nothing about the current gateway.
                continue
            } catch RelayError.pairingPending {
                set(.waitingForApproval)
                delay = 2
            } catch RelayError.notPaired {
                set(.notPaired)
                delay = 15
            } catch {
                set(.offline((error as? RelayError)?.description ?? "Gateway unreachable. Retrying."))
                backoff = min(backoff * 2, 60)
            }
            await pause(seconds: delay)
        }
    }

    /// Sleeps in short steps so Pause and unpairing take effect promptly.
    private func pause(seconds: Double) async {
        let origin = settings.gatewayOrigin
        let paused = settings.paused
        var remaining = seconds
        while remaining > 0, !wake, !Task.isCancelled, settings.gatewayOrigin == origin, settings.paused == paused {
            try? await Task.sleep(for: .milliseconds(250))
            remaining -= 0.25
        }
        wake = false
    }

    private func connect(origin: String, onReady: () -> Void) async throws {
        guard var components = URLComponents(string: origin) else { throw RelayError.invalidAddress }
        components.scheme = components.scheme == "https" ? "wss" : "ws"
        components.path = "/relay/connect"
        components.queryItems = [URLQueryItem(name: "key", value: identity.fingerprint)]
        let task = session.webSocketTask(with: components.url!)
        task.maximumMessageSize = 4 << 20
        socket = task
        socketOrigin = origin
        task.resume()
        defer {
            task.cancel(with: .goingAway, reason: nil)
            if socket === task { socket = nil; socketOrigin = nil }
        }
        // Settings may have changed before this socket was recorded.
        settingsChanged()
        let challenge: [String: String]
        do {
            challenge = try await Self.json(task.receive())
        } catch {
            switch (task.response as? HTTPURLResponse)?.statusCode {
            case 403: throw RelayError.pairingPending
            case 401: throw RelayError.notPaired
            default: throw error
            }
        }
        guard challenge["type"] == "challenge", let nonce = challenge["nonce"] else { throw RelayError.protocolViolation }
        // Sign only for the gateway this device paired with.
        guard challenge["origin"] == origin else { throw RelayError.wrongGateway }
        let hello = try JSONSerialization.data(withJSONObject: ["type": "hello", "signature": try identity.sign(action: "connect", origin: origin, value: nonce)])
        try await task.send(.string(String(decoding: hello, as: UTF8.self)))
        guard try await Self.json(task.receive())["type"] == "ready" else { throw RelayError.protocolViolation }
        guard socket === task else { throw CancellationError() }  // Cancelled by settings meanwhile.
        onReady()
        set(.connected(origin))
        let router = SessionRouter(tools: tools) { frame in
            try await task.send(.string(String(decoding: frame, as: UTF8.self)))
        }
        let keepalive = Task {
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(30))
                task.sendPing { error in
                    if error != nil { task.cancel(with: .goingAway, reason: nil) }
                }
            }
        }
        defer { keepalive.cancel() }
        do {
            while true {
                try await router.receive(Self.data(task.receive()))
            }
        } catch {
            await router.closeAll()
            throw error
        }
    }

    private static func data(_ message: URLSessionWebSocketTask.Message) -> Data {
        switch message {
        case .data(let data): data
        case .string(let text): Data(text.utf8)
        @unknown default: Data()
        }
    }

    private static func json(_ message: URLSessionWebSocketTask.Message) throws -> [String: String] {
        guard let object = try JSONSerialization.jsonObject(with: data(message)) as? [String: Any] else {
            throw RelayError.protocolViolation
        }
        return object.compactMapValues { $0 as? String }
    }
}
