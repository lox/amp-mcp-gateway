import CryptoKit
import Foundation
import MCP
import Network
import Testing

@testable import RelayCore

/// Counts calls so tests can tell whether a refused call ran.
final class CountingTools: ToolProvider, @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    var calls: Int { lock.withLock { count } }
    var tools: [Tool] {
        [Tool(name: "read", description: "Read", inputSchema: ["type": "object"], annotations: [.readOnly]),
         Tool(name: "write", description: "Write", inputSchema: ["type": "object"])]
    }
    func call(_ name: String, arguments: [String: Value]) async -> CallTool.Result {
        lock.withLock { count += 1 }
        return .init(content: [.text("ran \(name)")])
    }
}

func freshSettings() -> RelaySettings {
    let settings = RelaySettings(suiteName: "com.ampcode.relay.tests.\(UUID().uuidString)")
    return settings
}

@Suite("Relay identity")
struct RelayIdentityTests {
    // The gateway's Go tests verify a signature from this key and expect the same code.
    @Test("derives the pairing code the gateway shows")
    func sharedVector() throws {
        let identity = RelayIdentity(privateKey: try P256.Signing.PrivateKey(rawRepresentation: Data((1...32).map { UInt8($0) })))
        #expect(identity.code == "F1D5-9449")
        #expect(identity.publicKey.hasPrefix("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEUVw9"))
    }

    @Test("signs the message for one action and gateway only")
    func signatureBinding() throws {
        let identity = RelayIdentity(privateKey: P256.Signing.PrivateKey())
        let signature = try P256.Signing.ECDSASignature(derRepresentation: Data(base64Encoded: identity.sign(action: "connect", origin: "https://a.example", value: "n"))!)
        let key = identity.privateKey.publicKey
        #expect(key.isValidSignature(signature, for: RelayProtocol.message(action: "connect", origin: "https://a.example", value: "n")))
        #expect(!key.isValidSignature(signature, for: RelayProtocol.message(action: "connect", origin: "https://b.example", value: "n")))
    }

    @Test("accepts HTTPS anywhere and HTTP only on this computer", arguments: [
        ("https://Gateway.Example/relay/pair/x", "https://gateway.example"),
        ("https://gateway.example:8443/x", "https://gateway.example:8443"),
        ("http://localhost:8080/relay", "http://localhost:8080"),
        ("http://gateway.example/relay", nil),
        ("https://user@gateway.example/", nil),
    ])
    func origins(_ raw: String, _ expected: String?) {
        #expect(RelayProtocol.origin(of: URL(string: raw)!) == expected)
    }

    @Test("pairing refuses an address that is not a pairing address")
    func pairingAddress() async {
        let identity = RelayIdentity(privateKey: P256.Signing.PrivateKey())
        for address in ["http://gateway.example/relay/pair/t", "https://gateway.example/connections/t", "not a url"] {
            await #expect(throws: RelayError.invalidAddress) { try await pair(address: address, identity: identity) }
        }
    }
}

@Suite("Tool switches")
struct SwitchedToolsTests {
    @Test("a switched-off tool is refused on the device without running")
    func switchedOff() async throws {
        let provider = CountingTools()
        let settings = freshSettings()
        let tools = SwitchedTools(provider: provider, settings: settings)
        settings.setEnabled("read", false)
        let refused = try await tools.call("read", arguments: [:])
        #expect(refused.isError)
        #expect(provider.calls == 0)
        #expect(tools.tools.map(\.name) == ["read", "write"])  // Still listed: the gateway's review stays valid.
        settings.setEnabled("read", true)
        #expect(!(try await tools.call("read", arguments: [:])).isError)
        #expect(provider.calls == 1)
    }

    @Test("a tool not marked read-only stays off until switched on, including over older settings")
    func writesOptIn() async throws {
        let provider = CountingTools()
        let settings = freshSettings()
        let tools = SwitchedTools(provider: provider, settings: settings)
        #expect(try await tools.call("write", arguments: [:]).isError)
        // Settings saved by a version that only knew switched-off tools.
        settings.disabledTools = ["read"]
        settings.setEnabled("read", true)
        #expect(try await tools.call("write", arguments: [:]).isError)
        #expect(provider.calls == 0)
        settings.setEnabled("write", true, writes: true)
        #expect(!(try await tools.call("write", arguments: [:])).isError)
        settings.setEnabled("write", false, writes: true)
        #expect(try await tools.call("write", arguments: [:]).isError)
        #expect(provider.calls == 1)
    }

    @Test("an unknown tool is refused")
    func unknown() async throws {
        let provider = CountingTools()
        #expect(try await SwitchedTools(provider: provider, settings: freshSettings()).call("send", arguments: [:]).isError)
        #expect(provider.calls == 0)
    }
}

actor Frames {
    var frames: [Data] = []
    func append(_ data: Data) { frames.append(data) }
    func count() -> Int { frames.count }
    nonisolated func waitFor(_ count: Int) async -> [[String: Any]] {
        let deadline = ContinuousClock.now + .seconds(30)
        while await self.count() < count, ContinuousClock.now < deadline { try? await Task.sleep(for: .milliseconds(10)) }
        return await frames.map { try! JSONSerialization.jsonObject(with: $0) as! [String: Any] }
    }
}

@Suite("Session router")
struct SessionRouterTests {
    func frame(_ session: String, _ message: String) -> Data {
        Data("{\"session\":\"\(session)\",\"message\":\(message)}".utf8)
    }

    @Test("serves each gateway session separately and replies on its session ID")
    func sessions() async throws {
        let frames = Frames()
        let settings = freshSettings()
        settings.setEnabled("read", false)
        let router = SessionRouter(tools: SwitchedTools(provider: CountingTools(), settings: settings)) { await frames.append($0) }
        let initialize = #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"gateway","version":"1"}}}"#
        try await router.receive(frame("a", initialize))
        try await router.receive(frame("b", initialize))
        let replies = await frames.waitFor(2)
        #expect(Set(replies.compactMap { $0["session"] as? String }) == ["a", "b"])
        try await router.receive(frame("a", #"{"jsonrpc":"2.0","method":"notifications/initialized"}"#))
        try await router.receive(frame("a", #"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read","arguments":{}}}"#))
        let call = await frames.waitFor(3)[2]
        #expect(call["session"] as? String == "a")
        let result = (call["message"] as? [String: Any])?["result"] as? [String: Any]
        #expect(result?["isError"] as? Bool == true)
        await router.closeAll()
    }

    @Test("rejects frames without a session")
    func malformed() async {
        let router = SessionRouter(tools: CountingTools()) { _ in }
        await #expect(throws: RelayError.protocolViolation) { try await router.receive(Data(#"{"message":{}}"#.utf8)) }
    }
}

/// A loopback stand-in for a gateway. `accepting` completes the relay
/// handshake without checking the signature; otherwise every connect gets
/// 403, as for a device that is still waiting for approval.
private final class FakeGateway: Sendable {
    let listener: NWListener
    private let queue = DispatchQueue(label: "fake-gateway")

    init(accepting: Bool) async throws {
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        if accepting {
            parameters.defaultProtocolStack.applicationProtocols.insert(NWProtocolWebSocket.Options(), at: 0)
        }
        listener = try NWListener(using: parameters, on: .any)
        listener.newConnectionHandler = { [weak self, queue] connection in
            guard let self else { connection.cancel(); return }
            connection.start(queue: queue)
            if accepting { Self.handshake(connection, origin: self.origin) } else { Self.refuse(connection) }
        }
        try await withCheckedThrowingContinuation { (ready: CheckedContinuation<Void, Error>) in
            listener.stateUpdateHandler = { [weak listener] state in
                switch state {
                case .ready: ready.resume()
                case .failed(let error), .waiting(let error): ready.resume(throwing: error)
                default: return
                }
                listener?.stateUpdateHandler = nil
            }
            listener.start(queue: queue)
        }
    }

    var origin: String { "http://127.0.0.1:\(listener.port!.rawValue)" }

    func stop() { listener.cancel() }

    private static func send(_ connection: NWConnection, _ object: [String: String]) {
        let context = NWConnection.ContentContext(identifier: "frame", metadata: [NWProtocolWebSocket.Metadata(opcode: .text)])
        connection.send(content: try! JSONSerialization.data(withJSONObject: object), contentContext: context, completion: .idempotent)
    }

    private static func handshake(_ connection: NWConnection, origin: String) {
        send(connection, ["type": "challenge", "nonce": "n", "origin": origin])
        connection.receiveMessage { _, _, _, _ in
            send(connection, ["type": "ready", "connection": "fake"])
            // Hold the socket open until the client closes it.
            connection.receiveMessage { _, _, _, _ in connection.cancel() }
        }
    }

    private static func refuse(_ connection: NWConnection) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { _, _, _, _ in
            let response = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            connection.send(content: Data(response.utf8), completion: .contentProcessed { _ in connection.cancel() })
        }
    }
}

/// Records states in the order the client reports them.
final class States: @unchecked Sendable {
    private let lock = NSLock()
    private var states: [RelayState] = []
    var all: [RelayState] { lock.withLock { states } }
    func append(_ state: RelayState) { lock.withLock { states.append(state) } }
    func waitFor(_ state: RelayState) async -> [RelayState] {
        let deadline = ContinuousClock.now + .seconds(15)
        while all.last != state, ContinuousClock.now < deadline { try? await Task.sleep(for: .milliseconds(10)) }
        return all
    }
}

@Suite("Relay client")
struct RelayClientTests {
    @Test("switching during connection reports the replacement address before it connects")
    func switchWhileConnecting() async throws {
        let first = try await FakeGateway(accepting: true)
        defer { first.stop() }
        let second = try await FakeGateway(accepting: true)
        defer { second.stop() }
        let settings = freshSettings()
        settings.gatewayOrigin = first.origin
        let states = States()
        let client = RelayClient(identity: RelayIdentity(privateKey: P256.Signing.PrivateKey()), settings: settings, tools: CountingTools()) { state in
            states.append(state)
            if state == .connecting(first.origin) { settings.gatewayOrigin = second.origin }
        }
        await client.start()
        let all = await states.waitFor(.connected(second.origin))
        await client.stop()
        #expect(all == [.connecting(first.origin), .connecting(second.origin), .connected(second.origin)])
    }

    @Test("switching gateways reports only the new gateway's state", arguments: [true, false])
    func switchGateway(approved: Bool) async throws {
        let first = try await FakeGateway(accepting: true)
        defer { first.stop() }
        let second = try await FakeGateway(accepting: approved)
        defer { second.stop() }
        let settings = freshSettings()
        settings.gatewayOrigin = first.origin
        let states = States()
        let client = RelayClient(identity: RelayIdentity(privateKey: P256.Signing.PrivateKey()), settings: settings, tools: CountingTools()) { states.append($0) }
        await client.start()
        let connected = await states.waitFor(.connected(first.origin))
        #expect(connected.last == .connected(first.origin))
        settings.gatewayOrigin = second.origin
        let expected: RelayState = approved ? .connected(second.origin) : .waitingForApproval
        let all = await states.waitFor(expected)
        await client.stop()
        #expect(Array(all.dropFirst(connected.count)) == [.connecting(second.origin), expected])
    }
}
