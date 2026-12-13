import Foundation
import Logging
import MCP

/// Tools a device serves. Implementations must be read-only unless the
/// connection is explicitly meant to change things.
public protocol ToolProvider: Sendable {
    var tools: [Tool] { get }
    /// Throw for an uncertain outcome. A tool error means definite failure.
    func call(_ name: String, arguments: [String: Value]) async throws -> CallTool.Result
}

extension Tool {
    /// Anything not marked read-only may change data, so it is off until the
    /// owner switches it on.
    public var writes: Bool { annotations.readOnlyHint != true }
}

/// Serves several providers' tools as one list. Names must be unique.
public struct CombinedTools: ToolProvider {
    let providers: [ToolProvider]

    public init(_ providers: [ToolProvider]) { self.providers = providers }

    public var tools: [Tool] { providers.flatMap(\.tools) }

    public func call(_ name: String, arguments: [String: Value]) async throws -> CallTool.Result {
        guard let provider = providers.first(where: { $0.tools.contains { $0.name == name } }) else {
            return .init(content: [.text("Unknown tool \(name).")], isError: true)
        }
        return try await provider.call(name, arguments: arguments)
    }
}

/// Applies the device's on/off switches. Switched-off tools stay listed, so
/// the gateway's reviewed catalogue does not change, but calls are refused
/// here without running.
public struct SwitchedTools: ToolProvider {
    let provider: ToolProvider
    let settings: RelaySettings

    public init(provider: ToolProvider, settings: RelaySettings) {
        self.provider = provider
        self.settings = settings
    }

    public var tools: [Tool] { provider.tools }

    public func call(_ name: String, arguments: [String: Value]) async throws -> CallTool.Result {
        guard let tool = provider.tools.first(where: { $0.name == name }) else {
            return .init(content: [.text("Unknown tool \(name).")], isError: true)
        }
        guard settings.isEnabled(name, writes: tool.writes) else {
            return .init(content: [.text("The \(name) tool is switched off on this device.")], isError: true)
        }
        return try await provider.call(name, arguments: arguments)
    }
}

/// One MCP session's transport: frames from the relay socket in, replies out.
actor EnvelopeTransport: Transport {
    nonisolated let logger = Logger(label: "amp-relay.session")
    private let stream: AsyncThrowingStream<Data, Error>
    private let continuation: AsyncThrowingStream<Data, Error>.Continuation
    private let output: @Sendable (Data) async throws -> Void

    init(output: @escaping @Sendable (Data) async throws -> Void) {
        (stream, continuation) = AsyncThrowingStream.makeStream()
        self.output = output
    }

    func connect() async throws {}
    func disconnect() async { continuation.finish() }
    func send(_ data: Data, options: TransportSendOptions) async throws { try await output(data) }
    func receive() async -> AsyncThrowingStream<Data, Error> { stream }
    nonisolated func deliver(_ data: Data) { continuation.yield(data) }
}

/// Demultiplexes the gateway's sessions on one socket. Each gateway session
/// gets its own MCP server, created on its first message.
public actor SessionRouter {
    private let tools: ToolProvider
    private let send: @Sendable (Data) async throws -> Void
    private var sessions: [String: (server: Server, transport: EnvelopeTransport)] = [:]

    /// `send` writes one text frame to the socket.
    public init(tools: ToolProvider, send: @escaping @Sendable (Data) async throws -> Void) {
        self.tools = tools
        self.send = send
    }

    public func receive(_ frame: Data) async throws {
        guard let envelope = try JSONSerialization.jsonObject(with: frame) as? [String: Any],
            let id = envelope["session"] as? String
        else { throw RelayError.protocolViolation }
        if envelope["close"] as? Bool == true {
            if let session = sessions.removeValue(forKey: id) { await session.server.stop() }
            return
        }
        guard let message = envelope["message"] else { throw RelayError.protocolViolation }
        let data = try JSONSerialization.data(withJSONObject: message)
        if let session = sessions[id] {
            session.transport.deliver(data)
            return
        }
        let transport = EnvelopeTransport(output: { [send] reply in try await send(Self.envelope(session: id, message: reply)) })
        let server = Server(name: "amp-local-relay", version: "1", capabilities: .init(tools: .init(listChanged: false)))
        let tools = self.tools
        await server.setHandler(for: ListTools.self) { _, _ in .init(tools: tools.tools) }
        await server.setHandler(for: CallTool.self) { params, _ in try await tools.call(params.name, arguments: params.arguments ?? [:]) }
        sessions[id] = (server, transport)
        transport.deliver(data)
        try await server.start(transport: transport)
    }

    public func closeAll() async {
        for session in sessions.values { await session.server.stop() }
        sessions.removeAll()
    }

    static func envelope(session: String, message: Data) throws -> Data {
        let id = try JSONEncoder().encode(session)
        return Data("{\"session\":".utf8) + id + Data(",\"message\":".utf8) + message + Data("}".utf8)
    }
}

public enum RelayError: Error, Equatable, CustomStringConvertible {
    case protocolViolation
    case pairingPending
    case notPaired
    case wrongGateway
    case invalidAddress
    case gateway(String)

    public var description: String {
        switch self {
        case .protocolViolation: "The gateway sent an unexpected message."
        case .pairingPending: "Waiting for approval on the gateway dashboard."
        case .notPaired: "The gateway does not recognise this device. It may have been revoked."
        case .wrongGateway: "The gateway identified itself with a different address."
        case .invalidAddress: "Paste the pairing address from the gateway dashboard. It must use HTTPS, or HTTP on this computer."
        case .gateway(let message): message
        }
    }
}
