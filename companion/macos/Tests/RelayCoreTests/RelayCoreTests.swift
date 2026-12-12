import CryptoKit
import Foundation
import MCP
import Testing

@testable import RelayCore

/// Counts calls so tests can tell whether a refused call ran.
final class CountingTools: ToolProvider, @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    var calls: Int { lock.withLock { count } }
    var tools: [Tool] { [Tool(name: "read", description: "Read", inputSchema: ["type": "object"])] }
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
    func switchedOff() async {
        let provider = CountingTools()
        let settings = freshSettings()
        let tools = SwitchedTools(provider: provider, settings: settings)
        settings.setEnabled("read", false)
        let refused = await tools.call("read", arguments: [:])
        #expect(refused.isError)
        #expect(provider.calls == 0)
        #expect(tools.tools.map(\.name) == ["read"])  // Still listed: the gateway's review stays valid.
        settings.setEnabled("read", true)
        #expect(!(await tools.call("read", arguments: [:])).isError)
        #expect(provider.calls == 1)
    }

    @Test("an unknown tool is refused")
    func unknown() async {
        let provider = CountingTools()
        #expect(await SwitchedTools(provider: provider, settings: freshSettings()).call("send", arguments: [:]).isError)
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
