import Foundation
import MessagesFixture
import MessagesReader
import MCP
import RelayCore
import SQLite3
import Testing
import PersonalTools

@Test("MCP: find a commitment, approve locally, then read back the reminder and related unlocked note")
func commitment() async throws {
    let dir = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
    let root = dir.appending(path: "Attachments")
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    try Data("cake".utf8).write(to: root.appending(path: "recipe"))
    let path = dir.appending(path: "chat.db").path
    try MessagesFixture.write(to: path)
    var db: OpaquePointer?
    try #require(sqlite3_open(path, &db) == SQLITE_OK)
    defer { sqlite3_close(db) }
    try #require(sqlite3_exec(db, """
        ALTER TABLE message ADD COLUMN cache_has_attachments INTEGER DEFAULT 0;
        UPDATE message SET cache_has_attachments=1 WHERE ROWID=9;
        CREATE TABLE attachment(filename TEXT);
        INSERT INTO attachment VALUES ('~/Library/Messages/Attachments/recipe');
        CREATE TABLE message_attachment_join(message_id INTEGER, attachment_id INTEGER);
        INSERT INTO message_attachment_join VALUES (9,1);
        """, nil, nil, nil) == SQLITE_OK)
    let suite = "relay.tests.\(UUID())"
    let settings = RelaySettings(suiteName: suite, optInReads: Set(MessagesTools.attachmentTools))
    defer { settings.defaults.removePersistentDomain(forName: suite) }
    let provider = CombinedTools([MessagesTools(store: MessagesStore(path: path)), PersonalTools.fixture()])
    let frames = Frames()
    let router = SessionRouter(tools: SwitchedTools(provider: provider, settings: settings)) { await frames.append($0) }
    var sequence = 0
    func request(_ method: String, _ params: [String: Any]) async throws -> [String: Any] {
        sequence += 1
        let message: [String: Any] = ["jsonrpc": "2.0", "id": sequence, "method": method, "params": params]
        try await router.receive(JSONSerialization.data(withJSONObject: ["session": "fixture", "message": message]))
        let replies = await frames.waitFor(sequence)
        let reply = try #require(replies.last?["message"] as? [String: Any])
        try #require(reply["id"] as? Int == sequence)
        return try #require(reply["result"] as? [String: Any])
    }
    _ = try await request("initialize", ["protocolVersion": "2025-11-25", "capabilities": [:], "clientInfo": ["name": "fixture", "version": "1"]])
    try await router.receive(Data(#"{"session":"fixture","message":{"jsonrpc":"2.0","method":"notifications/initialized"}}"#.utf8))
    let catalogue = try await request("tools/list", [:])
    let listed = try #require(catalogue["tools"] as? [[String: Any]])
    #expect(listed.count == provider.tools.count)
    @discardableResult func call(_ name: String, _ args: [String: Any] = [:], error: Bool = false) async throws -> String {
        let result = try await request("tools/call", ["name": name, "arguments": args])
        let text = try #require((result["content"] as? [[String: Any]])?.first?["text"] as? String)
        print("fixture \(name): \(text)")
        try #require((result["isError"] as? Bool ?? false) == error)
        return text
    }
    func ids(_ text: String) throws -> [Int64] {
        try JSONDecoder().decode([MessagesReader.Message].self, from: Data(text.utf8)).map(\.id)
    }
    #expect(try await ids(call("messages_unread")) == [4])
    #expect(try await ids(call("messages_unanswered")) == [9])
    let promise = try await call("messages_search", ["person": "Me", "since": "2026-01-01T00:03:00Z", "before": "2026-01-01T00:12:00Z"])
    #expect(try ids(promise) == [2])
    #expect(promise.contains("I'll bring the fixture cake"))
    let pair = ["message_id": 9, "attachment_id": 1]
    try await call("messages_get_attachment", pair, error: true)
    for name in MessagesTools.attachmentTools { settings.setEnabled(name, true) }
    #expect(try await call("messages_list_attachments", ["message_id": 9]).contains("recipe"))
    #expect(try await call("messages_get_attachment", pair).contains("Y2FrZQ=="))
    let task = ["title": "Bring fixture cake", "due": "2026-01-03T10:00:00+11:00"]
    try await call("reminders_create", task, error: true)
    #expect(try await call("reminders_list") == #"{"reminders":[],"total":0}"#)
    settings.setEnabled("reminders_create", true, writes: true)
    try await call("reminders_create", ["title": "Invalid", "due": "Saturday"], error: true)
    let saved = try await call("reminders_create", task)
    #expect(saved.contains("2026-01-02T23:00:00Z"))
    #expect(try await call("reminders_list", ["query": "cake"]) == #"{"reminders":["# + saved + #"],"total":1}"#)
    #expect(try await call("reminders_list", ["query": "bread"]) == #"{"reminders":[],"total":0}"#)
    let matches = try await call("notes_search", ["query": "cake"])
    #expect(matches.contains("\"incomplete\":false"))
    #expect(matches.contains("n1"))
    #expect(!matches.contains("locked"))
    try await call("notes_get", ["id": "locked"], error: true)
    #expect(try await call("notes_get", ["id": "n1"]).contains("pineapple"))
    await router.closeAll()
}
