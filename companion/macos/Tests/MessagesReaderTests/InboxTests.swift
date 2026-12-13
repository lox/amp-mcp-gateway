import Foundation
import MCP
import Testing
import MessagesReader

@Test("Unread survives a later reply; reactions and system events don't answer a read message")
func inbox() async throws {
    let store = try fixtureStore(changes: """
        ALTER TABLE message ADD COLUMN associated_message_type INTEGER DEFAULT 0;
        ALTER TABLE message ADD COLUMN item_type INTEGER DEFAULT 0;
        UPDATE message SET associated_message_type=2001 WHERE ROWID=8;
        UPDATE message SET item_type=1 WHERE ROWID=7;
        UPDATE message SET attributedBody=x'01' WHERE ROWID IN (5,6);
        """)
    let tools = MessagesTools(store: store)
    func ids(_ name: String, _ args: [String: Value] = [:]) async throws -> [Int64] {
        let result = await tools.call(name, arguments: args)
        try #require(!result.isError)
        guard case .text(let json, _, _) = result.content.first else { return [] }
        return try JSONDecoder().decode([MessagesReader.Message].self, from: Data(json.utf8)).map(\.id)
    }
    #expect(try await ids("messages_unread") == [4])
    #expect(try await ids("messages_unanswered") == [6, 3])
    #expect(try await ids("messages_read_chat", ["chat_id": 3]) == [7, 8])
    #expect(try await ids("messages_search", ["person": "blake@example.com", "since": "2026-01-01T00:10:00Z", "before": "2026-01-01T00:20:00Z"]) == [4])
    #expect(try await ids("messages_unanswered", ["before": "2026-01-01T00:11:00Z"]) == [3])
    #expect(await tools.call("messages_search", arguments: ["query": "cake", "since": "yesterday"]).isError)
}

@Test("Only regular, bounded files beneath Attachments linked to the specified message can be read")
func attachmentBounds() async throws {
    let store = try fixtureStore(changes: """
        CREATE TABLE attachment(filename TEXT);
        CREATE TABLE message_attachment_join(message_id INTEGER, attachment_id INTEGER);
        INSERT INTO attachment VALUES ('~/Library/Messages/Attachments/cake'), ('~/Library/Messages/Attachments/../chat.db'),
            ('~/Library/Messages/Attachments/link/cake'), ('~/Library/Messages/Attachments/large');
        INSERT INTO message_attachment_join VALUES (9,1),(9,2),(9,3),(9,4);
        """)
    let dir = URL(filePath: store.path).deletingLastPathComponent()
    defer { try? FileManager.default.removeItem(at: dir) }
    let root = dir.appending(path: "Attachments")
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    try Data("cake".utf8).write(to: root.appending(path: "cake"))
    try Data(count: 1_048_577).write(to: root.appending(path: "large"))
    try FileManager.default.createSymbolicLink(at: root.appending(path: "link"), withDestinationURL: root)
    let tools = MessagesTools(store: store)
    for id in 2...4 {
        #expect(await tools.call("messages_get_attachment", arguments: ["message_id": 9, "attachment_id": .int(id)]).isError)
    }
    #expect(await tools.call("messages_get_attachment", arguments: ["message_id": 1, "attachment_id": 1]).isError)
    #expect(await tools.call("messages_get_attachment", arguments: ["message_id": 9, "attachment_id": 1, "path": "cake"]).isError)
    #expect(!(await tools.call("messages_get_attachment", arguments: ["message_id": 9, "attachment_id": 1])).isError)
}
