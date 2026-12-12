import Foundation
import MCP
import MessagesFixture
import Testing

@testable import MessagesReader

func fixtureStore(names: NameResolver = NoNames()) throws -> MessagesStore {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    let path = dir.appendingPathComponent("chat.db").path
    try MessagesFixture.write(to: path)
    return MessagesStore(path: path, names: names)
}

@Suite("attributedBody")
struct AttributedBodyTests {
    @Test("decodes text archived the way Messages stores it", arguments: [
        "hi",
        "Café Ünïcode 📄 with emoji",
        String(repeating: "a", count: 127),  // Largest one-byte length.
        String(repeating: "b", count: 128),  // First two-byte length.
        String(repeating: "long ", count: 20_000),  // Four-byte length.
    ])
    func decodes(_ text: String) {
        #expect(AttributedBody.text(from: MessagesFixture.archive(text)) == text)
    }

    @Test("rejects data that is not a typedstream")
    func rejectsGarbage() {
        #expect(AttributedBody.text(from: Data("NSString hello".utf8)) == nil)
        #expect(AttributedBody.text(from: MessagesFixture.archive("truncate me please").prefix(60)) == nil)
    }
}

@Suite("Contact names")
struct ContactsNamesTests {
    // A phone entry with no digits, such as a vanity label, and a short code.
    let names = ContactsNames(names: [
        "On-call": "Riley Pager",
        "125 111": "Short Code Fixture",
        "+44 7700 900123": "Morgan London",
        "0412 345 678": "Jordan Mobile",
        "Example Bank": "Example Bank Alerts",
        "sam@example.com": "Sam Email",
    ])

    @Test("an alphanumeric sender matches only the same name, ignoring case", arguments: [
        ("Telstra", nil),
        ("EXAMPLE BANK", "Example Bank Alerts"),
        ("ExampleBank", nil),
    ] as [(String, String?)])
    func alphanumericSender(handle: String, expected: String?) {
        #expect(names.name(for: handle) == expected)
    }

    @Test("a short code matches only the same short code", arguments: [
        ("125111", "Short Code Fixture"),
        ("25111", nil),
        ("1125111", nil),
    ] as [(String, String?)])
    func shortCode(handle: String, expected: String?) {
        #expect(names.name(for: handle) == expected)
    }

    @Test("a phone number matches with or without country and trunk prefixes", arguments: [
        ("+61412345678", "Jordan Mobile"),
        ("0412345678", "Jordan Mobile"),
        ("+447700900123", "Morgan London"),
        ("07700 900123", "Morgan London"),
        ("SAM@example.com", "Sam Email"),
    ] as [(String, String?)])
    func phoneNumber(handle: String, expected: String?) {
        #expect(names.name(for: handle) == expected)
    }

    @Test("numbers from different countries with the same ending do not match")
    func differentCountries() {
        // Same last nine digits as Morgan's +44 7700 900123.
        #expect(names.name(for: "+1 7700 900123") == nil)
        #expect(names.name(for: "+61 7700 900123") == nil)
    }

    @Test("a handle without digits or letters matches nothing", arguments: ["", "+", "()-"])
    func emptyHandle(handle: String) {
        #expect(ContactsNames(names: ["(  )": "Nobody"]).name(for: handle) == nil)
    }
}

@Suite("Messages store")
struct MessagesStoreTests {
    @Test("search finds text stored only in attributedBody, ignoring case and accents")
    func searchAttributedBody() throws {
        let results = try fixtureStore().search("CAFE", limit: 10)
        #expect(results.map(\.text) == ["Café Ünïcode at 7pm, booked under Casey", "Group: who has the café booking?"])
    }

    @Test("search finds plain text column messages and respects chat and limit")
    func searchFilters() throws {
        let store = try fixtureStore()
        #expect(try store.search("harbour", limit: 10).map(\.id) == [3])
        #expect(try store.search("pineapple", chatID: 2, limit: 10).isEmpty)
        #expect(try store.search("e", limit: 2).count == 2)
    }

    @Test("reads a chat oldest first with contact names and my messages")
    func readChat() throws {
        // The handle is stored formatted; Contacts holds it differently.
        let names = ContactsNames(names: ["+15550100101": "Avery Fixture"])
        let messages = try fixtureStore(names: names).messages(chatID: 1, limit: 2)
        #expect(messages.map(\.sender) == ["Me", "Avery Fixture"])
        #expect(messages.map(\.id) == [2, 3])
        #expect(messages[0].date == "2026-01-01T00:03:00Z")
        #expect(messages[0].fromMe)
    }

    @Test("lists chats newest first, preferring a group's display name")
    func listChats() throws {
        let chats = try fixtureStore().chats(limit: 10)
        #expect(chats.map(\.chatID) == [3, 2, 1])
        #expect(chats[0].name == "Fixture dinner club")
        #expect(chats[0].participants == ["blake@example.com", "+15550100103"])
        #expect(chats[2].name == "+1 (555) 010-0101")
    }

    @Test("the connection cannot write, even if asked to")
    func readOnly() throws {
        let store = try fixtureStore()
        let before = try Data(contentsOf: URL(fileURLWithPath: store.path))
        let db = try ReadOnlyDatabase(path: store.path)
        #expect(throws: MessagesError.self) { try db.query("DELETE FROM message") { _ in true } }
        #expect(throws: MessagesError.self) { try db.query("INSERT INTO handle (id) VALUES ('x')") { _ in true } }
        _ = try store.search("a", limit: 50)
        #expect(try Data(contentsOf: URL(fileURLWithPath: store.path)) == before)
        #expect(try store.search("pineapple", limit: 10).count == 1)
    }

    @Test("reading a chat walks its date index instead of sorting the chat")
    func readChatUsesIndex() throws {
        let db = try ReadOnlyDatabase(path: try fixtureStore().path)
        var plan: [String] = []
        let sql = "EXPLAIN QUERY PLAN " + MessagesStore.chatMessages
        try db.query(sql, [.int(1), .int(50)]) { row in
            plan.append(row.text(3) ?? "")
            return true
        }
        #expect(plan.contains { $0.contains("chat_message_join_idx_message_date_id_chat_id") })
        #expect(!plan.contains { $0.contains("TEMP B-TREE") })
    }

    @Test("a query stops reading rows once the caller has enough")
    func stopsEarly() throws {
        let db = try ReadOnlyDatabase(path: try fixtureStore().path)
        var rows = 0
        try db.query("SELECT ROWID FROM message") { _ in
            rows += 1
            return rows < 2
        }
        #expect(rows == 2)
    }

    @Test("the fixture writer never overwrites an existing file")
    func fixtureRefusesExisting() throws {
        let store = try fixtureStore()
        let before = try Data(contentsOf: URL(fileURLWithPath: store.path))
        #expect(throws: FixtureError.self) { try MessagesFixture.write(to: store.path) }
        // A directory, with a file the old recursive delete would have removed.
        let directory = URL(fileURLWithPath: store.path).deletingLastPathComponent()
        #expect(throws: FixtureError.self) { try MessagesFixture.write(to: directory.path) }
        #expect(try Data(contentsOf: URL(fileURLWithPath: store.path)) == before)
    }

    @Test("a missing database explains Full Disk Access")
    func missingDatabase() {
        let store = MessagesStore(path: "/nonexistent/chat.db")
        #expect(!store.isReadable())
        #expect(throws: MessagesError.self) { try store.chats(limit: 1) }
    }
}

@Suite("Messages tools")
struct MessagesToolsTests {
    @Test("search returns matching messages as JSON")
    func searchTool() async throws {
        let tools = MessagesTools(store: try fixtureStore())
        let result = await tools.call("messages_search", arguments: ["query": "pineapple"])
        #expect(!result.isError)
        guard case .text(let text, _, _) = result.content.first else { Issue.record("no text"); return }
        let decoded = try JSONDecoder().decode([MessagesReader.Message].self, from: Data(text.utf8))
        #expect(decoded.map { $0.id } == [1])
    }

    @Test("every tool is marked read-only and none can send")
    func readOnlyTools() {
        let tools = MessagesTools(store: MessagesStore(path: "/nonexistent")).tools
        #expect(tools.map(\.name) == MessagesTools.names)
        #expect(tools.allSatisfy { $0.annotations.readOnlyHint == true })
    }

    @Test("bad arguments are tool errors, not crashes")
    func badArguments() async throws {
        let tools = MessagesTools(store: try fixtureStore())
        #expect(await tools.call("messages_read_chat", arguments: [:]).isError)
        #expect(await tools.call("messages_search", arguments: ["query": ""]).isError)
    }
}
