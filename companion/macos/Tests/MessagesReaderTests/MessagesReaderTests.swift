import Foundation
import MCP
import MessagesFixture
import SQLite3
import Testing

@testable import MessagesReader

private extension ContactsNames {
    func name(for raw: String, region: String = "AU") -> String? {
        Handle(raw, region: region).flatMap { name(for: $0) }
    }
}

func fixtureStore(names: NameResolver = NoNames(), changes: String? = nil) throws -> MessagesStore {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    let path = dir.appendingPathComponent("chat.db").path
    try MessagesFixture.write(to: path)
    if let changes {
        var db: OpaquePointer?
        try #require(sqlite3_open(path, &db) == SQLITE_OK)
        defer { sqlite3_close(db) }
        try #require(sqlite3_exec(db, changes, nil, nil, nil) == SQLITE_OK)
    }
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
        let decoy = MessagesFixture.archive("ignored").prefix(16) + Data("NSString+\u{2}hi".utf8)
        #expect(AttributedBody.text(from: decoy) == nil)
    }

    @Test("decodes mutable attributed strings")
    func mutableBody() {
        let blob = NSArchiver.archivedData(withRootObject: NSMutableAttributedString(string: "Fixture"))
        #expect(AttributedBody.text(from: blob) == "Fixture")
    }
}

@Suite("Contact names")
struct ContactsNamesTests {
    @Test("an exact number never loses to another area code")
    func areaCodes() {
        let contacts = ContactsNames(names: ["2125550100": "East", "3125550100": "Central"], region: "US")
        #expect(contacts.name(for: "3125550100", region: "US") == "Central")
        #expect(contacts.name(for: "+14125550100") == nil)
    }

    @Test("shared numbers, invalid keys and mixed IDs never pick an arbitrary contact")
    func ambiguous() {
        let contacts = ContactsNames(names: ["+12125550100": "One", "+1 212 555 0100": "Two",
                                            "1": "Tiny", "Bank12345": "Bank", "12345": "Code"])
        #expect(contacts.name(for: "+12125550100") == nil)
        #expect(contacts.name(for: "1") == nil)
        #expect(contacts.name(for: "bank12345") == "Bank")
        #expect(contacts.name(for: "Other12345") == nil)
        #expect(contacts.name(for: "+12345") == nil)
        #expect(contacts.name(for: "012345") == nil)
    }

    // A phone entry with no digits, such as a vanity label, and a short code.
    let names = ContactsNames(names: [
        "On-call": "Riley Pager",
        "125 111": "Short Code Fixture",
        "+44 7700 900123": "Morgan London",
        "0412 345 678": "Jordan Mobile",
        "Example Bank": "Example Bank Alerts",
        "sam@example.com": "Sam Email",
    ], region: "AU")

    @Test("an alphanumeric sender matches only the same name, ignoring case", arguments: [
        ("ExampleCarrier", nil),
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
        ("SAM@example.com", "Sam Email"),
    ] as [(String, String?)])
    func phoneNumber(handle: String, expected: String?) {
        #expect(names.name(for: handle) == expected)
    }

    @Test("international formatting respects the country's trunk prefix", arguments: [
        ("+44 (0) 7700 900123", "+447700900123"),
        ("+39 (0)6 5550 1000", "+390655501000"),
        ("+250 (0)6 123456", "+25006123456"),
        ("+57 (0) 321 123 4567", "+573211234567"),
        ("+49 (0) 800 1234567890", "+498001234567890"),
        ("+1 212‑555‑0100", "+12125550100"),
        ("+1 212−555−0100", "+12125550100"),
        ("+683 4000", "+6834000"),
    ])
    func international(saved: String, sender: String) {
        let contacts = ContactsNames(names: [saved: "Fixture"])
        #expect(contacts.name(for: sender) == "Fixture")
        #expect(Handle(sender)?.kind == .phone)
        #expect(Handle(sender, region: "ZZ")?.kind == .phone)
        #expect(contacts.name(for: "4000") == nil)
        #expect(contacts.name(for: "+39655501000") == nil)
    }

    @Test("national numbers require the appropriate region")
    func region() {
        #expect(names.name(for: "07700 900123", region: "GB") == "Morgan London")
        #expect(names.name(for: "07700 900123", region: "AU") == nil)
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
    @Test("search only resolves senders for matching results")
    func filterFirst() throws {
        struct UnexpectedLookup: NameResolver {
            func name(for handle: Handle) -> String? {
                Issue.record("contact lookup for a discarded row")
                return nil
            }
        }
        let store = try fixtureStore(names: UnexpectedLookup())
        #expect(try store.search("fixture cake", limit: 1).first?.sender == "Me")
    }

    @Test("event metadata distinguishes reactions, system events and replies without returning retractions")
    func events() throws {
        let store = try fixtureStore(changes: """
            ALTER TABLE message ADD COLUMN associated_message_type INTEGER;
            ALTER TABLE message ADD COLUMN item_type INTEGER;
            ALTER TABLE message ADD COLUMN date_retracted INTEGER;
            ALTER TABLE message ADD COLUMN date_edited INTEGER;
            ALTER TABLE message ADD COLUMN thread_originator_guid TEXT;
            ALTER TABLE message ADD COLUMN cache_has_attachments INTEGER;
            ALTER TABLE message ADD COLUMN service TEXT;
            UPDATE message SET associated_message_type=2001, service='SMS' WHERE ROWID=1;
            UPDATE message SET item_type=1, handle_id=1 WHERE ROWID=2;
            UPDATE message SET date_retracted=1 WHERE ROWID=3;
            UPDATE message SET date_edited=1, thread_originator_guid='fixture', cache_has_attachments=1 WHERE ROWID=4;
            """)
        let chat = try store.messages(chatID: 1, limit: 10)
        #expect(chat.map(\.kind) == [.reaction, .system])
        #expect(chat.first?.service == "SMS")
        #expect(chat.last?.senderHandle == nil)
        #expect(try store.search("harbour", limit: 1).isEmpty)
        let reply = try #require(store.search("quarterly", limit: 1).first)
        #expect(reply.edited && reply.reply && reply.hasAttachments)
    }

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
        let sql = try "EXPLAIN QUERY PLAN " + StoredMessage.query(db, inChat: true)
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
    @Test("all three tools keep the original identity alongside a contact label")
    func identity() async throws {
        let tools = MessagesTools(store: try fixtureStore(names: ContactsNames(names: ["+15550100101": "Fixture"])))
        for (tool, args) in [("messages_search", ["query": Value.string("pineapple")]),
                             ("messages_read_chat", ["chat_id": .int(1)]), ("messages_list_chats", [:])] {
            let result = await tools.call(tool, arguments: args)
            guard case .text(let text, _, _) = result.content.first else { Issue.record("no JSON"); return }
            let rows = try #require(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [[String: Any]])
            let row = try #require(rows.first { $0["chat_id"] as? Int == 1 })
            let person = (row["participant_details"] as? [[String: Any]])?.first ?? row
            #expect(person["sender_handle"] as? String == MessagesFixture.contacts[0].handle)
            #expect(person["contact_name"] as? String == "Fixture")
            #expect(person["sender_kind"] as? String == "phone")
        }
    }

    @Test("unsupported schemas fail explicitly rather than reporting no matches")
    func unsupported() throws {
        let store = try fixtureStore(changes: "ALTER TABLE message DROP COLUMN handle_id")
        #expect(throws: MessagesError.self) { try store.search("harbour", limit: 1) }
    }

    @Test("a plain-text schema without archive or join date still returns the sender ID")
    func legacy() throws {
        let store = try fixtureStore(names: ContactsNames(names: ["Pager": "Unrelated"]), changes: """
            UPDATE handle SET id='ExampleBank' WHERE ROWID=1;
            ALTER TABLE message DROP COLUMN attributedBody;
            DROP INDEX chat_message_join_idx_message_date_id_chat_id;
            ALTER TABLE chat_message_join DROP COLUMN message_date;
            """)
        let results = try store.search("harbour", limit: 1)
        #expect(results.map(\.sender) == ["ExampleBank"])
        #expect(results.first?.senderKind == .senderID)
        #expect(results.first?.contactName == nil)
        #expect(try MessagesStore(path: store.path).search("harbour", limit: 1) == results)
        #expect(try store.messages(chatID: 1, limit: 1) == results)
    }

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
