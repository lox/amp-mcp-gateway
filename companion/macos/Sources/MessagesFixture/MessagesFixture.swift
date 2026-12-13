import Foundation
import SQLite3

/// Writes a synthetic `chat.db` with the tables and columns the reader uses.
/// Every name, number and message is invented; 555-01xx numbers are reserved
/// for fiction. Most text is stored only in `attributedBody`, archived with
/// NSArchiver exactly as Messages does on modern macOS.
public enum MessagesFixture {
    public struct Contact: Sendable {
        public let name: String
        public let handle: String
    }

    public static let contacts = [
        Contact(name: "Avery Fixture", handle: "+1 (555) 010-0101"),
        Contact(name: "Blake Sample", handle: "blake@example.com"),
        Contact(name: "Casey Placeholder", handle: "+15550100103"),
    ]

    /// (chat, from contact index or nil for me, minutes after the base date,
    /// text or nil for an attachment, stored as attributedBody)
    public static let messages: [(chat: Int, from: Int?, minute: Int, text: String?, attributed: Bool)] = [
        (1, 0, 0, "Are we still on for the pineapple tasting on Saturday?", true),
        (1, nil, 3, "Yes! I'll bring the fixture cake.", true),
        (1, 0, 5, "Plain text column message about the harbour walk", false),
        (2, 1, 10, "The quarterly synthetic report is ready for review. " + String(repeating: "Long body. ", count: 30), true),
        (2, nil, 12, "Thanks, I'll read it tonight 📄", true),
        (3, 1, 20, "Group: who has the café booking?", true),
        (3, 2, 21, "Café Ünïcode at 7pm, booked under Casey", true),
        (3, nil, 25, "Perfect, see you there", true),
        (1, 0, 6, nil, false),  // An attachment without text, newest in its chat.
    ]

    /// 2026-01-01T00:00:00Z in Apple's reference-date nanoseconds.
    public static let baseDate: Int64 = 788_918_400 * 1_000_000_000

    /// Creates a new database at `path` and refuses to touch an existing file,
    /// so a mistyped path can never overwrite a real `chat.db`.
    public static func write(to path: String) throws {
        let fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0o600)
        guard fd >= 0 else { throw FixtureError("\(path) already exists or cannot be created; choose a new path") }
        close(fd)
        var db: OpaquePointer?
        guard sqlite3_open(path, &db) == SQLITE_OK else { throw FixtureError("cannot create \(path)") }
        defer { sqlite3_close(db) }
        func exec(_ sql: String) throws {
            guard sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK else { throw FixtureError(String(cString: sqlite3_errmsg(db))) }
        }
        try exec(
            """
            PRAGMA journal_mode = WAL;
            CREATE TABLE handle (ROWID INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL, service TEXT);
            CREATE TABLE chat (ROWID INTEGER PRIMARY KEY AUTOINCREMENT, guid TEXT, chat_identifier TEXT, display_name TEXT, service_name TEXT);
            CREATE TABLE message (ROWID INTEGER PRIMARY KEY AUTOINCREMENT, guid TEXT, text TEXT, attributedBody BLOB, handle_id INTEGER DEFAULT 0, date INTEGER, is_from_me INTEGER DEFAULT 0, is_read INTEGER DEFAULT 1);
            CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER, message_date INTEGER DEFAULT 0, PRIMARY KEY (chat_id, message_id));
            CREATE TABLE chat_handle_join (chat_id INTEGER, handle_id INTEGER);
            CREATE INDEX chat_message_join_idx_message_date_id_chat_id ON chat_message_join (chat_id, message_date, message_id);
            """)
        for (i, contact) in contacts.enumerated() {
            try exec("INSERT INTO handle (ROWID, id, service) VALUES (\(i + 1), '\(contact.handle)', 'iMessage')")
        }
        try exec(
            """
            INSERT INTO chat VALUES (1, 'iMessage;-;a', '\(contacts[0].handle)', '', 'iMessage');
            INSERT INTO chat VALUES (2, 'iMessage;-;b', '\(contacts[1].handle)', '', 'iMessage');
            INSERT INTO chat VALUES (3, 'iMessage;+;g', 'chat000003', 'Fixture dinner club', 'iMessage');
            INSERT INTO chat_handle_join VALUES (1, 1), (2, 2), (3, 2), (3, 3);
            """)
        var statement: OpaquePointer?
        sqlite3_prepare_v2(db, "INSERT INTO message (ROWID, guid, text, attributedBody, handle_id, date, is_from_me) VALUES (?,?,?,?,?,?,?)", -1, &statement, nil)
        defer { sqlite3_finalize(statement) }
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        for (i, m) in messages.enumerated() {
            sqlite3_reset(statement)
            let id = Int64(i + 1)
            sqlite3_bind_int64(statement, 1, id)
            sqlite3_bind_text(statement, 2, "fixture-\(id)", -1, transient)
            if let text = m.text, m.attributed {
                sqlite3_bind_null(statement, 3)
                let blob = archive(text)
                _ = blob.withUnsafeBytes { sqlite3_bind_blob(statement, 4, $0.baseAddress, Int32(blob.count), transient) }
            } else {
                if let text = m.text { sqlite3_bind_text(statement, 3, text, -1, transient) } else { sqlite3_bind_null(statement, 3) }
                sqlite3_bind_null(statement, 4)
            }
            sqlite3_bind_int64(statement, 5, m.from.map { Int64($0 + 1) } ?? 0)
            sqlite3_bind_int64(statement, 6, baseDate + Int64(m.minute) * 60_000_000_000)
            sqlite3_bind_int(statement, 7, m.from == nil ? 1 : 0)
            guard sqlite3_step(statement) == SQLITE_DONE else { throw FixtureError(String(cString: sqlite3_errmsg(db))) }
            try exec("INSERT INTO chat_message_join VALUES (\(m.chat), \(id), \(baseDate + Int64(m.minute) * 60_000_000_000))")
        }
        // The report is unread on this device despite a later outgoing reply.
        try exec("UPDATE message SET is_read=0 WHERE ROWID=4")
    }

    /// Serializes text the way Messages fills `attributedBody`.
    public static func archive(_ text: String) -> Data {
        let attributed = NSAttributedString(string: text, attributes: [NSAttributedString.Key("__kIMMessagePartAttributeName"): 0])
        return NSArchiver.archivedData(withRootObject: attributed)
    }
}

public struct FixtureError: Error, CustomStringConvertible {
    public let description: String
    init(_ description: String) { self.description = description }
}
