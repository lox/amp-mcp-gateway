import Foundation

public struct Chat: Codable, Equatable, Sendable {
    public let chatID: Int64
    public let name: String
    public let participants: [String]
    public let lastMessageAt: String?

    enum CodingKeys: String, CodingKey {
        case chatID = "chat_id", name, participants
        case lastMessageAt = "last_message_at"
    }
}

public struct Message: Codable, Equatable, Sendable {
    public let id: Int64
    public let chatID: Int64?
    public let date: String
    public let fromMe: Bool
    public let sender: String
    public let text: String

    enum CodingKeys: String, CodingKey {
        case id, date, sender, text
        case chatID = "chat_id"
        case fromMe = "from_me"
    }
}

/// Resolves a handle (phone number or email) to a display name.
public protocol NameResolver: Sendable {
    func name(for handle: String) -> String?
}

public struct NoNames: NameResolver {
    public init() {}
    public func name(for handle: String) -> String? { nil }
}

/// Reads `chat.db`. Every connection is read-only; see ReadOnlyDatabase.
public struct MessagesStore: Sendable {
    public let path: String
    let names: NameResolver
    /// Search scans at most this many recent messages, newest first.
    let scanLimit: Int

    public static var defaultPath: String {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Messages/chat.db").path
    }

    public init(path: String = MessagesStore.defaultPath, names: NameResolver = NoNames(), scanLimit: Int = 200_000) {
        self.path = path
        self.names = names
        self.scanLimit = scanLimit
    }

    /// Apple stores message dates since 2001-01-01, in nanoseconds on modern
    /// macOS and in seconds on old databases.
    static func date(_ raw: Int64) -> Date {
        let seconds = raw > 100_000_000_000 ? Double(raw) / 1_000_000_000 : Double(raw)
        return Date(timeIntervalSinceReferenceDate: seconds)
    }

    static func iso(_ raw: Int64) -> String {
        ISO8601DateFormatter().string(from: date(raw))
    }

    func display(_ handle: String?) -> String {
        guard let handle, !handle.isEmpty else { return "Unknown" }
        return names.name(for: handle) ?? handle
    }

    public func chats(limit: Int) throws -> [Chat] {
        let db = try ReadOnlyDatabase(path: path)
        var participants: [Int64: [String]] = [:]
        try db.query("SELECT chj.chat_id, h.id FROM chat_handle_join chj JOIN handle h ON h.ROWID = chj.handle_id ORDER BY h.ROWID") { row in
            participants[row.int(0), default: []].append(display(row.text(1)))
            return true
        }
        var chats: [Chat] = []
        try db.query(
            """
            SELECT c.ROWID, c.display_name, c.chat_identifier, MAX(m.date) AS last
            FROM chat c LEFT JOIN chat_message_join cmj ON cmj.chat_id = c.ROWID
            LEFT JOIN message m ON m.ROWID = cmj.message_id
            GROUP BY c.ROWID ORDER BY last DESC LIMIT ?
            """, [.int(Int64(limit))]
        ) { row in
            let id = row.int(0)
            let people = participants[id] ?? [display(row.text(2))]
            let title = row.text(1).flatMap { $0.isEmpty ? nil : $0 } ?? people.joined(separator: ", ")
            let last = sqlite3IsNull(row, 3) ? nil : Self.iso(row.int(3))
            chats.append(Chat(chatID: id, name: title, participants: people, lastMessageAt: last))
            return true
        }
        return chats
    }

    private func sqlite3IsNull(_ row: ReadOnlyDatabase.Row, _ i: Int32) -> Bool { row.text(i) == nil }

    /// Whether the database can be read now. Without Full Disk Access, macOS
    /// refuses to open it.
    public func isReadable() -> Bool {
        guard let db = try? ReadOnlyDatabase(path: path) else { return false }
        return (try? db.query("SELECT 1 FROM message LIMIT 1") { _ in false }) != nil
    }

    static let messageColumns = """
        SELECT m.ROWID, cmj.chat_id, m.date, m.is_from_me, h.id, m.text, m.attributedBody
        FROM message m LEFT JOIN chat_message_join cmj ON cmj.message_id = m.ROWID
        LEFT JOIN handle h ON h.ROWID = m.handle_id
        """

    /// Messages indexes chat_message_join on (chat_id, message_date), so this
    /// walks one chat newest first without sorting it.
    static let chatMessages = messageColumns + " WHERE cmj.chat_id = ? ORDER BY cmj.message_date DESC LIMIT ?"

    func message(_ row: ReadOnlyDatabase.Row) -> Message? {
        let text = row.text(5).flatMap { $0.isEmpty ? nil : $0 } ?? row.blob(6).flatMap(AttributedBody.text(from:))
        guard let text, !text.isEmpty else { return nil }  // Attachments and reactions without text.
        let fromMe = row.int(3) != 0
        return Message(
            id: row.int(0), chatID: row.text(1) == nil ? nil : row.int(1), date: Self.iso(row.int(2)),
            fromMe: fromMe, sender: fromMe ? "Me" : display(row.text(4)), text: text)
    }

    /// Newest messages in one chat, returned oldest first.
    public func messages(chatID: Int64, limit: Int) throws -> [Message] {
        let db = try ReadOnlyDatabase(path: path)
        var result: [Message] = []
        // Rows without text, such as attachments, do not count towards the limit.
        try db.query(Self.chatMessages, [.int(chatID), .int(Int64(scanLimit))]) { row in
            if let m = message(row) { result.append(m) }
            return result.count < limit
        }
        return result.reversed()
    }

    /// Case-insensitive search of message text, newest first. Text lives in
    /// `attributedBody` for most modern messages, so matching happens after
    /// decoding rather than in SQL.
    public func search(_ query: String, chatID: Int64? = nil, limit: Int) throws -> [Message] {
        let needle = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !needle.isEmpty else { return [] }
        let db = try ReadOnlyDatabase(path: path)
        var result: [Message] = []
        var sql = Self.messageColumns
        var bindings: [ReadOnlyDatabase.Binding] = []
        if let chatID {
            sql += " WHERE cmj.chat_id = ?"
            bindings.append(.int(chatID))
        }
        sql += " ORDER BY m.date DESC LIMIT ?"
        bindings.append(.int(Int64(scanLimit)))
        try db.query(sql, bindings) { row in
            if let m = message(row), m.text.range(of: needle, options: [.caseInsensitive, .diacriticInsensitive]) != nil {
                result.append(m)
            }
            return result.count < limit
        }
        return result
    }
}
