import Foundation

public struct Participant: Codable, Equatable, Sendable {
    public let handle: String?
    public let kind: Handle.Kind?
    public let contactName: String?

    enum CodingKeys: String, CodingKey {
        case handle = "sender_handle", kind = "sender_kind", contactName = "contact_name"
    }

    init(_ raw: String?, names: NameResolver) {
        handle = raw.flatMap { $0.isEmpty ? nil : $0 }
        let key = handle.flatMap { Handle($0) }
        kind = key?.kind
        contactName = key.flatMap(names.name(for:))
    }

    var display: String { contactName ?? handle ?? "Unknown" }
}

public struct Chat: Codable, Equatable, Sendable {
    public let chatID: Int64
    public let name: String
    public let participants: [String]
    public let participantDetails: [Participant]
    public let lastMessageAt: String?

    enum CodingKeys: String, CodingKey {
        case chatID = "chat_id", name, participants
        case participantDetails = "participant_details"
        case lastMessageAt = "last_message_at"
    }
}

public struct Message: Codable, Equatable, Sendable {
    public enum Kind: String, Codable, Sendable { case text, reaction, system }
    public let id: Int64
    public let chatID: Int64?
    public let date: String
    public let fromMe: Bool
    public let sender: String
    public let senderHandle: String?
    public let senderKind: Handle.Kind?
    public let contactName: String?
    public let service: String?
    public let kind: Kind
    public let edited: Bool
    public let reply: Bool
    public let hasAttachments: Bool
    public let unread: Bool?
    public let text: String

    enum CodingKeys: String, CodingKey {
        case id, date, sender, text, service, kind, edited, reply, unread
        case senderHandle = "sender_handle", senderKind = "sender_kind", contactName = "contact_name"
        case hasAttachments = "has_attachments"
        case chatID = "chat_id"
        case fromMe = "from_me"
    }
}

/// Resolves a handle (phone number or email) to a display name.
public protocol NameResolver: Sendable {
    func name(for handle: Handle) -> String?
}

public struct NoNames: NameResolver {
    public init() {}
    public func name(for handle: Handle) -> String? { nil }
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

    public func chats(limit: Int) throws -> [Chat] {
        let db = try ReadOnlyDatabase(path: path)
        var participants: [Int64: [String?]] = [:]
        try db.query("SELECT chj.chat_id, h.id FROM chat_handle_join chj JOIN handle h ON h.ROWID = chj.handle_id ORDER BY h.ROWID") { row in
            participants[row.int(0), default: []].append(row.text(1))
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
            let details = (participants[id] ?? [row.text(2)]).map { Participant($0, names: names) }
            let people = details.map(\.display)
            let title = row.text(1).flatMap { $0.isEmpty ? nil : $0 } ?? people.joined(separator: ", ")
            let last = row.isNull(3) ? nil : Self.iso(row.int(3))
            chats.append(Chat(chatID: id, name: title, participants: people, participantDetails: details, lastMessageAt: last))
            return true
        }
        return chats
    }

    /// Whether the database can be read now. Without Full Disk Access, macOS
    /// refuses to open it.
    public func isReadable() -> Bool {
        guard let db = try? ReadOnlyDatabase(path: path) else { return false }
        return (try? db.query("SELECT 1 FROM message LIMIT 1") { _ in false }) != nil
    }

    private func message(_ stored: StoredMessage) -> Message {
        let person = Participant(stored.handle, names: names)
        return Message(
            id: stored.id, chatID: stored.chatID, date: Self.iso(stored.date),
            fromMe: stored.fromMe, sender: stored.fromMe ? "Me" : person.display,
            senderHandle: person.handle, senderKind: person.kind, contactName: person.contactName,
            service: stored.service, kind: stored.kind, edited: stored.edited, reply: stored.reply,
            hasAttachments: stored.hasAttachments, unread: stored.unread, text: stored.text)
    }

    /// Newest messages in one chat, returned oldest first.
    public func messages(chatID: Int64, limit: Int) throws -> [Message] {
        try recent(chatID: chatID, limit: limit).reversed()
    }

    /// Case-insensitive search of message text, newest first. Text lives in
    /// `attributedBody` for most modern messages, so matching happens after
    /// decoding rather than in SQL.
    public func search(_ query: String, chatID: Int64? = nil, limit: Int) throws -> [Message] {
        let needle = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !needle.isEmpty else { return [] }
        return try recent(chatID: chatID, limit: limit, filter: MessageFilter(query: needle))
    }

    enum Inbox { case all, unread, unanswered }

    func recent(chatID: Int64?, limit: Int, filter: MessageFilter = MessageFilter(), inbox: Inbox = .all) throws -> [Message] {
        let db = try ReadOnlyDatabase(path: path)
        if inbox == .unread, try !db.columns("message").contains("is_read") {
            throw MessagesError.query("Read status unavailable")
        }
        var seen = Set<Int64>()
        var result: [Message] = []
        let sql = try StoredMessage.query(db, inChat: chatID != nil)
        var bindings: [ReadOnlyDatabase.Binding] = []
        if let chatID { bindings.append(.int(chatID)) }
        bindings.append(.int(Int64(scanLimit)))
        try db.query(sql, bindings) { row in
            guard let stored = StoredMessage(row) else { return true }
            if inbox != .all {
                guard stored.kind == .text, let chat = stored.chatID else { return true }
                // A newer reply counts even when the filter would hide it.
                if inbox == .unanswered, !seen.insert(chat).inserted || stored.fromMe { return true }
                if inbox == .unread, stored.unread != true || seen.contains(chat) { return true }
            }
            if inbox == .all, !stored.hasAttachments, stored.text.isEmpty { return true }
            guard filter.matches(stored, names: names) else { return true }
            if inbox == .unread, let chat = stored.chatID { seen.insert(chat) }
            result.append(message(stored))
            return result.count < limit
        }
        return result
    }
}

struct MessageFilter {
    var query: String?
    var person: String?
    var since: Date?
    var before: Date?

    func matches(_ message: StoredMessage, names: NameResolver) -> Bool {
        if let since, MessagesStore.date(message.date) < since { return false }
        if let before, MessagesStore.date(message.date) >= before { return false }
        if let query, message.text.range(of: query, options: [.caseInsensitive, .diacriticInsensitive]) == nil { return false }
        guard let person else { return true }
        if person.lowercased() == "me" { return message.fromMe }
        guard let raw = message.handle else { return false }
        if raw.caseInsensitiveCompare(person) == .orderedSame { return true }
        if let handle = Handle(person), Handle(raw) == handle { return true }
        let sender = Participant(raw, names: names)
        return sender.contactName?.localizedStandardContains(person) == true
    }
}
