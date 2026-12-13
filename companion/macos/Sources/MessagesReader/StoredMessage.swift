import Foundation

/// Keep the projection and positional decoding together. Older databases may
/// have only plain text, and lack the per-chat date index or event metadata.
struct StoredMessage {
    static func query(_ db: ReadOnlyDatabase, inChat: Bool) throws -> String {
        let columns = try db.columns("message")
        let join = try db.columns("chat_message_join")
        let handles = try db.columns("handle")
        guard columns.isSuperset(of: ["date", "is_from_me", "handle_id"]),
              !columns.isDisjoint(with: ["text", "attributedbody"]),
              join.isSuperset(of: ["message_id", "chat_id"]), handles.contains("id") else {
            throw MessagesError.query("Unsupported Messages database schema")
        }
        func field(_ name: String) -> String { columns.contains(name) ? "m.\(name)" : "NULL" }
        let service = handles.contains("service") ? "COALESCE(\(field("service")), h.service)" : field("service")
        let order = inChat && join.contains("message_date") ? "cmj.message_date DESC, cmj.message_id" : "m.date DESC, m.ROWID"
        return """
            SELECT m.ROWID, cmj.chat_id, m.date, m.is_from_me, h.id, \(field("text")), \(field("attributedbody")),
                   \(service), \(field("associated_message_type")), \(field("item_type")),
                   \(field("date_edited")), \(field("thread_originator_guid")), \(field("cache_has_attachments")), \(field("is_read"))
            FROM message m LEFT JOIN chat_message_join cmj ON cmj.message_id = m.ROWID
            LEFT JOIN handle h ON h.ROWID = m.handle_id
            WHERE \(inChat ? "cmj.chat_id = ? AND " : "")COALESCE(\(field("date_retracted")), 0) = 0
            ORDER BY \(order) DESC LIMIT ?
            """
    }

    let id: Int64
    let chatID: Int64?
    let date: Int64
    let fromMe: Bool
    let handle: String?
    let text: String
    let service: String?
    let kind: Message.Kind
    let edited: Bool
    let reply: Bool
    let hasAttachments: Bool
    let unread: Bool?

    init?(_ row: ReadOnlyDatabase.Row) {
        let body = row.text(5).flatMap { $0.isEmpty ? nil : $0 } ?? row.blob(6).flatMap(AttributedBody.text(from:))
        hasAttachments = row.int(12) != 0
        if let body, body.contains(where: { $0 != "\u{fffc}" }) { text = body }
        else { text = "" }
        // Opaque archives still count as turns. Ignore empty placeholder rows.
        guard hasAttachments || !text.isEmpty || !row.isNull(6) else { return nil }
        id = row.int(0)
        chatID = row.isNull(1) ? nil : row.int(1)
        date = row.int(2)
        fromMe = row.int(3) != 0
        handle = fromMe ? nil : row.text(4)
        service = row.text(7)
        switch row.int(8) {
        case 1000, 2000..<4000: kind = .reaction
        default: kind = row.int(9) == 0 ? .text : .system
        }
        edited = row.int(10) != 0
        reply = row.text(11)?.isEmpty == false
        unread = row.isNull(13) ? nil : !fromMe && row.int(13) == 0
    }
}
