import Foundation
import MCP
import RelayCore

/// Read-only Messages tools. There is deliberately no tool, and no code, that
/// sends, edits or deletes messages, so Messages never needs Automation access.
public struct MessagesTools: ToolProvider {
    let store: MessagesStore

    public init(store: MessagesStore) { self.store = store }

    public static let attachmentTools = ["messages_list_attachments", "messages_get_attachment"]
    public static let names = ["messages_list_chats", "messages_read_chat", "messages_search", "messages_unread", "messages_unanswered"] + attachmentTools

    static let readOnly: Tool.Annotations = [.readOnly, .openWorld(false)]

    public var tools: [Tool] {
        let id: Value = ["type": "integer", "minimum": 1]
        let properties: [String: Value] = [
            "chat_id": id,
            "person": ["type": "string", "description": "Sender: exact handle, part of a contact name or Me."],
            "since": ["type": "string", "description": "Inclusive ISO 8601 timestamp with seconds and offset."],
            "before": ["type": "string", "description": "Exclusive ISO 8601 timestamp with seconds and offset."],
            "limit": ["type": "integer", "minimum": 1, "maximum": 200],
        ]
        func tool(_ name: String, _ description: String, _ fields: [String: Value], required: [Value] = []) -> Tool {
            Tool(name: name, description: description, inputSchema: ["type": "object", "properties": .object(fields),
                "required": .array(required), "additionalProperties": false], annotations: Self.readOnly)
        }
        var read = properties
        read["limit"] = ["type": "integer", "minimum": 1, "maximum": 500]
        var search = properties
        search["query"] = ["type": "string", "minLength": 1, "maxLength": 200]
        return [
            Tool(
                name: "messages_list_chats",
                description: "List recent Messages conversations, newest first, with participants and last activity.",
                inputSchema: [
                    "type": "object",
                    "properties": ["limit": ["type": "integer", "minimum": 1, "maximum": 200, "description": "Maximum chats, default 20."]],
                    "additionalProperties": false,
                ], annotations: Self.readOnly),
            tool("messages_read_chat", "Recent messages, oldest first.", read, required: ["chat_id"]),
            tool("messages_search", "Search by text, sender or dates, newest first. Supply at least one filter.", search),
            tool("messages_unread", "Newest matching unread incoming message per chat, ignoring reactions and system events.", properties),
            tool("messages_unanswered", "Chats whose last ordinary message was incoming, even if read. A heuristic, especially in groups.", properties),
            tool("messages_list_attachments", "List up to 50 attachments for a message.", ["message_id": id], required: ["message_id"]),
            tool("messages_get_attachment", "Read one local attachment as base64 (up to 1 MiB).", ["message_id": id, "attachment_id": id], required: ["message_id", "attachment_id"]),
        ]
    }

    public func call(_ name: String, arguments: [String: Value]) async -> CallTool.Result {
        func limit(_ fallback: Int, max: Int) -> Int { min(Swift.max(arguments["limit"]?.intValue ?? fallback, 1), max) }
        do {
            switch name {
            case "messages_list_chats":
                return try Self.json(store.chats(limit: limit(20, max: 200)))
            case "messages_list_attachments", "messages_get_attachment":
                guard let message = arguments["message_id"]?.intValue, message > 0 else { return Self.error("Expected message_id.") }
                if name == "messages_list_attachments", arguments.count == 1 {
                    return try Self.json(store.attachments(message: Int64(message), id: nil))
                }
                guard name == "messages_get_attachment", arguments.count == 2, let id = arguments["attachment_id"]?.intValue, id > 0,
                      let file = try store.attachments(message: Int64(message), id: Int64(id)).first else { return Self.error("Expected a linked message_id and attachment_id only.") }
                return try Self.json(file)
            case "messages_read_chat", "messages_search", "messages_unread", "messages_unanswered":
                let chat = arguments["chat_id"]?.intValue.map(Int64.init)
                let filter = try MessageFilter(arguments)
                if name == "messages_read_chat" {
                    guard let chat else { return Self.error("chat_id is required.") }
                    let messages = try store.recent(chatID: chat, limit: limit(50, max: 500), filter: filter)
                    return try Self.json(Array(messages.reversed()))
                }
                if name == "messages_search", filter.query == nil, filter.person == nil, filter.before == nil, filter.since == nil {
                    return Self.error("Supply query, person, since or before.")
                }
                let inbox: MessagesStore.Inbox = name == "messages_unread" ? .unread : name == "messages_unanswered" ? .unanswered : .all
                return try Self.json(store.recent(chatID: chat, limit: limit(25, max: 200), filter: filter, inbox: inbox))
            default:
                return Self.error("Unknown tool \(name).")
            }
        } catch {
            return Self.error(String(describing: error))
        }
    }

    static func json<T: Encodable>(_ value: T) throws -> CallTool.Result {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return .init(content: [.text(String(decoding: try encoder.encode(value), as: UTF8.self))], isError: false)
    }

    static func error(_ message: String) -> CallTool.Result { .init(content: [.text(message)], isError: true) }
}

extension MessageFilter {
    init(_ args: [String: Value]) throws {
        func string(_ key: String) throws -> String? {
            guard let value = args[key] else { return nil }
            guard let text = value.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines), (1...200).contains(text.count) else {
                throw MessagesError.query("Invalid \(key)")
            }
            return text
        }
        func date(_ key: String) throws -> Date? {
            guard let text = try string(key) else { return nil }
            guard let date = toolDate(text) else { throw MessagesError.query("Use ISO 8601 with seconds and offset for \(key)") }
            return date
        }
        try self.init(query: string("query"), person: string("person"), since: date("since"), before: date("before"))
        if let since, let before, since >= before { throw MessagesError.query("since must precede before") }
        if let chat = args["chat_id"], (chat.intValue ?? 0) <= 0 { throw MessagesError.query("Invalid chat_id") }
    }
}
