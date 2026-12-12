import Foundation
import MCP
import RelayCore

/// Read-only Messages tools. There is deliberately no tool, and no code, that
/// sends, edits or deletes messages, so the app never needs Automation access.
public struct MessagesTools: ToolProvider {
    let store: MessagesStore

    public init(store: MessagesStore) { self.store = store }

    public static let names = ["messages_list_chats", "messages_read_chat", "messages_search"]

    static let readOnly: Tool.Annotations = [.readOnly, .openWorld(false)]

    public var tools: [Tool] {
        [
            Tool(
                name: "messages_list_chats",
                description: "List recent Messages conversations, newest first, with participants and last activity.",
                inputSchema: [
                    "type": "object",
                    "properties": ["limit": ["type": "integer", "minimum": 1, "maximum": 200, "description": "Maximum chats, default 20."]],
                    "additionalProperties": false,
                ], annotations: Self.readOnly),
            Tool(
                name: "messages_read_chat",
                description: "Read the most recent messages in one conversation, oldest first.",
                inputSchema: [
                    "type": "object",
                    "properties": [
                        "chat_id": ["type": "integer", "description": "From messages_list_chats."],
                        "limit": ["type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum messages, default 50."],
                    ],
                    "required": ["chat_id"],
                    "additionalProperties": false,
                ], annotations: Self.readOnly),
            Tool(
                name: "messages_search",
                description: "Search message text case-insensitively, newest first, optionally within one conversation.",
                inputSchema: [
                    "type": "object",
                    "properties": [
                        "query": ["type": "string", "minLength": 1, "maxLength": 200],
                        "chat_id": ["type": "integer"],
                        "limit": ["type": "integer", "minimum": 1, "maximum": 200, "description": "Maximum messages, default 25."],
                    ],
                    "required": ["query"],
                    "additionalProperties": false,
                ], annotations: Self.readOnly),
        ]
    }

    public func call(_ name: String, arguments: [String: Value]) async -> CallTool.Result {
        func limit(_ fallback: Int, max: Int) -> Int { min(Swift.max(arguments["limit"]?.intValue ?? fallback, 1), max) }
        do {
            switch name {
            case "messages_list_chats":
                return try Self.json(store.chats(limit: limit(20, max: 200)))
            case "messages_read_chat":
                guard let chat = arguments["chat_id"]?.intValue else { return Self.error("chat_id is required.") }
                return try Self.json(store.messages(chatID: Int64(chat), limit: limit(50, max: 500)))
            case "messages_search":
                guard let query = arguments["query"]?.stringValue, !query.isEmpty else { return Self.error("query is required.") }
                return try Self.json(store.search(query, chatID: arguments["chat_id"]?.intValue.map(Int64.init), limit: limit(25, max: 200)))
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
