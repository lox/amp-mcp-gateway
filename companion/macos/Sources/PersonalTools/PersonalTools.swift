import Foundation
import MCP
import RelayCore

enum AccessError: Error {
    case reminders, notes, missingNote, save
}

public struct PersonalTools: ToolProvider {
    let reminders: ReminderStore
    let notes: NoteStore

    public init() { self.init(reminders: EventReminders(), notes: AppleNotes()) }

    init(reminders: ReminderStore, notes: NoteStore) {
        self.reminders = reminders
        self.notes = notes
    }

    public var tools: [Tool] {
        let query: Value = ["type": "string", "minLength": 1, "maxLength": 200]
        let read: Tool.Annotations = [.readOnly, .openWorld(false)]
        return [
            Tool(name: "reminders_lists", description: "List every Reminders list, including empty ones, with its ID and account. Names can repeat; filter by ID.",
                inputSchema: ["type": "object", "properties": [:], "additionalProperties": false], annotations: read),
            Tool(name: "reminders_list", description: "Page through incomplete reminders in ID order with list, due, created, modified and priority. "
                + "total counts all matches. Repeat with cursor set to next_cursor until it is absent to get every match.",
                inputSchema: ["type": "object", "properties": ["query": query,
                    "list_id": ["type": "string", "minLength": 1, "maxLength": 1024, "description": "ID from reminders_lists"],
                    "limit": ["type": "integer", "minimum": 1, "maximum": 100, "default": 50],
                    "cursor": ["type": "string", "minLength": 1, "maxLength": 1024, "description": "next_cursor from the previous page"]],
                    "additionalProperties": false], annotations: read),
            Tool(name: "reminders_create", description: "Create one reminder with an alarm at the due time in the default list. Confirm title and due time first.",
                inputSchema: ["type": "object", "properties": ["title": ["type": "string", "minLength": 1, "maxLength": 500],
                    "due": ["type": "string", "description": "ISO 8601 with seconds and offset, e.g. 2026-12-20T09:00:00+11:00"]],
                    "required": ["title", "due"], "additionalProperties": false],
                annotations: [.readOnly(false), .nonDestructive, .idempotent(false), .openWorld(false)]),
            Tool(name: "notes_search", description: "Search unlocked Apple Notes titles and plain text. Returns up to 20 IDs and titles from the first 250 notes.",
                inputSchema: ["type": "object", "properties": ["query": query], "required": ["query"], "additionalProperties": false], annotations: read),
            Tool(name: "notes_get", description: "Read up to 32,000 plain-text characters by Apple Notes ID. Protected notes are excluded.",
                inputSchema: ["type": "object", "properties": ["id": ["type": "string", "minLength": 1, "maxLength": 1024]],
                    "required": ["id"], "additionalProperties": false], annotations: read),
        ]
    }

    public func call(_ name: String, arguments: [String: Value]) async throws -> CallTool.Result {
        func error(_ text: String) -> CallTool.Result { .init(content: [.text(text)], isError: true) }
        func json(_ value: some Encodable) throws -> CallTool.Result {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
            return .init(content: [.text(String(decoding: try encoder.encode(value), as: UTF8.self))])
        }
        func field(_ key: String, max: Int) -> String? {
            guard let value = arguments[key]?.stringValue, (1...max).contains(value.count),
                  !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
            return value
        }
        do {
            switch name {
            case "reminders_lists":
                guard arguments.isEmpty else { return error("reminders_lists takes no arguments.") }
                return try json(await reminders.lists().sorted { ($0.title, $0.account ?? "", $0.id) < ($1.title, $1.account ?? "", $1.id) })
            case "reminders_list":
                guard Set(arguments.keys).isSubset(of: ["query", "list_id", "limit", "cursor"]) else { return error("Unknown argument.") }
                let query = field("query", max: 200), list = field("list_id", max: 1024), cursor = field("cursor", max: 1024)
                guard (arguments["query"] == nil) == (query == nil) else { return error("Invalid query.") }
                guard (arguments["list_id"] == nil) == (list == nil) else { return error("Invalid list_id.") }
                guard (arguments["cursor"] == nil) == (cursor == nil) else { return error("Invalid cursor.") }
                let limit = arguments["limit"].map { $0.intValue ?? 0 } ?? 50
                guard (1...100).contains(limit) else { return error("limit must be an integer from 1 to 100.") }
                if let list, try await !reminders.lists().contains(where: { $0.id == list }) {
                    return error("Unknown list_id. Call reminders_lists for IDs.")
                }
                struct Page: Encodable {
                    let reminders: [Reminder]
                    let total: Int
                    let nextCursor: String?
                    enum CodingKeys: String, CodingKey { case reminders, total, nextCursor = "next_cursor" }
                }
                // ID order and an exclusive ID cursor keep pages stable when
                // EventKit reorders results or earlier reminders are completed.
                let matches = try await reminders.openItems().filter { item in
                    (list.map { item.listID == $0 } ?? true) && (query.map { item.title.localizedStandardContains($0) } ?? true)
                }.sorted { $0.id < $1.id }
                let rest = matches.drop(while: { item in cursor.map { item.id <= $0 } ?? false })
                let page = Array(rest.prefix(limit))
                return try json(Page(reminders: page, total: matches.count, nextCursor: rest.count > limit ? page.last?.id : nil))
            case "reminders_create":
                guard arguments.count == 2, let title = field("title", max: 500), let due = arguments["due"]?.stringValue.flatMap(toolDate) else {
                    return error("Supply title and an ISO 8601 due time with seconds and offset.")
                }
                return try json(await reminders.create(title: title, due: due))
            case "notes_search":
                guard arguments.count == 1, let query = field("query", max: 200) else { return error("Supply a search query.") }
                struct Search: Encodable {
                    var matches: [[String: String]] = []
                    var incomplete = false
                }
                var results = Search()
                // Leave room for the last note's three bounded Apple events
                // before the gateway's 45-second deadline. Check protection by
                // ID rather than joining separate lists that can reorder on sync.
                let deadline = ContinuousClock.now + .seconds(30)
                for (index, id) in try notes.ids().enumerated() {
                    try Task.checkCancellation()
                    guard index < 250, results.matches.count < 20, ContinuousClock.now < deadline else {
                        results.incomplete = true
                        break
                    }
                    let note: Note
                    do {
                        if try notes.isProtected(id) { continue }
                        note = try notes.read(id)
                    } catch AccessError.missingNote { continue }
                    if note.title.localizedStandardContains(query) || note.text.localizedStandardContains(query) {
                        results.matches.append(["id": id, "title": String(note.title.prefix(500))])
                    }
                }
                return try json(results)
            case "notes_get":
                guard arguments.count == 1, let id = field("id", max: 1024), try !notes.isProtected(id) else { return error("Note unavailable.") }
                let note = try notes.read(id)
                return try json(Note(id: id, title: String(note.title.prefix(500)), text: String(note.text.prefix(32_000))))
            default: return error("Unknown tool.")
            }
        } catch AccessError.reminders { return error("Allow Reminders in Amp Relay and check the default list.") }
        catch AccessError.save { throw MCPError.internalError("Could not confirm save. Check Reminders before trying again.") }
        catch AccessError.missingNote { return error("Note unavailable.") }
        catch AccessError.notes { return error("Open Notes and allow Notes access in Amp Relay.") }
    }
}
