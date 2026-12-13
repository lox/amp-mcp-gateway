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
            Tool(name: "reminders_list", description: "List up to 50 incomplete reminders, optionally searching titles.",
                inputSchema: ["type": "object", "properties": ["query": query], "additionalProperties": false], annotations: read),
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
            case "reminders_list":
                let query = field("query", max: 200)
                guard arguments.isEmpty || (arguments.count == 1 && query != nil) else { return error("Invalid query.") }
                let items = try await reminders.openItems()
                let matches = items.lazy.filter { item in query.map { item.title.localizedStandardContains($0) } ?? true }
                return try json(Array(matches.prefix(50)))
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
