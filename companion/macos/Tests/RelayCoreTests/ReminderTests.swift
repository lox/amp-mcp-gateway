import EventKit
import Foundation
import MCP
import RelayCore
import Testing
@testable import PersonalTools

@Test("Timed commitments carry an alarm; existing all-day and floating dates keep their local meaning")
func reminderDates() throws {
    let store = EKEventStore(sources: [])
    let due = try Date("2026-01-02T23:00:00Z", strategy: .iso8601)
    let draft = EventReminders.draft(in: store, title: "Bring cake", due: due)
    #expect(draft.alarms?.first?.absoluteDate == due)
    #expect(EventReminders.item(draft).due == "2026-01-02T23:00:00Z")
    var day = DateComponents(calendar: Calendar(identifier: .gregorian), year: 2026, month: 12, day: 20)
    draft.dueDateComponents = day
    #expect(EventReminders.item(draft).due == "2026-12-20")
    day.hour = 9
    day.minute = 30
    draft.dueDateComponents = day
    #expect(EventReminders.item(draft).due == "2026-12-20T09:30:00")
    day.timeZone = TimeZone(identifier: "Australia/Melbourne")
    let zoned = EKReminder(eventStore: store)
    zoned.dueDateComponents = day
    #expect(EventReminders.item(zoned).due == "2026-12-20T09:30:00+11:00")
    let list = EKCalendar(for: .reminder, eventStore: store)
    list.title = "Family"
    draft.calendar = list
    for (raw, word) in [(0, "none"), (1, "high"), (4, "high"), (5, "medium"), (6, "low"), (9, "low")] {
        draft.priority = raw
        let item = EventReminders.item(draft)
        #expect(item.priority == word)
        #expect(item.list == "Family" && item.listID == list.calendarIdentifier && !item.listID.isEmpty)
    }
}

private struct Unconfirmed: ReminderStore {
    func lists() -> [ReminderList] { [] }
    func openItems() -> [Reminder] { [] }
    func create(title: String, due: Date) throws -> Reminder { throw AccessError.save }
}

@Test("An unconfirmed save propagates an MCP request error instead of a definite tool failure")
func unknownSave() async {
    let tools = CombinedTools([PersonalTools(reminders: Unconfirmed(), notes: PersonalTools.fixture().notes)])
    await #expect(throws: MCPError.self) {
        _ = try await tools.call("reminders_create", arguments: ["title": "Bring cake", "due": "2026-01-02T23:00:00Z"])
    }
}

/// Returns reminders in a different order on every fetch, as EventKit may.
private actor Shuffled: ReminderStore {
    let all: [ReminderList]
    var items: [Reminder]
    init(all: [ReminderList], items: [Reminder]) { (self.all, self.items) = (all, items) }
    func complete(_ id: String) { items.removeAll { $0.id == id } }
    func lists() -> [ReminderList] { all.shuffled() }
    func openItems() -> [Reminder] { items.shuffled() }
    func create(title: String, due: Date) throws -> Reminder { throw AccessError.save }
}

@Test("MCP: pages cover every open reminder once, filter by list ID and reject invalid page input")
func reminderPages() async throws {
    let lists = [ReminderList(id: "L-home", title: "Family", account: "iCloud"), ReminderList(id: "L-mac", title: "Family", account: "On My Mac"),
                 ReminderList(id: "L-me", title: "Personal", account: "iCloud"), ReminderList(id: "L-empty", title: "Empty", account: "iCloud")]
    let dues: [String?] = ["2026-12-20", "2026-12-20T09:30:00", "2026-12-20T09:30:00+11:00", nil]
    // IDs that don't sort in creation order, repeated titles and dates, and some missing dates.
    let items = (0..<123).map { i in
        let list = lists[i % 3]
        return Reminder(id: String(format: "%08X", UInt32(truncatingIfNeeded: i &* 2_654_435_761)), title: ["Buy milk", "Call school", "Renew passport"][i % 3 == 2 ? 2 : i % 2],
                        listID: list.id, list: list.title, due: dues[i % 4], created: i % 5 == 0 ? nil : "2025-0\(1 + i % 9)-01T00:00:00Z",
                        modified: i % 7 == 0 ? nil : "2026-11-01T00:00:00Z", priority: ["none", "high", "medium", "low"][i % 4])
    }
    let store = Shuffled(all: lists, items: items)
    let provider = PersonalTools(reminders: store, notes: PersonalTools.fixture().notes)
    let suite = "relay.tests.\(UUID())"
    let settings = RelaySettings(suiteName: suite)
    defer { settings.defaults.removePersistentDomain(forName: suite) }
    let frames = Frames()
    let router = SessionRouter(tools: SwitchedTools(provider: provider, settings: settings)) { await frames.append($0) }
    var sequence = 0
    func request(_ method: String, _ params: [String: Any]) async throws -> [String: Any] {
        sequence += 1
        let message: [String: Any] = ["jsonrpc": "2.0", "id": sequence, "method": method, "params": params]
        try await router.receive(JSONSerialization.data(withJSONObject: ["session": "fixture", "message": message]))
        let reply = try #require(await frames.waitFor(sequence).last?["message"] as? [String: Any])
        try #require(reply["id"] as? Int == sequence)
        return try #require(reply["result"] as? [String: Any])
    }
    _ = try await request("initialize", ["protocolVersion": "2025-11-25", "capabilities": [:], "clientInfo": ["name": "fixture", "version": "1"]])
    try await router.receive(Data(#"{"session":"fixture","message":{"jsonrpc":"2.0","method":"notifications/initialized"}}"#.utf8))
    func call(_ name: String, _ args: [String: Any] = [:], error: Bool = false) async throws -> String {
        let result = try await request("tools/call", ["name": name, "arguments": args])
        try #require((result["isError"] as? Bool ?? false) == error, "\(name) \(args): \(result)")
        return try #require((result["content"] as? [[String: Any]])?.first?["text"] as? String)
    }
    struct Item: Decodable, Equatable { let id, list_id: String; let due: String? }
    struct Page: Decodable { let reminders: [Item]; let total: Int; let next_cursor: String? }
    func pages(_ args: [String: Any]) async throws -> (ids: [String], sizes: [Int]) {
        let fromStart = args["cursor"] == nil
        var args = args, ids: [String] = [], sizes: [Int] = [], totals: Set<Int> = []
        while true {
            let text = try await call("reminders_list", args)
            let page = try JSONDecoder().decode(Page.self, from: Data(text.utf8))
            ids += page.reminders.map(\.id)
            sizes.append(page.reminders.count)
            totals.insert(page.total)
            guard let next = page.next_cursor else { break }
            try #require(sizes.count <= items.count, "next_cursor never ends")
            args["cursor"] = next
        }
        #expect(totals.count == 1 && (!fromStart || totals.first == ids.count))
        return (ids, sizes)
    }

    // Unfiltered: default 50 per page, every ID exactly once, ascending.
    let all = try await pages([:])
    #expect(all.sizes == [50, 50, 23])
    #expect(all.ids == items.map(\.id).sorted())
    let first = try JSONDecoder().decode(Page.self, from: Data(try await call("reminders_list", ["limit": 100]).utf8))
    #expect(first.total == 123 && first.reminders.count == 100)

    // Same-named lists stay separate by ID; the empty list is discovered and filters to nothing.
    let listed = try await call("reminders_lists")
    #expect(listed == #"[{"account":"iCloud","id":"L-empty","title":"Empty"},{"account":"On My Mac","id":"L-mac","title":"Family"},"#
        + #"{"account":"iCloud","id":"L-home","title":"Family"},{"account":"iCloud","id":"L-me","title":"Personal"}]"#)
    let home = try await pages(["list_id": "L-home", "limit": 7])
    #expect(home.ids == items.filter { $0.listID == "L-home" }.map(\.id).sorted())
    #expect(home.sizes == [7, 7, 7, 7, 7, 6])
    #expect(try await call("reminders_list", ["list_id": "L-empty"]) == #"{"reminders":[],"total":0}"#)
    let milk = try await pages(["list_id": "L-mac", "query": "MILK", "limit": 1])
    #expect(milk.ids == items.filter { $0.listID == "L-mac" && $0.title == "Buy milk" }.map(\.id).sorted())
    #expect(milk.sizes == Array(repeating: 1, count: 20))

    // Fields: all due forms survive, missing dates are omitted, priorities are words.
    func id(_ i: Int) -> String { items[i].id }
    let text = try await call("reminders_list", ["list_id": "L-me", "limit": 100])
    for due in dues.compactMap({ $0 }) { #expect(text.contains(#""due":"\#(due)","#)) }
    #expect(text.contains(#"{"created":"2025-03-01T00:00:00Z","id":"\#(id(11))","list":"Personal","list_id":"L-me","#
        + #""modified":"2026-11-01T00:00:00Z","priority":"low","title":"Renew passport"}"#))
    #expect(text.contains(#"{"id":"\#(id(35))","list":"Personal","list_id":"L-me","priority":"low","title":"Renew passport"}"#))
    #expect(text.contains(#""priority":"none""#) && text.contains(#""priority":"high""#) && text.contains(#""priority":"medium""#))

    // Completing the cursor's reminder between pages neither restarts nor skips.
    let sorted = items.map(\.id).sorted()
    let head = try JSONDecoder().decode(Page.self, from: Data(try await call("reminders_list", ["limit": 40]).utf8))
    let cursor = try #require(head.next_cursor)
    await store.complete(cursor)
    let tail = try await pages(["cursor": cursor, "limit": 40])
    #expect(tail.ids == Array(sorted.dropFirst(40)))
    #expect(try await pages([:]).ids == sorted.filter { $0 != cursor })

    // Invalid page input is a tool error, never a silent first page.
    for bad: [String: Any] in [["limit": 0], ["limit": 101], ["limit": "10"], ["limit": 2.5], ["cursor": ""], ["cursor": " "],
                               ["list_id": "L-missing"], ["list_id": ""], ["page": 2], ["query": ""]] {
        _ = try await call("reminders_list", bad, error: true)
    }
    _ = try await call("reminders_lists", ["limit": 1], error: true)
}
