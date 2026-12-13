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
}

private struct Unconfirmed: ReminderStore {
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
