import EventKit
import Foundation

struct Reminder: Encodable, Sendable {
    let id: String
    let title: String
    let due: String?
}

protocol ReminderStore: Sendable {
    func openItems() async throws -> [Reminder]
    func create(title: String, due: Date) async throws -> Reminder
}

actor EventReminders: ReminderStore {
    private lazy var store = EKEventStore()

    static func item(_ reminder: EKReminder) -> Reminder {
        let due = reminder.dueDateComponents.flatMap { parts -> String? in
            guard let year = parts.year, let month = parts.month, let day = parts.day else { return nil }
            let date = String(format: "%04d-%02d-%02d", year, month, day)
            guard let hour = parts.hour else { return date }
            guard parts.timeZone != nil else {
                return date + String(format: "T%02d:%02d:%02d", hour, parts.minute ?? 0, parts.second ?? 0)
            }
            return Calendar(identifier: .gregorian).date(from: parts)?.ISO8601Format()
        }
        return Reminder(id: reminder.calendarItemIdentifier, title: reminder.title ?? "", due: due)
    }

    func openItems() async throws -> [Reminder] {
        guard EKEventStore.authorizationStatus(for: .reminder) == .fullAccess else { throw AccessError.reminders }
        let predicate = store.predicateForIncompleteReminders(withDueDateStarting: nil, ending: nil, calendars: nil)
        return try await withCheckedThrowingContinuation { continuation in
            store.fetchReminders(matching: predicate) { items in
                guard let items else { return continuation.resume(throwing: AccessError.reminders) }
                continuation.resume(returning: items.map(Self.item))
            }
        }
    }

    static func draft(in store: EKEventStore, title: String, due: Date) -> EKReminder {
        let reminder = EKReminder(eventStore: store)
        reminder.title = title
        // Preserve the instant even in a repeated hour at the end of daylight saving.
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = .gmt
        reminder.dueDateComponents = calendar.dateComponents([.calendar, .timeZone, .year, .month, .day, .hour, .minute, .second], from: due)
        reminder.addAlarm(EKAlarm(absoluteDate: due))
        return reminder
    }

    func create(title: String, due: Date) throws -> Reminder {
        guard EKEventStore.authorizationStatus(for: .reminder) == .fullAccess,
              let list = store.defaultCalendarForNewReminders(), list.allowsContentModifications else { throw AccessError.reminders }
        let reminder = Self.draft(in: store, title: title, due: due)
        reminder.calendar = list
        do { try store.save(reminder, commit: true) } catch { throw AccessError.save }
        guard let saved = store.calendarItem(withIdentifier: reminder.calendarItemIdentifier) as? EKReminder,
              saved.alarms?.contains(where: { $0.absoluteDate == due }) == true else { throw AccessError.save }
        return Self.item(saved)
    }
}
