import EventKit
import Foundation

struct Reminder: Encodable, Sendable {
    let id: String
    let title: String
    var listID = ""
    var list = ""
    let due: String?
    var created: String?
    var modified: String?
    var priority = "none"

    enum CodingKeys: String, CodingKey {
        case id, title, listID = "list_id", list, due, created, modified, priority
    }
}

struct ReminderList: Encodable, Sendable {
    let id: String
    let title: String
    let account: String?
}

protocol ReminderStore: Sendable {
    func lists() async throws -> [ReminderList]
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
            guard let zone = parts.timeZone else {
                return date + String(format: "T%02d:%02d:%02d", hour, parts.minute ?? 0, parts.second ?? 0)
            }
            // Keep the reminder's own offset rather than converting to UTC.
            return Calendar(identifier: .gregorian).date(from: parts)?.ISO8601Format(Date.ISO8601FormatStyle(timeZoneSeparator: .colon, timeZone: zone))
        }
        // EventKit priorities: 0 none, 1–4 high, 5 medium, 6–9 low.
        let priority = switch reminder.priority {
        case 1...4: "high"
        case 5: "medium"
        case 6...9: "low"
        default: "none"
        }
        return Reminder(id: reminder.calendarItemIdentifier, title: reminder.title ?? "",
                        listID: reminder.calendar?.calendarIdentifier ?? "", list: reminder.calendar?.title ?? "",
                        due: due, created: reminder.creationDate?.ISO8601Format(),
                        modified: reminder.lastModifiedDate?.ISO8601Format(), priority: priority)
    }

    func lists() throws -> [ReminderList] {
        guard EKEventStore.authorizationStatus(for: .reminder) == .fullAccess else { throw AccessError.reminders }
        return store.calendars(for: .reminder).map { ReminderList(id: $0.calendarIdentifier, title: $0.title, account: $0.source?.title) }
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
