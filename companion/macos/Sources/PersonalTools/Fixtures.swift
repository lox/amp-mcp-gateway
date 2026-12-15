import Foundation

extension PersonalTools {
    public static func fixture() -> PersonalTools {
        PersonalTools(reminders: FixtureReminders(), notes: FixtureNotes())
    }
}

private actor FixtureReminders: ReminderStore {
    var items: [Reminder] = []
    func lists() -> [ReminderList] { [ReminderList(id: "fixture-list", title: "Reminders", account: "On My Mac")] }
    func openItems() -> [Reminder] { items }
    func create(title: String, due: Date) -> Reminder {
        let item = Reminder(id: "r\(items.count + 1)", title: title, listID: "fixture-list", list: "Reminders", due: due.ISO8601Format())
        items.append(item)
        return item
    }
}

private struct FixtureNotes: NoteStore {
    // One note disappears between listing and reading during sync.
    func ids() -> [String] { ["locked", "removed", "n1"] }
    func isProtected(_ id: String) -> Bool { id == "locked" }
    func read(_ id: String) throws -> Note {
        switch id {
        case "n1": return Note(id: id, title: "Saturday menu", text: "Fixture cake needs pineapple.")
        case "locked": return Note(id: id, title: "Private cake", text: "Locked fixture")
        default: throw AccessError.missingNote
        }
    }
}
