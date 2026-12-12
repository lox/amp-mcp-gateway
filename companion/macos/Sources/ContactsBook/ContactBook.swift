import Contacts
import Foundation

/// Where contacts are read and saved: the Mac's Contacts, or an in-memory
/// book of invented contacts for tests and demos. The tools fetch only the
/// properties they show, so saving a fetched contact leaves every other
/// property, such as notes, addresses and birthdays, as it was.
public protocol ContactBook: Sendable {
    func contacts(keys: [CNKeyDescriptor]) throws -> [CNContact]
    func contact(id: String, keys: [CNKeyDescriptor]) throws -> CNContact?
    func add(_ contact: CNMutableContact) throws
    func update(_ contact: CNMutableContact) throws
}

public enum ContactsError: Error, Equatable, CustomStringConvertible {
    case notAllowed
    case invalid(String)

    public var description: String {
        switch self {
        case .notAllowed: "Amp Relay is not allowed to use Contacts. Allow it from the Amp Relay menu."
        case .invalid(let message): message
        }
    }
}

/// The Mac's Contacts. It never asks for access itself; the menu does.
public struct LiveContactBook: ContactBook {
    public init() {}

    private func store() throws -> CNContactStore {
        guard CNContactStore.authorizationStatus(for: .contacts) == .authorized else { throw ContactsError.notAllowed }
        return CNContactStore()
    }

    public func contacts(keys: [CNKeyDescriptor]) throws -> [CNContact] {
        var all: [CNContact] = []
        try store().enumerateContacts(with: CNContactFetchRequest(keysToFetch: keys)) { contact, _ in all.append(contact) }
        return all
    }

    public func contact(id: String, keys: [CNKeyDescriptor]) throws -> CNContact? {
        let store = try store()
        do {
            return try store.unifiedContact(withIdentifier: id, keysToFetch: keys)
        } catch let error as CNError where error.code == .recordDoesNotExist {
            return nil
        }
    }

    public func add(_ contact: CNMutableContact) throws {
        let request = CNSaveRequest()
        request.add(contact, toContainerWithIdentifier: nil)
        try store().execute(request)
    }

    public func update(_ contact: CNMutableContact) throws {
        let request = CNSaveRequest()
        request.update(contact)
        try store().execute(request)
    }
}

/// An in-memory book for tests and demos. It never touches the Mac's Contacts.
public final class FixtureContactBook: ContactBook, @unchecked Sendable {
    private let lock = NSLock()  // Guards stored.
    private var stored: [CNContact]

    public init(_ contacts: [CNContact] = FixtureContactBook.invented) { stored = contacts.map { $0.copy() as! CNContact } }

    /// Invented people with fields the tools never show, to prove edits keep them.
    public static var invented: [CNContact] {
        func person(_ given: String, _ family: String, org: String = "", phones: [(String, String)] = [], emails: [(String, String)] = [], note: String = "") -> CNContact {
            let contact = CNMutableContact()
            contact.givenName = given
            contact.familyName = family
            contact.organizationName = org
            contact.phoneNumbers = phones.map { CNLabeledValue(label: $0.0, value: CNPhoneNumber(stringValue: $0.1)) }
            contact.emailAddresses = emails.map { CNLabeledValue(label: $0.0, value: $0.1 as NSString) }
            contact.note = note
            contact.jobTitle = note.isEmpty ? "" : "Fixture tester"
            contact.birthday = note.isEmpty ? nil : DateComponents(month: 2, day: 29)
            return contact
        }
        return [
            person("Avery", "Fixture", org: "Example Pty Ltd", phones: [(CNLabelPhoneNumberMobile, "+1 (555) 010-0101")],
                   emails: [(CNLabelWork, "avery@example.com")], note: "Invented contact. Not a real person."),
            person("Blake", "Sample", emails: [(CNLabelHome, "blake@example.com")]),
            person("", "", org: "Fixture Plumbing", phones: [(CNLabelWork, "+1 555 010 0199")]),
        ]
    }

    public func contacts(keys: [CNKeyDescriptor]) throws -> [CNContact] { lock.withLock { stored } }

    public func contact(id: String, keys: [CNKeyDescriptor]) throws -> CNContact? {
        lock.withLock { stored.first { $0.identifier == id } }
    }

    public func add(_ contact: CNMutableContact) throws {
        lock.withLock { stored.append(contact.copy() as! CNContact) }
    }

    public func update(_ contact: CNMutableContact) throws {
        try lock.withLock {
            guard let i = stored.firstIndex(where: { $0.identifier == contact.identifier }) else {
                throw ContactsError.invalid("No contact with that ID.")
            }
            stored[i] = contact.copy() as! CNContact
        }
    }
}
