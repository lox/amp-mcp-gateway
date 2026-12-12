import Contacts
import Foundation

/// Names from the Contacts database, read once. Without Contacts access it
/// resolves nothing and the tools show raw handles.
public final class ContactsNames: NameResolver, @unchecked Sendable {
    private let names: [String: String]

    public static var authorized: Bool { CNContactStore.authorizationStatus(for: .contacts) == .authorized }

    public init() {
        var names: [String: String] = [:]
        if Self.authorized {
            let keys = [CNContactGivenNameKey, CNContactFamilyNameKey, CNContactOrganizationNameKey, CNContactPhoneNumbersKey, CNContactEmailAddressesKey] as [CNKeyDescriptor]
            try? CNContactStore().enumerateContacts(with: CNContactFetchRequest(keysToFetch: keys)) { contact, _ in
                let full = [contact.givenName, contact.familyName].filter { !$0.isEmpty }.joined(separator: " ")
                let name = full.isEmpty ? contact.organizationName : full
                guard !name.isEmpty else { return }
                for phone in contact.phoneNumbers { names[Self.key(phone.value.stringValue)] = name }
                for email in contact.emailAddresses { names[Self.key(email.value as String)] = name }
            }
        }
        self.names = names
    }

    public init(names: [String: String]) {
        self.names = Dictionary(names.map { (Self.key($0.key), $0.value) }, uniquingKeysWith: { a, _ in a })
    }

    /// Emails match case-insensitively; phone numbers on their last nine
    /// digits, which ignores country and trunk prefixes.
    static func key(_ handle: String) -> String {
        if handle.contains("@") { return handle.lowercased() }
        let digits = handle.filter(\.isNumber)
        return String(digits.suffix(9))
    }

    public func name(for handle: String) -> String? { names[Self.key(handle)] }
}

/// Follows the current Contacts permission: it reads names after access is
/// granted and drops them if access is revoked, without restarting the app.
public final class LiveContactsNames: NameResolver, @unchecked Sendable {
    private let lock = NSLock()
    private var loaded: (authorized: Bool, names: ContactsNames)?

    public init() {}

    public func name(for handle: String) -> String? {
        let authorized = ContactsNames.authorized
        guard authorized else { return nil }
        let names = lock.withLock {
            if loaded?.authorized != authorized { loaded = (authorized, ContactsNames()) }
            return loaded!.names
        }
        return names.name(for: handle)
    }

    /// Reloads names on the next lookup, such as after Contacts changes.
    public func reset() { lock.withLock { loaded = nil } }
}
