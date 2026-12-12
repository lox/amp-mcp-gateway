import Contacts
import Foundation

/// Names from the Contacts database, read once. Without Contacts access it
/// resolves nothing and the tools show raw handles.
public final class ContactsNames: NameResolver {
    private let names: [Handle: String]

    public static var authorized: Bool { CNContactStore.authorizationStatus(for: .contacts) == .authorized }

    public init() {
        guard Self.authorized else { names = [:]; return }
        var index = Index()
        let keys = [CNContactGivenNameKey, CNContactFamilyNameKey, CNContactOrganizationNameKey, CNContactPhoneNumbersKey, CNContactEmailAddressesKey] as [CNKeyDescriptor]
        let complete: Void? = try? CNContactStore().enumerateContacts(with: CNContactFetchRequest(keysToFetch: keys)) { contact, _ in
            let full = [contact.givenName, contact.familyName].filter { !$0.isEmpty }.joined(separator: " ")
            let name = full.isEmpty ? contact.organizationName : full
            for phone in contact.phoneNumbers { index.add(Handle(phone.value.stringValue), contact.identifier, name) }
            for email in contact.emailAddresses { index.add(Handle(email.value as String), contact.identifier, name) }
        }
        // A partial enumeration could make a shared number look unique.
        names = complete == nil ? [:] : index.names
    }

    public init(names: [String: String], region: String = Locale.current.region?.identifier ?? "ZZ") {
        var index = Index()
        for (raw, name) in names { index.add(Handle(raw, region: region), raw, name) }
        self.names = index.names
    }

    private struct Index {
        var owners: [Handle: String] = [:]
        var names: [Handle: String] = [:]

        mutating func add(_ key: Handle?, _ id: String, _ name: String) {
            guard let key else { return }
            if let owner = owners[key] {
                if owner != id { names[key] = nil }
                return
            }
            owners[key] = id
            if !name.isEmpty { names[key] = name }
        }
    }

    public func name(for handle: Handle) -> String? { names[handle] }
}

/// Follows the current Contacts permission: it reads names after access is
/// granted, forgets them when access is revoked, and reloads them when
/// Contacts changes, without restarting the app.
public final class LiveContactsNames: NameResolver, @unchecked Sendable {
    private let lock = NSLock()  // Guards cache.
    private var cache: ContactsNames?
    private var observer: NSObjectProtocol?

    public init() {
        observer = NotificationCenter.default.addObserver(forName: .CNContactStoreDidChange, object: nil, queue: nil) { [weak self] _ in
            self?.reset()
        }
    }

    deinit { observer.map(NotificationCenter.default.removeObserver) }

    public func name(for handle: Handle) -> String? {
        guard ContactsNames.authorized else {
            reset()
            return nil
        }
        let names = lock.withLock {
            if cache == nil { cache = ContactsNames() }
            return cache!
        }
        return names.name(for: handle)
    }

    /// Reloads names on the next lookup.
    public func reset() { lock.withLock { cache = nil } }
}
