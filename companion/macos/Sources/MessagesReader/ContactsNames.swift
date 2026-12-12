import Contacts
import Foundation

/// Names from the Contacts database, read once. Without Contacts access it
/// resolves nothing and the tools show raw handles.
public final class ContactsNames: NameResolver, @unchecked Sendable {
    /// A handle's matching key and, for a number written with its country
    /// code, all of its digits.
    struct Key {
        let match: String
        let international: String?
    }

    private var names: [String: [(international: String?, name: String)]] = [:]

    public static var authorized: Bool { CNContactStore.authorizationStatus(for: .contacts) == .authorized }

    public init() {
        guard Self.authorized else { return }
        let keys = [CNContactGivenNameKey, CNContactFamilyNameKey, CNContactOrganizationNameKey, CNContactPhoneNumbersKey, CNContactEmailAddressesKey] as [CNKeyDescriptor]
        try? CNContactStore().enumerateContacts(with: CNContactFetchRequest(keysToFetch: keys)) { contact, _ in
            let full = [contact.givenName, contact.familyName].filter { !$0.isEmpty }.joined(separator: " ")
            let name = full.isEmpty ? contact.organizationName : full
            guard !name.isEmpty else { return }
            for phone in contact.phoneNumbers { add(phone.value.stringValue, name) }
            for email in contact.emailAddresses { add(email.value as String, name) }
        }
    }

    public init(names: [String: String]) {
        for (handle, name) in names.sorted(by: { $0.key < $1.key }) { add(handle, name) }
    }

    private func add(_ handle: String, _ name: String) {
        guard let key = Self.key(handle) else { return }
        names[key.match, default: []].append((key.international, name))
    }

    /// Emails and alphanumeric sender IDs, such as a company name, match
    /// exactly, ignoring case. Numbers of nine or more digits match on their
    /// last nine, which ignores country and trunk prefixes, unless both are
    /// written with different country codes. Shorter numbers, such as short
    /// codes, match exactly. A handle with nothing to match has no key.
    static func key(_ handle: String) -> Key? {
        let trimmed = handle.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.contains("@") || trimmed.contains(where: \.isLetter) {
            return Key(match: "id:" + trimmed.lowercased(), international: nil)
        }
        let digits = trimmed.filter(\.isNumber)
        if digits.isEmpty { return nil }
        if digits.count < 9 { return Key(match: "short:" + digits, international: nil) }
        let international = trimmed.hasPrefix("+") ? digits : digits.hasPrefix("00") ? String(digits.dropFirst(2)) : nil
        return Key(match: "phone:" + digits.suffix(9), international: international)
    }

    public func name(for handle: String) -> String? {
        guard let key = Self.key(handle), let candidates = names[key.match] else { return nil }
        return candidates.first { key.international == nil || $0.international == nil || $0.international == key.international }?.name
    }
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

    public func name(for handle: String) -> String? {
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
