import Contacts
import CryptoKit
import Foundation
import MCP
import MessagesReader
import RelayCore

/// What the tools show of a contact. `version` changes whenever any of these
/// fields changes, so an update can refuse to apply to a contact that changed
/// after the caller read it.
public struct ContactRecord: Codable, Equatable, Sendable {
    public struct Entry: Codable, Equatable, Sendable {
        public let label: String?
        public let value: String
    }

    public let id: String
    public let givenName: String
    public let familyName: String
    public let organization: String
    public let phones: [Entry]
    public let emails: [Entry]
    public let version: String

    enum CodingKeys: String, CodingKey {
        case id, organization, phones, emails, version
        case givenName = "given_name", familyName = "family_name"
    }

    init(_ contact: CNContact) {
        id = contact.identifier
        givenName = contact.givenName
        familyName = contact.familyName
        organization = contact.organizationName
        phones = contact.phoneNumbers.map { Entry(label: Labels.name($0.label), value: $0.value.stringValue) }
        emails = contact.emailAddresses.map { Entry(label: Labels.name($0.label), value: $0.value as String) }
        let fields = [givenName, familyName, organization] + (phones + emails).flatMap { [$0.label ?? "", $0.value] }
        let digest = SHA256.hash(data: try! JSONEncoder().encode(fields))
        version = digest.prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    var name: String { [givenName, familyName].filter { !$0.isEmpty }.joined(separator: " ") }
}

/// Maps the plain labels the tools accept and show to Contacts' label constants.
enum Labels {
    static let known: [(String, String)] = [
        ("mobile", CNLabelPhoneNumberMobile), ("iphone", CNLabelPhoneNumberiPhone), ("main", CNLabelPhoneNumberMain),
        ("home", CNLabelHome), ("work", CNLabelWork), ("school", CNLabelSchool), ("icloud", CNLabelEmailiCloud),
        ("other", CNLabelOther),
    ]

    static func name(_ label: String?) -> String? {
        guard let label, !label.isEmpty else { return nil }
        return known.first { $0.1 == label }?.0 ?? label
    }

    static func constant(_ name: String?) -> String? {
        guard let name, !name.isEmpty else { return nil }
        return known.first { $0.0 == name.lowercased() }?.1 ?? name
    }
}

/// Contacts tools: bounded search, get by ID, create and update. There is no
/// delete. Create and update are marked as writes, so the device keeps them
/// switched off until its owner turns them on.
public struct ContactsTools: ToolProvider {
    let book: ContactBook

    public init(book: ContactBook) { self.book = book }

    public static let names = ["contacts_search", "contacts_get", "contacts_create", "contacts_update"]

    static var keys: [CNKeyDescriptor] { [CNContactGivenNameKey, CNContactFamilyNameKey, CNContactOrganizationNameKey,
                       CNContactPhoneNumbersKey, CNContactEmailAddressesKey] as [CNKeyDescriptor] }
    static let maxEntries = 20
    static let maxText = 200

    static let entries: Value = [
        "type": "array", "maxItems": .int(maxEntries),
        "items": [
            "type": "object",
            "properties": [
                "value": ["type": "string", "minLength": 1, "maxLength": .int(maxText)],
                "label": ["type": "string", "maxLength": 50, "description": "mobile, iphone, main, home, work, school, icloud, other, or a custom label."],
            ],
            "required": ["value"],
            "additionalProperties": false,
        ],
    ]
    static let values: Value = ["type": "array", "maxItems": .int(maxEntries), "items": ["type": "string", "minLength": 1, "maxLength": .int(maxText)]]
    static let text: Value = ["type": "string", "maxLength": .int(maxText)]

    public var tools: [Tool] {
        [
            Tool(
                name: "contacts_search",
                description: "Search Contacts by part of a name, organisation, phone number or email. Returns at most `limit` contacts with their IDs, phones, emails and version.",
                inputSchema: [
                    "type": "object",
                    "properties": [
                        "query": ["type": "string", "minLength": 2, "maxLength": 100],
                        "limit": ["type": "integer", "minimum": 1, "maximum": 50, "description": "Maximum contacts, default 10."],
                    ],
                    "required": ["query"],
                    "additionalProperties": false,
                ], annotations: [.readOnly, .openWorld(false)]),
            Tool(
                name: "contacts_get",
                description: "Get one contact by the ID from contacts_search, with its names, organisation, phones, emails and version.",
                inputSchema: [
                    "type": "object",
                    "properties": ["id": ["type": "string", "minLength": 1, "maxLength": 200]],
                    "required": ["id"],
                    "additionalProperties": false,
                ], annotations: [.readOnly, .openWorld(false)]),
            Tool(
                name: "contacts_create",
                description: """
                    Create a contact. Refuses when an existing contact has the same name, phone number or email, and returns those contacts; \
                    repeat with their IDs in distinct_from only if the new contact is a different person or organisation.
                    """,
                inputSchema: [
                    "type": "object",
                    "properties": [
                        "given_name": Self.text, "family_name": Self.text, "organization": Self.text,
                        "phones": Self.entries, "emails": Self.entries,
                        "distinct_from": ["type": "array", "maxItems": 50, "items": ["type": "string"], "description": "IDs of similar contacts that are not this one."],
                    ],
                    "additionalProperties": false,
                ], annotations: [.readOnly(false), .nonDestructive, .idempotent(false), .openWorld(false)]),
            Tool(
                name: "contacts_update",
                description: """
                    Change one contact's names, organisation, phones or emails. `version` must be the one from your latest contacts_get or \
                    contacts_search, so a contact changed since then is refused. Omitted fields and all other contact details stay unchanged. \
                    An empty string clears a name or organisation. remove_phones and remove_emails take values exactly as shown.
                    """,
                inputSchema: [
                    "type": "object",
                    "properties": [
                        "id": ["type": "string", "minLength": 1, "maxLength": 200], "version": ["type": "string", "minLength": 1, "maxLength": 64],
                        "given_name": Self.text, "family_name": Self.text, "organization": Self.text,
                        "add_phones": Self.entries, "remove_phones": Self.values, "add_emails": Self.entries, "remove_emails": Self.values,
                    ],
                    "required": ["id", "version"],
                    "additionalProperties": false,
                ], annotations: [.readOnly(false), .destructive, .idempotent(false), .openWorld(false)]),
        ]
    }

    public func call(_ name: String, arguments: [String: Value]) async -> CallTool.Result {
        do {
            guard let tool = tools.first(where: { $0.name == name }) else { throw ContactsError.invalid("Unknown tool \(name).") }
            let allowed = Set(tool.inputSchema.objectValue?["properties"]?.objectValue?.keys.map { $0 } ?? [])
            if let unknown = arguments.keys.sorted().first(where: { !allowed.contains($0) }) {
                throw ContactsError.invalid("Unknown argument \(unknown).")
            }
            let args = Arguments(values: arguments)
            switch name {
            case "contacts_search": return try Self.json(search(args))
            case "contacts_get":
                guard let contact = try book.contact(id: args.required("id"), keys: Self.keys) else {
                    throw ContactsError.invalid("No contact with that ID.")
                }
                return try Self.json(ContactRecord(contact))
            case "contacts_create": return try saved(create(args))
            default: return try saved(update(args))
            }
        } catch {
            return .init(content: [.text(String(describing: error))], isError: true)
        }
    }

    struct SearchResult: Encodable {
        let contacts: [ContactRecord]
        let more: Bool
    }

    func search(_ args: Arguments) throws -> SearchResult {
        let query = try args.required("query").trimmingCharacters(in: .whitespacesAndNewlines)
        guard query.count >= 2 else { throw ContactsError.invalid("query needs at least two characters.") }
        let limit = min(max(try args.int("limit") ?? 10, 1), 50)
        let folded = Self.fold(query)
        let digits = query.filter { $0.isASCII && $0.isNumber }
        let number = query.contains(where: \.isLetter) || digits.count < 3 ? nil : Handle(query)
        let matches = try book.contacts(keys: Self.keys).map(ContactRecord.init).filter { record in
            [record.name, "\(record.familyName) \(record.givenName)", record.organization].contains { Self.fold($0).contains(folded) }
                || (record.emails + record.phones).contains { Self.fold($0.value).contains(folded) }
                || (number != nil && record.phones.contains { phone in
                    phone.value.filter { $0.isASCII && $0.isNumber }.contains(digits) || Handle(phone.value) == number
                })
        }.sorted { ($0.name + $0.organization, $0.id) < ($1.name + $1.organization, $1.id) }
        return SearchResult(contacts: Array(matches.prefix(limit)), more: matches.count > limit)
    }

    func create(_ args: Arguments) throws -> String {
        let contact = CNMutableContact()
        contact.givenName = try args.text("given_name") ?? ""
        contact.familyName = try args.text("family_name") ?? ""
        contact.organizationName = try args.text("organization") ?? ""
        contact.phoneNumbers = try Self.add(args.entries("phones"), to: [], phone: true)
        contact.emailAddresses = try Self.add(args.entries("emails"), to: [], phone: false)
        try Self.requireName(contact)
        let draft = ContactRecord(contact)
        let distinct = Set(try args.strings("distinct_from"))
        let similar = try book.contacts(keys: Self.keys).map(ContactRecord.init).filter { Self.similar($0, draft) && !distinct.contains($0.id) }
        guard similar.isEmpty else {
            let list = String(decoding: try Self.encoder.encode(similar), as: UTF8.self)
            throw ContactsError.invalid("Not created: these contacts share a name, phone number or email. If the new contact is someone else, repeat with their IDs in distinct_from; otherwise update one of them. \(list)")
        }
        try book.add(contact)
        return contact.identifier
    }

    func update(_ args: Arguments) throws -> String {
        let id = try args.required("id")
        guard let current = try book.contact(id: id, keys: Self.keys) else { throw ContactsError.invalid("No contact with that ID.") }
        guard ContactRecord(current).version == (try args.required("version")) else {
            throw ContactsError.invalid("Not updated: the contact changed after you read it. Get it again and check the change still applies.")
        }
        let contact = current.mutableCopy() as! CNMutableContact
        var changed = false
        if let given = try args.text("given_name") { contact.givenName = given; changed = true }
        if let family = try args.text("family_name") { contact.familyName = family; changed = true }
        if let organization = try args.text("organization") { contact.organizationName = organization; changed = true }
        for (remove, add, phone) in [("remove_phones", "add_phones", true), ("remove_emails", "add_emails", false)] {
            let removals = try args.strings(remove)
            let additions = try args.entries(add)
            guard !removals.isEmpty || !additions.isEmpty else { continue }
            changed = true
            if phone {
                contact.phoneNumbers = try Self.add(additions, to: Self.remove(removals, from: contact.phoneNumbers) { $0.stringValue }, phone: true)
            } else {
                contact.emailAddresses = try Self.add(additions, to: Self.remove(removals, from: contact.emailAddresses) { $0 as String }, phone: false)
            }
        }
        guard changed else { throw ContactsError.invalid("Nothing to change.") }
        // Cards that already lack a name can still get other fixes.
        if Self.named(current) { try Self.requireName(contact) }
        try book.update(contact)
        return id
    }

    /// Reports what Contacts saved, not what was asked for. The save has
    /// already happened, so a failed read-back is still a success.
    func saved(_ id: String) -> CallTool.Result {
        do {
            guard let contact = try book.contact(id: id, keys: Self.keys) else { throw ContactsError.invalid("it was not found") }
            return try Self.json(ContactRecord(contact))
        } catch {
            return .init(content: [.text("Saved contact \(id), but reading it back failed: \(error)")], isError: false)
        }
    }

    static func named(_ contact: CNContact) -> Bool {
        [contact.givenName, contact.familyName, contact.organizationName].contains { !$0.trimmingCharacters(in: .whitespaces).isEmpty }
    }

    static func requireName(_ contact: CNContact) throws {
        guard named(contact) else { throw ContactsError.invalid("A contact needs a given name, family name or organisation.") }
    }

    /// Removes each value from exactly one entry, so a stale or mistyped value
    /// fails instead of removing nothing or the wrong entry.
    static func remove<V>(_ values: [String], from entries: [CNLabeledValue<V>], text: (V) -> String) throws -> [CNLabeledValue<V>] {
        var kept = entries
        for value in values {
            let matching = kept.indices.filter { text(kept[$0].value) == value }
            guard matching.count == 1 else {
                throw ContactsError.invalid(matching.isEmpty ? "Not updated: the contact has no \(value). Use the value exactly as shown." : "Not updated: \(value) appears more than once.")
            }
            kept.remove(at: matching[0])
        }
        return kept
    }

    static func add<V>(_ additions: [(label: String?, value: String)], to entries: [CNLabeledValue<V>], phone: Bool) throws -> [CNLabeledValue<V>] {
        var result = entries
        for addition in additions {
            let value = addition.value.trimmingCharacters(in: .whitespacesAndNewlines)
            let parts = value.split(separator: "@", omittingEmptySubsequences: false)
            let email = parts.count == 2 && parts.allSatisfy { !$0.isEmpty } && !value.contains(where: \.isWhitespace)
            guard let key = Handle(value), phone ? [.phone, .shortCode].contains(key.kind) : key.kind == .email && email else {
                throw ContactsError.invalid(phone ? "\(value) is not a phone number." : "\(value) is not an email address.")
            }
            if result.contains(where: { Handle(phone ? ($0.value as! CNPhoneNumber).stringValue : $0.value as! String) == key }) {
                throw ContactsError.invalid("Not saved: \(value) is already on this contact.")
            }
            let stored: V = phone ? CNPhoneNumber(stringValue: value) as! V : value as NSString as! V
            result.append(CNLabeledValue(label: Labels.constant(addition.label), value: stored))
        }
        // Only additions count against the cap, so oversized cards can shrink.
        guard additions.isEmpty || result.count <= maxEntries else { throw ContactsError.invalid("A contact can have at most \(maxEntries) phones and \(maxEntries) emails here.") }
        return result
    }

    /// Same person or organisation name, or any shared phone number or email.
    static func similar(_ a: ContactRecord, _ b: ContactRecord) -> Bool {
        func label(_ r: ContactRecord) -> String { fold(r.name.isEmpty ? r.organization : r.name) }
        func keys(_ r: ContactRecord) -> Set<Handle> { Set((r.phones + r.emails).compactMap { Handle($0.value) }) }
        return (!label(a).isEmpty && label(a) == label(b)) || !keys(a).isDisjoint(with: keys(b))
    }

    static func fold(_ text: String) -> String {
        text.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: nil).trimmingCharacters(in: .whitespaces)
    }

    static let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }()

    static func json<T: Encodable>(_ value: T) throws -> CallTool.Result {
        .init(content: [.text(String(decoding: try encoder.encode(value), as: UTF8.self))], isError: false)
    }
}

/// Typed access to tool arguments that rejects wrong types instead of ignoring them.
struct Arguments {
    let values: [String: Value]

    func required(_ key: String) throws -> String {
        guard let value = try text(key), !value.isEmpty else { throw ContactsError.invalid("\(key) is required.") }
        return value
    }

    func text(_ key: String) throws -> String? {
        guard let value = values[key], !value.isNull else { return nil }
        guard let text = value.stringValue, text.count <= ContactsTools.maxText else { throw ContactsError.invalid("\(key) must be text of at most \(ContactsTools.maxText) characters.") }
        return text.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    func int(_ key: String) throws -> Int? {
        guard let value = values[key], !value.isNull else { return nil }
        guard let int = value.intValue else { throw ContactsError.invalid("\(key) must be an integer.") }
        return int
    }

    func strings(_ key: String) throws -> [String] {
        guard let value = values[key], !value.isNull else { return [] }
        guard let array = value.arrayValue, array.count <= 50 else { throw ContactsError.invalid("\(key) must be a list of text.") }
        return try array.map {
            guard let text = $0.stringValue else { throw ContactsError.invalid("\(key) must be a list of text.") }
            return text
        }
    }

    func entries(_ key: String) throws -> [(label: String?, value: String)] {
        guard let value = values[key], !value.isNull else { return [] }
        guard let array = value.arrayValue, array.count <= ContactsTools.maxEntries else { throw ContactsError.invalid("\(key) must be a list of at most \(ContactsTools.maxEntries) entries.") }
        return try array.map {
            guard let entry = $0.objectValue, let text = entry["value"]?.stringValue, Set(entry.keys).isSubset(of: ["value", "label"]),
                  entry["label"].map({ $0.stringValue != nil }) ?? true
            else { throw ContactsError.invalid("Each of \(key) needs a text value and an optional text label.") }
            return (entry["label"]?.stringValue, text)
        }
    }
}
