import Contacts
import Foundation
import MCP
import Testing

@testable import ContactsBook
@testable import RelayCore

/// Drives the tools the way the gateway does: JSON-RPC frames through the
/// device's session router and on/off switches. Only invented contacts.
final class Device: @unchecked Sendable {
    let book = FixtureContactBook()
    let settings = RelaySettings(suiteName: "com.ampcode.relay.tests.\(UUID().uuidString)")
    private let lock = NSLock()
    private var replies: [Int: [String: Any]] = [:]
    private var next = 2
    private var router: SessionRouter!

    init() async throws {
        router = SessionRouter(tools: SwitchedTools(provider: ContactsTools(book: book), settings: settings)) { [weak self] frame in
            let envelope = try JSONSerialization.jsonObject(with: frame) as! [String: Any]
            let message = envelope["message"] as! [String: Any]
            if let id = message["id"] as? Int { self?.lock.withLock { self?.replies[id] = message } }
        }
        try await send(#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"gateway","version":"1"}}}"#)
        _ = await reply(1)
        try await send(#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
    }

    func allowWrites() {
        for name in ["contacts_create", "contacts_update"] { settings.setEnabled(name, true, writes: true) }
    }

    private func send(_ message: String) async throws {
        try await router.receive(Data("{\"session\":\"s\",\"message\":\(message)}".utf8))
    }

    private func reply(_ id: Int) async -> [String: Any] {
        let deadline = ContinuousClock.now + .seconds(30)
        while ContinuousClock.now < deadline {
            if let reply = lock.withLock({ replies[id] }) { return reply }
            try? await Task.sleep(for: .milliseconds(5))
        }
        Issue.record("no reply to \(id)")
        return [:]
    }

    /// Calls a tool and returns its text and whether it was an error.
    func call(_ name: String, _ arguments: [String: Any] = [:]) async throws -> (text: String, isError: Bool) {
        let id = lock.withLock { next += 1; return next }
        let request: [String: Any] = ["jsonrpc": "2.0", "id": id, "method": "tools/call", "params": ["name": name, "arguments": arguments]]
        try await send(String(decoding: try JSONSerialization.data(withJSONObject: request), as: UTF8.self))
        let result = try #require(await reply(id)["result"] as? [String: Any])
        let text = (result["content"] as? [[String: Any]])?.first?["text"] as? String ?? ""
        return (text, result["isError"] as? Bool ?? false)
    }

    func record(_ name: String, _ arguments: [String: Any]) async throws -> ContactRecord {
        let (text, isError) = try await call(name, arguments)
        #expect(!isError, "\(name) failed: \(text)")
        return try JSONDecoder().decode(ContactRecord.self, from: Data(text.utf8))
    }

    func search(_ query: String, limit: Int? = nil) async throws -> (names: [String], more: Bool) {
        var arguments: [String: Any] = ["query": query]
        arguments["limit"] = limit
        let (text, isError) = try await call("contacts_search", arguments)
        #expect(!isError, "search failed: \(text)")
        let json = try #require(try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        let contacts = try #require(json["contacts"] as? [[String: Any]])
        let names = contacts.map { contact in
            let name = [contact["given_name"], contact["family_name"]].compactMap { $0 as? String }.filter { !$0.isEmpty }.joined(separator: " ")
            return name.isEmpty ? contact["organization"] as? String ?? "" : name
        }
        return (names, json["more"] as? Bool ?? false)
    }

    /// Every stored contact, with the fields the tools never show.
    var stored: [CNContact] { try! book.contacts(keys: []) }
}

@Suite("Contacts tools")
struct ContactsToolsTests {
    @Test("search matches part of a name, an email, or a number in another format, and stays bounded")
    func search() async throws {
        let device = try await Device()
        #expect(try await device.search("avery").names == ["Avery Fixture"])
        #expect(try await device.search("BLAKE@EXAMPLE").names == ["Blake Sample"])
        #expect(try await device.search("plumb").names == ["Fixture Plumbing"])
        // Stored as "+1 555 010 0199"; searched in E.164 and by partial digits.
        #expect(try await device.search("+15550100199").names == ["Fixture Plumbing"])
        #expect(try await device.search("010-01").names == ["Avery Fixture", "Fixture Plumbing"])
        // A pasted number with extension text matches the stored value as written.
        let desk = CNMutableContact()
        desk.givenName = "Desk"
        desk.phoneNumbers = [CNLabeledValue(label: CNLabelWork, value: CNPhoneNumber(stringValue: "+1 555 010 0155 ext. 42"))]
        try device.book.add(desk)
        #expect(try await device.search("+1 555 010 0155 ext. 42").names == ["Desk"])
        let bounded = try await device.search("fixture", limit: 1)
        #expect(bounded.names.count == 1 && bounded.more)
        #expect(try await device.call("contacts_search", ["query": "a"]).isError)
    }

    @Test("writes are refused until switched on, and a refused write changes nothing")
    func writesOffByDefault() async throws {
        let device = try await Device()
        let avery = try #require(device.stored.first { $0.givenName == "Avery" })
        let version = ContactRecord(avery).version
        for (tool, arguments) in [("contacts_create", ["given_name": "Quinn", "family_name": "Example"]),
                                  ("contacts_update", ["id": avery.identifier, "version": version, "family_name": "Changed"])] {
            let refused = try await device.call(tool, arguments)
            #expect(refused.isError && refused.text.contains("switched off"))
        }
        #expect(device.stored.count == 3)
        #expect(device.stored.first { $0.identifier == avery.identifier }?.familyName == "Fixture")
        // Reads stay on.
        #expect(try await device.record("contacts_get", ["id": avery.identifier]).version == version)
    }

    @Test("create saves the fields and reads back the stored contact")
    func create() async throws {
        let device = try await Device()
        device.allowWrites()
        let created = try await device.record("contacts_create", [
            "given_name": "Quinn", "family_name": "Example", "organization": "Invented Co",
            "phones": [["value": "+1 555 010 0177", "label": "mobile"]], "emails": [["value": "quinn@example.com", "label": "Work"]],
        ])
        #expect(created.phones == [.init(label: "mobile", value: "+1 555 010 0177")])
        #expect(created.emails == [.init(label: "work", value: "quinn@example.com")])
        #expect(try await device.record("contacts_get", ["id": created.id]) == created)
        #expect(try await device.search("quinn").names == ["Quinn Example"])
        #expect(device.stored.count == 4)
    }

    @Test("create refuses a likely duplicate until the caller names it as distinct", arguments: [
        ["given_name": "avery", "family_name": "FIXTURE"],
        ["given_name": "Ari", "emails": [["value": "Avery@Example.com"]]],
        ["organization": "Someone", "phones": [["value": "+15550100101"]]],
        ["organization": "fixture plumbing"],
    ] as [[String: any Sendable]])
    func duplicates(_ arguments: [String: any Sendable]) async throws {
        let device = try await Device()
        device.allowWrites()
        let refused = try await device.call("contacts_create", arguments)
        #expect(refused.isError && refused.text.contains("distinct_from"))
        #expect(device.stored.count == 3)
        let similar = device.stored.filter { refused.text.contains($0.identifier) }.map(\.identifier)
        #expect(similar.count == 1)
        var distinct = arguments
        distinct["distinct_from"] = similar
        #expect(!(try await device.call("contacts_create", distinct)).isError)
        #expect(device.stored.count == 4)
    }

    @Test("update changes only what it names and keeps every other field")
    func update() async throws {
        let device = try await Device()
        device.allowWrites()
        let before = try #require(device.stored.first { $0.givenName == "Avery" })
        let read = try await device.record("contacts_get", ["id": before.identifier])
        let updated = try await device.record("contacts_update", [
            "id": read.id, "version": read.version, "family_name": "Fixture-Smith",
            "add_phones": [["value": "+1 555 010 0188", "label": "home"]], "remove_emails": ["avery@example.com"],
            "add_emails": [["value": "avery.smith@example.com"]],
        ])
        #expect(updated.givenName == "Avery" && updated.familyName == "Fixture-Smith" && updated.organization == "Example Pty Ltd")
        #expect(updated.phones.map(\.value) == ["+1 (555) 010-0101", "+1 555 010 0188"])
        #expect(updated.phones.first?.label == "mobile")
        #expect(updated.emails == [.init(label: nil, value: "avery.smith@example.com")])
        let after = try #require(device.stored.first { $0.identifier == before.identifier })
        #expect(after.note == before.note && after.jobTitle == "Fixture tester" && after.birthday == before.birthday)
        #expect(after.phoneNumbers.first?.identifier == before.phoneNumbers.first?.identifier)
        #expect(device.stored.count == 3)
    }

    @Test("a stale, ambiguous or impossible update is refused and changes nothing", arguments: [
        ["family_name": "Late"],  // Uses the version from before another change.
        ["remove_phones": ["+15550100101"]],  // Not the value as shown.
        ["add_emails": [["value": "AVERY@example.com"]]],  // Already on the contact.
        ["given_name": "", "family_name": "", "organization": ""],
        ["add_phones": [["value": "not a number"]]],
        ["add_emails": [["value": "alex@"]]],
        ["add_emails": [["value": "@example.com"]]],
        [:],
        ["nickname": "Ave"],
    ] as [[String: any Sendable]])
    func refusedUpdate(_ change: [String: any Sendable]) async throws {
        let device = try await Device()
        device.allowWrites()
        let id = try #require(device.stored.first { $0.givenName == "Avery" }).identifier
        var version = try await device.record("contacts_get", ["id": id]).version
        if change["family_name"] as? String == "Late" {
            _ = try await device.record("contacts_update", ["id": id, "version": version, "organization": "Other"])
        }
        let current = try await device.record("contacts_get", ["id": id])
        var arguments = change
        arguments["id"] = id
        arguments["version"] = version
        let refused = try await device.call("contacts_update", arguments)
        #expect(refused.isError)
        #expect(try await device.record("contacts_get", ["id": id]) == current)
    }

    @Test("an unnamed card with too many phones can still be fixed, but not grown")
    func unnamedOversized() async throws {
        let device = try await Device()
        device.allowWrites()
        let card = CNMutableContact()
        card.phoneNumbers = (10...31).map { CNLabeledValue(label: nil, value: CNPhoneNumber(stringValue: "+1 555 010 01\($0)")) }
        try device.book.add(card)
        let read = try await device.record("contacts_get", ["id": card.identifier])
        let fixed = try await device.record("contacts_update", ["id": read.id, "version": read.version,
                                                               "remove_phones": ["+1 555 010 0110"], "add_emails": [["value": "desk@example.com"]]])
        #expect(fixed.phones.count == 21 && fixed.emails.map(\.value) == ["desk@example.com"])
        let grown = try await device.call("contacts_update", ["id": read.id, "version": fixed.version, "add_phones": [["value": "+1 555 010 0199"]]])
        #expect(grown.isError)
    }

    @Test("a save whose read-back fails is still reported as saved")
    func readBackFails() async throws {
        let book = UnreadableAfterSave()
        let result = await ContactsTools(book: book).call("contacts_create", arguments: ["given_name": "Quinn", "family_name": "Example"])
        guard case .text(let text, _, _) = result.content.first else { Issue.record("no text"); return }
        #expect(result.isError != true && text.hasPrefix("Saved contact"))
        #expect(try book.inner.contacts(keys: []).count == 4)
    }

    @Test("the tools list has no delete, and only create and update are writes")
    func catalogue() {
        let tools = ContactsTools(book: FixtureContactBook()).tools
        #expect(tools.map(\.name) == ContactsTools.names)
        #expect(tools.filter(\.writes).map(\.name) == ["contacts_create", "contacts_update"])
        #expect(!tools.contains { $0.name.contains("delete") })
    }
}

/// Saves, then fails to read the contact back, as when Contacts access is
/// revoked mid-call.
final class UnreadableAfterSave: ContactBook, @unchecked Sendable {
    let inner = FixtureContactBook()
    func contacts(keys: [CNKeyDescriptor]) throws -> [CNContact] { try inner.contacts(keys: keys) }
    func contact(id: String, keys: [CNKeyDescriptor]) throws -> CNContact? { throw ContactsError.notAllowed }
    func add(_ contact: CNMutableContact) throws { try inner.add(contact) }
    func update(_ contact: CNMutableContact) throws { try inner.update(contact) }
}
