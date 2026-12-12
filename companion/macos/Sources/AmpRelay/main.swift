import AppKit
import Contacts
import MessagesReader
import RelayCore

/// A menu bar app that relays read-only Messages tools to a paired gateway.
/// It only dials out; it has no listener and no send code.
///
/// AMP_RELAY_PROFILE keeps a separate key and settings (for demos), and
/// AMP_RELAY_DB reads another chat.db, such as the synthetic fixture.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    let environment = ProcessInfo.processInfo.environment
    lazy var profile = environment["AMP_RELAY_PROFILE"].map { ".\($0)" } ?? ""
    lazy var settings = RelaySettings(suiteName: "com.ampcode.relay\(profile)")
    let names = LiveContactsNames()
    lazy var store = MessagesStore(path: environment["AMP_RELAY_DB"] ?? MessagesStore.defaultPath, names: names)
    var identity: RelayIdentity!
    var client: RelayClient!
    var state: RelayState = .unpaired
    let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    let statusRow = NSMenuItem()

    func applicationDidFinishLaunching(_ notification: Notification) {
        do {
            identity = try RelayIdentity.loadOrCreate(from: KeychainKeyStore(service: "com.ampcode.relay\(profile)"))
        } catch {
            fail("Amp Relay could not create its signing key in the Keychain: \(error)")
        }
        client = RelayClient(identity: identity, settings: settings, tools: MessagesTools(store: store)) { state in
            Task { @MainActor in self.update(state) }
        }
        let menu = NSMenu()
        menu.delegate = self
        statusItem.menu = menu
        // AppKit looks up editing shortcuts in the main menu even for an accessory app.
        let edit = NSMenu(title: "Edit")
        edit.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        NSApp.mainMenu = NSMenu()
        NSApp.mainMenu?.addItem(withTitle: "Edit", action: nil, keyEquivalent: "").submenu = edit
        update(settings.gatewayOrigin == nil ? .unpaired : .connecting)
        Task { await client.start() }
        // `open AmpRelay.app --args --pair <address>` pairs without the dialog.
        let arguments = CommandLine.arguments
        if let i = arguments.firstIndex(of: "--pair"), i + 1 < arguments.count {
            pair(address: arguments[i + 1], confirm: false)
        }
    }

    func fail(_ message: String) -> Never {
        let alert = NSAlert()
        alert.messageText = message
        alert.runModal()
        exit(1)
    }

    func update(_ next: RelayState) {
        state = next
        statusRow.title = statusText
        // State only: never message content.
        FileHandle.standardError.write(Data("Amp Relay: \(statusRow.title)\n".utf8))
        let symbol: String
        switch next {
        case .connected: symbol = "message.badge.filled.fill"
        case .paused: symbol = "pause.circle"
        default: symbol = "message.badge"
        }
        statusItem.button?.image = NSImage(systemSymbolName: symbol, accessibilityDescription: "Amp Relay")
        if case .connected = next { statusItem.button?.appearsDisabled = false } else { statusItem.button?.appearsDisabled = true }
    }

    var statusText: String {
        let gateway = settings.gatewayOrigin ?? ""
        switch state {
        case .unpaired: return "Not paired"
        case .paused: return "Paused · not connected"
        case .connecting: return "Connecting to \(gateway)…"
        case .connected(let origin): return "Connected to \(origin)"
        case .waitingForApproval: return "Waiting for approval on the dashboard"
        case .notPaired: return "Revoked or unknown to the gateway"
        case .offline(let reason): return reason
        }
    }

    // Rebuild on open so the status, switches and permissions are current.
    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        menu.addItem(statusRow)
        menu.addItem(withTitle: "Device code: \(identity.code)", action: nil, keyEquivalent: "")
        menu.addItem(.separator())
        menu.addItem(item("Pair with Gateway…", #selector(pairWithGateway)))
        if settings.gatewayOrigin != nil {
            menu.addItem(item(settings.paused ? "Resume" : "Pause", #selector(togglePause)))
        }
        menu.addItem(.separator())
        menu.addItem(withTitle: "Tools (read-only)", action: nil, keyEquivalent: "")
        for name in MessagesTools.names {
            let toggle = item(name, #selector(toggleTool(_:)))
            toggle.state = settings.isEnabled(name) ? .on : .off
            toggle.representedObject = name
            toggle.indentationLevel = 1
            menu.addItem(toggle)
        }
        menu.addItem(.separator())
        let readable = store.isReadable()
        menu.addItem(item(readable ? "Messages: readable" : "Messages: needs Full Disk Access…", readable ? nil : #selector(openFullDiskAccess)))
        switch CNContactStore.authorizationStatus(for: .contacts) {
        case .authorized: menu.addItem(withTitle: "Contacts: names shown", action: nil, keyEquivalent: "")
        case .notDetermined: menu.addItem(item("Contacts: allow names…", #selector(requestContacts)))
        default: menu.addItem(withTitle: "Contacts: not allowed, numbers shown", action: nil, keyEquivalent: "")
        }
        menu.addItem(.separator())
        if settings.gatewayOrigin != nil {
            menu.addItem(item("Forget Gateway", #selector(forgetGateway)))
        }
        menu.addItem(item("Quit Amp Relay", #selector(NSApplication.terminate(_:)), key: "q"))
    }

    func item(_ title: String, _ action: Selector?, key: String = "") -> NSMenuItem {
        let item = NSMenuItem(title: title, action: action, keyEquivalent: key)
        item.target = action == #selector(NSApplication.terminate(_:)) ? NSApp : self
        return item
    }

    @objc func pairWithGateway() {
        NSApp.activate()
        let alert = NSAlert()
        alert.messageText = "Pair with Gateway"
        alert.informativeText = "On the gateway dashboard, open Integrations › Local devices, choose the device, then Pair a device, and paste its pairing address here."
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 420, height: 24))
        field.placeholderString = "https://gateway.example/relay/pair/…"
        alert.accessoryView = field
        alert.addButton(withTitle: "Pair")
        alert.addButton(withTitle: "Cancel")
        alert.window.initialFirstResponder = field
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        pair(address: field.stringValue, confirm: true)
    }

    func pair(address: String, confirm: Bool) {
        Task {
            do {
                let result = try await RelayCore.pair(address: address, identity: identity)
                settings.paused = false
                settings.gatewayOrigin = result.origin
                await client.reconnectNow()
                let message = "Approve on the gateway only if it shows \(result.code) for \(result.connection)."
                print(message)
                if confirm { show("Compare this code with the dashboard", message) }
            } catch {
                let message = (error as? RelayError)?.description ?? error.localizedDescription
                FileHandle.standardError.write(Data("Pairing failed: \(message)\n".utf8))
                if confirm { show("Pairing failed", message) }
            }
        }
    }

    func show(_ title: String, _ text: String) {
        NSApp.activate()
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = text
        alert.runModal()
    }

    @objc func togglePause() { settings.paused.toggle() }

    @objc func toggleTool(_ sender: NSMenuItem) {
        guard let name = sender.representedObject as? String else { return }
        settings.setEnabled(name, !settings.isEnabled(name))
    }

    @objc func forgetGateway() { settings.gatewayOrigin = nil }

    @objc func openFullDiskAccess() {
        NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")!)
    }

    @objc func requestContacts() {
        CNContactStore().requestAccess(for: .contacts) { [names] _, _ in names.reset() }
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
