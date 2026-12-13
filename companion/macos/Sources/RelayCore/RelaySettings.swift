import Foundation

/// Device-side settings, stored in one user defaults suite. The menu changes
/// them; the relay observes them, including changes made by `defaults write`,
/// so Pause and the tool switches apply immediately.
public final class RelaySettings: NSObject, @unchecked Sendable {
    public static let keys = ["gatewayOrigin", "paused", "disabledTools", "enabledWriteTools", "enabledSensitiveReads"]
    private let optInReads: Set<String>

    public let defaults: UserDefaults
    private let lock = NSLock()
    private var observers: [@Sendable () -> Void] = []

    public init(suiteName: String, optInReads: Set<String> = []) {
        self.optInReads = optInReads
        // A suite named after the app's own bundle ID is refused (nil); the
        // standard defaults are that same domain.
        defaults = UserDefaults(suiteName: suiteName) ?? .standard
        super.init()
        for key in Self.keys {
            defaults.addObserver(self, forKeyPath: key, options: [], context: nil)
        }
    }

    deinit {
        for key in Self.keys {
            defaults.removeObserver(self, forKeyPath: key)
        }
    }

    /// The paired gateway, such as `https://gateway.example`; nil when unpaired.
    public var gatewayOrigin: String? {
        get { defaults.string(forKey: "gatewayOrigin") }
        set { defaults.set(newValue, forKey: "gatewayOrigin") }
    }

    /// Paused closes the socket and stops reconnecting until resumed.
    public var paused: Bool {
        get { defaults.bool(forKey: "paused") }
        set { defaults.set(newValue, forKey: "paused") }
    }

    public var disabledTools: Set<String> {
        get { Set(defaults.stringArray(forKey: "disabledTools") ?? []) }
        set { defaults.set(newValue.sorted(), forKey: "disabledTools") }
    }

    /// Tools that change data are off until switched on here, so a missing
    /// setting, such as after an upgrade that adds one, keeps them off.
    public var enabledWriteTools: Set<String> {
        get { Set(defaults.stringArray(forKey: "enabledWriteTools") ?? []) }
        set { defaults.set(newValue.sorted(), forKey: "enabledWriteTools") }
    }

    public func isEnabled(_ tool: String, writes: Bool = false) -> Bool {
        if writes { return enabledWriteTools.contains(tool) }
        if optInReads.contains(tool) { return defaults.stringArray(forKey: "enabledSensitiveReads")?.contains(tool) == true }
        return !disabledTools.contains(tool)
    }

    public func setEnabled(_ tool: String, _ enabled: Bool, writes: Bool = false) {
        if writes {
            var tools = enabledWriteTools
            if enabled { tools.insert(tool) } else { tools.remove(tool) }
            enabledWriteTools = tools
        } else if optInReads.contains(tool) {
            var tools = Set(defaults.stringArray(forKey: "enabledSensitiveReads") ?? [])
            if enabled { tools.insert(tool) } else { tools.remove(tool) }
            defaults.set(tools.sorted(), forKey: "enabledSensitiveReads")
        } else {
            var disabled = disabledTools
            if enabled { disabled.remove(tool) } else { disabled.insert(tool) }
            disabledTools = disabled
        }
    }

    public func onChange(_ handler: @escaping @Sendable () -> Void) {
        lock.lock()
        observers.append(handler)
        lock.unlock()
    }

    public override func observeValue(forKeyPath keyPath: String?, of object: Any?, change: [NSKeyValueChangeKey: Any]?, context: UnsafeMutableRawPointer?) {
        lock.lock()
        let handlers = observers
        lock.unlock()
        handlers.forEach { $0() }
    }
}
