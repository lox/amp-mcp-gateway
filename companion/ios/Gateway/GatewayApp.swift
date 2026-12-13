import SwiftUI
import UserNotifications

@main
struct GatewayApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            RootView(model: delegate.model)
                .tint(.indigo)
                .privacySensitive()
                .onChange(of: phase, initial: true) { _, phase in
                    if phase == .active { Task { await delegate.model.activate() } }
                }
        }
    }
}

@MainActor
final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    let model = GatewayModel()

    func application(_ application: UIApplication, didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        return true
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken token: Data) {
        Task { await model.register(token.map { String(format: "%02x", $0) }.joined()) }
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        model.error = "Notifications unavailable. Pull down to refresh your inbox."
    }

    // UIKit runs UI work in these completions. The async delegate bridge can
    // invoke them off the main thread even when the refresh runs on MainActor.
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping @Sendable (UNNotificationPresentationOptions) -> Void
    ) {
        Task { @MainActor in
            completionHandler([.banner, .list])
            await model.refresh()
        }
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping @Sendable () -> Void
    ) {
        Task { @MainActor in
            completionHandler()
            await model.refresh()
        }
    }
}

@MainActor @Observable
final class GatewayModel {
    private var phone: Phone?
    var address: String { phone?.origin ?? "" }
    var code: String? { paired ? nil : phone?.code }
    var paired = false
    var inbox: [Receipt] = []
    var selected: Receipt?
    var error: String?
    var busy = false
    var pushEnabled = false

    init() {
        do { phone = try Phone.load() } catch { self.error = error.localizedDescription }
    }

    func activate() async {
        guard phone != nil, !busy else { return }
        await refresh()
        guard paired, UserDefaults.standard.bool(forKey: "notify") else { return }
        let settings = await UNUserNotificationCenter.current().notificationSettings()
        if settings.authorizationStatus != .authorized {
            pushEnabled = false
        } else if !pushEnabled {
            UIApplication.shared.registerForRemoteNotifications()
        }
    }

    private func perform(_ action: () async throws -> Void) async {
        guard !busy else { return }
        busy = true
        error = nil
        defer { busy = false }
        do { try await action() }
        catch Phone.Failure.status(401) {
            selected = nil
            inbox = []
            paired = false
            pushEnabled = false
            error = "Pairing not confirmed. Refresh /iphone in your browser and confirm if the codes match. If pairing expired, cancel and pair again."
        } catch { self.error = error.localizedDescription }
    }

    func pair(_ link: Phone.PairingLink) async {
        await perform { phone = try await Phone.pair(link) }
    }

    func disconnect() async {
        await perform {
            try phone?.forget()
            UIApplication.shared.unregisterForRemoteNotifications()
            UserDefaults.standard.removeObject(forKey: "notify")
            phone = nil
            paired = false
            pushEnabled = false
            selected = nil
            inbox = []
        }
    }

    func refresh() async {
        guard let phone else { return }
        await perform {
            inbox = try await phone.inbox()
            paired = true
            if let id = selected?.id {
                let current = try await phone.receipt(id)
                if selected?.id == id { selected = current }
            }
        }
    }

    func open(_ id: String) async {
        guard let phone else { return }
        await perform { selected = try await phone.receipt(id) }
    }

    func decide(_ approve: Bool) async {
        guard let phone, let receipt = selected else { return }
        await perform {
            do {
                selected = try await phone.decide(receipt, approve: approve)
            } catch {
                // A lost reply may follow a committed decision. Only read back.
                selected = try? await phone.receipt(receipt.id)
                if selected?.status == "pending", case Phone.Failure.status(401) = error {
                    // The fresh signed read proves the phone is still paired.
                    self.error = "Confirmation expired. Review the request and confirm again."
                    return
                }
                if selected?.status == "pending" || selected == nil { throw error }
            }
            inbox.removeAll { $0.id == receipt.id }
        }
    }

    func followExecution(_ id: String) async {
        guard let phone else { return }
        while let receipt = selected, receipt.id == id, ["ready", "running"].contains(receipt.status) {
            do {
                try await Task.sleep(for: .seconds(2))
                let next = try await phone.receipt(id)
                guard !Task.isCancelled, selected?.id == id else { return }
                selected = next
            } catch {
                if !Task.isCancelled { self.error = error.localizedDescription }
                return
            }
        }
    }

    func enablePush() async {
        do {
            guard try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert]) else {
                error = "Allow notifications for Gateway in Settings."
                return
            }
            UserDefaults.standard.set(true, forKey: "notify")
            UIApplication.shared.registerForRemoteNotifications()
        } catch { self.error = error.localizedDescription }
    }

    func register(_ token: String) async {
        guard let phone, paired else { return }
        do {
            try await phone.register(token)
            if self.phone === phone { pushEnabled = true }
        } catch { self.error = "Gateway couldn't register this phone for notifications. You can still refresh the inbox." }
    }
}
