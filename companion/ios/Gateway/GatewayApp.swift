import ActivityKit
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
                .onOpenURL { url in
                    if url.absoluteString == "amp-gateway://review" {
                        Task { await delegate.model.review(.next) }
                    }
                }
                .onChange(of: phase, initial: true) { _, phase in
                    if phase == .active { Task { await delegate.model.activate() } }
                }
        }
    }
}

@MainActor
final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    let model = GatewayModel.shared

    func application(_ application: UIApplication, didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        model.observeActivities()
        return true
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken token: Data) {
        Task { await model.register(token) }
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
            completionHandler([])
            await model.refresh()
        }
    }

    func application(_ application: UIApplication, didReceiveRemoteNotification userInfo: [AnyHashable: Any],
                     fetchCompletionHandler completion: @escaping (UIBackgroundFetchResult) -> Void) {
        Task {
            guard let aps = userInfo["aps"] as? [String: Any], aps["content-available"] as? Int == 1,
                  application.isProtectedDataAvailable else { completion(.noData); return }
            if application.applicationState == .active {
                completion(.noData)
                if aps["alert"] == nil { await model.refresh() }
            } else {
                completion(await model.cleanUpAlerts())
            }
        }
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping @Sendable () -> Void
    ) {
        let reference = response.notification.request.content.userInfo["review"] as? String
        let group = response.notification.request.content.threadIdentifier
        Task { @MainActor in
            completionHandler()
            if let reference { await model.review(.notification(reference)) }
            else if !group.isEmpty { await model.review(.group(group)) }
            else { await model.refresh() }
        }
    }
}

@MainActor @Observable
final class GatewayModel {
    static let shared = GatewayModel()
    enum Review { case next, notification(String), group(String) }
    private var queued: Review?
    private var refreshQueued = false
    private var deviceToken: Data?
    private var registering = false
    private var registrationChanged = false
    var timeSensitive = InterruptionMode(rawValue: UserDefaults.standard.string(forKey: "timeSensitive") ?? "") ?? .requested
    var live = UserDefaults.standard.bool(forKey: "live")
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
        // ActivityKit can launch the process while the pairing is still locked.
        if !busy { await refresh() }
        guard paired, UserDefaults.standard.bool(forKey: "notify") else { return }
        let settings = await UNUserNotificationCenter.current().notificationSettings()
        if settings.authorizationStatus != .authorized {
            pushEnabled = false
        } else if !pushEnabled {
            await enablePush()
        } else {
            await register()
        }
        for activity in ApprovalActivity.activities {
            if let token = activity.pushToken { await updateToken(token, for: activity) }
        }
    }

    private func perform(_ action: () async throws -> Void) async {
        guard !busy else { return }
        busy = true
        error = nil
        defer {
            busy = false
            let refreshAgain = refreshQueued
            refreshQueued = false
            if let queued {
                self.queued = nil
                Task { await review(queued) }
            } else if refreshAgain {
                Task { await refresh() }
            }
        }
        do { try await action() }
        catch Phone.Failure.status(401) {
            selected = nil
            inbox = []
            paired = false
            pushEnabled = false
            await syncIndicators()
            error = "Pairing not confirmed. Refresh /iphone in your browser and confirm if the codes match. If pairing expired, cancel and pair again."
        } catch { self.error = error.localizedDescription }
    }

    func pair(_ link: Phone.PairingLink) async {
        await perform { phone = try await Phone.pair(link) }
    }

    func disconnect() async {
        await perform {
            try phone?.forget()
            UNUserNotificationCenter.current().removeAllDeliveredNotifications()
            UIApplication.shared.unregisterForRemoteNotifications()
            UserDefaults.standard.removeObject(forKey: "notify")
            UserDefaults.standard.removeObject(forKey: "timeSensitive")
            UserDefaults.standard.removeObject(forKey: "live")
            timeSensitive = .requested
            live = false
            deviceToken = nil
            phone = nil
            paired = false
            pushEnabled = false
            selected = nil
            inbox = []
            await syncIndicators()
        }
    }

    func review(_ target: Review) async {
        if busy { queued = target; return }
        // A failed lookup must not leave a different request actionable under the new alert.
        if selected?.status == "pending" { selected = nil }
        await refresh(target)
    }

    func refresh(_ target: Review? = nil) async {
        if busy { refreshQueued = true; return }
        if phone == nil { phone = try? Phone.load() }
        guard let phone else { return }
        await perform {
            // Never sweep an alert that arrived after the signed inbox read began.
            let delivered = await UNUserNotificationCenter.current().deliveredNotifications()
            inbox = try await phone.inbox()
            paired = true
            clearResolved(delivered, pending: inbox)
            await syncIndicators()
            switch target {
            case .notification(let reference):
                do { selected = try await phone.notification(reference) }
                catch Phone.Failure.status(404) {
                    selected = nil
                    error = "This notification is no longer available."
                }
            case .group(let group):
                if let next = inbox.first(where: { $0.alertGroup == group }) {
                    selected = try await phone.receipt(next.id)
                } else {
                    selected = nil
                    error = "No approvals left in this thread."
                }
            case .next:
                if let next = inbox.first { selected = try await phone.receipt(next.id) }
                else { selected = nil }
            case nil:
                guard let id = selected?.id else { return }
                let current = try await phone.receipt(id)
                if selected?.id == id { selected = current }
            }
            if let selected, selected.status != "pending", inbox.contains(where: { $0.id == selected.id }) {
                inbox.removeAll { $0.id == selected.id }
                clearResolved(delivered, pending: inbox)
                await syncIndicators()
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
            let delivered = await UNUserNotificationCenter.current().deliveredNotifications()
            if !delivered.isEmpty, let pending = try? await phone.inbox() {
                inbox = pending
                clearResolved(delivered, pending: pending)
            }
            await syncIndicators()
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
            guard try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .badge]) else {
                error = "Allow notifications for Gateway in Settings."
                return
            }
            UserDefaults.standard.set(true, forKey: "notify")
            for activity in ApprovalActivity.activities where activity.attributes.session == "local" {
                await activity.end(nil, dismissalPolicy: .immediate)
            }
            try? await UNUserNotificationCenter.current().setBadgeCount(inbox.count)
            UIApplication.shared.registerForRemoteNotifications()
        } catch { self.error = error.localizedDescription }
    }
}

private typealias ApprovalActivity = Activity<ApprovalAttributes>

private extension Data {
    var hex: String { map { String(format: "%02x", $0) }.joined() }
}

extension GatewayModel {
    func setTimeSensitive(_ mode: InterruptionMode) {
        timeSensitive = mode
        UserDefaults.standard.set(mode.rawValue, forKey: "timeSensitive")
        Task { await register() }
    }

    func setLive(_ enabled: Bool) async {
        live = enabled
        UserDefaults.standard.set(live, forKey: "live")
        await syncIndicators()
        await register()
    }

    func register(_ token: Data? = nil) async {
        if let token { deviceToken = token }
        if registering { registrationChanged = true; return }
        registering = true
        defer { registering = false }
        repeat {
            registrationChanged = false
            guard let phone, paired, let deviceToken else { return }
            let start = live && ActivityAuthorizationInfo().areActivitiesEnabled ? ApprovalActivity.pushToStartToken?.hex : nil
            do {
                try await phone.register(deviceToken.hex, start: start ?? "", timeSensitive: timeSensitive)
                if self.phone === phone { pushEnabled = true }
            } catch {
                if self.phone === phone {
                    pushEnabled = false
                    self.error = "Couldn’t update notifications. Check your connection and enable notifications again."
                }
            }
        } while registrationChanged
    }

    func observeActivities() {
        Task {
            for await _ in ApprovalActivity.pushToStartTokenUpdates { await register() }
        }
        Task {
            for await activity in ApprovalActivity.activityUpdates {
                Task {
                    if let token = activity.pushToken { await updateToken(token, for: activity) }
                    for await token in activity.pushTokenUpdates { await updateToken(token, for: activity) }
                }
            }
        }
    }

    private func updateToken(_ token: Data, for activity: ApprovalActivity) async {
        guard live else { await activity.end(nil, dismissalPolicy: .immediate); return }
        guard let phone else { return }
        do { try await phone.registerActivity(activity.attributes.session, token: token.hex) }
        catch Phone.Failure.status(409) { await activity.end(nil, dismissalPolicy: .immediate) }
        catch { /* Retry with the current token on activation after unlock. */ }
    }

    // Background delivery must not change the open receipt or prompt for biometrics.
    func cleanUpAlerts() async -> UIBackgroundFetchResult {
        let delivered = await UNUserNotificationCenter.current().deliveredNotifications()
        guard !delivered.isEmpty, let device = try? Phone.load() else { return .noData }
        guard let pending = try? await device.inbox() else { return .failed }
        clearResolved(delivered, pending: pending)
        return .newData
    }

    private func clearResolved(_ delivered: [UNNotification], pending: [Receipt]) {
        let groups = Set(pending.compactMap(\.alertGroup))
        let stale = delivered.compactMap { notification -> String? in
            let group = notification.request.content.threadIdentifier
            if group.isEmpty ? !pending.isEmpty : groups.contains(group) { return nil }
            return notification.request.identifier
        }
        UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: stale)
    }

    private func syncIndicators() async {
        try? await UNUserNotificationCenter.current().setBadgeCount(inbox.count)
        let state = ApprovalAttributes.ContentState(count: inbox.count, urgent: inbox.first?.urgent == true)
        let content = ActivityContent(state: state, staleDate: Date.now.addingTimeInterval(3600))
        for activity in ApprovalActivity.activities {
            if !live || inbox.isEmpty { await activity.end(nil, dismissalPolicy: .immediate) }
            else { await activity.update(content) }
        }
        // Without remote delivery, keep a locally started review session visible between app switches.
        if live, !inbox.isEmpty, !UserDefaults.standard.bool(forKey: "notify"), ApprovalActivity.activities.isEmpty,
           UIApplication.shared.applicationState == .active, ActivityAuthorizationInfo().areActivitiesEnabled {
            _ = try? ApprovalActivity.request(attributes: ApprovalAttributes(session: "local"), content: content)
        }
    }
}
