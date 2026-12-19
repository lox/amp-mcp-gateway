import ActivityKit
import SwiftUI
import UIKit

struct RootView: View {
    @Bindable var model: GatewayModel

    var body: some View {
        NavigationStack {
            if model.paired {
                InboxView(model: model)
            } else {
                PairingView(model: model)
            }
        }
        .id(model.paired)
        .sheet(item: $model.selected) { item in
            NavigationStack {
                if let receipt = model.selected, receipt.id == item.id {
                    ReceiptView(model: model, receipt: receipt)
                        .task(id: receipt.status) { await model.followExecution(item.id) }
                }
            }
            .presentationDragIndicator(.visible)
            .interactiveDismissDisabled(model.busy)
        }
    }
}

private struct PairingView: View {
    let model: GatewayModel
    @State private var link: Phone.PairingLink?

    var body: some View {
        ScrollView {
            VStack(spacing: 22) {
                Image(systemName: model.code == nil ? "iphone.and.arrow.forward" : "checkmark.shield.fill")
                    .font(.system(size: 76, weight: .medium))
                    .foregroundStyle(.indigo.gradient)
                    .padding(.top, 36)
                    .accessibilityHidden(true)
                Text(model.code == nil ? "Pair this iPhone" : "Compare codes")
                    .font(.largeTitle.bold())
                    .accessibilityAddTraits(.isHeader)
                if let code = model.code {
                    VStack(spacing: 16) {
                        Text(verbatim: model.address).font(.headline)
                        Text(verbatim: "\(code.prefix(4)) \(code.dropFirst(4).prefix(4)) \(code.suffix(4))")
                            .font(.title.monospaced().bold())
                            .foregroundStyle(.indigo)
                            .accessibilityLabel(Text(verbatim: code).speechSpellsOutCharacters(true))
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 24)
                    .background(.indigo.opacity(0.08), in: RoundedRectangle(cornerRadius: 24))
                    Text("If the address and all 12 characters match, select **Confirm pairing** in your browser. Then check pairing here.")
                    Button { Task { await model.refresh() } } label: {
                        Text("Check pairing").frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    Button("Cancel pairing", role: .cancel) { Task { await model.disconnect() } }
                } else {
                    VStack(alignment: .leading, spacing: 24) {
                        instruction("safari", "Open your gateway", "In your browser, go to Approvals → iPhone approvals.")
                        instruction("doc.on.clipboard", "Copy a pairing link", "Create a link, then paste it here within 10 minutes.")
                        instruction("faceid", "Confirm on this iPhone", "Use Face ID or Touch ID to approve or deny each request.")
                    }
                    .multilineTextAlignment(.leading)
                    .padding(.vertical, 10)
                    VStack(spacing: 14) {
                        if let link {
                            Text(verbatim: link.origin).font(.headline)
                            Text("Check this is your gateway before continuing.").font(.footnote).foregroundStyle(.secondary)
                            Button {
                                self.link = nil
                                Task { await model.pair(link) }
                            } label: {
                                Text("Continue").frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.borderedProminent)
                        }
                        PasteButton(payloadType: String.self) { values in
                            guard let value = values.first else { return }
                            link = try? Phone.parseLink(value.trimmingCharacters(in: .whitespacesAndNewlines))
                            model.error = link == nil ? "Copy the full pairing link from the iPhone approvals page, then paste it again." : nil
                        }
                    }
                }
                Feedback(model: model)
            }
            .controlSize(.large)
            .buttonBorderShape(.capsule)
            .multilineTextAlignment(.center)
            .disabled(model.busy)
            .frame(maxWidth: 480)
            .padding(24)
            .frame(maxWidth: .infinity)
        }
        .navigationBarTitleDisplayMode(.inline)
    }

    private func instruction(_ symbol: String, _ title: LocalizedStringKey, _ detail: LocalizedStringKey) -> some View {
        HStack(spacing: 16) {
            Image(systemName: symbol).font(.title).foregroundStyle(.tint).frame(width: 36).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.headline)
                Text(detail).font(.subheadline).foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

private struct ToolIcon: View {
    let connection: String

    var body: some View {
        Text(verbatim: String(connection.prefix(1)).uppercased())
            .font(.system(.title3, design: .rounded, weight: .bold))
            .minimumScaleFactor(0.5)
            .foregroundStyle(.white)
            .frame(width: 44, height: 44)
            .background(.indigo.gradient, in: RoundedRectangle(cornerRadius: 13))
            .accessibilityHidden(true)
    }
}

private struct InboxView: View {
    let model: GatewayModel
    @Environment(\.dynamicTypeSize) private var typeSize

    private struct Group: Hashable {
        let thread: String
        let urgent: Bool
    }

    var body: some View {
        let groups = Dictionary(grouping: model.inbox) { Group(thread: $0.thread, urgent: $0.urgent == true) }
        let sections = groups.keys.sorted {
            if $0.urgent != $1.urgent { return $0.urgent }
            return (groups[$0]?.first?.created ?? 0) > (groups[$1]?.first?.created ?? 0)
        }
        List {
            if model.error != nil { Feedback(model: model) }
            ForEach(sections, id: \.self) { group in
                let thread = group.thread
                Section {
                    ForEach(groups[group] ?? []) { receipt in
                        Button {
                            Task { await model.open(receipt.id) }
                        } label: {
                            HStack(spacing: 12) {
                                if !typeSize.isAccessibilitySize { ToolIcon(connection: receipt.connection) }
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(verbatim: receipt.tool).font(.headline)
                                    if !receipt.project.isEmpty {
                                        Text(verbatim: receipt.project).font(.subheadline)
                                    }
                                    Text(verbatim: receipt.id).font(.caption.monospaced()).foregroundStyle(.secondary)
                                        .lineLimit(typeSize.isAccessibilitySize ? nil : 1).truncationMode(.middle)
                                    if typeSize.isAccessibilitySize { timestamp(receipt) }
                                    if receipt.shared {
                                        Label("Shared thread", systemImage: "person.2.fill").font(.caption.bold()).foregroundStyle(.orange)
                                    }
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                                if !typeSize.isAccessibilitySize { timestamp(receipt) }
                                Image(systemName: "chevron.right").foregroundStyle(.tertiary)
                                    .font(.caption.bold())
                                    .accessibilityHidden(true)
                            }
                            .padding(.vertical, 6)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .disabled(model.busy)
                        .accessibilityHint("Opens the full request for review")
                    }
                } header: {
                    let layout = typeSize.isAccessibilitySize ? AnyLayout(VStackLayout(alignment: .leading)) : AnyLayout(HStackLayout())
                    layout {
                        Label {
                            Text(verbatim: thread.isEmpty ? "No thread" : "Thread · \(thread.suffix(8))")
                                .accessibilityLabel(Text(verbatim: thread.isEmpty ? "No thread" : thread))
                        } icon: { Image(systemName: "bubble.left.and.text.bubble.right") }
                        if !typeSize.isAccessibilitySize { Spacer() }
                        if group.urgent {
                            Label("Urgent", systemImage: "clock.badge.exclamationmark").foregroundStyle(.orange)
                        } else {
                            Text("\(groups[group]?.count ?? 0) pending").font(.subheadline)
                        }
                    }
                    .textCase(nil)
                }
            }
        }
        .overlay {
            if model.inbox.isEmpty && model.error == nil {
                ContentUnavailableView {
                    Label {
                        Text("All caught up")
                    } icon: {
                        Image(systemName: "checkmark.circle.fill").foregroundStyle(.indigo.gradient)
                    }
                } description: {
                    Text("New requests will appear here. Pull down to refresh.")
                } actions: {
                    if !model.pushEnabled {
                        Button("Enable notifications", systemImage: "bell") { Task { await model.enablePush() } }
                            .buttonStyle(.bordered)
                            .disabled(model.busy)
                    }
                }
            }
        }
        .navigationTitle("Approvals")
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                if model.busy {
                    ProgressView()
                } else {
                    Button("Refresh", systemImage: "arrow.clockwise") { Task { await model.refresh() } }
                }
            }
            ToolbarItem(placement: .topBarTrailing) {
                NavigationLink { GatewaySettings(model: model) } label: {
                    Label("Settings", systemImage: "gearshape")
                }
            }
        }
        .refreshable { @MainActor in if !model.busy { await model.refresh() } }
    }

    private func timestamp(_ receipt: Receipt) -> some View {
        let date = Date(timeIntervalSince1970: Double(receipt.created))
        return Text(date, style: Calendar.current.isDateInToday(date) ? .time : .date)
            .font(.caption).foregroundStyle(.secondary).fixedSize()
    }
}

private struct GatewaySettings: View {
    let model: GatewayModel
    @State private var confirming = false

    var body: some View {
        Form {
            Section {
                HStack(spacing: 14) {
                    Image(systemName: "iphone.gen3").font(.largeTitle).foregroundStyle(.indigo)
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Paired gateway").font(.headline)
                        Text(verbatim: model.address).font(.subheadline).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                }.padding(.vertical, 6)
            }
            Section {
                if model.pushEnabled {
                    Label("Notifications enabled", systemImage: "bell.badge.fill")
                } else {
                    Button("Enable notifications", systemImage: "bell") { Task { await model.enablePush() } }
                        .disabled(model.busy)
                }
                if let url = URL(string: UIApplication.openNotificationSettingsURLString) {
                    Link(destination: url) { Label("Notification settings", systemImage: "arrow.up.forward.app") }
                }
            } footer: {
                Text("Requests from the same thread share an alert. Tap a summary to review that thread’s most urgent request first.")
            }
            Section {
                Toggle(isOn: Binding(get: { model.live }, set: { enabled in Task { await model.setLive(enabled) } })) {
                    Label("Live Activities", systemImage: "capsule.fill")
                }
                .disabled(model.busy)
            } footer: {
                Text(ActivityAuthorizationInfo().areActivitiesEnabled
                     ? "Show the count and priority on the Lock Screen and Dynamic Island. Tap to review the next request."
                     : "Allow Live Activities for Gateway in iPhone Settings.")
            }
            Section {
                Picker(selection: Binding(get: { model.timeSensitive }, set: model.setTimeSensitive)) {
                    Text("Never").tag(InterruptionMode.never)
                    Text("When requested").tag(InterruptionMode.requested)
                    Text("Always").tag(InterruptionMode.always)
                } label: {
                    Label("Time Sensitive", systemImage: "clock.badge.exclamationmark")
                }
                .disabled(model.busy)
            } footer: {
                Text("“When requested” lets only alerts marked time sensitive interrupt Focus. Requires permission in iPhone Settings. At most one per minute.")
            }
            Section("Quick access") {
                Label("Review approval", systemImage: "checkmark.shield.fill")
                Text("Add this control to Control Centre, the Lock Screen or your Action Button to open the next request.")
                    .font(.subheadline).foregroundStyle(.secondary)
            }
            Feedback(model: model)
            Section {
                Button("Forget this iPhone", role: .destructive) { confirming = true }
                    .disabled(model.busy)
                    .confirmationDialog("Forget this iPhone?", isPresented: $confirming, titleVisibility: .visible) {
                        Button("Forget this iPhone", role: .destructive) { Task { await model.disconnect() } }
                    } message: {
                        Text("You’ll need a new pairing link to reconnect. Revoke this iPhone separately at /iphone on your gateway.")
                    }
            } footer: {
                Text("Forgetting removes the pairing from this phone. To revoke access, open /iphone on your gateway in a browser.")
            }
        }
        .navigationTitle("Settings")
    }
}

private struct ReceiptView: View {
    let model: GatewayModel
    let receipt: Receipt

    private var expiration: Date { Date(timeIntervalSince1970: Double(receipt.expires)) }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                HStack(spacing: 14) {
                    ToolIcon(connection: receipt.connection)
                    VStack(alignment: .leading, spacing: 5) {
                        Text(verbatim: receipt.tool)
                            .font(.title2.bold()).textSelection(.enabled)
                            .accessibilityAddTraits(.isHeader)
                        if !receipt.project.isEmpty {
                            Text(verbatim: receipt.project).foregroundStyle(.secondary).textSelection(.enabled)
                        }
                    }
                }
                if let reason = receipt.urgencyReason {
                    VStack(alignment: .leading, spacing: 6) {
                        Label("Time sensitive", systemImage: "clock.badge.exclamationmark").font(.headline)
                        Text("Requester’s reason · Unverified").font(.subheadline).foregroundStyle(.secondary)
                        Text(verbatim: reason).fixedSize(horizontal: false, vertical: true)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding()
                    .background(.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 14))
                }
                if receipt.shared {
                    Label("Shared thread. Other people can influence this request.", systemImage: "person.2.fill")
                        .font(.headline)
                        .padding()
                        .background(.orange.opacity(0.15), in: RoundedRectangle(cornerRadius: 14))
                }
                VStack(alignment: .leading, spacing: 12) {
                    Label("Arguments", systemImage: "curlybraces").font(.headline).accessibilityAddTraits(.isHeader)
                    Divider()
                    if receipt.arguments.isEmpty {
                        Text("Full arguments unavailable. Close this receipt and reopen the request to review it.")
                    } else {
                        Text(verbatim: receipt.arguments)
                            .font(.subheadline.monospaced())
                            .fixedSize(horizontal: false, vertical: true)
                            .textSelection(.enabled)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
                .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 22))
                VStack(alignment: .leading, spacing: 12) {
                    LabeledContent("Connection") {
                        Text(verbatim: receipt.connection.isEmpty ? "Not provided" : receipt.connection).textSelection(.enabled)
                    }
                    Divider()
                    field("Account label · Unverified", receipt.account)
                    Divider()
                    DisclosureGroup("Request details") {
                        VStack(alignment: .leading, spacing: 12) {
                            field("Thread", receipt.thread)
                            field("Request ID", receipt.id)
                            field("Created", Date(timeIntervalSince1970: Double(receipt.created)).formatted())
                            field("Approval deadline", expiration.formatted())
                        }.frame(maxWidth: .infinity, alignment: .leading).padding(.top, 8)
                    }
                }
                .padding()
                .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 22))
                Feedback(model: model)
                if receipt.status == "ready" || receipt.status == "running" {
                    Button("Refresh status", systemImage: "arrow.clockwise") {
                        Task { await model.open(receipt.id) }
                    }.disabled(model.busy)
                } else if receipt.status == "unknown" {
                    Label("The call may have run. Check the connected service before trying again.", systemImage: "exclamationmark.triangle.fill")
                } else if receipt.status == "pending" && !receipt.arguments.isEmpty {
                    TimelineView(.explicit([min(Date.now, expiration), expiration])) { context in
                        if context.date < expiration {
                            decisions
                        } else {
                            Label("Approval window expired", systemImage: "clock")
                        }
                    }
                }
                if receipt.status != "pending" && !model.inbox.isEmpty {
                    Button { Task { await model.review(.next) } } label: {
                        Label("Review next", systemImage: "arrow.right.circle").frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent).controlSize(.large).buttonBorderShape(.capsule)
                    .disabled(model.busy)
                }
            }
            .lineLimit(nil)
            .padding(20)
        }
        .background(Color(uiColor: .systemGroupedBackground))
        .navigationBarTitleDisplayMode(.inline)
        .sensoryFeedback(.success, trigger: receipt.status) { _, status in status == "succeeded" }
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Done", systemImage: "xmark") { model.selected = nil }.disabled(model.busy)
            }
            ToolbarItem(placement: .principal) {
                Label {
                    Text(receipt.status == "pending" ? "Review request" : receipt.status.capitalized)
                } icon: {
                    Image(systemName: statusSymbol).foregroundStyle(statusColor)
                        .contentTransition(.symbolEffect(.replace))
                }
                .labelStyle(.titleAndIcon)
                .font(.headline)
            }
        }
    }

    private var statusSymbol: String {
        switch receipt.status {
        case "succeeded": "checkmark.circle.fill"
        case "failed", "denied": "xmark.circle.fill"
        case "unknown", "expired": "exclamationmark.triangle.fill"
        case "pending": "checkmark.shield"
        default: "clock"
        }
    }

    private var statusColor: Color {
        switch receipt.status {
        case "succeeded": .green
        case "failed", "denied": .red
        case "unknown", "expired": .orange
        default: .indigo
        }
    }

    private func field(_ name: LocalizedStringKey, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(name).font(.subheadline).foregroundStyle(.secondary)
            Text(verbatim: value.isEmpty ? "Not provided" : value).textSelection(.enabled)
        }
        .accessibilityElement(children: .combine)
    }

    private var decisions: some View {
        VStack(spacing: 14) {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 14) { decisionButtons }
                VStack(spacing: 14) { decisionButtons }
            }
            Label("Confirm with Face ID or Touch ID", systemImage: "lock.fill")
                .font(.footnote).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
        .buttonBorderShape(.capsule)
        .controlSize(.large)
        .disabled(model.busy)
    }

    @ViewBuilder private var decisionButtons: some View {
        Button(role: .destructive) { decide(false) } label: {
            Label("Deny", systemImage: "xmark").fixedSize()
        }
        .buttonStyle(.bordered)
        .tint(.red)
        Button { decide(true) } label: {
            Label("Approve once", systemImage: "checkmark").frame(maxWidth: .infinity)
        }
        .buttonStyle(.borderedProminent)
    }

    private func decide(_ approve: Bool) {
        Task {
            guard !model.busy, model.selected?.id == receipt.id,
                  model.selected?.status == "pending", Date.now < expiration else { return }
            await model.decide(approve)
        }
    }
}

private struct Feedback: View {
    let model: GatewayModel

    var body: some View {
        if model.busy {
            ProgressView("Working…").frame(maxWidth: .infinity)
        } else if let error = model.error {
            Label { Text(verbatim: error) } icon: { Image(systemName: "exclamationmark.triangle") }
                .foregroundStyle(.red)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}
