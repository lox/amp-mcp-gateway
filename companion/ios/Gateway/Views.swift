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
            .interactiveDismissDisabled(model.busy)
        }
    }
}

private struct PairingView: View {
    let model: GatewayModel
    @State private var link: Phone.PairingLink?

    var body: some View {
        ScrollView {
            VStack(spacing: 24) {
                Image(systemName: "square.3.layers.3d")
                    .font(.system(size: 50, weight: .medium))
                    .foregroundStyle(.white)
                    .frame(width: 92, height: 92)
                    .background(.indigo.gradient, in: RoundedRectangle(cornerRadius: 24))
                    .accessibilityHidden(true)
                Text(model.code == nil ? "Pair this iPhone" : "Compare codes")
                    .font(.largeTitle.bold())
                    .accessibilityAddTraits(.isHeader)
                if let code = model.code {
                    Text(verbatim: model.address)
                        .font(.headline)
                    Text(verbatim: code)
                        .font(.largeTitle.monospaced().bold())
                        .speechSpellsOutCharacters(true)
                        .padding()
                        .frame(maxWidth: .infinity)
                        .background(.indigo.opacity(0.1), in: RoundedRectangle(cornerRadius: 18))
                    Text("Check the gateway address and compare this code with the one in your browser. Confirm in the browser only if both match.")
                    Button("Check pairing") { Task { await model.refresh() } }
                        .buttonStyle(.borderedProminent)
                    Button("Cancel pairing", role: .cancel) { Task { await model.disconnect() } }
                } else {
                    Text("Review tool calls and approve or deny them with Face ID or Touch ID.")
                        .foregroundStyle(.secondary)
                    VStack(alignment: .leading, spacing: 16) {
                        Label("Open /iphone on your gateway in a browser and copy the pairing link.", systemImage: "1.circle.fill")
                        Label("Paste the link and check the gateway address before continuing.", systemImage: "2.circle.fill")
                        PasteButton(payloadType: String.self) { values in
                            guard let value = values.first else { return }
                            link = try? Phone.parseLink(value.trimmingCharacters(in: .whitespacesAndNewlines))
                            model.error = link == nil ? "Copy the full pairing link from the iPhone approvals page, then paste it again." : nil
                        }
                        if let link {
                            Label {
                                Text(verbatim: link.origin).font(.headline)
                            } icon: {
                                Image(systemName: "link")
                            }
                        }
                    }
                    .multilineTextAlignment(.leading)
                    Button {
                        guard let address = link else { return }
                        link = nil
                        Task { await model.pair(address) }
                    } label: {
                        Text("Continue").frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(link == nil)
                }
                Feedback(model: model)
            }
            .controlSize(.large)
            .multilineTextAlignment(.center)
            .disabled(model.busy)
            .frame(maxWidth: 480)
            .padding(24)
            .frame(maxWidth: .infinity)
        }
        .scrollDismissesKeyboard(.interactively)
        .navigationTitle("Gateway")
        .navigationBarTitleDisplayMode(.inline)
    }
}

private struct InboxView: View {
    let model: GatewayModel

    var body: some View {
        let groups = Dictionary(grouping: model.inbox.sorted { $0.created > $1.created }, by: \.thread)
        let threads = groups.keys.sorted { (groups[$0]?.first?.created ?? 0) > (groups[$1]?.first?.created ?? 0) }
        List {
            Feedback(model: model)
            if model.inbox.isEmpty && !model.busy && model.error == nil {
                ContentUnavailableView("All caught up", systemImage: "tray", description: Text("New approval requests appear here. Pull down to refresh."))
                    .listRowBackground(Color.clear)
            }
            ForEach(threads, id: \.self) { thread in
                Section {
                    ForEach(groups[thread] ?? []) { receipt in
                        Button {
                            Task { await model.open(receipt.id) }
                        } label: {
                            HStack {
                                VStack(alignment: .leading, spacing: 5) {
                                    Text(verbatim: receipt.tool).font(.headline)
                                    Text(verbatim: receipt.id).font(.subheadline.monospaced()).foregroundStyle(.secondary)
                                    if !receipt.project.isEmpty {
                                        Text(verbatim: receipt.project).font(.subheadline)
                                    }
                                    if receipt.shared {
                                        Label("Shared thread", systemImage: "person.2.fill").font(.caption.bold())
                                    }
                                    Text(Date(timeIntervalSince1970: Double(receipt.created)), style: .relative)
                                        .font(.caption).foregroundStyle(.secondary)
                                }
                                Spacer()
                                Image(systemName: "chevron.right").foregroundStyle(.tertiary)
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
                    Text(verbatim: thread.isEmpty ? "No thread" : thread)
                        .textCase(nil)
                }
            }
        }
        .navigationTitle("Approvals")
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button("Refresh", systemImage: "arrow.clockwise") { Task { await model.refresh() } }
                    .disabled(model.busy)
            }
            ToolbarItem(placement: .topBarTrailing) {
                NavigationLink { GatewaySettings(model: model) } label: {
                    Label("Settings", systemImage: "gearshape")
                }
            }
        }
        .refreshable { @MainActor in if !model.busy { await model.refresh() } }
    }
}

private struct GatewaySettings: View {
    let model: GatewayModel
    @State private var confirming = false

    var body: some View {
        Form {
            Section("Gateway") { Text(verbatim: model.address).textSelection(.enabled) }
            Section("Notifications") {
                if model.pushEnabled {
                    Label("Notifications enabled", systemImage: "bell.badge.fill")
                } else {
                    Button("Enable notifications", systemImage: "bell") { Task { await model.enablePush() } }
                        .disabled(model.busy)
                }
                if let url = URL(string: UIApplication.openNotificationSettingsURLString) {
                    Link("Notification settings on this iPhone", destination: url)
                }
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
                HStack {
                    Text(verbatim: receipt.tool)
                        .font(.title.bold())
                        .accessibilityAddTraits(.isHeader)
                    Spacer()
                    Text(receipt.status.capitalized)
                        .font(.subheadline.bold())
                        .foregroundStyle(statusColor)
                        .padding(.horizontal, 12).padding(.vertical, 6)
                        .background(statusColor.opacity(0.12), in: Capsule())
                }
                if receipt.shared {
                    Label("Shared thread. Other people can influence this request.", systemImage: "person.2.fill")
                        .font(.headline)
                        .padding()
                        .background(.orange.opacity(0.15), in: RoundedRectangle(cornerRadius: 14))
                }
                VStack(alignment: .leading, spacing: 14) {
                    field("Connection", receipt.connection)
                    field("Account label · Unverified", receipt.account)
                    if !receipt.project.isEmpty { field("Project", receipt.project) }
                    DisclosureGroup("Request details") {
                        VStack(alignment: .leading, spacing: 12) {
                            field("Thread", receipt.thread)
                            field("Request ID", receipt.id)
                            field("Created", Date(timeIntervalSince1970: Double(receipt.created)).formatted())
                            field("Approval deadline", expiration.formatted())
                        }.frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
                .background(.background, in: RoundedRectangle(cornerRadius: 18))
                Text("Arguments").font(.headline).accessibilityAddTraits(.isHeader)
                if receipt.arguments.isEmpty {
                    Text("Full arguments unavailable. Close this receipt and reopen the request to review it.")
                } else {
                    Text(verbatim: receipt.arguments)
                        .font(.callout.monospaced())
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding()
                        .background(.background, in: RoundedRectangle(cornerRadius: 18))
                }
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
            }
            .lineLimit(nil)
            .padding(20)
        }
        .background(Color(uiColor: .systemGroupedBackground))
        .navigationTitle("Request receipt")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button("Done") { model.selected = nil }.disabled(model.busy)
            }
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
        VStack(alignment: .leading, spacing: 3) {
            Text(name).font(.subheadline).foregroundStyle(.secondary)
            Text(verbatim: value.isEmpty ? "Not provided" : value).textSelection(.enabled)
        }
        .accessibilityElement(children: .combine)
    }

    private var decisions: some View {
        VStack(spacing: 14) {
            Text("Confirm either decision with Face ID or Touch ID.")
                .font(.footnote).foregroundStyle(.secondary)
            Button { decide(true) } label: {
                Label("Approve once", systemImage: "checkmark.shield").frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            Button(role: .destructive) { decide(false) } label: {
                Label("Deny", systemImage: "xmark").frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
            .tint(.red)
        }
        .controlSize(.large)
        .disabled(model.busy)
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
