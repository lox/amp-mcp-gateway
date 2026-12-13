import ActivityKit
import SwiftUI
import WidgetKit

@main
struct ApprovalWidgets: WidgetBundle {
    var body: some Widget {
        ApprovalControl()
        ApprovalActivity()
    }
}

struct ApprovalControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: "cc.ljd.gateway.review") {
            ControlWidgetButton(action: ReviewApproval()) {
                Label("Review approval", systemImage: "checkmark.shield.fill")
            }
        }
        .displayName("Review approval")
        .description("Open the next pending request in Gateway.")
    }
}

struct ApprovalActivity: Widget {
    private let destination = URL(string: "amp-gateway://review")
    private func tint(_ context: ActivityViewContext<ApprovalAttributes>) -> Color {
        context.state.urgent && !context.isStale ? .orange : Color(red: 0.68, green: 0.69, blue: 1)
    }

    var body: some WidgetConfiguration {
        ActivityConfiguration(for: ApprovalAttributes.self) { context in
            let accent = tint(context)
            HStack(spacing: 14) {
                Image(systemName: "checkmark.shield.fill").font(.largeTitle).foregroundStyle(accent)
                VStack(alignment: .leading, spacing: 3) {
                    Text("Gateway").font(.subheadline).foregroundStyle(accent)
                    title(context).font(.headline)
                }
                Spacer()
                Image(systemName: "chevron.right").foregroundStyle(accent)
            }
            .padding(18)
            .foregroundStyle(.white)
            .activityBackgroundTint(Color(red: 0.09, green: 0.09, blue: 0.17))
            .widgetURL(destination)
        } dynamicIsland: { context in
            let accent = tint(context)
            return DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    Label("Gateway", systemImage: "checkmark.shield.fill").foregroundStyle(accent)
                }
                DynamicIslandExpandedRegion(.bottom) {
                    HStack {
                        title(context).font(.headline)
                        Spacer()
                        Label("Review", systemImage: "arrow.up.right").foregroundStyle(accent)
                    }.padding(.horizontal, 6)
                }
            } compactLeading: {
                Image(systemName: "checkmark.shield.fill").foregroundStyle(accent)
            } compactTrailing: {
                Text(context.isStale ? "…" : String(context.state.count)).monospacedDigit()
            } minimal: {
                Image(systemName: "checkmark.shield.fill").foregroundStyle(accent)
            }
            .widgetURL(destination)
            .keylineTint(accent)
        }
    }

    private func title(_ context: ActivityViewContext<ApprovalAttributes>) -> Text {
        if context.isStale { return Text("Check approvals") }
        if context.state.urgent { return Text("Time sensitive · \(context.state.count) pending") }
        switch context.state.count {
        case 0: return Text("All caught up")
        case 1: return Text("1 approval waiting")
        default: return Text("\(context.state.count) approvals waiting")
        }
    }
}
