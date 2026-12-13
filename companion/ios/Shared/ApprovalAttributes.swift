import ActivityKit
import AppIntents

struct ApprovalAttributes: ActivityAttributes {
    struct ContentState: Codable, Hashable {
        let count: Int
        let urgent: Bool
    }
    let session: String
}

enum ApprovalDestination: String, AppEnum {
    case next
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Gateway destination"
    static let caseDisplayRepresentations: [Self: DisplayRepresentation] = [.next: "Next approval"]
}

struct ReviewApproval: OpenIntent {
    static let title: LocalizedStringResource = "Review next approval"
    static let authenticationPolicy: IntentAuthenticationPolicy = .requiresAuthentication
    @Parameter(title: "Destination", default: .next) var target: ApprovalDestination

    @MainActor func perform() async throws -> some IntentResult {
        #if !WIDGET
        await GatewayModel.shared.review(.next)
        #endif
        return .result()
    }
}
