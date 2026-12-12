import Foundation
import PhoneNumberKit
import Synchronization

/// Only the lookup key is normalised. Results retain the original Messages handle.
public struct Handle: Hashable, Sendable {
    public enum Kind: String, Codable, Sendable {
        case phone, email, opaque
        case senderID = "sender_id"
        case shortCode = "short_code"
    }

    let kind: Kind
    private let value: String
    // Older SwiftPM accessors don't search Contents/Resources in release apps.
    private static let phones = Mutex(PhoneNumberUtility {
        guard Bundle.main.bundleURL.pathExtension == "app" else {
            return try PhoneNumberUtility.defaultMetadataCallback()
        }
        guard let url = Bundle.main.url(forResource: "PhoneNumberKit_PhoneNumberKit", withExtension: "bundle"),
              let metadata = Bundle(url: url)?.url(forResource: "PhoneNumberMetadata", withExtension: "json") else {
            throw PhoneNumberError.metadataNotFound
        }
        return try Data(contentsOf: metadata)
    })

    init?(_ raw: String, region: String = Locale.current.region?.identifier ?? "ZZ") {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard text.contains(where: { $0.isLetter || $0.isNumber }) else { return nil }
        if text.contains("@") || text.contains(where: \.isLetter) {
            kind = text.contains("@") ? .email : .senderID
            value = text.lowercased()
            return
        }
        var compact = text.filter {
            !$0.isWhitespace && $0.unicodeScalars.first?.properties.generalCategory != .dashPunctuation
        }
        if compact.hasPrefix("+"), let zero = compact.range(of: "(0)"),
           let code = UInt64(compact[..<zero.lowerBound].dropFirst()),
           Self.phones.withLock({ $0.metadata(forCode: code)?.first?.nationalPrefix == "0" }) {
            compact.removeSubrange(zero)
        }
        let number = compact.filter { !"().".contains($0) }
        let international = number.hasPrefix("+")
        let digits = number.dropFirst(international ? 1 : 0)
        guard digits.count >= 3 else { return nil }
        guard digits.allSatisfy({ $0.isASCII && $0.isNumber }), digits.count <= 15 else {
            kind = .opaque
            value = text
            return
        }
        if !international && digits.count < 9 {
            kind = .shortCode
            value = number
            return
        }
        kind = .phone
        // Never let the parser reinterpret an explicit country code as a local number.
        if international && digits.count >= 9 {
            value = number
            return
        }
        // Use the numbering plan, not carrier/type allocation (which can
        // lag new ranges and excludes fictional numbers).
        let canonical: String? = Self.phones.withLock { utility in
            guard let parsed = try? utility.parse(number, withRegion: region, ignoreType: true) else { return nil }
            return utility.format(parsed, toType: .e164)
        }
        if international && canonical != number { return nil }
        value = canonical ?? number
    }
}
