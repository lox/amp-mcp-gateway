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

    public let kind: Kind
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

    public init?(_ raw: String, region: String = Locale.current.region?.identifier ?? "ZZ") {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard text.contains(where: { $0.isLetter || $0.isNumber }) else { return nil }
        if text.contains("@") || text.contains(where: \.isLetter) {
            kind = text.contains("@") ? .email : .senderID
            value = text.lowercased()
            return
        }
        let compact = text.filter {
            !$0.isWhitespace && $0 != "−" && $0.unicodeScalars.first?.properties.generalCategory != .dashPunctuation
        }
        let number = compact.filter { !"().".contains($0) }
        let international = number.hasPrefix("+")
        let digits = number.dropFirst(international ? 1 : 0)
        guard digits.count >= 3 else { return nil }
        guard digits.allSatisfy({ $0.isASCII && $0.isNumber }) else {
            kind = .opaque
            value = text
            return
        }
        if !international && digits.count < 9 {
            kind = .shortCode
            value = number
            return
        }
        if international, let zero = compact.range(of: "(0)"),
           let code = UInt64(compact[..<zero.lowerBound].dropFirst()),
           compact.hasPrefix("+\(code)(0)"), digits.count <= 16,
           Self.phones.withLock({ $0.metadata(forCode: code)?.first?.nationalPrefix == "0" }),
           Self.e164(number, region: "US") != number {
            // A trunk prefix can also be a significant digit. Remove only
            // the marked zero, and only if the result round-trips exactly.
            let prefix = "+\(code)"
            let candidate = prefix + number.dropFirst(prefix.count + 1)
            if Self.e164(candidate, region: "US") == candidate {
                kind = .phone
                value = candidate
                return
            }
        }
        guard digits.count <= 15 else { return nil }
        kind = .phone
        if international {
            // PhoneNumberKit requires a supported region even with an explicit
            // country code. Never accept a rewrite of the supplied digits.
            if digits.count < 9 && Self.e164(number, region: "US") != number { return nil }
            value = number
        } else {
            value = Self.e164(number, region: region) ?? number
        }
    }

    private static func e164(_ number: String, region: String) -> String? {
        phones.withLock { utility in
            // Use the numbering plan, not carrier/type allocation.
            guard let parsed = try? utility.parse(number, withRegion: region, ignoreType: true) else { return nil }
            return utility.format(parsed, toType: .e164)
        }
    }
}
