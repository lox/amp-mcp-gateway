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
    private static let phones = Mutex(PhoneNumberUtility())

    init?(_ raw: String, region: String = Locale.current.region?.identifier ?? "ZZ") {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard text.contains(where: { $0.isLetter || $0.isNumber }) else { return nil }
        if text.contains("@") || text.contains(where: \.isLetter) {
            kind = text.contains("@") ? .email : .senderID
            value = text.lowercased()
            return
        }
        let number = text.filter { !$0.isWhitespace && !"().-".contains($0) }
        let international = number.hasPrefix("+")
        let digits = number.dropFirst(international ? 1 : 0)
        guard digits.count >= 3 else { return nil }
        guard digits.allSatisfy({ $0.isASCII && $0.isNumber }), digits.count <= 15 else {
            kind = .opaque
            value = text
            return
        }
        if digits.count < 9 {
            guard !international else { return nil }
            kind = .shortCode
            value = number
            return
        }
        kind = .phone
        // Never let the parser reinterpret an explicit country code as a local number.
        if international {
            value = number
        } else {
            value = Self.phones.withLock { utility in
                // Use the numbering plan, not carrier/type allocation (which
                // can lag new ranges and excludes fictional numbers).
                guard let parsed = try? utility.parse(number, withRegion: region, ignoreType: true) else { return number }
                return utility.format(parsed, toType: .e164)
            }
        }
    }
}
