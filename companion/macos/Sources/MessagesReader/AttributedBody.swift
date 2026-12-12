import Foundation

/// Extracts the plain text from a Messages `attributedBody` blob.
///
/// Modern macOS stores most message text only in this column: an
/// NSAttributedString serialized as an NSArchiver "typedstream". The string
/// is the first NSString object, written as the class name, a fixed preamble,
/// a variable-length byte count and UTF-8 bytes. Parsing that directly avoids
/// NSUnarchiver, which raises uncatchable exceptions on malformed input.
public enum AttributedBody {
    public static func text(from blob: Data) -> String? {
        let bytes = [UInt8](blob)
        guard bytes.starts(with: [0x04, 0x0B] + Array("streamtyped".utf8)) else { return nil }
        let marker = Array("NSString".utf8)
        guard let classEnd = find(marker, in: bytes) else { return nil }
        var i = classEnd
        // Class version, then the object start of the string's own data:
        // 0x01 0x94 0x84 0x01 '+' (a C string of type "+").
        guard let plus = bytes[i...].prefix(16).firstIndex(of: 0x2B) else { return nil }
        i = plus + 1
        guard i < bytes.count else { return nil }
        let length: Int
        switch bytes[i] {
        case 0x81:
            guard i + 2 < bytes.count else { return nil }
            length = Int(bytes[i + 1]) | Int(bytes[i + 2]) << 8
            i += 3
        case 0x82:
            guard i + 4 < bytes.count else { return nil }
            length = (0..<4).reduce(0) { $0 | Int(bytes[i + 1 + $1]) << (8 * $1) }
            i += 5
        case let b where b < 0x80:
            length = Int(b)
            i += 1
        default:
            return nil
        }
        guard length >= 0, i + length <= bytes.count else { return nil }
        return String(bytes: bytes[i..<(i + length)], encoding: .utf8)
    }

    private static func find(_ needle: [UInt8], in haystack: [UInt8]) -> Int? {
        guard needle.count <= haystack.count else { return nil }
        for start in 0...(haystack.count - needle.count) where haystack[start..<(start + needle.count)].elementsEqual(needle) {
            return start + needle.count
        }
        return nil
    }
}
