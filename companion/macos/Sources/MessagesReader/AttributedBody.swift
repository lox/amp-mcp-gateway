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
        // Only inspect the root class chain. A later attribute can itself
        // contain an NSString that isn't the message body.
        let header = bytes.prefix(128)
        guard let root = header.firstRange(of: [0x84, 0x12] + "NSAttributedString".utf8),
              let string = header[root.upperBound...].firstRange(of: [0x84, 0x08] + "NSString".utf8) else { return nil }
        var i = string.upperBound
        // NSString version, NSObject reference (mutable roots shift the
        // reference by one), and the '+' byte-string type declaration.
        guard i + 5 < bytes.count, bytes[i] == 1, (0x94...0x95).contains(bytes[i + 1]),
              bytes[(i + 2)...].starts(with: [0x84, 0x01, 0x2B]) else { return nil }
        i += 5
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
        guard i + length < bytes.count, bytes[i + length] == 0x86 else { return nil }
        return String(bytes: bytes[i..<(i + length)], encoding: .utf8)
    }
}
