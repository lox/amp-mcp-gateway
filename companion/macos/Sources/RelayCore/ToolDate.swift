import Foundation

/// Require an explicit offset and reject trailing text or normalized invalid dates.
public func toolDate(_ value: String) -> Date? {
    guard value.wholeMatch(of: /[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(Z|[+-][0-9]{2}:[0-9]{2})/) != nil else { return nil }
    let format = DateFormatter()
    format.locale = Locale(identifier: "en_US_POSIX")
    format.dateFormat = "yyyy-MM-dd'T'HH:mm:ssXXXXX"
    return format.date(from: value)
}
