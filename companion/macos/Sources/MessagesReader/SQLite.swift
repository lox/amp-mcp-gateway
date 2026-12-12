import Foundation
import SQLite3

/// A read-only SQLite connection. It opens with SQLITE_OPEN_READONLY and
/// `query_only`, so no statement it runs can change the database.
final class ReadOnlyDatabase {
    private var db: OpaquePointer?

    init(path: String) throws {
        let flags = SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX
        guard sqlite3_open_v2(path, &db, flags, nil) == SQLITE_OK else {
            let message = db.map { String(cString: sqlite3_errmsg($0)) } ?? "unknown error"
            // Swift runs deinit on this throwing path too. It owns the handle.
            throw MessagesError.cannotOpen(message)
        }
        sqlite3_busy_timeout(db, 2000)
        try execute("PRAGMA query_only = 1")
    }

    deinit { sqlite3_close(db) }

    private func execute(_ sql: String) throws {
        guard sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK else {
            throw MessagesError.query(String(cString: sqlite3_errmsg(db)))
        }
    }

    enum Binding {
        case text(String)
        case int(Int64)
    }

    struct Row {
        let statement: OpaquePointer
        func isNull(_ i: Int32) -> Bool { sqlite3_column_type(statement, i) == SQLITE_NULL }
        func int(_ i: Int32) -> Int64 { sqlite3_column_int64(statement, i) }
        func text(_ i: Int32) -> String? {
            sqlite3_column_text(statement, i).map { String(cString: $0) }
        }
        func blob(_ i: Int32) -> Data? {
            guard let bytes = sqlite3_column_blob(statement, i) else { return nil }
            return Data(bytes: bytes, count: Int(sqlite3_column_bytes(statement, i)))
        }
    }

    func columns(_ table: String) throws -> Set<String> {
        var columns = Set<String>()
        try query("SELECT name FROM pragma_table_info(?)", [.text(table)]) { row in
            if let name = row.text(0) { columns.insert(name.lowercased()) }
            return true
        }
        return columns
    }

    /// Runs sql, calling `row` for each result until it returns false.
    func query(_ sql: String, _ bindings: [Binding] = [], row: (Row) throws -> Bool) throws {
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
            throw MessagesError.query(String(cString: sqlite3_errmsg(db)))
        }
        defer { sqlite3_finalize(statement) }
        // Belt and braces: refuse anything that is not a pure read.
        guard sqlite3_stmt_readonly(statement) != 0 else { throw MessagesError.query("refused a statement that writes") }
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        for (i, binding) in bindings.enumerated() {
            switch binding {
            case .text(let value): sqlite3_bind_text(statement, Int32(i + 1), value, -1, transient)
            case .int(let value): sqlite3_bind_int64(statement, Int32(i + 1), value)
            }
        }
        while true {
            switch sqlite3_step(statement) {
            case SQLITE_ROW: if try !row(Row(statement: statement)) { return }
            case SQLITE_DONE: return
            default: throw MessagesError.query(String(cString: sqlite3_errmsg(db)))
            }
        }
    }
}

public enum MessagesError: Error, CustomStringConvertible {
    case cannotOpen(String)
    case query(String)

    public var description: String {
        switch self {
        case .cannotOpen:
            "Cannot open the Messages database. Grant Full Disk Access to Amp Relay in System Settings › Privacy & Security."
        case .query(let message): "Messages database query failed: \(message)"
        }
    }
}
