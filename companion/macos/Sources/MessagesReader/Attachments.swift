import Foundation

struct Attachment: Encodable {
    let attachment_id: Int64
    let name: String?
    let base64: String?
}

extension MessagesStore {
    func attachments(message: Int64, id: Int64?) throws -> [Attachment] {
        let db = try ReadOnlyDatabase(path: path)
        let retracted = try db.columns("message").contains("date_retracted") ? "AND COALESCE(m.date_retracted,0)=0" : ""
        let sql = """
            SELECT a.ROWID, a.filename FROM message_attachment_join j
            JOIN attachment a ON a.ROWID=j.attachment_id JOIN message m ON m.ROWID=j.message_id
            WHERE j.message_id=? \(retracted) \(id == nil ? "" : "AND a.ROWID=?") ORDER BY a.ROWID LIMIT 50
            """
        var bindings: [ReadOnlyDatabase.Binding] = [.int(message)]
        if let id { bindings.append(.int(id)) }
        var results: [Attachment] = []
        try db.query(sql, bindings) { row in
            let filename = row.text(1) ?? ""
            let name = filename.split(separator: "/").last.map { String($0.prefix(255)) }
            let data = id == nil ? nil : try readAttachment(filename)
            results.append(Attachment(attachment_id: row.int(0), name: name, base64: data?.base64EncodedString()))
            return id == nil
        }
        return results
    }

    private func readAttachment(_ filename: String) throws -> Data {
        let directory = URL(filePath: path).deletingLastPathComponent()
        let root = directory.appending(path: "Attachments").path
        let denied = MessagesError.query("Attachment unavailable or outside the 1 MiB local file limit")
        guard let prefix = ["~/Library/Messages/Attachments/", root + "/"].first(where: filename.hasPrefix) else { throw denied }
        let relative = filename.dropFirst(prefix.count)
        guard !relative.split(separator: "/", omittingEmptySubsequences: false).contains(where: { $0.isEmpty || $0 == "." || $0 == ".." }) else { throw denied }
        // Pin the configured database directory, then refuse symlinks anywhere
        // in the untrusted path, including the Attachments directory itself.
        let parent = open(directory.path, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard parent >= 0 else { throw denied }
        defer { close(parent) }
        let fd = openat(parent, "Attachments/" + relative, O_RDONLY | O_NOFOLLOW_ANY | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw denied }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        let limit = 1 << 20
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_nlink == 1,
              info.st_size <= limit, let data = try? file.read(upToCount: limit + 1), data.count == info.st_size else { throw denied }
        return data
    }
}
