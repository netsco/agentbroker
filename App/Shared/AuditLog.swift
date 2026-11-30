// One access log for every way a secret leaves Password Safe other than the
// user's own clicks: AI-agent requests (pwsafe-agent / MCP) and browser/app
// AutoFill. Shared by the app and the AutoFill extension (app-group container
// when signed). Never contains secret values.
import Foundation
import OSLog

nonisolated struct AuditRecord: Codable, Identifiable, Hashable, Sendable {
    var id = UUID()
    var time = Date()
    /// "agent" (default when absent), "autofill" (Safari/apps) or "browser" (Chrome/Edge extension).
    var source: String?
    var event: String
    /// Which database served the request.
    var database: String?
    var client: String?
    var process: String?
    var pid: Int32?
    var op: String?
    var mode: String?
    var refs: [String]?
    var entries: [String]?
    var reason: String?
    var command: [String]?
    var decision: String?
    var method: String?
    var detail: String?
    /// Free text was checked for secrets before the record was written.
    var scrubbed: Bool?

    var sourceLabel: String {
        switch source { case "autofill": "AutoFill"; case "browser": "Browser"; default: "AI agent" }
    }
}

nonisolated enum AuditLog {
    private static let logger = Logger(subsystem: "org.pwsafe.mac.agent", category: "audit")

    /// Shared container when the app is signed with an app group; otherwise Application Support.
    static var fileURL: URL {
        if let c = AutoFillShared.container { return c.appendingPathComponent("access-audit.jsonl") }
        return FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Password Safe", isDirectory: true).appendingPathComponent("agent-audit.jsonl")
    }

    static func append(_ r: AuditRecord) {
        let enc = JSONEncoder(); enc.dateEncodingStrategy = .iso8601; enc.outputFormatting = [.sortedKeys]
        guard var line = try? enc.encode(r) else { return }
        line.append(0x0a)
        let url = fileURL
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        // One open that creates-or-appends (no create/truncate race between the app and the
        // extension), never through a symlink; each record is one write of a whole line.
        let fd = open(url.path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        if fd >= 0 {
            defer { close(fd) }
            var st = stat()
            if fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG {
                line.withUnsafeBytes { buf in
                    var off = 0
                    while off < buf.count {
                        let n = write(fd, buf.baseAddress! + off, buf.count - off)
                        if n < 0 { if errno == EINTR { continue }; break }
                        off += n
                    }
                }
            }
        }
        logger.notice("\(r.sourceLabel, privacy: .public) \(r.event, privacy: .public) decision=\(r.decision ?? "-", privacy: .public) client=\(r.client ?? "-", privacy: .public) process=\(r.process ?? "-", privacy: .public) entries=\((r.entries ?? []).joined(separator: ","), privacy: .private)")
    }

    static func readAll() -> [AuditRecord] {
        guard let d = try? String(contentsOf: fileURL, encoding: .utf8) else { return [] }
        let dec = JSONDecoder(); dec.dateDecodingStrategy = .iso8601
        return d.split(separator: "\n").compactMap { try? dec.decode(AuditRecord.self, from: Data($0.utf8)) }
    }

    /// Moves an older Application Support log into the shared container once signing is enabled.
    static func migrateIfNeeded() {
        guard AutoFillShared.container != nil else { return }
        let old = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Password Safe/agent-audit.jsonl")
        guard FileManager.default.fileExists(atPath: old.path), !FileManager.default.fileExists(atPath: fileURL.path) else { return }
        try? FileManager.default.moveItem(at: old, to: fileURL)
    }
}
