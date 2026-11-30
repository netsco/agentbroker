// Where a database's backups live, without opening it: used when a file
// can't be opened (e.g. it fails its integrity check) to offer its backups.
// Mirrors DatabaseDocument.backups(), safetyFolder and safetyBackups().

import CryptoKit
import Foundation

extension DatabaseDocument {
    /// The per-database safety-archive folder for `db`:
    /// `<archive>/<stem>-<first 8 hex of SHA-256 of the canonical path>`.
    public static func safetyFolder(for db: URL, archive: URL? = BackupPolicy.defaultSafetyArchive) -> URL? {
        guard let root = archive else { return nil }
        let url = canonical(db)
        let stem = url.deletingPathExtension().lastPathComponent
        let key = Array(SHA256.hash(data: Data(url.path.utf8))).prefix(4).map { String(format: "%02x", $0) }.joined()
        return root.appendingPathComponent("\(stem)-\(key)", isDirectory: true)
    }

    /// Safety-archive copies of `db`, newest first.
    public static func safetyBackups(for db: URL, archive: URL? = BackupPolicy.defaultSafetyArchive) -> [BackupInfo] {
        guard let dir = safetyFolder(for: db, archive: archive) else { return [] }
        return listBackups(in: dir, matching: { $0.hasSuffix(".psafe3") })
    }

    /// Intermediate (.ibak) backups of `db` under `policy` (its directory and
    /// prefix), newest first: `<stem>.ibak` and `<stem>_*.ibak`.
    public static func intermediateBackups(for db: URL, policy: BackupPolicy) -> [BackupInfo] {
        let url = canonical(db)
        let dir = policy.directory ?? url.deletingLastPathComponent()
        let stem = (policy.prefix?.isEmpty == false) ? policy.prefix! : url.deletingPathExtension().lastPathComponent
        return listBackups(in: dir, matching: { $0.hasSuffix(".ibak") && ($0 == "\(stem).ibak" || $0.hasPrefix(stem + "_")) })
    }

    /// Both layers for `db`, newest first, without duplicates. Also looks
    /// beside the database when the policy names another directory, since
    /// earlier backups may have been made with the default settings.
    public static func allBackups(for db: URL, policy: BackupPolicy) -> [BackupInfo] {
        var list = intermediateBackups(for: db, policy: policy)
        if policy.directory != nil || policy.prefix?.isEmpty == false {
            list += intermediateBackups(for: db, policy: BackupPolicy(enabled: true, directory: nil, prefix: nil, safetyArchive: nil))
        }
        list += safetyBackups(for: db, archive: policy.safetyArchive)
        var seen = Set<String>()
        return list.filter { seen.insert($0.url.standardizedFileURL.path).inserted }
            .sorted { ($0.date, $0.url.lastPathComponent) > ($1.date, $1.url.lastPathComponent) }
    }
}
