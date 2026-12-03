// Crash-safe persistence for .psafe3 files.
//
// A save never modifies the existing database in place:
//   1. check the file on disk is still the one we loaded (no lost updates)
//   2. serialise, then decrypt that buffer and compare every field
//   3. write a temp file in the same directory, F_FULLFSYNC it
//   4. read the temp file back from disk and verify it decrypts identically
//   5. copy the current database to a timestamped .ibak backup (fsynced)
//   6. rename(2) the temp file over the database (atomic on APFS/HFS+)
//   7. fsync the directory
// A crash or error at any point leaves either the old file or the new,
// fully verified file, plus the backup.

import Darwin
import Foundation
import CryptoKit

public struct FileSignature: Equatable, Sendable {
    public var size: Int
    public var modified: Date
    public var sha256: [UInt8]

    public init(data: Data, modified: Date) {
        size = data.count; self.modified = modified; sha256 = Array(SHA256.hash(data: data))
    }

    public static func of(_ url: URL) -> FileSignature? {
        guard let data = try? Data(contentsOf: url),
              let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let m = attrs[.modificationDate] as? Date else { return nil }
        return FileSignature(data: data, modified: m)
    }

    /// Content equality is what matters; mtime alone can be touched by sync tools.
    public func sameContent(as o: FileSignature) -> Bool { size == o.size && sha256 == o.sha256 }
}

/// Two independent layers of backups are taken before every save:
///
/// 1. *Intermediate backups* (.ibak): upstream's user-configurable scheme
///    (Options › Backups): prefix, suffix none/timestamp/incremented, max
///    count and directory.
/// 2. *Safety archive*: always on, not affected by the options above. One
///    copy before each save, deduplicated by content and pruned by a tiered
///    rule (the most recent N saves, plus the newest copy of each of the last D
///    days, plus the oldest copy ever made). Frequent saves can't rotate
///    older generations out.
public struct BackupPolicy: Sendable, Equatable {
    public enum Suffix: Int, Sendable, CaseIterable { case none = 0, dateTime = 1, incremented = 2 }

    /// Upstream BackupBeforeEverySave.
    public var enabled: Bool
    /// Upstream BackupDir. nil = next to the database (upstream's default).
    public var directory: URL?
    /// Upstream BackupPrefixValue. nil/empty = the database's file name.
    public var prefix: String?
    public var suffix: Suffix
    /// Upstream BackupMaxIncremented (also applied to timestamped backups).
    public var maxBackups: Int

    /// Safety archive location. nil disables it (tests only).
    public var safetyArchive: URL?
    public var safetyKeepRecent: Int
    public var safetyKeepDays: Int

    public init(enabled: Bool = true, directory: URL? = nil, prefix: String? = nil, suffix: Suffix = .incremented,
                maxBackups: Int = 3, safetyArchive: URL? = BackupPolicy.defaultSafetyArchive,
                safetyKeepRecent: Int = 10, safetyKeepDays: Int = 60) {
        self.enabled = enabled; self.directory = directory; self.prefix = prefix; self.suffix = suffix
        self.maxBackups = maxBackups; self.safetyArchive = safetyArchive
        self.safetyKeepRecent = safetyKeepRecent; self.safetyKeepDays = safetyKeepDays
    }

    /// Timestamped backups in `directory`, keeping `maxBackups`.
    public init(directory: URL?, maxBackups: Int, enabled: Bool = true) {
        self.init(enabled: enabled, directory: directory, suffix: .dateTime, maxBackups: maxBackups)
    }

    public static var defaultSafetyArchive: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("AgentBroker", isDirectory: true)
            .appendingPathComponent("Safety Archive", isDirectory: true)
    }
}

public struct BackupInfo: Identifiable, Hashable, Sendable {
    public var url: URL
    public var date: Date
    public var size: Int
    public var id: URL { url }
    public init(url: URL, date: Date, size: Int) { self.url = url; self.date = date; self.size = size }

    /// Info for an arbitrary file (e.g. a Manage › Make Backup copy), or nil if it's gone.
    public static func of(_ url: URL) -> BackupInfo? {
        guard let v = try? url.resourceValues(forKeys: [.contentModificationDateKey, .fileSizeKey]), let d = v.contentModificationDate else { return nil }
        return BackupInfo(url: url, date: d, size: v.fileSize ?? 0)
    }
}

/// An open database file: owns the lock and the passphrase for re-saving.
public final class DatabaseDocument: @unchecked Sendable {
    public private(set) var url: URL
    public private(set) var readOnly: Bool
    public private(set) var signature: FileSignature?
    private var passphrase: String
    /// For a V4 file with several master passwords: its key blocks, kept so a
    /// save doesn't lock the other passwords out. (With one key block, each
    /// save makes fresh keys, as upstream does.)
    private var keyBlocks = PWSV4KeyBlocks()
    private var lock: LockFile?
    private let queue = DispatchQueue(label: "pwsafe.store")

    public var backupPolicy = BackupPolicy()

    // MARK: Open / create

    /// Opens and decrypts `url`. Read-write opens take the upstream-compatible
    /// .plk lock; if another process holds it, `PWSError.locked` is thrown.
    public static func open(url: URL, passphrase: String, readOnly: Bool = false, ignoreLock: Bool = false,
                            backupPolicy: BackupPolicy = BackupPolicy()) throws -> (DatabaseDocument, PasswordDatabase) {
        let url = canonical(url)
        let data: Data
        do { data = try Data(contentsOf: url) } catch { throw PWSError.io("Couldn't read \(url.lastPathComponent): \(error.localizedDescription)") }
        let (db, kbs) = try DatabaseCodec.decode(data, passphrase: passphrase)
        let modified = (try? FileManager.default.attributesOfItem(atPath: url.path)[.modificationDate] as? Date) ?? Date()
        let doc = DatabaseDocument(url: url, passphrase: passphrase, readOnly: readOnly)
        doc.backupPolicy = backupPolicy
        doc.keyBlocks = kbs.count > 1 ? kbs : PWSV4KeyBlocks()
        doc.signature = FileSignature(data: data, modified: modified)
        register(url); doc.registered = true
        if !readOnly {
            doc.lock = try LockFile.acquire(for: url, force: ignoreLock)
        }
        return (doc, db)
    }

    /// A database shown locked without having been opened yet (at startup, when it wasn't
    /// unlocked): nothing is decrypted and no lock is taken until `unlock`, which opens it
    /// read/write if `readOnly` is false and the file is V3, as `open` would.
    public static func openedLocked(url: URL, readOnly: Bool, backupPolicy: BackupPolicy = BackupPolicy()) -> DatabaseDocument {
        let url = canonical(url)
        let v4 = (try? Data(contentsOf: url)).flatMap(DatabaseCodec.detect) == .v4
        let doc = DatabaseDocument(url: url, passphrase: "", readOnly: true)
        doc.backupPolicy = backupPolicy
        doc.passphraseForgotten = true
        doc.lockReleased = !(readOnly || v4)
        register(url); doc.registered = true
        return doc
    }

    /// Creates a new database file. Fails if `url` already exists unless `overwrite`.
    public static func create(url: URL, passphrase: String, database: PasswordDatabase, overwrite: Bool = false, backupPolicy: BackupPolicy = BackupPolicy()) throws -> DatabaseDocument {
        let url = canonical(url)
        if FileManager.default.fileExists(atPath: url.path) && !overwrite {
            throw PWSError.io("\(url.lastPathComponent) already exists.")
        }
        let doc = DatabaseDocument(url: url, passphrase: passphrase, readOnly: false)
        doc.backupPolicy = backupPolicy
        if FileManager.default.fileExists(atPath: url.path) {
            doc.signature = FileSignature.of(url)
        }
        doc.lock = try LockFile.acquire(for: url, force: false)
        register(url); doc.registered = true
        try doc.save(database, force: overwrite)
        return doc
    }

    /// realpath(3) of the file (or of its directory if it doesn't exist yet), so
    /// the same database always maps to the same lock, backups and archive folder.
    static func canonical(_ url: URL) -> URL {
        func real(_ p: String) -> String? {
            guard let r = realpath(p, nil) else { return nil }
            defer { free(r) }
            return String(cString: r)
        }
        if let r = real(url.path) { return URL(fileURLWithPath: r) }
        if let d = real(url.deletingLastPathComponent().path) {
            return URL(fileURLWithPath: d).appendingPathComponent(url.lastPathComponent)
        }
        return url.standardizedFileURL
    }

    private init(url: URL, passphrase: String, readOnly: Bool) {
        self.url = url; self.passphrase = passphrase; self.readOnly = readOnly
    }

    deinit { lock?.release(); if registered { Self.unregister(url) } }

    public func close() {
        lock?.release(); lock = nil
        if registered { Self.unregister(url); registered = false }
    }

    // MARK: Open-database registry (exports must never overwrite an open database)

    nonisolated(unsafe) private static var openPaths: [String: Int] = [:]
    private static let registryLock = NSLock()

    static func register(_ u: URL) {
        registryLock.lock(); openPaths[canonical(u).path, default: 0] += 1; registryLock.unlock()
    }
    static func unregister(_ u: URL) {
        registryLock.lock(); defer { registryLock.unlock() }
        let k = canonical(u).path
        if let n = openPaths[k] { openPaths[k] = n > 1 ? n - 1 : nil }
    }
    private var registered = false

    /// True if `u` is a database currently open in this process.
    public static func isOpen(_ u: URL) -> Bool {
        registryLock.lock(); defer { registryLock.unlock() }
        return openPaths[canonical(u).path] != nil
    }

    /// Refuses destinations that are open databases (all writers) and, for
    /// plaintext/other-format writers, any existing Password Safe database file.
    public static func checkExportDestination(_ u: URL, allowOverwritingClosedDatabase: Bool) throws {
        if isOpen(u) { throw PWSError.io("You can't write over a database that is open. Choose a different file name.") }
        if !allowOverwritingClosedDatabase, let d = try? Data(contentsOf: canonical(u)), DatabaseCodec.detect(d) != nil {
            throw PWSError.io("That file is a Password Safe database; writing there would overwrite it. Choose a different file name.")
        }
    }

    public func verifyPassphrase(_ p: String) -> Bool {
        if passphraseForgotten { return (try? reload(passphrase: p)) != nil }
        return p == passphrase
    }

    /// Lock: drop the in-memory master password (best effort: Swift strings can't be wiped).
    public private(set) var passphraseForgotten = false
    public func forgetPassphrase() { passphrase = ""; passphraseForgotten = true }

    /// Unlock: re-authenticates against the file on disk, then restores the passphrase.
    public func rememberPassphrase(_ p: String) throws {
        _ = try reload(passphrase: p)
        passphrase = p; passphraseForgotten = false
    }

    // MARK: Lock released while the session is locked

    /// True while a read/write database is locked with its .plk released (see `releaseLock`).
    /// The document is read-only meanwhile; `unlock` tries to take the lock back.
    public private(set) var lockReleased = false

    /// Locking a read/write database: gives up the .plk so another app or Mac can open it
    /// read/write meanwhile. The document is read-only until `unlock` retakes the lock.
    public func releaseLock() {
        queue.sync {
            guard !readOnly, let lock else { return }
            lock.release(); self.lock = nil
            readOnly = true; lockReleased = true
        }
    }

    /// Unlocking: checks the passphrase against the file on disk, retakes the .plk if it was
    /// released and loads the file as it is now (it may have changed meanwhile). If someone
    /// else holds the lock now (or it can't be made), the document stays read-only and
    /// `readOnlyBecause` says why.
    public func unlock(passphrase p: String) throws -> (db: PasswordDatabase, readOnlyBecause: PWSError?) {
        try queue.sync {
            func read() throws -> Data {
                do { return try Data(contentsOf: url) } catch { throw PWSError.io("Couldn't read \(url.lastPathComponent): \(error.localizedDescription)") }
            }
            var data = try read()
            var (db, kbs) = try DatabaseCodec.decode(data, passphrase: p)
            var because: PWSError?
            if lockReleased {
                let newLock: LockFile?
                do { newLock = try LockFile.acquire(for: url, force: false) }
                catch { because = error as? PWSError ?? .io(error.localizedDescription); newLock = nil }
                if let newLock {
                    do {
                        // Load what we now hold the lock on, in case it changed since the read above.
                        let now = try read()
                        if now != data { (db, kbs) = try DatabaseCodec.decode(now, passphrase: p); data = now }
                    } catch {
                        newLock.release()   // the unlock fails; stay as we were
                        throw error
                    }
                    lock = newLock; readOnly = false
                }
                lockReleased = false
            }
            let modified = (try? FileManager.default.attributesOfItem(atPath: url.path)[.modificationDate] as? Date) ?? Date()
            signature = FileSignature(data: data, modified: modified)
            keyBlocks = kbs.count > 1 ? kbs : PWSV4KeyBlocks()
            passphrase = p; passphraseForgotten = false
            return (db, because)
        }
    }

    public func changePassphrase(_ p: String) {
        if !keyBlocks.isEmpty && !keyBlocks.changePassphrase(old: passphrase, new: p) { keyBlocks = PWSV4KeyBlocks() }
        passphrase = p
    }

    /// Number of master passwords (V4 key blocks) the file on disk has.
    public var masterPasswordCount: Int { max(keyBlocks.count, 1) }

    /// Decrypts the file on disk again (e.g. to unlock), whatever its format.
    /// Encrypts `db` with this document's passphrase without touching disk
    /// (used to keep unsaved changes while locked when a save failed).
    public func seal(_ db: PasswordDatabase) throws -> Data {
        try DatabaseCodec.file(for: db, keyBlocks: keyBlocks).write(passphrase: passphrase)
    }

    public func unseal(_ data: Data, passphrase p: String) throws -> PasswordDatabase {
        try DatabaseCodec.decode(data, passphrase: p).0
    }

    public func reload(passphrase p: String) throws -> PasswordDatabase {
        let data: Data
        do { data = try Data(contentsOf: url) } catch { throw PWSError.io("Couldn't read \(url.lastPathComponent): \(error.localizedDescription)") }
        return try DatabaseCodec.decode(data, passphrase: p).0
    }

    /// True if the file on disk no longer matches what was loaded/saved.
    public func changedOnDisk() -> Bool {
        guard let sig = signature else { return FileManager.default.fileExists(atPath: url.path) }
        guard let now = FileSignature.of(url) else { return true }
        return !now.sameContent(as: sig)
    }

    // MARK: Save

    /// Saves safely (see file comment). `force` skips the changed-on-disk check.
    @discardableResult
    public func save(_ db: PasswordDatabase, force: Bool = false) throws -> URL? {
        try queue.sync {
            guard !readOnly else { throw PWSError.io("The database is open read-only.") }
            guard !passphraseForgotten else { throw PWSError.io("The database is locked.") }
            if !force && changedOnDisk() { throw PWSError.fileChangedOnDisk }

            let file = DatabaseCodec.file(for: db, keyBlocks: keyBlocks)
            let data = try file.write(passphrase: passphrase)
            try DatabaseCodec.verify(data, matches: file, passphrase: passphrase)

            let dir = url.deletingLastPathComponent()
            let tmp = dir.appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString.prefix(8)).tmp")
            var mode: mode_t = 0o600
            var st = stat()
            if stat(url.path, &st) == 0 { mode = st.st_mode & 0o7777 }

            try Self.writeDurably(data, to: tmp, mode: mode)
            do {
                guard let back = try? Data(contentsOf: tmp), back == data else {
                    throw PWSError.verificationFailed("temp file read back differently from what was written")
                }
                try DatabaseCodec.verify(back, matches: file, passphrase: passphrase)

                let backupURL = try backUpCurrentFile()

                // Last-moment checks: still our lock, and nobody changed the file meanwhile.
                if let lock, !lock.isOwned {
                    throw PWSError.locked(by: LockFile.readHolder(lock.url) ?? "another process")
                }
                if !force && changedOnDisk() { throw PWSError.fileChangedOnDisk }
                guard rename(tmp.path, url.path) == 0 else {
                    throw PWSError.io("Couldn't replace the database: \(String(cString: strerror(errno)))")
                }
                let durable = Self.fsyncDirectory(dir) || Self.fsyncDirectory(dir)
                let modified = (try? FileManager.default.attributesOfItem(atPath: url.path)[.modificationDate] as? Date) ?? Date()
                signature = FileSignature(data: data, modified: modified)
                guard durable else {
                    // The new file is in place but the directory entry may not be on disk yet:
                    // report it so the session stays "unsaved" and the user can save again.
                    throw PWSError.io("The database was written, but the disk didn't confirm the change is permanent. Save again to be sure.")
                }
                return backupURL
            } catch {
                unlink(tmp.path)
                throw error
            }
        }
    }

    /// Saves to a new location, which becomes this document's file.
    public func saveAs(_ db: PasswordDatabase, to newURL: URL) throws {
        let newURL = Self.canonical(newURL)
        let newLock = try LockFile.acquire(for: newURL, force: false)
        let oldURL = url, oldSig = signature, oldLock = lock, oldRO = readOnly
        Self.unregister(oldURL); Self.register(newURL)
        url = newURL; signature = FileSignature.of(newURL); lock = newLock; readOnly = false
        do {
            try save(db, force: true)
            oldLock?.release()
        } catch {
            newLock.release()
            url = oldURL; signature = oldSig; lock = oldLock; readOnly = oldRO
            throw error
        }
    }

    /// Writes a copy elsewhere (Export / Save a copy) without switching files.
    public func writeCopy(_ db: PasswordDatabase, to dest: URL, passphrase p: String? = nil) throws {
        try Self.checkExportDestination(dest, allowOverwritingClosedDatabase: true)
        let pass = p ?? passphrase
        let file = DatabaseCodec.file(for: db, keyBlocks: p == nil ? keyBlocks : PWSV4KeyBlocks())
        let data = try file.write(passphrase: pass)
        try DatabaseCodec.verify(data, matches: file, passphrase: pass)
        let tmp = dest.deletingLastPathComponent().appendingPathComponent(".\(dest.lastPathComponent).\(UUID().uuidString.prefix(8)).tmp")
        try Self.writeDurably(data, to: tmp, mode: 0o600)
        guard rename(tmp.path, dest.path) == 0 else { unlink(tmp.path); throw PWSError.io(String(cString: strerror(errno))) }
        Self.fsyncDirectory(dest.deletingLastPathComponent())
    }

    static func verify(_ data: Data, matches file: PWSV3File, passphrase: String) throws(PWSError) {
        try DatabaseCodec.verify(data, matches: .v3(file), passphrase: passphrase)
    }

    static func writeDurably(_ data: Data, to url: URL, mode: mode_t) throws {
        let fd = Darwin.open(url.path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, mode)
        guard fd >= 0 else { throw PWSError.io("Couldn't create \(url.lastPathComponent): \(String(cString: strerror(errno)))") }
        var ok = true
        data.withUnsafeBytes { buf in
            var off = 0
            while off < buf.count {
                let n = Darwin.write(fd, buf.baseAddress! + off, buf.count - off)
                if n <= 0 { if errno == EINTR { continue }; ok = false; break }
                off += n
            }
        }
        // F_FULLFSYNC flushes the drive's cache too; fall back to fsync.
        if ok && fcntl(fd, F_FULLFSYNC) != 0 && fsync(fd) != 0 { ok = false }
        let err = errno
        Darwin.close(fd)
        if !ok { unlink(url.path); throw PWSError.io("Couldn't write \(url.lastPathComponent): \(String(cString: strerror(err)))") }
    }

    /// Flushes the directory entry; falls back to fsync. False if neither worked.
    @discardableResult
    static func fsyncDirectory(_ dir: URL) -> Bool {
        let fd = Darwin.open(dir.path, O_RDONLY)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }
        return fcntl(fd, F_FULLFSYNC) == 0 || fsync(fd) == 0
    }

    // MARK: Backups

    var backupDirectory: URL { backupPolicy.directory ?? url.deletingLastPathComponent() }

    var backupStem: String {
        if let p = backupPolicy.prefix, !p.isEmpty { return p }
        return url.deletingPathExtension().lastPathComponent
    }

    static func timestamp(_ d: Date = Date()) -> String {
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "en_US_POSIX"); fmt.dateFormat = "yyyyMMdd_HHmmss"
        return fmt.string(from: d)
    }

    /// Takes both backup layers of the file currently on disk. Returns the
    /// intermediate backup's URL (or the safety copy's if intermediates are off).
    /// Failure to back up aborts the save: the database is never replaced
    /// without its previous version being safely copied first.
    func backUpCurrentFile() throws -> URL? {
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        let current: Data
        do { current = try Data(contentsOf: url) } catch {
            throw PWSError.io("Couldn't read the database to back it up: \(error.localizedDescription)")
        }
        let safety = try archiveSafetyCopy(current)
        var ibak: URL? = nil
        if backupPolicy.enabled { ibak = try makeIntermediateBackup(current) }
        return ibak ?? safety
    }

    /// Upstream BackupCurFile naming: `<prefix>.ibak`, `<prefix>_YYYYMMDD_HHMMSS.ibak`
    /// or `<prefix>_NNN.ibak` (rotating, switching to timestamps after 999).
    func makeIntermediateBackup(_ current: Data) throws -> URL {
        let dir = backupDirectory
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let fm = FileManager.default
        var dest: URL
        switch backupPolicy.suffix {
        case .none:
            dest = dir.appendingPathComponent("\(backupStem).ibak")
        case .dateTime:
            dest = dir.appendingPathComponent("\(backupStem)_\(Self.timestamp()).ibak")
            var n = 1
            while fm.fileExists(atPath: dest.path) { dest = dir.appendingPathComponent("\(backupStem)_\(Self.timestamp())-\(n).ibak"); n += 1 }
        case .incremented:
            let nums = incrementedBackupNumbers()
            let next = (nums.last ?? 0) + 1
            if next > 999 {
                dest = dir.appendingPathComponent("\(backupStem)_\(Self.timestamp()).ibak")
            } else {
                dest = dir.appendingPathComponent(String(format: "%@_%03d.ibak", backupStem, next))
            }
        }
        // Write beside the destination, then rename, so an existing backup
        // (suffix .none) is only replaced by a complete one.
        let tmp = dir.appendingPathComponent(".\(dest.lastPathComponent).\(UUID().uuidString.prefix(8)).tmp")
        try Self.writeDurably(current, to: tmp, mode: 0o600)
        guard rename(tmp.path, dest.path) == 0 else { unlink(tmp.path); throw PWSError.io("Couldn't write backup: \(String(cString: strerror(errno)))") }
        // Only delete older backups once the new one is known to be durable.
        if Self.fsyncDirectory(dir) { pruneIntermediateBackups() }
        return dest
    }

    func incrementedBackupNumbers() -> [Int] {
        let items = (try? FileManager.default.contentsOfDirectory(atPath: backupDirectory.path)) ?? []
        let pre = backupStem + "_"
        return items.compactMap { name -> Int? in
            guard name.hasPrefix(pre), name.hasSuffix(".ibak") else { return nil }
            let mid = name.dropFirst(pre.count).dropLast(5)
            return mid.count == 3 && mid.allSatisfy(\.isNumber) ? Int(mid) : nil
        }.sorted()
    }

    func pruneIntermediateBackups() {
        let maxN = max(1, min(backupPolicy.maxBackups, 998))
        switch backupPolicy.suffix {
        case .none: return
        case .incremented:
            let nums = incrementedBackupNumbers()
            for n in nums.dropLast(maxN) {
                unlink(backupDirectory.appendingPathComponent(String(format: "%@_%03d.ibak", backupStem, n)).path)
            }
        case .dateTime:
            let stamped = backups().filter { b in
                let mid = b.url.deletingPathExtension().lastPathComponent.dropFirst(backupStem.count + 1)
                return mid.count >= 15 && mid.prefix(8).allSatisfy(\.isNumber)
            }
            for b in stamped.dropFirst(maxN) { try? FileManager.default.removeItem(at: b.url) }
        }
    }

    // MARK: Safety archive

    /// Per-database folder: `<stem>-<first 8 hex of SHA-256 of the canonical path>`.
    var safetyFolder: URL? {
        guard let root = backupPolicy.safetyArchive else { return nil }
        let stem = url.deletingPathExtension().lastPathComponent
        let key = Array(SHA256.hash(data: Data(url.path.utf8))).prefix(4).map { String(format: "%02x", $0) }.joined()
        return root.appendingPathComponent("\(stem)-\(key)", isDirectory: true)
    }

    func archiveSafetyCopy(_ current: Data) throws -> URL? {
        guard let dir = safetyFolder else { return nil }
        let fm = FileManager.default
        try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let existing = Self.listBackups(in: dir, matching: { $0.hasSuffix(".psafe3") })
        // Skip if identical to the most recent copy.
        if let last = existing.first, let d = try? Data(contentsOf: last.url), d == current { return last.url }
        let stem = url.deletingPathExtension().lastPathComponent
        var dest = dir.appendingPathComponent("\(stem)_\(Self.timestamp()).psafe3")
        var n = 1
        while fm.fileExists(atPath: dest.path) { dest = dir.appendingPathComponent("\(stem)_\(Self.timestamp())-\(n).psafe3"); n += 1 }
        let tmp = dir.appendingPathComponent(".\(dest.lastPathComponent).tmp")
        try Self.writeDurably(current, to: tmp, mode: 0o600)
        guard rename(tmp.path, dest.path) == 0 else { unlink(tmp.path); throw PWSError.io("Couldn't write safety backup: \(String(cString: strerror(errno)))") }
        if Self.fsyncDirectory(dir) { pruneSafetyArchive(dir) }
        return dest
    }

    /// Keep: the newest `safetyKeepRecent`; the newest per calendar day for the
    /// last `safetyKeepDays` days; and the oldest copy ever made.
    func pruneSafetyArchive(_ dir: URL, now: Date = Date()) {
        let all = Self.listBackups(in: dir, matching: { $0.hasSuffix(".psafe3") }) // newest first
        guard all.count > backupPolicy.safetyKeepRecent else { return }
        var keep = Set(all.prefix(backupPolicy.safetyKeepRecent).map(\.url))
        if let oldest = all.last { keep.insert(oldest.url) }
        let cal = Calendar.current
        let cutoff = cal.date(byAdding: .day, value: -backupPolicy.safetyKeepDays, to: now) ?? now
        var seenDays = Set<DateComponents>()
        for b in all where b.date >= cutoff {
            let day = cal.dateComponents([.year, .month, .day], from: b.date)
            if seenDays.insert(day).inserted { keep.insert(b.url) }
        }
        for b in all where !keep.contains(b.url) { try? FileManager.default.removeItem(at: b.url) }
    }

    /// Safety-archive copies for this database, newest first.
    public func safetyBackups() -> [BackupInfo] {
        guard let dir = safetyFolder else { return [] }
        return Self.listBackups(in: dir, matching: { $0.hasSuffix(".psafe3") })
    }

    /// Intermediate (.ibak) backups for this database, newest first.
    public func backups() -> [BackupInfo] {
        let stem = backupStem
        return Self.listBackups(in: backupDirectory, matching: { $0.hasSuffix(".ibak") && ($0 == "\(stem).ibak" || $0.hasPrefix(stem + "_")) })
    }

    public static func backups(for db: URL, in dir: URL) -> [BackupInfo] {
        let stem = db.deletingPathExtension().lastPathComponent
        return listBackups(in: dir, matching: { $0.hasSuffix(".ibak") && $0.hasPrefix(stem + "_") })
    }

    static func listBackups(in dir: URL, matching: (String) -> Bool) -> [BackupInfo] {
        let items = (try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: [.contentModificationDateKey, .fileSizeKey])) ?? []
        return items.filter { !$0.lastPathComponent.hasPrefix(".") && matching($0.lastPathComponent) }
            .map { u in
                let v = try? u.resourceValues(forKeys: [.contentModificationDateKey, .fileSizeKey])
                return BackupInfo(url: u, date: v?.contentModificationDate ?? .distantPast, size: v?.fileSize ?? 0)
            }
            .sorted { ($0.date, $0.url.lastPathComponent) > ($1.date, $1.url.lastPathComponent) }
    }

    /// Restores a backup: the current file is itself backed up first, then the
    /// backup's bytes replace it through the same atomic path. The backup must
    /// decrypt with `passphrase` (which becomes this document's passphrase).
    public func restore(_ backup: URL, passphrase p: String) throws -> PasswordDatabase {
        let data = try Data(contentsOf: backup)
        let (db, kbs) = try DatabaseCodec.decode(data, passphrase: p)
        try queue.sync {
            // Only over a file we hold open read/write (not while locked with the lock released).
            guard !readOnly else { throw PWSError.io("The database is open read-only.") }
            guard !passphraseForgotten else { throw PWSError.io("The database is locked.") }
            if let lock, !lock.isOwned { throw PWSError.locked(by: LockFile.readHolder(lock.url) ?? "another process") }
            let dir = url.deletingLastPathComponent()
            let tmp = dir.appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString.prefix(8)).tmp")
            try Self.writeDurably(data, to: tmp, mode: 0o600)
            do {
                _ = try backUpCurrentFile()
                guard rename(tmp.path, url.path) == 0 else { throw PWSError.io(String(cString: strerror(errno))) }
            } catch { unlink(tmp.path); throw error }
            Self.fsyncDirectory(dir)
            signature = FileSignature.of(url)
            passphrase = p
            keyBlocks = kbs.count > 1 ? kbs : PWSV4KeyBlocks()
        }
        return db
    }
}

extension PWSV3File {
    /// What `write` actually emits, field for field: the version first (upgraded
    /// to the current format unless newer), and UUID first in each record.
    func normalisedForWriting() -> PWSV3File {
        var ver = RawField(type: HeaderFieldType.version, data: Data([UInt8(PWSV3File.formatVersion & 0xff), UInt8(PWSV3File.formatVersion >> 8)]))
        if let e = header.first(where: { $0.type == HeaderFieldType.version }), e.data.count == 2,
           UInt16(e.data[e.data.startIndex]) | UInt16(e.data[e.data.startIndex + 1]) << 8 > PWSV3File.formatVersion { ver = e }
        let h = [ver] + header.filter { $0.type != HeaderFieldType.version && $0.type != HeaderFieldType.end }
        let r = records.map { rec in rec.filter { $0.type == FieldType.uuid } + rec.filter { $0.type != FieldType.uuid && $0.type != 0xff } }
        return PWSV3File(header: h, records: r, iterations: max(iterations, PWSV3File.minIterations))
    }
}

// MARK: - Lock file (upstream compatible: foo.psafe3 -> foo.plk, "user@host:pid" in wchar_t)

final class LockFile: @unchecked Sendable {
    let url: URL
    private var held = true

    static func lockURL(for db: URL) -> URL {
        if db.pathExtension.lowercased() == "cfg" { return db.appendingPathExtension("plk") }
        return db.deletingPathExtension().appendingPathExtension("plk")
    }

    static func acquire(for db: URL, force: Bool) throws -> LockFile {
        let lu = lockURL(for: db)
        let info = "\(NSUserName())@\(systemHostName()):\(getpid())"
        // wchar_t is 4 bytes (UTF-32LE) on macOS, as upstream writes it.
        let payload = info.unicodeScalars.flatMap { s -> [UInt8] in
            let v = s.value; return [UInt8(v & 0xff), UInt8((v >> 8) & 0xff), UInt8((v >> 16) & 0xff), UInt8(v >> 24)]
        }
        for attempt in 0..<2 {
            let fd = Darwin.open(lu.path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, 0o600)
            if fd >= 0 {
                _ = payload.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
                _ = fsync(fd)
                Darwin.close(fd)
                return LockFile(url: lu, payload: Data(payload))
            }
            guard errno == EEXIST, attempt == 0 else { break }
            let holder = readHolder(lu)
            guard force || isStale(holder) else { throw PWSError.locked(by: holder ?? "another process") }
            // Break the stale lock under an exclusive flock on it, re-checking the holder
            // by path once we have it: two processes recovering at once are serialised,
            // and the loser sees the winner's fresh lock instead of deleting it.
            let gfd = Darwin.open(lu.path, O_RDONLY | O_NOFOLLOW)
            if gfd >= 0 {
                flock(gfd, LOCK_EX)
                let again = readHolder(lu)
                if again == holder, force || isStale(again) { unlink(lu.path) }
                flock(gfd, LOCK_UN)
                Darwin.close(gfd)
            }
        }
        throw PWSError.io("Couldn't create lock file \(lu.lastPathComponent): \(String(cString: strerror(errno)))")
    }

    static func readHolder(_ lu: URL) -> String? {
        guard let d = try? Data(contentsOf: lu), !d.isEmpty else { return nil }
        if d.count % 4 == 0 {
            let b = Array(d)
            var s = String.UnicodeScalarView()
            for i in stride(from: 0, to: b.count, by: 4) {
                if let u = Unicode.Scalar(UInt32(b[i]) | UInt32(b[i+1]) << 8 | UInt32(b[i+2]) << 16 | UInt32(b[i+3]) << 24) { s.append(u) }
            }
            let str = String(s)
            if str.contains("@") { return str }
        }
        if let s = String(data: d, encoding: .utf16LittleEndian), s.contains("@") { return s } // Windows
        return String(data: d, encoding: .utf8)
    }

    /// A lock held by a dead process on this host can be safely broken.
    static func isStale(_ holder: String?) -> Bool {
        guard let h = holder, let at = h.firstIndex(of: "@"), let colon = h.lastIndex(of: ":") , at < colon else { return false }
        let host = String(h[h.index(after: at)..<colon])
        guard host == systemHostName(), let pid = pid_t(h[h.index(after: colon)...]) else { return false }
        if pid == getpid() { return false }
        return kill(pid, 0) != 0 && errno == ESRCH
    }

    private let payload: Data
    private init(url: URL, payload: Data) { self.url = url; self.payload = payload }

    /// The lock file still holds exactly what we wrote.
    var isOwned: Bool { held && (try? Data(contentsOf: url)) == payload }

    func release() {
        guard held else { return }
        held = false
        if (try? Data(contentsOf: url)) == payload { unlink(url.path) } // never remove someone else's lock
    }

    deinit { release() }
}
