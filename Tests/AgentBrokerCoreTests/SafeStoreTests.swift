// Not an upstream port: tests for Storage/SafeStore.swift (DatabaseDocument's
// safe save, intermediate .ibak backups, the safety archive and the
// upstream-compatible .plk lock file).
//
// Every test works in its own temp directory, and every BackupPolicy points
// both the .ibak directory and the safety archive into it, so nothing is ever
// written to the real Application Support. DatabaseDocument.open() takes no
// backupPolicy, so the policy is set on each opened document before any save
// or restore.
import Darwin
import Foundation
import Testing
@testable import AgentBrokerCore

private let pass = "correct horse"

private final class Sandbox {
    let root: URL
    let dir: URL
    let backups: URL
    let safety: URL
    var db: URL { dir.appendingPathComponent("foo.psafe3") }
    var lock: URL { dir.appendingPathComponent("foo.plk") }

    init() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("SafeStoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        // The real path (/private/var/...), since directory listings return it.
        // (URL.resolvingSymlinksInPath deliberately leaves /var alone.)
        let base = URL(fileURLWithPath: String(cString: realpath(tmp.path, nil)), isDirectory: true)
        root = base
        dir = base.appendingPathComponent("db", isDirectory: true)
        backups = base.appendingPathComponent("backups", isDirectory: true)
        safety = base.appendingPathComponent("safety", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    func policy(enabled: Bool = true, suffix: BackupPolicy.Suffix = .incremented, maxBackups: Int = 3, prefix: String? = nil,
                keepRecent: Int = 10, keepDays: Int = 60) -> BackupPolicy {
        BackupPolicy(enabled: enabled, directory: backups, prefix: prefix, suffix: suffix, maxBackups: maxBackups,
                     safetyArchive: safety, safetyKeepRecent: keepRecent, safetyKeepDays: keepDays)
    }

    func bytes() throws -> Data { try Data(contentsOf: db) }

    func files(in d: URL) -> [String] {
        ((try? FileManager.default.contentsOfDirectory(atPath: d.path)) ?? []).sorted()
    }

    /// Every temp file left anywhere under the sandbox (temp files are dotfiles).
    func leftoverTempFiles() -> [String] {
        let e = FileManager.default.enumerator(atPath: root.path)
        var out = [String]()
        while let p = e?.nextObject() as? String { if p.hasSuffix(".tmp") { out.append(p) } }
        return out
    }

    deinit {
        chmod(dir.path, 0o700)
        try? FileManager.default.removeItem(at: root)
    }
}

private func makeDB(_ titles: [String]) -> PasswordDatabase {
    var db = PasswordDatabase(name: "test")
    for t in titles { var e = Entry(title: t); e.password = "pw-\(t)"; db.update(e) }
    return db
}

private func utf32le(_ s: String) -> Data {
    Data(s.unicodeScalars.flatMap { s -> [UInt8] in
        let v = s.value; return [UInt8(v & 0xff), UInt8((v >> 8) & 0xff), UInt8((v >> 16) & 0xff), UInt8(v >> 24)]
    })
}

private var myLockPayload: Data { utf32le("\(NSUserName())@\(systemHostName()):\(getpid())") }

private func expectPWSError(_ expected: PWSError, sourceLocation: SourceLocation = #_sourceLocation, _ body: () throws -> Void) {
    do { try body(); Issue.record("expected \(expected), got success", sourceLocation: sourceLocation) }
    catch let e as PWSError { #expect(e == expected, sourceLocation: sourceLocation) }
    catch { Issue.record("expected \(expected), got \(error)", sourceLocation: sourceLocation) }
}

@Suite struct SafeStoreTests {
    // MARK: Create / open / save

    @Test func createOpenSaveMakesBackupOfPreviousVersion() throws {
        let s = try Sandbox()
        let doc = try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB(["a"]), backupPolicy: s.policy())
        #expect(FileManager.default.fileExists(atPath: s.db.path))
        #expect(s.files(in: s.backups).isEmpty, "nothing to back up on create")
        // Refuses to clobber an existing file.
        #expect(throws: PWSError.self) { try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB([]), backupPolicy: s.policy()) }
        doc.close()

        let (doc2, db) = try DatabaseDocument.open(url: s.db, passphrase: pass)
        doc2.backupPolicy = s.policy()
        #expect(db.entries.map(\.title) == ["a"])
        #expect(db.name == "test")
        let v1 = try s.bytes()

        var db2 = db
        db2.update(Entry(title: "b"))
        let backup = try #require(try doc2.save(db2))
        #expect(backup.lastPathComponent == "foo_001.ibak")
        #expect(backup.deletingLastPathComponent().standardizedFileURL == s.backups.standardizedFileURL)
        #expect(try Data(contentsOf: backup) == v1, "backup holds the previous version byte for byte")
        #expect(try s.bytes() != v1)
        #expect(!doc2.changedOnDisk())
        #expect(doc2.backups().map(\.url.lastPathComponent) == ["foo_001.ibak"])
        doc2.close()

        let (doc3, db3) = try DatabaseDocument.open(url: s.db, passphrase: pass, readOnly: true)
        #expect(Set(db3.entries.map(\.title)) == ["a", "b"])
        #expect(db3.entries.map(\.fields) == db2.entries.map(\.fields))
        doc3.close()
        #expect(s.leftoverTempFiles().isEmpty)
    }

    @Test func wrongPassphraseOnOpen() throws {
        let s = try Sandbox()
        try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB(["a"]), backupPolicy: s.policy()).close()
        expectPWSError(.wrongPassphrase) { _ = try DatabaseDocument.open(url: s.db, passphrase: "nope") }
        #expect(!FileManager.default.fileExists(atPath: s.lock.path), "a failed open takes no lock")
    }

    // MARK: Intermediate backups

    @Test func incrementedNamingAndPruning() throws {
        let s = try Sandbox()
        let doc = try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB(["v0"]), backupPolicy: s.policy(maxBackups: 3))
        var previous = [Data]()
        for i in 1...5 {
            previous.append(try s.bytes())
            let b = try #require(try doc.save(makeDB(["v\(i)"])))
            #expect(b.lastPathComponent == String(format: "foo_%03d.ibak", i))
        }
        #expect(s.files(in: s.backups) == ["foo_003.ibak", "foo_004.ibak", "foo_005.ibak"])
        for n in 3...5 {
            #expect(try Data(contentsOf: s.backups.appendingPathComponent(String(format: "foo_%03d.ibak", n))) == previous[n - 1])
        }
        doc.close()
        #expect(s.leftoverTempFiles().isEmpty)
    }

    @Test func incrementedNumberingContinuesAfterPruning() throws {
        let s = try Sandbox()
        let doc = try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB([]), backupPolicy: s.policy(maxBackups: 1))
        for _ in 1...3 { try doc.save(makeDB(["x"])) }
        #expect(s.files(in: s.backups) == ["foo_003.ibak"])
        doc.close()
    }

    @Test func suffixNoneOverwritesSingleBackup() throws {
        let s = try Sandbox()
        let doc = try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB(["v0"]), backupPolicy: s.policy(suffix: .none))
        for i in 1...3 {
            let before = try s.bytes()
            let b = try #require(try doc.save(makeDB(["v\(i)"])))
            #expect(b.lastPathComponent == "foo.ibak")
            #expect(s.files(in: s.backups) == ["foo.ibak"])
            #expect(try Data(contentsOf: b) == before)
        }
        doc.close()
        #expect(s.leftoverTempFiles().isEmpty)
    }

    @Test func dateTimeSuffixAndPrefix() throws {
        let s = try Sandbox()
        let doc = try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB([]),
                                              backupPolicy: s.policy(suffix: .dateTime, maxBackups: 2, prefix: "mine"))
        for _ in 1...3 { try doc.save(makeDB(["x"])) }
        let names = s.files(in: s.backups)
        #expect(names.count == 2, "\(names)")
        for n in names {
            // mine_YYYYMMDD_HHMMSS[-n].ibak
            #expect(n.hasPrefix("mine_") && n.hasSuffix(".ibak"))
            let mid = n.dropFirst(5).dropLast(5)
            #expect(mid.count >= 15 && mid.prefix(8).allSatisfy(\.isNumber) && mid.dropFirst(8).first == "_", "\(n)")
        }
        doc.close()
    }

    @Test func disabledIntermediateBackupsStillArchive() throws {
        let s = try Sandbox()
        let doc = try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB([]), backupPolicy: s.policy(enabled: false))
        let before = try s.bytes()
        let b = try #require(try doc.save(makeDB(["x"])))
        #expect(s.files(in: s.backups).isEmpty)
        #expect(b.pathExtension == "psafe3", "returns the safety copy")
        #expect(try Data(contentsOf: b) == before)
        doc.close()
    }

    // MARK: Safety archive

    @Test func safetyArchiveCopiesEachPreviousVersion() throws {
        let s = try Sandbox()
        let doc = try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB([]), backupPolicy: s.policy())
        var versions = Set<Data>()
        for i in 1...3 { versions.insert(try s.bytes()); try doc.save(makeDB(["\(i)"])) }
        let copies = doc.safetyBackups()
        #expect(copies.count == 3)
        #expect(Set(try copies.map { try Data(contentsOf: $0.url) }) == versions)
        #expect(copies.allSatisfy { $0.url.path.hasPrefix(s.safety.path) })
        doc.close()
    }

    @Test func safetyArchiveDedupesIdenticalContent() throws {
        let s = try Sandbox()
        let doc = try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB([]), backupPolicy: s.policy())
        let v0 = try s.bytes()

        // A save whose .ibak step fails still archives the on-disk file first,
        // then aborts. The retry sees identical on-disk content and must not
        // archive it a second time.
        let blocker = s.root.appendingPathComponent("not-a-dir")
        try Data("x".utf8).write(to: blocker)
        var bad = s.policy(); bad.directory = blocker.appendingPathComponent("backups")
        doc.backupPolicy = bad
        #expect(throws: (any Error).self) { try doc.save(makeDB(["x"])) }
        #expect(try s.bytes() == v0, "the failed save left the database untouched")
        #expect(doc.safetyBackups().count == 1)

        doc.backupPolicy = s.policy()
        try doc.save(makeDB(["x"]))
        let copies = doc.safetyBackups()
        #expect(copies.count == 1, "identical content is archived once")
        #expect(try copies.map { try Data(contentsOf: $0.url) } == [v0])

        // Directly: archiving the same bytes twice gives one new copy.
        let now = try s.bytes()
        let a = try #require(try doc.archiveSafetyCopy(now))
        let b = try #require(try doc.archiveSafetyCopy(now))
        #expect(a.lastPathComponent == b.lastPathComponent)
        #expect(doc.safetyBackups().count == 2)
        doc.close()
        #expect(s.leftoverTempFiles().isEmpty)
    }

    @Test func safetyArchiveTieredPruningKeepsOldestEver() throws {
        let s = try Sandbox()
        let doc = try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB([]),
                                              backupPolicy: s.policy(keepRecent: 2, keepDays: 5))
        let folder = try #require(doc.safetyFolder)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)

        // A fixed "now" at local noon, so hour offsets stay within a calendar day.
        let now = try #require(Calendar.current.date(from: DateComponents(year: 2026, month: 6, day: 15, hour: 12)))
        let ages: [(name: String, hours: Int)] = [
            ("h0", 0), ("h2", 2),          // newest two: kept as recent
            ("d1", 24), ("d1early", 27),   // day -1: only the newest of the day kept
            ("d2", 48), ("d3", 72),        // within keepDays: newest per day kept
            ("d10", 240), ("d20", 480),    // outside keepDays: pruned
            ("d30", 720),                  // oldest ever: kept
        ]
        for a in ages {
            let u = folder.appendingPathComponent("foo_\(a.name).psafe3")
            try Data(a.name.utf8).write(to: u)
            try FileManager.default.setAttributes([.modificationDate: now.addingTimeInterval(TimeInterval(-a.hours * 3600))], ofItemAtPath: u.path)
        }
        doc.pruneSafetyArchive(folder, now: now)
        #expect(Set(s.files(in: folder)) == Set(["h0", "h2", "d1", "d2", "d3", "d30"].map { "foo_\($0).psafe3" }))
        doc.close()
    }

    @Test func safetyArchiveIsSharedBetweenCreateAndOpen() throws {
        // create() keeps the URL as given while open() resolves symlinks; the
        // same database must still map to the same safety-archive folder.
        let s = try Sandbox()
        let link = s.root.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: s.dir)
        let viaLink = link.appendingPathComponent("foo.psafe3")
        let doc = try DatabaseDocument.create(url: viaLink, passphrase: pass, database: makeDB([]), backupPolicy: s.policy())
        try doc.save(makeDB(["x"]))
        #expect(doc.safetyBackups().count == 1)
        doc.close()

        let (doc2, _) = try DatabaseDocument.open(url: viaLink, passphrase: pass)
        doc2.backupPolicy = s.policy()
        // CORE BUG (see report): safetyFolder hashes url.path, and create()
        // doesn't resolve symlinks while open() does, so the two documents
        // archive into different folders (and dedupe/pruning can't see each other).
        #expect(doc2.safetyBackups().count == 1, "the copy made via create() must be visible after open()")
        try doc2.save(makeDB(["y"]))
        #expect(s.files(in: s.safety).count == 1, "one safety folder per database")
        doc2.close()
    }

    // MARK: Changed on disk

    @Test func saveRefusesIfFileChangedOnDiskUnlessForced() throws {
        let s = try Sandbox()
        try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB(["a"]), backupPolicy: s.policy()).close()
        let (doc, db) = try DatabaseDocument.open(url: s.db, passphrase: pass)
        doc.backupPolicy = s.policy()

        // Another program rewrites the file.
        let external = try makeDB(["external"]).fileForSaving().write(passphrase: pass)
        try external.write(to: s.db)
        #expect(doc.changedOnDisk())

        expectPWSError(.fileChangedOnDisk) { try doc.save(db) }
        #expect(try s.bytes() == external, "refused save leaves the other program's file alone")
        #expect(s.files(in: s.backups).isEmpty)

        let b = try #require(try doc.save(db, force: true))
        #expect(try Data(contentsOf: b) == external, "forced save still backs up what it overwrote")
        #expect(!doc.changedOnDisk())
        try doc.save(db) // and the next save is fine again
        doc.close()
        #expect(s.leftoverTempFiles().isEmpty)
    }

    @Test func touchingMtimeIsNotAChange() throws {
        let s = try Sandbox()
        let doc = try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB(["a"]), backupPolicy: s.policy())
        try FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSince1970: 1_000_000)], ofItemAtPath: s.db.path)
        #expect(!doc.changedOnDisk())
        try doc.save(makeDB(["b"]))
        doc.close()
    }

    @Test func readOnlyDocumentCannotSave() throws {
        let s = try Sandbox()
        try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB(["a"]), backupPolicy: s.policy()).close()
        let (doc, db) = try DatabaseDocument.open(url: s.db, passphrase: pass, readOnly: true)
        doc.backupPolicy = s.policy()
        let before = try s.bytes()
        #expect(throws: PWSError.self) { try doc.save(db) }
        #expect(try s.bytes() == before)
        doc.close()
    }

    // MARK: Lock file

    @Test func lockFileCreatedAndSecondOpenIsLocked() throws {
        let s = try Sandbox()
        let doc = try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB(["a"]), backupPolicy: s.policy())
        #expect(FileManager.default.fileExists(atPath: s.lock.path), "foo.plk next to foo.psafe3")
        #expect(try Data(contentsOf: s.lock) == myLockPayload)

        do {
            let (d, _) = try DatabaseDocument.open(url: s.db, passphrase: pass)
            d.close()
            Issue.record("second read-write open succeeded")
        } catch let e as PWSError {
            if case .locked(let by) = e { #expect(by.hasSuffix(":\(getpid())")) } else { Issue.record("expected .locked, got \(e)") }
        }

        // Read-only needs no lock.
        let (ro, rdb) = try DatabaseDocument.open(url: s.db, passphrase: pass, readOnly: true)
        #expect(rdb.entries.map(\.title) == ["a"])
        ro.close()
        #expect(FileManager.default.fileExists(atPath: s.lock.path), "closing a read-only doc doesn't drop the writer's lock")

        doc.close()
        #expect(!FileManager.default.fileExists(atPath: s.lock.path), "close() removes the lock")
        let (doc2, _) = try DatabaseDocument.open(url: s.db, passphrase: pass)
        #expect(FileManager.default.fileExists(atPath: s.lock.path))
        doc2.close()
    }

    @Test func readOnlyOpenCreatesNoLock() throws {
        let s = try Sandbox()
        try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB([]), backupPolicy: s.policy()).close()
        let (ro, _) = try DatabaseDocument.open(url: s.db, passphrase: pass, readOnly: true)
        #expect(!FileManager.default.fileExists(atPath: s.lock.path))
        ro.close()
    }

    @Test func staleLockFromDeadProcessIsBroken() throws {
        let s = try Sandbox()
        try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB([]), backupPolicy: s.policy()).close()

        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/true")
        try p.run(); p.waitUntilExit()
        try utf32le("someone@\(systemHostName()):\(p.processIdentifier)").write(to: s.lock)

        let (doc, _) = try DatabaseDocument.open(url: s.db, passphrase: pass)
        #expect(try Data(contentsOf: s.lock) == myLockPayload)
        doc.close()
    }

    @Test func liveOrForeignLocksAreNotBroken() throws {
        let s = try Sandbox()
        try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB([]), backupPolicy: s.policy()).close()
        let holders = [
            "root@\(systemHostName()):1",      // live process (launchd)
            "someone@another-host.example:\(Int32.max - 1)",  // can't tell on another host
            "garbage without the expected form",
        ]
        for h in holders {
            try utf32le(h).write(to: s.lock)
            do {
                let (d, _) = try DatabaseDocument.open(url: s.db, passphrase: pass)
                d.close()
                Issue.record("lock \(h) was broken")
            } catch let e as PWSError {
                guard case .locked = e else { Issue.record("expected .locked, got \(e)"); continue }
            }
            #expect(try Data(contentsOf: s.lock) == utf32le(h))
        }
        // Windows writes UTF-16LE; still read as the holder.
        try "someone@winbox:42".data(using: .utf16LittleEndian)!.write(to: s.lock)
        expectPWSError(.locked(by: "someone@winbox:42")) { _ = try DatabaseDocument.open(url: s.db, passphrase: pass) }

        // ignoreLock overrides.
        let (doc, _) = try DatabaseDocument.open(url: s.db, passphrase: pass, ignoreLock: true)
        #expect(try Data(contentsOf: s.lock) == myLockPayload)
        doc.close()
    }

    // MARK: Restore

    @Test func restoreRoundTrip() throws {
        let s = try Sandbox()
        let doc = try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB(["v1"]), backupPolicy: s.policy())
        let v1 = try s.bytes()
        let b1 = try #require(try doc.save(makeDB(["v2"])))
        let v2 = try s.bytes()
        #expect(try Data(contentsOf: b1) == v1)

        let restored = try doc.restore(b1, passphrase: pass)
        #expect(restored.entries.map(\.title) == ["v1"])
        #expect(try s.bytes() == v1, "the backup's bytes are put back exactly")
        #expect(!doc.changedOnDisk())
        // The version that was replaced is itself backed up.
        let backed = try s.files(in: s.backups).map { try Data(contentsOf: s.backups.appendingPathComponent($0)) }
        #expect(backed.contains(v2))

        // The document carries on normally afterwards.
        try doc.save(restored)
        doc.close()
        let (doc2, db2) = try DatabaseDocument.open(url: s.db, passphrase: pass, readOnly: true)
        #expect(db2.entries.map(\.title) == ["v1"])
        doc2.close()
        #expect(s.leftoverTempFiles().isEmpty)
    }

    @Test func restoreWithWrongPassphraseChangesNothing() throws {
        let s = try Sandbox()
        let doc = try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB(["v1"]), backupPolicy: s.policy())
        let b1 = try #require(try doc.save(makeDB(["v2"])))
        let v2 = try s.bytes()
        #expect(throws: PWSError.wrongPassphrase) { try doc.restore(b1, passphrase: "nope") }
        #expect(try s.bytes() == v2)
        doc.close()
    }

    // MARK: Failed saves

    @Test func failedSaveInReadOnlyDirectoryLeavesOriginal() throws {
        let s = try Sandbox()
        let doc = try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB(["a"]), backupPolicy: s.policy())
        let before = try s.bytes()
        chmod(s.dir.path, 0o500)
        defer { chmod(s.dir.path, 0o700) }
        #expect(throws: (any Error).self) { try doc.save(makeDB(["b"])) }
        chmod(s.dir.path, 0o700)
        #expect(try s.bytes() == before)
        #expect(s.leftoverTempFiles().isEmpty)
        #expect(!doc.changedOnDisk())
        try doc.save(makeDB(["b"])) // works once the directory is writable again
        doc.close()
    }

    @Test func failedBackupAbortsSaveAndRemovesTemp() throws {
        // Here the temp file is written and verified, then a backup step fails,
        // so the temp file must be unlinked and the original kept.
        let s = try Sandbox()
        let doc = try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB(["a"]), backupPolicy: s.policy())
        let before = try s.bytes()
        let blocker = s.root.appendingPathComponent("plain-file")
        try Data("x".utf8).write(to: blocker)

        var p = s.policy(); p.directory = blocker.appendingPathComponent("backups")
        doc.backupPolicy = p
        #expect(throws: (any Error).self) { try doc.save(makeDB(["b"])) }
        #expect(try s.bytes() == before)
        #expect(s.leftoverTempFiles().isEmpty)

        // Same for a safety archive that can't be created.
        p = s.policy(); p.safetyArchive = blocker.appendingPathComponent("safety")
        doc.backupPolicy = p
        #expect(throws: (any Error).self) { try doc.save(makeDB(["b"])) }
        #expect(try s.bytes() == before)
        #expect(s.leftoverTempFiles().isEmpty)
        #expect(s.files(in: s.dir) == ["foo.plk", "foo.psafe3"])
        doc.close()
    }

    @Test func savePreservesFileMode() throws {
        let s = try Sandbox()
        let doc = try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB([]), backupPolicy: s.policy())
        var st = stat(); stat(s.db.path, &st)
        #expect(st.st_mode & 0o777 == 0o600, "new databases are private")
        chmod(s.db.path, 0o640)
        try doc.save(makeDB(["x"]))
        stat(s.db.path, &st)
        #expect(st.st_mode & 0o777 == 0o640)
        doc.close()
    }

    // MARK: Lock released while the session is locked

    @Test func releasingTheLockFreesThePlkAndRefusesSaves() throws {
        let s = try Sandbox()
        let doc = try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB(["a"]), backupPolicy: s.policy())
        doc.releaseLock()
        #expect(!FileManager.default.fileExists(atPath: s.lock.path))
        #expect(doc.readOnly && doc.lockReleased)
        #expect(throws: PWSError.self) { try doc.save(makeDB(["b"])) }
        // Another app can now open it read/write.
        let (other, _) = try DatabaseDocument.open(url: s.db, passphrase: pass)
        other.close()
    }

    @Test func unlockRetakesTheLockAndLoadsChangesMadeMeanwhile() throws {
        let s = try Sandbox()
        let doc = try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB(["a"]), backupPolicy: s.policy())
        doc.forgetPassphrase(); doc.releaseLock()
        // Another app edits it while we're locked.
        let (other, _) = try DatabaseDocument.open(url: s.db, passphrase: pass)
        other.backupPolicy = s.policy()
        try other.save(makeDB(["a", "b"]))
        other.close()

        expectPWSError(.wrongPassphrase) { _ = try doc.unlock(passphrase: "nope") }
        #expect(doc.lockReleased && !FileManager.default.fileExists(atPath: s.lock.path))

        let (db, because) = try doc.unlock(passphrase: pass)
        #expect(because == nil)
        #expect(db.entries.map(\.title).sorted() == ["a", "b"])
        #expect(!doc.readOnly && !doc.lockReleased)
        #expect(try Data(contentsOf: s.lock) == myLockPayload)
        // Saving works: the signature matches what's on disk now.
        try doc.save(makeDB(["a", "b", "c"]))
        doc.close()
    }

    @Test func unlockStaysReadOnlyWhenSomeoneElseTookTheLock() throws {
        let s = try Sandbox()
        let doc = try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB(["a"]), backupPolicy: s.policy())
        doc.forgetPassphrase(); doc.releaseLock()
        try utf32le("someone@winbox:42").write(to: s.lock)
        let (db, because) = try doc.unlock(passphrase: pass)
        #expect(because == .locked(by: "someone@winbox:42"))
        #expect(db.entries.map(\.title) == ["a"])
        #expect(doc.readOnly && !doc.lockReleased)
        #expect(throws: PWSError.self) { try doc.save(makeDB(["b"])) }
        doc.close()
        #expect(try Data(contentsOf: s.lock) == utf32le("someone@winbox:42"), "never removes someone else's lock")
    }

    @Test func readOnlyDocumentsKeepNoLockToRelease() throws {
        let s = try Sandbox()
        try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB(["a"]), backupPolicy: s.policy()).close()
        let (doc, _) = try DatabaseDocument.open(url: s.db, passphrase: pass, readOnly: true)
        doc.releaseLock()
        #expect(doc.readOnly && !doc.lockReleased)
        let (_, because) = try doc.unlock(passphrase: pass)
        #expect(because == nil && doc.readOnly)
        #expect(!FileManager.default.fileExists(atPath: s.lock.path))
    }

    @Test func openedLockedTakesNoLockUntilUnlocked() throws {
        let s = try Sandbox()
        try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB(["a"]), backupPolicy: s.policy()).close()
        let doc = DatabaseDocument.openedLocked(url: s.db, readOnly: false, backupPolicy: s.policy())
        #expect(!FileManager.default.fileExists(atPath: s.lock.path))
        #expect(doc.passphraseForgotten && doc.readOnly && doc.lockReleased)
        expectPWSError(.wrongPassphrase) { _ = try doc.unlock(passphrase: "nope") }
        let (db, because) = try doc.unlock(passphrase: pass)
        #expect(because == nil && db.entries.map(\.title) == ["a"])
        #expect(!doc.readOnly && FileManager.default.fileExists(atPath: s.lock.path))
        try doc.save(makeDB(["a", "b"]))
        doc.close()

        let ro = DatabaseDocument.openedLocked(url: s.db, readOnly: true, backupPolicy: s.policy())
        _ = try ro.unlock(passphrase: pass)
        #expect(ro.readOnly && !FileManager.default.fileExists(atPath: s.lock.path))
    }

    @Test func sealedDraftsRoundTrip() throws {
        let s = try Sandbox()
        let doc = try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB(["a"]), backupPolicy: s.policy())
        var blank = Entry(title: ""); blank.password = "half typed"
        var alias = Entry(title: "alias"); alias.makeAlias(of: UUID())   // base not in the holder
        var holder = PasswordDatabase()
        holder.update(blank); holder.update(alias)
        let sealed = try doc.seal(holder)
        doc.forgetPassphrase()
        let back = try doc.unseal(sealed, passphrase: pass)
        #expect(back.entry(blank.uuid)?.password == "half typed")
        #expect(back.entry(blank.uuid)?.title == "")
        #expect(back.entry(alias.uuid)?.kind == alias.kind)
        doc.close()
    }

    @Test func restoreIsRefusedWhileTheLockIsReleased() throws {
        let s = try Sandbox()
        let doc = try DatabaseDocument.create(url: s.db, passphrase: pass, database: makeDB(["a"]), backupPolicy: s.policy())
        let backup = s.root.appendingPathComponent("old.psafe3")
        try FileManager.default.copyItem(at: s.db, to: backup)
        doc.forgetPassphrase(); doc.releaseLock()
        let before = try s.bytes()
        #expect(throws: PWSError.self) { _ = try doc.restore(backup, passphrase: pass) }
        #expect(try s.bytes() == before)
        doc.close()
    }
}
