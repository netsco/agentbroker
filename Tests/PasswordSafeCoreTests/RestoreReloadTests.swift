// Not an upstream port: the sequence the app uses to reload a database after
// DatabaseDocument.restore (DatabaseSession.replaceAfterRestore): a read/write
// reopen while our own lock is held fails, so it reopens read-only (no lock),
// closes the original (releasing the lock), then reopens read/write.
import Darwin
import Foundation
import Testing
@testable import PasswordSafeCore

@Suite struct RestoreReloadTests {
    @Test func reloadAfterRestoreViaReadOnlyThenReadWrite() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("RestoreReloadTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        let base = URL(fileURLWithPath: String(cString: realpath(tmp.path, nil)), isDirectory: true)
        defer { try? FileManager.default.removeItem(at: base) }
        let policy = BackupPolicy(enabled: true, suffix: .incremented, maxBackups: 5, safetyArchive: base.appendingPathComponent("safety"))
        let url = base.appendingPathComponent("foo.psafe3")

        var db = PasswordDatabase()
        db.entries.append(Entry(title: "old"))
        let doc = try DatabaseDocument.create(url: url, passphrase: "first", database: db, backupPolicy: policy)
        db.entries.append(Entry(title: "new"))
        try doc.save(db)
        let backup = try #require(doc.backups().first)

        // A second read/write open finds our own lock.
        #expect(throws: PWSError.self) { _ = try DatabaseDocument.open(url: url, passphrase: "first", backupPolicy: policy) }

        // Restore the one-entry backup (same passphrase as when it was made).
        let restored = try doc.restore(backup.url, passphrase: "first")
        #expect(restored.entries.map(\.title) == ["old"])

        // Reload: read-only (no lock), close the original, then read/write.
        let (ro, _) = try DatabaseDocument.open(url: url, passphrase: "first", readOnly: true, backupPolicy: policy)
        doc.close()
        let (rw, reloaded) = try DatabaseDocument.open(url: url, passphrase: "first", readOnly: false, backupPolicy: policy)
        ro.close()
        defer { rw.close() }
        #expect(reloaded.entries.map(\.title) == ["old"])
        #expect(!rw.readOnly)
        #expect(FileManager.default.fileExists(atPath: base.appendingPathComponent("foo.plk").path))
    }
}
