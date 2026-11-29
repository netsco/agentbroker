// Not an upstream port: the static backup-location helpers (used when a file
// can't be opened) must find exactly what an open DatabaseDocument finds.
import Darwin
import Foundation
import Testing
@testable import PasswordSafeCore

@Suite struct BackupLocationsTests {
    let pass = "correct horse"

    func withSandbox(_ body: (URL) throws -> Void) throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("BackupLocationsTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        let base = URL(fileURLWithPath: String(cString: realpath(tmp.path, nil)), isDirectory: true)
        defer { try? FileManager.default.removeItem(at: base) }
        try body(base)
    }

    func makeSaves(_ base: URL, policy: BackupPolicy) throws -> DatabaseDocument {
        let url = base.appendingPathComponent("db/foo.psafe3")
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        var db = PasswordDatabase()
        let doc = try DatabaseDocument.create(url: url, passphrase: pass, database: db, backupPolicy: policy)
        for i in 0..<3 {
            db.entries.append(Entry(title: "e\(i)"))
            try doc.save(db)
        }
        return doc
    }

    @Test func safetyFolderMatchesDocument() throws {
        try withSandbox { base in
            let policy = BackupPolicy(enabled: true, safetyArchive: base.appendingPathComponent("safety"))
            let doc = try makeSaves(base, policy: policy)
            defer { doc.close() }
            #expect(DatabaseDocument.safetyFolder(for: doc.url, archive: policy.safetyArchive) == doc.safetyFolder)
            // A non-canonical spelling of the same path maps to the same folder.
            let odd = URL(fileURLWithPath: doc.url.deletingLastPathComponent().path + "/./" + doc.url.lastPathComponent)
            #expect(DatabaseDocument.safetyFolder(for: odd, archive: policy.safetyArchive) == doc.safetyFolder)
            #expect(DatabaseDocument.safetyBackups(for: doc.url, archive: policy.safetyArchive).map(\.url) == doc.safetyBackups().map(\.url))
            #expect(!doc.safetyBackups().isEmpty)
        }
    }

    @Test(arguments: [BackupPolicy.Suffix.none, .dateTime, .incremented])
    func intermediateBackupsMatchDocument(suffix: BackupPolicy.Suffix) throws {
        try withSandbox { base in
            let policy = BackupPolicy(enabled: true, directory: base.appendingPathComponent("bk"), prefix: "custom", suffix: suffix,
                                      maxBackups: 5, safetyArchive: base.appendingPathComponent("safety"))
            let doc = try makeSaves(base, policy: policy)
            defer { doc.close() }
            let found = DatabaseDocument.intermediateBackups(for: doc.url, policy: policy)
            #expect(found.map(\.url) == doc.backups().map(\.url))
            #expect(!found.isEmpty)
            let all = DatabaseDocument.allBackups(for: doc.url, policy: policy)
            #expect(Set(all.map(\.url)) == Set(doc.backups().map(\.url) + doc.safetyBackups().map(\.url)))
            #expect(all.map(\.date) == all.map(\.date).sorted(by: >))
        }
    }
}
