import Foundation
import Testing
@testable import PasswordSafeCore

/// The app's "Convert to V3…" path: V4 opened read-only → verified V3 copy → reopen.
@Suite struct V4ConvertTests {
    @Test func convertKeepsEverythingAndLeavesV4Untouched() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("v4conv-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let pass = "conv ✓ pass"
        let v4URL = dir.appendingPathComponent("db.psafe4")
        let noBackups = BackupPolicy(enabled: false, safetyArchive: nil)

        var db = PasswordDatabase(name: "V4 source").converted(to: .v4)
        var e = Entry(title: "Has attachment"); e.username = "u"; e.password = "p@ss"
        e.pendingAttachmentChange = .set(Attachment(title: "Doc", mediaType: "application/pdf", fileName: "d.pdf",
                                                    content: Data((0..<5000).map { UInt8($0 % 251) }), fileModified: Date(timeIntervalSince1970: 1_650_000_000)))
        db.update(e)
        var plain = Entry(title: "Plain"); plain.password = "x"
        db.update(plain)
        try DatabaseDocument.create(url: v4URL, passphrase: pass, database: db, overwrite: true, backupPolicy: noBackups).close()
        let v4Before = try Data(contentsOf: v4URL)

        let (doc, opened) = try DatabaseDocument.open(url: v4URL, passphrase: pass, readOnly: true, backupPolicy: noBackups)
        #expect(opened.format == .v4)
        let v3URL = dir.appendingPathComponent("db.psafe3")
        try doc.writeCopy(opened.converted(to: .v3), to: v3URL)
        doc.close()

        #expect(try Data(contentsOf: v4URL) == v4Before)                       // V4 untouched
        let v3 = try PasswordDatabase.read(try Data(contentsOf: v3URL), passphrase: pass)
        #expect(v3.format == .v3 && v3.name == "V4 source" && v3.entries.count == 2)
        let r = try #require(v3.entries.first { $0.title == "Has attachment" })
        #expect(r.username == "u" && r.password == "p@ss")
        #expect(r.hasAttachment && r.attachmentFileName == "d.pdf" && r.attachmentContent.count == 5000)
        _ = try PWSV3File.read(try Data(contentsOf: v3URL), passphrase: pass)   // a genuine V3 file
    }
}
