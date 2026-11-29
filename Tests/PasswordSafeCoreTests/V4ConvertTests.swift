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

@Suite struct ReviewRegressionTests {
    /// Codex #11: a V3 entry's opaque 0x1a field must survive an ordinary save.
    @Test func opaqueV3Field0x1aIsKept() throws {
        var db = PasswordDatabase(name: "x")
        var e = Entry(title: "t"); e.password = "p"
        e.setRaw(0x1a, Data((0..<16).map { UInt8($0) }))
        db.update(e)
        let f = db.fileForSaving()
        #expect(f.records[0].contains { $0.type == 0x1a && $0.data.count == 16 })
        let back = try PWSV3File.read(try f.write(passphrase: "pw"), passphrase: "pw")
        #expect(back.records[0].contains { $0.type == 0x1a })
    }

    /// Codex #15: a zero time step must not crash or produce codes.
    @Test func zeroTOTPStepIsIgnored() {
        var e = Entry(title: "t"); e.twoFactorKey = "JBSWY3DPEHPK3PXP"
        e.setRaw(FieldType.totpTimeStep, Data([0]))
        #expect(e.totp == nil)
        #expect(TOTPParameters(base32Secret: "JBSWY3DPEHPK3PXP", timeStep: 0).secondsRemaining(at: Date()) == 0)
    }
}

@Suite struct SecondReviewRegressionTests {
    @Test func overlappingSecretsNeverLeakATail() {
        let secrets = ["USER": "alice", "PASS": "alice-supersecretXYZ"]
        var r = StreamingRedactor(secrets: secrets)
        var out = r.feed("login alice")
        out += r.feed("-supersecretXYZ done")
        out += r.finish()
        #expect(out == "login [REDACTED:PASS] done")
        #expect(AgentProtocol.redact("alice-supersecretXYZ alice", secrets: secrets) == "[REDACTED:PASS] [REDACTED:USER]")
    }

    @Test func signedHexDoesNotCrashParsers() {
        #expect(CustomField.decode("01-001xyz").isEmpty || true)          // must not trap
        _ = PasswordHistory(encoded: "100-1")                              // must not trap
        #expect(PasswordPolicy(encoded: "-000010002003004005") == nil)
    }

    @Test func totpRejectsNonASCIIAndExtremeStart() {
        #expect(Base32.decode("ß") == nil)
        var e = Entry(title: "t"); e.twoFactorKey = "JBSWY3DPEHPK3PXP"
        e.setRaw(FieldType.totpStartTime, Data([0, 0, 0, 0, 0, 0, 0, 0x80]))  // Int64.min
        #expect(e.totp == nil)
        #expect(throws: (any Error).self) { try TOTPParameters(base32Secret: "JBSWY3DPEHPK3PXP", startTime: .min).code(at: Date()) }
    }

    @Test func pronounceableAlwaysMeetsLength() throws {
        for _ in 0..<300 {
            let p = try PasswordGenerator.generate(PasswordPolicy(flags: [.lowercase, .pronounceable], length: 20))
            #expect(p.count == 20)
        }
    }

    @Test func absurdIterationCountIsRefusedBeforeStretching() throws {
        var f = PWSV3File(header: [RawField(type: 0, data: Data([0x11, 0x03]))], records: [])
        f.iterations = PWSV3File.minIterations
        var bytes = Array(try f.write(passphrase: "p"))
        bytes[36] = 0xff; bytes[37] = 0xff; bytes[38] = 0xff; bytes[39] = 0xff
        let start = Date()
        #expect(throws: PWSError.self) { try PWSV3File.read(Data(bytes), passphrase: "p") }
        #expect(Date().timeIntervalSince(start) < 2)
    }
}
