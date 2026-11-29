// Ported from upstream src/test/FileV4Test.cpp (PWSfileV4 -> PWSV4File, and
// PWScore's V4 read/write -> PasswordDatabase / DatabaseDocument).
//
// PWSV4File works at the raw-field level: item equality means the fields come
// back identical, in write() order (UUID first). Entries go through the model
// translation (V4 <-> in-memory V3 encodings) where the test is about that.
//
// Not ported:
// - FileOffsetTest / LargeFileOffsets / RecordReadBeyondEffectiveEnd: the
//   Swift reader works on the whole file in memory and has no seekable file
//   position or lazy attachment offsets; reading past the effective end is
//   covered by the truncation tests below.
// - HeaderDuplicateYubiSK / CoreReadFileReplacesYubiSK: the YubiKey SK header
//   field is kept raw, never interpreted.
// - BadFilterKeepOrDiscard: HDR_FILTERS is always kept verbatim.
// - CoreEmptyPassKey / CoreCheckEmptyPassKey / CoreCheckPassKeyInMemory:
//   PWScore's in-memory passkey handling has no counterpart here.
import Foundation
import Testing
@testable import PasswordSafeCore

private let passphrase = "enchilada-sonol"

private func f(_ type: UInt8, _ s: String) -> RawField { RawField(type: type, data: Data(s.utf8)) }
private func f(_ type: UInt8, _ b: [UInt8]) -> RawField { RawField(type: type, data: Data(b)) }
private func t5(_ v: UInt64) -> [UInt8] { (0..<5).map { UInt8(truncatingIfNeeded: v >> (8 * UInt64($0))) } }

private func roundTrip(_ file: PWSV4File, write: String = passphrase, read: String = passphrase) throws -> PWSV4File {
    try PWSV4File.read(try file.write(passphrase: write), passphrase: read)
}

func imageData() throws -> Data {
    let url = try #require(Bundle.module.url(forResource: "image1", withExtension: "jpg", subdirectory: "Vectors"))
    return try Data(contentsOf: url)
}

@Suite struct FileV4Tests {
    var smallItem: [RawField] { [f(FieldType.uuid, UUID().bytes), f(FieldType.title, "picollo"), f(FieldType.password, "tiny-passw")] }

    var fullItem: [RawField] {
        [f(FieldType.uuid, UUID().bytes), f(FieldType.group, "Groups.are.nested.by.dots"), f(FieldType.title, "a-title"),
         f(FieldType.user, "C-UserR-ינור"), f(FieldType.password, "b-password!?"),
         f(FieldType.notes, "N is for notes\nwhich can span lines\r\nin several ways."), f(FieldType.url, "http://pwsafe.org/"),
         f(FieldType.autotype, "\\u\\t\\t\\n\\p\\t\\n"), f(FieldType.runCommand, "Run 4 your life"),
         f(FieldType.email, "joe@spammenot.com"), f(FieldType.symbols, "<-_+=@?>"),
         f(FieldType.atime, t5(1409901292)), f(FieldType.ctime, t5(1409901293)), f(FieldType.xtime, t5(1409901294)),
         f(FieldType.pmtime, t5(1409901295)), f(FieldType.rmtime, t5(1409901296)),
         f(FieldType.dca, [3, 0]), f(FieldType.shiftDCA, [8, 0])]
    }

    func att(_ content: String, ctime: Date? = nil) -> PWSV4AttachmentRecord {
        Attachment(mediaType: "text/plain", content: Data(content.utf8), fileCreated: ctime).record
    }

    @Test func emptyFile() throws {
        let data = try PWSV4File(header: [], records: []).write(passphrase: passphrase)
        #expect(throws: PWSError.wrongPassphrase) { try PWSV4File.read(data, passphrase: "x") }
        let back = try PWSV4File.read(data, passphrase: passphrase)
        #expect(back.records.isEmpty && back.attachments.isEmpty)
        #expect(back.header.first?.data == Data([0x02, 0x04]))
        #expect(back.iterations == PWSV4File.minIterations)
        #expect(DatabaseCodec.detect(data) == .v4)
    }

    @Test func headerTest() throws {
        let yubi: [UInt8] = [0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f, 0xa0, 0xb1, 0xc2, 0xd3]
        let header = [f(HeaderFieldType.version, [0x02, 0x04]), f(HeaderFieldType.uuid, UUID().bytes),
                      f(HeaderFieldType.nonDefaultPrefs, "aPrefString"), f(HeaderFieldType.lastSaveTime, t5(1413129351)),
                      f(HeaderFieldType.lastSaveUser, "aUser"), f(HeaderFieldType.lastSaveHost, "aMachine"),
                      f(HeaderFieldType.lastSaveApp, "PasswordSafe test framework"), f(HeaderFieldType.dbName, "V4test.psafe4"),
                      f(HeaderFieldType.dbDescription, "Test the header's persistency"), f(HeaderFieldType.yubiSK, yubi)]
        let back = try roundTrip(PWSV4File(header: header, records: []))
        #expect(back.header == header)
    }

    @Test func itemTest() throws {
        let small = smallItem, full = fullItem
        let back = try roundTrip(PWSV4File(header: [], records: [small, full]))
        #expect(back.records == [small, full])
    }

    @Test func customFieldsTest() throws {
        var e = Entry(fields: [f(FieldType.uuid, UUID().bytes)])
        e.title = "custom fields"; e.password = "possible"
        var pw = CustomField(name: "WiFi Password", value: "bobsyouruncle", sensitive: true)
        pw.extra = [(0x04, "extra")]
        e.customFields = [CustomField(name: "WiFi SSID", value: "Test"), pw]
        let raw = e.text(FieldType.customText)
        let back = try roundTrip(PWSV4File(header: [], records: [e.fields]))
        #expect(back.records == [e.fields])
        #expect(Entry(fields: back.records[0]).text(FieldType.customText) == raw)
    }

    @Test func multiKeysTest() throws {
        let pw2 = "Mellow Yellowerer", pw3 = "spr1ngtime~nAplam"
        var kbs = PWSV4KeyBlocks()
        do { let ok1 = kbs.addKeyBlock(current: passphrase, new: passphrase); #expect(ok1) }
        do { let ok2 = kbs.addKeyBlock(current: passphrase, new: pw2); #expect(ok2) }
        do { let ok3 = kbs.addKeyBlock(current: passphrase, new: pw3); #expect(ok3) }
        do { let ok4 = kbs.addKeyBlock(current: "not one of them", new: "x"); #expect(!ok4) }
        let small = smallItem, full = fullItem
        let data = try PWSV4File(header: [], records: [small, full], keyBlocks: kbs).write(passphrase: pw2)
        for p in [pw3, passphrase, pw2] {
            let back = try PWSV4File.read(data, passphrase: p)
            #expect(back.records == [small, full])
            #expect(back.keyBlocks == kbs)
        }
        #expect(throws: PWSError.wrongPassphrase) { try PWSV4File.read(data, passphrase: "Mellow") }

        do { let ok5 = kbs.removeKeyBlock(pw2); #expect(ok5) }
        do { let ok6 = kbs.removeKeyBlock(pw2); #expect(!ok6) }
        do { let ok7 = kbs.removeKeyBlock(pw3); #expect(ok7) }
        do { let ok8 = kbs.removeKeyBlock(pw3); #expect(!ok8) }
        do { let ok9 = kbs.removeKeyBlock(passphrase); #expect(!ok9) }
        #expect(kbs.count == 1)
    }

    @Test func changingOnePassphraseKeepsTheOthers() throws {
        var kbs = PWSV4KeyBlocks()
        kbs.addKeyBlock(current: "alice", new: "alice")
        kbs.addKeyBlock(current: "alice", new: "bob")
        do { let ok10 = kbs.changePassphrase(old: "bob", new: "robert"); #expect(ok10) }
        let data = try PWSV4File(header: [], records: [smallItem], keyBlocks: kbs).write(passphrase: "robert")
        for p in ["alice", "robert"] { #expect(try PWSV4File.read(data, passphrase: p).records.count == 1) }
        #expect(throws: PWSError.wrongPassphrase) { try PWSV4File.read(data, passphrase: "bob") }
        // A passphrase no block opens: a single fresh block replaces them all.
        let data2 = try PWSV4File(header: [], records: [], keyBlocks: kbs).write(passphrase: "carol")
        #expect(try PWSV4File.read(data2, passphrase: "carol").keyBlocks.count == 1)
        #expect(throws: PWSError.wrongPassphrase) { try PWSV4File.read(data2, passphrase: "alice") }
    }

    @Test func attTest() throws {
        let image = try imageData()
        let a = Attachment(title: "I'm an attachment", mediaType: "image/jpeg", fileName: "image1.jpg", filePath: "data/",
                           content: image, fileCreated: Date(timeIntervalSince1970: 1_000_000), fileModified: Date(timeIntervalSince1970: 2_000_000),
                           fileAccessed: Date(timeIntervalSince1970: 3_000_000)).record
        let a15 = att("0123456789abcde", ctime: Date(timeIntervalSince1970: 123))
        let a16 = att("0123456789abcdef", ctime: Date(timeIntervalSince1970: 456))
        let a17 = att("0123456789abcdefg", ctime: Date(timeIntervalSince1970: 789))
        let back = try roundTrip(PWSV4File(header: [], records: [], attachments: [a, a15, a16, a17]))
        #expect(back.records.isEmpty)
        #expect(back.attachments == [a, a15, a16, a17])
        #expect(back.attachments[0].content == image)
    }

    @Test func hdrItemAttTest() throws {
        let a = Attachment(title: "I'm an attachment", mediaType: "image/jpeg", fileName: "image1.jpg", content: try imageData())
        var full = Entry(fields: fullItem)
        full.attachmentRef = a.uuid
        let header = [f(HeaderFieldType.version, [0x02, 0x04]), f(HeaderFieldType.dbName, "V4test.psafe4")]
        let back = try roundTrip(PWSV4File(header: header, records: [full.fields], attachments: [a.record]))
        #expect(back.header == header)
        #expect(back.records == [full.fields])
        #expect(back.attachments == [a.record])
        #expect(Entry(fields: back.records[0]).attachmentRef == a.uuid)
    }

    @Test func coreReadRecordFailure() throws {
        let data = try PWSV4File(header: [], records: [smallItem]).write(passphrase: passphrase)
        #expect(throws: PWSError.self) { try PWSV4File.read(data.dropLast(), passphrase: passphrase) }
        #expect(throws: PWSError.self) { try PWSV4File.read(data.prefix(data.count - 16), passphrase: passphrase) }
    }

    @Test func coreReadAttachmentFailure() throws {
        // An attachment record without content fails the whole read, as upstream.
        for trailingEntry in [false, true] {
            var records = [[f(AttachmentFieldType.uuid, UUID().bytes)]]
            if trailingEntry { records.append(smallItem) }
            let data = try PWSV4File(header: [], records: records).write(passphrase: passphrase)
            #expect(throws: PWSError.self) { try PWSV4File.read(data, passphrase: passphrase) }
        }
        // And a writer never produces one.
        #expect(throws: PWSError.self) {
            try PWSV4File(header: [], records: [], attachments: [PWSV4AttachmentRecord(fields: [f(AttachmentFieldType.uuid, UUID().bytes)], content: Data())])
                .write(passphrase: passphrase)
        }
    }

    @Test func coreRWTest() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("v4rw-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("V4test.psafe4")
        let passkey = "3rdMambo"

        var db = PasswordDatabase().converted(to: .v4)
        var e = Entry(fields: V4Translate.entryFromV4(fullItem))
        let a = Attachment(title: "I'm an attachment", mediaType: "image/jpeg", fileName: "image1.jpg", content: try imageData())
        e.pendingAttachmentChange = .set(a)
        db.update(e)
        #expect(db.attachments.count == 1 && db.entries[0].attachmentRef == a.uuid && db.entries[0].pendingAttachmentChange == nil)

        let doc = try DatabaseDocument.create(url: url, passphrase: passkey, database: db, backupPolicy: BackupPolicy(enabled: false, safetyArchive: nil))
        doc.close()
        #expect(throws: PWSError.wrongPassphrase) { try DatabaseDocument.open(url: url, passphrase: "WrongPassword") }
        let (doc2, read) = try DatabaseDocument.open(url: url, passphrase: passkey)
        defer { doc2.close() }
        #expect(read.format == .v4)
        #expect(read.entries.count == 1 && read.attachments.count == 1)
        #expect(read.entries[0].fields == e.fields + [f(V4FieldType.attRef, a.uuid.bytes)])
        #expect(read.attachment(for: read.entries[0]) == a)
        var read2 = read
        read2.remove(e.uuid)
        #expect(read2.entries.isEmpty && read2.attachments.isEmpty)
    }

    @Test func passkeyTest() throws {
        var e = Entry(fields: [f(FieldType.uuid, UUID().bytes), f(FieldType.title, "passkey"), f(FieldType.password, "possible")])
        e.setRaw(FieldType.passkeyCredentialID, Data(repeating: 1, count: 64))
        e.setRaw(FieldType.passkeyRelyingParty, Data("relying party".utf8))
        e.setRaw(FieldType.passkeyUserHandle, Data(repeating: 2, count: 32))
        e.setRaw(FieldType.passkeyAlgorithm, Data([123, 0, 0, 0]))
        e.setRaw(FieldType.passkeySignCount, Data([0xc8, 1, 0, 0]))
        e.setRaw(FieldType.passkeyPrivateKey, Data(repeating: 3, count: 512))
        #expect(try roundTrip(PWSV4File(header: [], records: [e.fields])).records == [e.fields])
    }

    @Test func v3ToV4AttachmentConversion() throws {
        var e = Entry(title: "Test att conversion")
        e.password = "mandatory field..."
        e.setText(FieldType.attFileName, "test.txt"); e.setText(FieldType.attMediaType, "text/plain")
        e.setRaw(FieldType.attContent, Data("test".utf8))
        e.setTime(FieldType.attMTime, Date(timeIntervalSince1970: 1234567890))
        var db = PasswordDatabase(); db.entries = [e]
        let read = PasswordDatabase(v4: try PWSV4File.read(try db.v4FileForSaving().write(passphrase: passphrase), passphrase: passphrase))
        #expect(read.entries.count == 1 && read.attachments.count == 1)
        let r = read.entries[0]
        #expect(!r.hasV3Attachment)
        let a = try #require(read.attachment(for: r))
        #expect(a.fileName == "test.txt" && a.mediaType == "text/plain" && a.content == Data("test".utf8))
        #expect(a.fileModified == Date(timeIntervalSince1970: 1234567890))
        #expect(a.fileCreated == a.fileModified && a.fileAccessed == a.fileModified)
    }

    @Test func v3ToV4EmptyAttachmentConversion() throws {
        var e = Entry(title: "Empty attachment")
        e.password = "mandatory field..."
        e.setText(FieldType.attFileName, "empty.txt"); e.setText(FieldType.attMediaType, "text/plain")
        e.setTime(FieldType.attMTime, Date(timeIntervalSince1970: 1234567890))
        var other = Entry(title: "Other entry"); other.password = "another password"
        var db = PasswordDatabase(); db.entries = [e, other]
        let read = PasswordDatabase(v4: try PWSV4File.read(try db.v4FileForSaving().write(passphrase: passphrase), passphrase: passphrase))
        #expect(read.entries.count == 2 && read.attachments.isEmpty)
        let r = try #require(read.entry(e.uuid))
        #expect(r.password == "mandatory field..." && r.attachmentRef == nil && !r.hasV3Attachment)
    }

    // MARK: Beyond upstream's suite

    @Test func modelTranslationRoundTrips() throws {
        var db = PasswordDatabase(name: "V4 model").converted(to: .v4)
        db.iterations = 262_144 * 2
        var base = Entry(title: "base", now: Date(timeIntervalSince1970: 1_700_000_000)); base.password = "pw"
        var alias = Entry(title: "alias"); alias.makeAlias(of: base.uuid)
        var sc = Entry(title: "shortcut"); sc.makeShortcut(of: base.uuid)
        db.entries = [base, alias, sc]
        db.recentlyUsed = [alias.uuid, base.uuid]
        db.namedPolicies = ["Strong": PasswordPolicy(length: 32, symbols: "!@#$"), "PIN": PasswordPolicy(flags: .digits, length: 6, minLowercase: 0, minUppercase: 0, minDigits: 6, minSymbols: 0)]
        let file = db.v4FileForSaving(now: Date(timeIntervalSince1970: 1_800_000_000))
        // On disk: V4 encodings.
        let aliasRec = try #require(file.records.first { $0.contains(where: { $0.type == FieldType.title && $0.data == Data("alias".utf8) }) })
        #expect(aliasRec.first?.type == V4FieldType.aliasUUID)
        #expect(aliasRec.contains { $0.type == V4FieldType.baseUUID && $0.data == Data(base.uuid.bytes) })
        #expect(!aliasRec.contains { $0.type == FieldType.password })
        #expect(file.records[0].first { $0.type == FieldType.ctime }?.data.count == 5)
        #expect(file.header.first { $0.type == HeaderFieldType.lastSaveTime }?.data.count == 5)
        #expect(file.header.first { $0.type == HeaderFieldType.recentlyUsed }?.data == Data([2] + alias.uuid.bytes + base.uuid.bytes))
        #expect(file.iterations == 2 * 262_144 / 7)

        let back = PasswordDatabase(v4: try PWSV4File.read(try file.write(passphrase: passphrase), passphrase: passphrase))
        #expect(back.format == .v4)
        #expect(back.entries == db.entries)
        #expect(back.recentlyUsed == [alias.uuid, base.uuid])
        #expect(back.namedPolicies == db.namedPolicies)
        #expect(back.iterations == file.iterations * 7)
        #expect(back.formatVersion?.major == 4 && back.formatVersion?.minor == 2)
        #expect(back.lastSaved == Date(timeIntervalSince1970: 1_800_000_000))
        #expect(back.v4FileForSaving(now: Date(timeIntervalSince1970: 1_800_000_000)).normalisedForWriting() == file.normalisedForWriting())
    }

    @Test func v4ToV3KeepsAttachmentsInTheEntries() throws {
        var db = PasswordDatabase().converted(to: .v4)
        var e = Entry(title: "with attachment")
        e.pendingAttachmentChange = .set(Attachment(title: "Pic", mediaType: "image/jpeg", fileName: "p.jpg", content: Data([1, 2, 3]),
                                                    fileModified: Date(timeIntervalSince1970: 1_600_000_000)))
        db.update(e)
        let v3 = db.converted(to: .v3)
        #expect(v3.format == .v3 && v3.attachments.isEmpty && v3.formatVersion?.major == 3)
        let r = v3.entries[0]
        #expect(r.attachmentRef == nil && r.hasAttachment)
        #expect(r.attachmentTitle == "Pic" && r.attachmentFileName == "p.jpg" && r.attachmentContent == Data([1, 2, 3]))
        #expect(EntryAttachment(entry: r)?.modified == Date(timeIntervalSince1970: 1_600_000_000))
        // The V3 file of a V4 database is a proper V3 file.
        let f = db.fileForSaving()
        #expect(f.header.first?.data == Data([0x11, 0x03]))
        #expect(!f.records[0].contains { $0.type == V4FieldType.attRef })
        _ = try PWSV3File.read(try f.write(passphrase: passphrase), passphrase: passphrase)
    }

    @Test func safeSaveKeepsOtherMasterPasswords() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("v4multi-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("team.psafe4")
        var kbs = PWSV4KeyBlocks()
        kbs.addKeyBlock(current: "alice", new: "alice"); kbs.addKeyBlock(current: "alice", new: "bob")
        var db = PasswordDatabase(name: "team").converted(to: .v4)
        db.update(Entry(title: "shared"))
        try db.v4FileForSaving(keyBlocks: kbs).write(passphrase: "alice").write(to: url)

        let policy = BackupPolicy(enabled: true, safetyArchive: nil)
        let (doc, read) = try DatabaseDocument.open(url: url, passphrase: "bob", backupPolicy: policy)
        #expect(doc.masterPasswordCount == 2)
        var changed = read
        changed.update(Entry(title: "added by bob"))
        let backup = try #require(try doc.save(changed))
        #expect(DatabaseCodec.detect(try Data(contentsOf: backup)) == .v4)
        for p in ["alice", "bob"] { #expect(try PasswordDatabase.read(Data(contentsOf: url), passphrase: p).entries.count == 2) }
        doc.changePassphrase("robert")
        try doc.save(changed)
        #expect(try PasswordDatabase.read(Data(contentsOf: url), passphrase: "alice").entries.count == 2)
        #expect(try PasswordDatabase.read(Data(contentsOf: url), passphrase: "robert").format == .v4)
        #expect(throws: PWSError.wrongPassphrase) { try PasswordDatabase.read(Data(contentsOf: url), passphrase: "bob") }
        #expect(try doc.reload(passphrase: "robert").entries.count == 2)
        // Restoring the backup taken before the first save works too.
        let restored = try doc.restore(backup, passphrase: "bob")
        #expect(restored.format == .v4 && restored.entries.count == 1)
        doc.close()
    }

    @Test func editorAttachmentChangesReachTheDatabase() throws {
        var db = PasswordDatabase().converted(to: .v4)
        var e = Entry(title: "e")
        var edits = EntryEdits(entry: e, in: db)
        #expect(edits.v4Attachment && edits.attachment == nil)
        // Import: a new record, applied by update() in the same step.
        edits.attachment = EntryAttachment(attachment: Attachment(title: "a", mediaType: "text/plain", fileName: "a.txt", content: Data("hi".utf8),
                                                                  fileCreated: Date(timeIntervalSince1970: 100), fileModified: Date(timeIntervalSince1970: 200)))
        e = edits.apply(to: e, now: Date(timeIntervalSince1970: 1_000))
        db.update(e)
        let id = try #require(db.entries[0].attachmentRef)
        #expect(db.attachments.count == 1 && db.attachments[0].uuid == id && !db.entries[0].hasV3Attachment)
        // Unchanged: no pending change, nothing touched.
        let same = EntryEdits(entry: db.entries[0], in: db).apply(to: db.entries[0])
        #expect(same == db.entries[0])
        // Rename: same record, new title; times shown as upstream does.
        var edits2 = EntryEdits(entry: db.entries[0], in: db)
        #expect(edits2.attachment?.created == Date(timeIntervalSince1970: 100) && edits2.attachment?.modified == Date(timeIntervalSince1970: 200))
        edits2.attachment?.title = "renamed"
        db.update(edits2.apply(to: db.entries[0]))
        #expect(db.attachments.count == 1 && db.attachments[0].uuid == id && db.attachments[0].title == "renamed")
        // Remove: the record goes too, as nothing else refers to it.
        var edits3 = EntryEdits(entry: db.entries[0], in: db)
        edits3.attachment = nil
        db.update(edits3.apply(to: db.entries[0]))
        #expect(db.attachments.isEmpty && db.entries[0].attachmentRef == nil)
        // V3 databases keep using the in-entry fields.
        var v3 = PasswordDatabase()
        var e3 = Entry(title: "v3")
        var ed3 = EntryEdits(entry: e3, in: v3)
        ed3.attachment = EntryAttachment(title: "t", mediaType: "text/plain", fileName: "t.txt", modified: nil, content: Data("x".utf8))
        e3 = ed3.apply(to: e3)
        v3.update(e3)
        #expect(v3.attachments.isEmpty && v3.entries[0].hasV3Attachment && v3.entries[0].pendingAttachmentChange == nil)
    }

    @Test func unknownFieldsSurvive() throws {
        let header = [f(HeaderFieldType.version, [0x02, 0x04]), f(0x77, [1, 2, 3])]
        var rec = smallItem; rec.append(f(0xdf, "unknown-testing")); rec.append(f(0xe5, [0xde, 0xad]))
        var a = Attachment(title: "t", mediaType: "text/plain", content: Data("x".utf8)); a.setRaw(0x6e, Data([9, 9]))
        let back = try roundTrip(PWSV4File(header: header, records: [rec], attachments: [a.record]))
        #expect(back.header == header && back.records == [rec] && back.attachments == [a.record])
    }

    @Test func tamperingIsDetected() throws {
        let a = Attachment(title: "t", mediaType: "application/octet-stream", content: Data((0..<200).map { UInt8($0) }))
        let data = try PWSV4File(header: [], records: [smallItem], attachments: [a.record]).write(passphrase: passphrase)
        // Every byte from the nonce hash on (a flipped ITER could make PBKDF2
        // run for minutes, so the key block itself is checked at its salt),
        // except the IV: a flip there only changes the first block's random
        // padding, which no HMAC covers (by design, in V3 as well).
        var tried = 0, rejected = 0
        for off in [0, 40] + Array(stride(from: 32 + 116, to: data.count, by: 5)) where !(212..<228).contains(off) {
            var d = data; d[off] ^= 0x01
            tried += 1
            if (try? PWSV4File.read(d, passphrase: passphrase)) == nil { rejected += 1 }
        }
        #expect(rejected == tried)
    }

    @Test func detectsFormatsAndRejectsOtherFiles() throws {
        #expect(DatabaseCodec.detect(Data(count: 500)) == nil)
        #expect(throws: PWSError.self) { try DatabaseCodec.decode(Data((0..<600).map { UInt8($0 & 0xff) }), passphrase: "x") }
        let v3 = try PasswordDatabase().fileForSaving().write(passphrase: passphrase)
        #expect(DatabaseCodec.detect(v3) == .v3)
        #expect(try DatabaseCodec.decode(v3, passphrase: passphrase).0.format == .v3)
    }
}
