// Ported from upstream src/test/FileV3Test.cpp (PWSfileV3 -> PWSV3File).
//
// PWSV3File works at the raw-field level, so "item equality" here means the
// record's fields come back identical (in the order write() emits them: UUID
// first, as upstream).
//
// write() raises iterations to PWSV3File.minIterations (262144), as upstream
// does, so each write/read costs a full key stretch.
//
// Not ported:
// - HeaderDuplicateYubiSK: the Swift core doesn't interpret the YubiKey SK
//   header field (0x12) or pre-3.28 SKs in HDR_PSWDPOLICIES; both are kept as
//   raw fields. Duplicate raw header fields are covered in UnknownPersistencyTest.
// - BadFilterKeepOrDiscard: the core doesn't parse HDR_FILTERS, so there's no
//   keep/discard prompt; the field is always kept verbatim (covered by
//   UnknownPersistencyTest, which round-trips a malformed filter field).
// - SaveMarksDBClean: the core has no command/undo stack or dirty flag.
import Foundation
import Testing
@testable import PasswordSafeCore

private let passphrase = "enchilada-sonol"

private func f(_ type: UInt8, _ s: String) -> RawField { RawField(type: type, data: Data(s.utf8)) }
private func f(_ type: UInt8, _ b: [UInt8]) -> RawField { RawField(type: type, data: Data(b)) }
private func le32(_ v: UInt32) -> [UInt8] { var b = [UInt8](); appendUInt32(&b, v); return b }
private func uuidField() -> RawField { RawField(type: FieldType.uuid, data: Data(UUID().bytes)) }
private func roundTrip(_ file: PWSV3File, _ pass: String = passphrase) throws -> PWSV3File {
    try PWSV3File.read(try file.write(passphrase: pass), passphrase: pass)
}

@Suite struct FileV3Tests {
    var smallItem: [RawField] { [uuidField(), f(FieldType.title, "picollo"), f(FieldType.password, "tiny-passw")] }

    var fullItem: Entry {
        var e = Entry(fields: [uuidField()])
        e.title = "a-title"; e.password = "b-password!?"; e.username = "C-UserR-ינור"
        e.notes = "N is for notes\nwhich can span lines\r\nin several ways."
        e.group = "Groups.are.nested.by.dots"; e.url = "http://pwsafe.org/"
        e.autotype = "\\u\\t\\t\\n\\p\\t\\n"; e.email = "joe@spammenot.com"
        e.policyName = "liberal"; e.symbols = "<-_+=@?>"; e.runCommand = "Run 4 your life"
        e.lastAccessed = Date(timeIntervalSince1970: 1409901292); e.created = Date(timeIntervalSince1970: 1409901293)
        e.expires = Date(timeIntervalSince1970: 1409901294); e.passwordModified = Date(timeIntervalSince1970: 1409901295)
        e.modified = Date(timeIntervalSince1970: 1409901296)
        e.setRaw(FieldType.dca, Data([3, 0])); e.setRaw(FieldType.shiftDCA, Data([8, 0]))
        e.setRaw(FieldType.kbShortcut, Data(le32(0x12345678)))
        return e
    }

    @Test func EmptyFile() throws {
        let data = try PWSV3File(header: [], records: [], iterations: 2048).write(passphrase: passphrase)
        // Try opening with wrong passphrase, check failure
        #expect(throws: PWSError.wrongPassphrase) { try PWSV3File.read(data, passphrase: "x") }
        #expect(throws: PWSError.wrongPassphrase) { try PWSV3File.checkPassphrase(data, passphrase: "x") }
        // Now open with correct one, check emptiness
        try PWSV3File.checkPassphrase(data, passphrase: passphrase)
        let back = try PWSV3File.read(data, passphrase: passphrase)
        #expect(back.records.isEmpty)
        // Only the version field, which write() always emits first.
        #expect(back.header == [RawField(type: HeaderFieldType.version, data: Data([0x11, 0x03]))])
        // Low iteration counts are raised to the minimum, as upstream.
        #expect(back.iterations == PWSV3File.minIterations)
        // TAG|SALT|ITER|H(P')|B1..B4|IV|version|END|EOF|HMAC = the V3 minimum size.
        #expect(data.count == 232)
        #expect(Array(data.prefix(4)) == Array("PWS3".utf8))
        #expect(Array(data.suffix(48).prefix(16)) == PWSV3File.terminalBlock)
    }

    @Test func notPasswordSafeOrTruncated() throws {
        #expect(throws: PWSError.notPasswordSafe3) { try PWSV3File.read(Data("PWS2xxxx".utf8), passphrase: passphrase) }
        #expect(throws: PWSError.notPasswordSafe3) { try PWSV3File.read(Data(), passphrase: passphrase) }
        let data = try PWSV3File(header: [], records: []).write(passphrase: passphrase)
        #expect(throws: PWSError.truncated) { try PWSV3File.read(data.prefix(231), passphrase: passphrase) }
    }

    @Test func HeaderTest() throws {
        let saved = Date(timeIntervalSince1970: 1413129351), pwChanged = Date(timeIntervalSince1970: 1529684734)
        let yubiSK: [UInt8] = [0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69,
                               0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f, 0xa0, 0xb1, 0xc2, 0xd3]
        var db = PasswordDatabase(name: "V3test.psafe3", now: pwChanged)
        db.preferencesString = "aPrefString"
        db.databaseDescription = "Test the header's persistency"
        db.setHeaderRaw(HeaderFieldType.yubiSK, Data(yubiSK))
        db.emptyGroups = ["Empty.Group", "Another"]
        db.recentlyUsed = [UUID(), UUID()]
        let file = db.fileForSaving(now: saved, user: "aUser", host: "aMachine")

        let back = try roundTrip(file)
        #expect(back.header == file.normalisedForWriting().header)
        #expect(back.records.isEmpty)

        let db2 = PasswordDatabase(file: back)
        #expect(db2.fileUUID == db.fileUUID && db2.fileUUID != nil)
        #expect(db2.formatVersion?.major == 3 && db2.formatVersion?.minor == 0x11)
        #expect(db2.preferencesString == "aPrefString")
        #expect(db2.lastSaved == saved)
        #expect(db2.lastMasterPasswordChange == pwChanged)
        #expect(db2.lastSavedBy == "aUser")
        #expect(db2.lastSavedOn == "aMachine")
        #expect(db2.lastSavedWith == PasswordDatabase.applicationName)
        #expect(db2.name == "V3test.psafe3")
        #expect(db2.databaseDescription == "Test the header's persistency")
        #expect(db2.headerRaw(HeaderFieldType.yubiSK) == Data(yubiSK))
        #expect(db2.emptyGroups == ["Another", "Empty.Group"])
        #expect(db2.recentlyUsed == db.recentlyUsed)
        // The deprecated combined user/host field isn't written.
        #expect(db2.headerRaw(HeaderFieldType.lastSaveUserHost) == nil)
    }

    @Test func newerMinorVersionIsNotDowngraded() throws {
        let file = PWSV3File(header: [f(HeaderFieldType.version, [0x20, 0x03])], records: [])
        #expect(try roundTrip(file).header.first?.data == Data([0x20, 0x03]))
        let old = PWSV3File(header: [f(HeaderFieldType.version, [0x01, 0x03])], records: [])
        #expect(try roundTrip(old).header.first?.data == Data([0x11, 0x03]))
    }

    /// A file with a few header fields, so it's comfortably over the V3
    /// minimum size once the last 64 bytes are cut (as upstream asserts).
    private func headerOnlyFile() throws -> Data {
        var db = PasswordDatabase(name: "header read failure")
        db.databaseDescription = "padding the header out past one block"
        return try db.fileForSaving().write(passphrase: passphrase)
    }

    @Test func HeaderReadFailure() throws {
        let full = try headerOnlyFile()
        // Remove the encrypted HDR_END, terminal marker, and HMAC.
        let suffixSize = 2 * 16 + 32
        #expect(full.count >= suffixSize + 232) // keep the V3 minimum file size
        let header = full.prefix(full.count - suffixSize)
        // EOF, a partial block, or a terminal marker before HDR_END must fail.
        for tail in [0, 8, 16] {
            let data = header + Data(PWSV3File.terminalBlock.prefix(tail))
            #expect(throws: PWSError.self, "tail \(tail)") { try PWSV3File.read(data, passphrase: passphrase) }
        }
        // A terminal marker plus a (wrong) HMAC straight after the last header
        // field, i.e. a well-formed tail with HDR_END missing.
        let noEnd = header + Data(PWSV3File.terminalBlock) + Data(count: 32)
        #expect(throws: PWSError.self) { try PWSV3File.read(noEnd, passphrase: passphrase) }
    }

    @Test func corruptedHMACOrCiphertextFails() throws {
        let data = try PWSV3File(header: [], records: [smallItem]).write(passphrase: passphrase)
        var badMac = data; badMac[badMac.count - 1] ^= 1
        #expect(throws: PWSError.integrityCheckFailed) { try PWSV3File.read(badMac, passphrase: passphrase) }
        // Flip a bit in the last record ciphertext block (the record's END field).
        var badBody = data; badBody[data.count - 48 - 16 + 5] ^= 0x80
        #expect(throws: PWSError.self) { try PWSV3File.read(badBody, passphrase: passphrase) }
    }

    @Test(arguments: 0..<4) func InsertedBlockFailsDigest(_ run: Int) throws {
        // The HMAC covers field data only. A ciphertext block inserted in front
        // of a field doesn't decrypt to a valid field header; it must not be
        // silently skipped, since as the CBC IV of the next block it lets an
        // attacker without the key flip bits in that field's type byte.
        // (Each run uses fresh keys, so the inserted block decrypts differently.)
        let record = [uuidField(), f(FieldType.title, "picollo"), f(FieldType.password, "tiny-passw"),
                      f(FieldType.notes, "0123456789abcdef")] // >= 16 bytes, so it can pass as a UUID
        var contents = try PWSV3File(header: [], records: [record]).write(passphrase: passphrase)

        // From the end: HMAC, terminal marker, END field, then the two-block
        // NOTES field, which is what we cut the record at.
        let bs = 16
        #expect(contents.count > 32 + 5 * bs)
        let notesPos = contents.count - 32 - 2 * bs - 2 * bs
        var block = Array(contents[(notesPos - bs)..<notesPos])
        block[4] ^= FieldType.notes ^ FieldType.uuid
        contents.insert(contentsOf: block, at: notesPos)

        do {
            let back = try PWSV3File.read(contents, passphrase: passphrase)
            Issue.record("tampered file read successfully: \(back.records)")
        } catch let e as PWSError {
            switch e {
            case .integrityCheckFailed, .corrupt, .truncated: break
            default: Issue.record("unexpected error \(e)")
            }
        }
    }

    @Test func ItemTest() throws {
        let small = smallItem, full = fullItem.fields
        let back = try roundTrip(PWSV3File(header: [], records: [small, full]))
        #expect(back.records.count == 2)
        #expect(back.records.first == small)
        #expect(back.records.last == full)
        let e = Entry(fields: back.records[1])
        #expect(e == fullItem.withUUID(of: e))
        #expect(e.username == "C-UserR-ינור")
        #expect(e.notes == "N is for notes\nwhich can span lines\r\nin several ways.")
        #expect(e.created == Date(timeIntervalSince1970: 1409901293))
    }

    @Test func fieldLengthsAroundBlockBoundaries() throws {
        // A field's first block holds 11 data bytes; then 16 per block.
        let lengths = Array(0...40) + [43, 44, 59, 60, 1000, 70_000]
        let records = lengths.map { n in [uuidField(), RawField(type: FieldType.notes, data: Data((0..<n).map { UInt8($0 & 0xff) }))] }
        let back = try roundTrip(PWSV3File(header: [], records: records))
        #expect(back.records == records)
    }

    @Test func CustomFieldsTest() throws {
        var ci = Entry(fields: [uuidField()])
        ci.title = "custom fields"; ci.password = "possible"
        var pw = CustomField(name: "WiFi Password", value: "bobsyouruncle", sensitive: true)
        pw.extra = [(0x04, "extra")]
        ci.customFields = [CustomField(name: "WiFi SSID", value: "Test"), pw]
        let rawFields = ci.text(FieldType.customText)

        let back = try roundTrip(PWSV3File(header: [], records: [ci.fields]))
        let item = Entry(fields: back.records[0])
        #expect(item == ci)
        #expect(item.text(FieldType.customText) == rawFields)
        #expect(item.customFields == ci.customFields)
    }

    @Test func UnknownPersistencyTest() throws {
        let uv: [UInt8] = [55, 42, 78, 30, 16, 93]
        let badFilter = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><filters version=\"1\"><bogus/>"
        let header: [RawField] = [
            f(HeaderFieldType.version, [0x11, 0x03]),
            f(0x50, [1, 2, 3]),                       // unknown header field
            f(HeaderFieldType.filters, badFilter),     // unparseable filter, kept verbatim
            f(HeaderFieldType.yubiSK, [UInt8](repeating: 0xaa, count: 20)),
            f(HeaderFieldType.yubiSK, [UInt8](repeating: 0xbb, count: 20)), // duplicate
            f(0xf0, []),                              // empty unknown field
        ]
        let d1: [RawField] = [uuidField(), f(FieldType.title, "future"), f(FieldType.password, "possible"),
                              f(0xdf, uv), f(0xe5, [UInt8](repeating: 7, count: 33)), f(0xdf, [9]), f(0xfe, [])]
        let file = PWSV3File(header: header, records: [d1])
        let back = try roundTrip(file)
        #expect(back.header == header)
        #expect(back.records == [d1])

        // And through the model layer: editing typed fields and saving via
        // PasswordDatabase keeps every unknown field byte for byte.
        var db = PasswordDatabase(file: back)
        var e = db.entries[0]
        e.title = "edited"; e.changePassword("new")
        db.update(e)
        let back2 = try roundTrip(db.fileForSaving())
        for u in header where u.type != HeaderFieldType.version {
            #expect(back2.header.contains(u), "header field 0x\(String(u.type, radix: 16))")
        }
        #expect(back2.header.filter { $0.type == HeaderFieldType.yubiSK }.map(\.data) == header.filter { $0.type == HeaderFieldType.yubiSK }.map(\.data))
        let unknowns = { (r: [RawField]) in r.filter { $0.type >= 0xdf } }
        #expect(unknowns(back2.records[0]) == unknowns(d1))
    }

    @Test func AttachmentTest() throws {
        let sizes = [0, 1, 8, 11, 12, 15, 16, 17, 32, 48]
        let items: [[RawField]] = sizes.map { n in
            [uuidField(), f(FieldType.title, "future\(n)"), f(FieldType.password, "possible"),
             f(FieldType.attMediaType, "image/png"), RawField(type: FieldType.attContent, data: Data(repeating: UInt8(n), count: n))]
        }
        let back = try roundTrip(PWSV3File(header: [], records: items))
        #expect(back.records == items)
        for (n, r) in zip(sizes, back.records) {
            let e = Entry(fields: r)
            #expect(e.hasAttachment)
            #expect(e.attachmentMediaType == "image/png")
            #expect(e.attachmentContent == Data(repeating: UInt8(n), count: n))
        }
    }

    @Test func V4Extension() throws {
        // A V3 file named .psafe4 still opens as V3.
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("FileV3Tests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("V3test.psafe4")
        try PWSV3File(header: [], records: []).write(passphrase: passphrase).write(to: url)
        #expect(throws: PWSError.wrongPassphrase) { try DatabaseDocument.open(url: url, passphrase: "WrongPassword", readOnly: true) }
        let (doc, db) = try DatabaseDocument.open(url: url, passphrase: passphrase, readOnly: true)
        #expect(db.entries.isEmpty)
        doc.close()
    }

    @Test func PasskeyTest() throws {
        let ci: [RawField] = [
            uuidField(), f(FieldType.title, "passkey"), f(FieldType.password, "possible"),
            f(FieldType.passkeyCredentialID, [UInt8](repeating: 1, count: 64)),
            f(FieldType.passkeyRelyingParty, "relying party"),
            f(FieldType.passkeyUserHandle, [UInt8](repeating: 2, count: 32)),
            f(FieldType.passkeyAlgorithm, le32(123)),
            f(FieldType.passkeySignCount, le32(456)),
            f(FieldType.passkeyPrivateKey, [UInt8](repeating: 3, count: 512)),
        ]
        let back = try roundTrip(PWSV3File(header: [], records: [ci]))
        #expect(back.records == [ci])
        let e = Entry(fields: back.records[0])
        #expect(e.hasPasskey)
        #expect(e.passkeyRelyingParty == "relying party")
    }
}

private extension Entry {
    func withUUID(of other: Entry) -> Entry { var e = self; e.uuid = other.uuid; return e }
}
