// Ported from upstream src/test/ItemDataTest.cpp (CItemData -> Entry).
//
// Not ported (no equivalent in the Swift core):
// - PlainTextSerialization: Entry has no plain-text (de)serialisation.
// - CustomFieldsOps, CustomFieldListHasName: the core has no add/edit/delete
//   API for custom fields and doesn't enforce unique names; Entry.customFields
//   is a plain array.
// - KBSHORTCUT_ShortLengthMustNotBeAccepted: Entry has no typed keyboard
//   shortcut accessor; the field is only kept as a raw field.
import Foundation
import Testing
@testable import PasswordSafeCore

// The test below is named PasswordHistory, as upstream, which shadows the type.
private typealias PWHistory = PasswordSafeCore.PasswordHistory

private func le16(_ v: Int16) -> Data { let u = UInt16(bitPattern: v); return Data([UInt8(u & 0xff), UInt8(u >> 8)]) }
private func le32(_ v: Int32) -> Data { var b = [UInt8](); appendUInt32(&b, UInt32(bitPattern: v)); return Data(b) }

@Suite struct ItemDataTests {
    // Fixture values, as upstream.
    let title = "a-title", password = "b-password!?"
    let user = "C-UserR-ינור" // non-English
    let notes = "N is for notes\nwhich can span lines\r\nin several ways."
    let group = "Groups.are.nested.by.dots", url = "http://pwsafe.org/"
    let at = "\\u\\t\\t\\n\\p\\t\\n", email = "joe@spammenot.com"
    let polname = "liberal", symbols = "<-_+=@?>", runcmd = "Run 4 your life"
    let aTime = Date(timeIntervalSince1970: 1409901292), cTime = Date(timeIntervalSince1970: 1409901293)
    let xTime = Date(timeIntervalSince1970: 1409901294), pmTime = Date(timeIntervalSince1970: 1409901295)
    let rmTime = Date(timeIntervalSince1970: 1409901296)
    let iDCA: Int16 = 3, iSDCA: Int16 = 8
    let xTimeInt = 42
    let kbs: Int32 = 0x12345678

    var fullItem: Entry {
        var e = Entry(fields: [])
        e.title = title; e.password = password; e.username = user; e.notes = notes
        e.group = group; e.url = url; e.autotype = at; e.email = email
        e.policyName = polname; e.symbols = symbols; e.runCommand = runcmd
        e.lastAccessed = aTime; e.created = cTime; e.expires = xTime
        e.passwordModified = pmTime; e.modified = rmTime
        e.setRaw(FieldType.dca, le16(iDCA)); e.setRaw(FieldType.shiftDCA, le16(iSDCA))
        e.expiryIntervalDays = xTimeInt
        e.setRaw(FieldType.kbShortcut, le32(kbs))
        e.setRaw(FieldType.passkeyCredentialID, Data(repeating: 1, count: 64))
        e.setText(FieldType.passkeyRelyingParty, "example.com")
        e.setRaw(FieldType.passkeyUserHandle, Data(repeating: 2, count: 32))
        e.setRaw(FieldType.passkeyAlgorithm, le32(-7))
        e.setRaw(FieldType.passkeyPrivateKey, Data(repeating: 3, count: 512))
        e.setRaw(FieldType.passkeySignCount, le32(0))
        return e
    }

    @Test func EmptyItems() {
        var e1 = Entry(fields: []), e2 = Entry(fields: [])
        #expect(e1 == e2)
        e1.title = "title"
        #expect(e1 != e2)
        e2.title = "title"
        #expect(e1 == e2)
    }

    @Test func CopyCtor_and_Assignment() {
        var d1 = Entry(fields: []); d1.title = "title"; d1.password = "password!"
        var d2 = Entry(fields: []); d2.title = "eltit"; d2.password = "!drowssap"
        #expect(d1 != d2)
        d2 = d1
        #expect(d1 == d2)
        d2.title = "changed" // value semantics: the copy is independent
        #expect(d1.title == "title")
    }

    @Test func Getters_n_Setters() {
        var e = fullItem
        #expect(e.title == title)
        #expect(e.password == password)
        #expect(e.username == user)
        #expect(e.notes == notes)
        #expect(e.group == group)
        #expect(e.url == url)
        #expect(e.autotype == at)
        #expect(e.email == email)
        #expect(e.policyName == polname)
        #expect(e.symbols == symbols)
        #expect(e.runCommand == runcmd)
        #expect(e.lastAccessed == aTime)
        #expect(e.created == cTime)
        #expect(e.expires == xTime)
        #expect(e.passwordModified == pmTime)
        #expect(e.modified == rmTime)
        #expect(e.raw(FieldType.dca) == le16(iDCA))
        #expect(e.raw(FieldType.shiftDCA) == le16(iSDCA))
        #expect(e.expiryIntervalDays == xTimeInt)
        #expect(e.raw(FieldType.kbShortcut) == le32(kbs))
        #expect(e.passkeyRelyingParty == "example.com")
        #expect(e.hasPasskey)
        #expect(e.raw(FieldType.passkeyAlgorithm) == le32(-7))
        #expect(e.raw(FieldType.passkeySignCount) == le32(0))
        #expect(e.raw(FieldType.passkeyCredentialID) == Data(repeating: 1, count: 64))
        #expect(e.raw(FieldType.passkeyUserHandle) == Data(repeating: 2, count: 32))
        #expect(e.raw(FieldType.passkeyPrivateKey) == Data(repeating: 3, count: 512))
        #expect(!e.isProtected) // default value

        e.isProtected = true
        #expect(e.isProtected)
        e.isProtected = false
        #expect(!e.isProtected)
        #expect(e.raw(FieldType.protected) == nil)
    }

    @Test func timeFieldsUseFourByteLittleEndian() {
        let e = fullItem
        #expect(e.raw(FieldType.ctime) == Data([0xed, 0x62, 0x09, 0x54])) // 1409901293
        // 5- and 8-byte forms are accepted on read (PWSUtil::pull_time).
        var f = Entry(fields: [])
        f.setRaw(FieldType.ctime, Data([0xed, 0x62, 0x09, 0x54, 0x00]))
        #expect(f.created == cTime)
        f.setRaw(FieldType.ctime, Data([0xed, 0x62, 0x09, 0x54, 0, 0, 0, 0]))
        #expect(f.created == cTime)
    }

    @Test func PasswordHistory() throws {
        let pw1 = "banana-0rchid", pw2 = "banana-1rchid", pw3 = "banana-2rchid", pw4 = "banana-5rchid"
        let emptyHeader = "00000", last1Header = "10303", alteredHeader = "00c02"
        // Upstream runs every UpdatePassword within the same second, so all the
        // history timestamps tie; order must still be preserved.
        let now = Date(timeIntervalSince1970: 1_700_000_000)

        // SavePasswordHistory = true, NumPWHistoryDefault = 3
        func update(_ e: inout Entry, _ p: String) { e.changePassword(p, now: now, defaultHistory: true, defaultHistoryMax: 3) }

        func history(_ e: Entry) throws -> PWHistory {
            let raw = e.text(FieldType.pwHistory)
            let h = try #require(PWHistory(encoded: raw), "history must parse (getErr() == 0)")
            #expect(h.encoded == raw, "re-encoding must match the stored field")
            return h
        }

        var di = Entry(fields: [])
        di.created = now
        di.password = pw1 // first time must be Set, not Update!
        update(&di, pw2)
        #expect(!di.text(FieldType.pwHistory).isEmpty)

        var h = try history(di)
        #expect(h.enabled)
        #expect(h.maxEntries == 3)
        #expect(h.entries.map(\.password) == [pw1])

        update(&di, pw3)
        h = try history(di)
        #expect(h.enabled && h.maxEntries == 3)
        #expect(h.entries.map(\.password) == [pw1, pw2])

        update(&di, pw4)
        h = try history(di)
        #expect(h.enabled && h.maxEntries == 3)
        #expect(h.entries.map(\.password) == [pw1, pw2, pw3])

        update(&di, "Last1")
        h = try history(di)
        #expect(h.enabled && h.maxEntries == 3)
        #expect(h.entries.map(\.password) == [pw2, pw3, pw4])
        #expect(String(h.encoded.prefix(5)) == last1Header)
        #expect(h.entries.last?.password == pw4) // GetPreviousPassword

        // Reduce the max and make sure the oldest is removed
        h.maxEntries = 2
        h.trim()
        #expect(h.enabled)
        #expect(h.maxEntries == 2)
        #expect(h.entries.map(\.password) == [pw3, pw4])

        h.maxEntries = 12
        h.enabled = false
        #expect(!h.enabled)
        #expect(h.maxEntries == 12)
        #expect(h.entries.count == 2)
        #expect(String(h.encoded.prefix(5)) == alteredHeader)
        #expect(h.entries.last?.password == pw4)

        // Copy: value semantics
        let copy = try history(di)
        #expect(copy.entries.map(\.password) == [pw2, pw3, pw4])
        #expect(copy.enabled && copy.maxEntries == 3)

        // Upstream's default-constructed PWHistList has max 0, giving "00000".
        // The Swift default is maxEntries 3 ("00300"), a deliberate API choice,
        // so compare with an explicit max of 0 (MakePWHistoryHeader(false, 0)).
        #expect(PWHistory(enabled: false, maxEntries: 0).encoded == emptyHeader)
    }

    @Test func passwordHistoryWithDistinctTimes() throws {
        var di = Entry(fields: [])
        di.created = Date(timeIntervalSince1970: 1_000)
        di.password = "p0"
        for i in 1...5 {
            di.changePassword("p\(i)", now: Date(timeIntervalSince1970: TimeInterval(1_000 + i * 60)), defaultHistory: true, defaultHistoryMax: 3)
        }
        let h = try #require(PWHistory(encoded: di.text(FieldType.pwHistory)))
        #expect(h.entries.map(\.password) == ["p2", "p3", "p4"])
        // Each old password is stamped with the time it was set.
        #expect(h.entries.map { Int($0.changed.timeIntervalSince1970) } == [1_120, 1_180, 1_240])
        #expect(di.password == "p5")
        #expect(di.passwordModified == Date(timeIntervalSince1970: 1_300))
    }

    @Test func passwordHistoryOffRecordsNothing() {
        var di = Entry(fields: [])
        di.password = "first"
        di.changePassword("second", now: Date(), defaultHistory: false)
        #expect(di.raw(FieldType.pwHistory) == nil)
        #expect(di.password == "second")
    }

    @Test func passwordHistoryEncodingVector() throws {
        // formatV3 note [12]: "fmmnnTLPTLP..." with lengths in characters.
        let s = "10302" + "00000064" + "0005" + "hello" + "00000065" + "0001" + "x"
        let h = try #require(PWHistory(encoded: s))
        #expect(h.enabled && h.maxEntries == 3)
        #expect(h.entries == [.init(changed: Date(timeIntervalSince1970: 0x64), password: "hello"),
                              .init(changed: Date(timeIntervalSince1970: 0x65), password: "x")])
        #expect(h.encoded == s)
        // Non-BMP characters count as one (wchar_t is UTF-32 on macOS).
        let emoji = PWHistory(enabled: true, maxEntries: 1, entries: [.init(changed: Date(timeIntervalSince1970: 1), password: "a😀b")])
        #expect(emoji.encoded == "10101" + "00000001" + "0003" + "a😀b")
        #expect(PWHistory(encoded: emoji.encoded) == emoji)
    }

    @Test func UpdatePasswordExpiry() {
        // A non-recurring (absolute) expiry date is independent of the password
        // and must survive a password change.
        do {
            var di = Entry(fields: []); di.created = Date(); di.password = "first"
            let absXTime = Date(timeIntervalSince1970: (Date().timeIntervalSince1970 + 30 * 86400).rounded(.down))
            di.expires = absXTime
            di.expiryIntervalDays = 0 // non-recurring
            di.changePassword("second")
            #expect(di.expires == absXTime)
            #expect(di.expiryIntervalDays == 0)
        }
        // An entry that never expires must continue to never expire.
        do {
            var di = Entry(fields: []); di.created = Date(); di.password = "first"
            di.expires = nil
            di.expiryIntervalDays = 0
            di.changePassword("second")
            #expect(di.expires == nil)
            #expect(di.expiryIntervalDays == 0)
        }
        // A recurring interval is relative to the password change, so the expiry
        // date must be rolled forward to 'now + interval'.
        do {
            var di = Entry(fields: []); di.created = Date(); di.password = "first"
            let days = 7
            di.expires = nil
            di.expiryIntervalDays = days
            let before = Date().timeIntervalSince1970.rounded(.down)
            di.changePassword("second")
            let after = Date().timeIntervalSince1970.rounded(.up)
            let xt = try! #require(di.expires).timeIntervalSince1970
            #expect(xt >= before + Double(days) * 86400)
            #expect(xt <= after + Double(days) * 86400)
            #expect(di.expiryIntervalDays == days)
        }
        // Out-of-range intervals aren't stored (spec: 1..3650).
        var e = Entry(fields: [])
        e.expiryIntervalDays = 3651
        #expect(e.expiryIntervalDays == 0 && e.raw(FieldType.xtimeInterval) == nil)
    }

    @Test func CustomFields() {
        let raw = "010004Name020005Value0300012" + "000000" + "010004Wifi020004Test040003abc" + "000000" + "010006000000020006000000"
        let normalized = "010004Name020005Value0300011" + "000000" + "010004Wifi020004Test040003abc" + "000000" + "010006000000020006000000"

        let fields = CustomField.decode(raw)
        #expect(fields.count == 3)
        guard fields.count == 3 else { return }
        #expect(fields[0].name == "Name")
        #expect(fields[0].value == "Value")
        // CORE BUG: upstream CustomFieldList (core/CustomFields.cpp) treats any
        // 1-byte sensitivity value other than '0' or 0x00 as true, and
        // normalises it to '1'. Swift's decode only accepts "1", so "2" reads as
        // not sensitive and the re-encoding drops the property.
        #expect(fields[0].sensitive, "sensitivity '2' must read as true, as upstream")
        #expect(CustomField.encode(fields) == normalized)

        #expect(fields[1].extra.count == 1)
        #expect(fields[1].extra.first?.0 == 0x04)
        #expect(fields[1].extra.first?.1 == "abc")

        #expect(fields[2].name == "000000")
        #expect(fields[2].value == "000000")

        var di = Entry(fields: [])
        di.customFields = fields
        #expect(di.raw(FieldType.customText) != nil)
        #expect(di.text(FieldType.customText) == normalized)
        let parsed = di.customFields
        #expect(CustomField.encode(parsed) == normalized)
    }

    @Test func customFieldsRoundTripWellFormed() {
        // A well-formed value (sensitivity '1', unknown property, UTF-8 byte lengths,
        // trailing separator allowed) re-encodes verbatim.
        let raw = "010004Name020005Value0300011" + "000000" + "010009Wi-Fi ✓" + "020004Test040003abc"
        let fields = CustomField.decode(raw)
        #expect(fields.count == 2)
        #expect(fields.last?.name == "Wi-Fi ✓")
        #expect(CustomField.encode(fields) == raw)
        #expect(CustomField.decode(raw + "000000") == fields)
    }

    @Test func customFieldsExplicitNotSensitiveIsKept() {
        // Upstream keeps an explicit sensitivity '0' property: CustomFieldList
        // re-emits "0300010" unchanged. Swift's encode only writes property 03
        // when sensitive is true, so re-encoding drops it (semantically the
        // same, but not byte-for-byte).
        let raw = "010001A020001B0300010"
        #expect(CustomField.encode(CustomField.decode(raw)) == raw)
    }

    @Test func UnknownFields() {
        let u1v = Data([10, 11, 33, 57]), u2v = Data([92, 77, 76, 40, 65, 66]), u3v = Data([1])
        let unknown: UInt8 = 0xdf // UNKNOWN_TESTING

        var d1 = Entry(fields: [])
        let d2 = Entry(fields: [])
        #expect(d1.fields.filter { $0.type == unknown }.isEmpty)
        d1.fields += [RawField(type: unknown, data: u1v), RawField(type: unknown, data: u2v), RawField(type: unknown, data: u3v)]
        #expect(d1.fields.filter { $0.type == unknown }.count == 3)

        #expect(d1 != d2)
        var d3 = d2
        d3 = d1
        #expect(d1 == d3)

        // Typed setters touch only their own field; the unknowns keep their order.
        d1.title = "t"; d1.password = "p"; d1.notes = "n"; d1.changePassword("q")
        #expect(d1.fields.filter { $0.type == unknown }.map(\.data) == [u1v, u2v, u3v])
    }
}
