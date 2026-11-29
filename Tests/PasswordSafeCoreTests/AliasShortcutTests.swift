// Ported from upstream src/test/AliasShortcutTest.cpp.
//
// The Swift core models aliases and shortcuts as the password encodings of
// formatV3 notes [3] and [4] ("[[uuid]]" / "[~uuid~]"), Entry.kind, and
// PasswordDatabase.resolvedPassword / base(of:) / dependents(of:).
//
// Not modelled, so not ported: upstream's PWSAuxParse::GetEffectiveValues for
// fields other than the password (a shortcut taking notes, URL, custom fields,
// passkey etc. from its base), and PWScore::GetCredentialEntry's TOTP
// inheritance (AliasInheritsBaseTotpByDefault). Entry.totp only ever reads the
// entry's own fields.
import Foundation
import Testing
@testable import PasswordSafeCore

@Suite struct AliasShortcutTests {
    let base: Entry = {
        var b = Entry(title: "base")
        b.password = "base-password"; b.username = "base-user"; b.notes = "base-notes"
        b.group = "G"; b.url = "http://base-url.com"; b.autotype = "base-autotype"
        b.email = "email@base.com"; b.runCommand = "Run base, run"
        b.customFields = [CustomField(name: "PIN", value: "base-pin")]
        b.twoFactorKey = "YRUTW6JLVKRXEC7ZA7QMPXCGBSOO6HHT"
        b.setRaw(FieldType.totpConfig, Data([0]))
        b.setRaw(FieldType.totpStartTime, Data([0x40, 0x42, 0x0f, 0x00, 0x00])) // 1000000, 5-byte time_t
        b.setRaw(FieldType.totpTimeStep, Data([30]))
        b.setRaw(FieldType.totpLength, Data([6]))
        return b
    }()

    @Test func encodings() {
        var e = Entry(title: "x")
        e.makeAlias(of: base.uuid)
        #expect(e.password == "[[" + base.uuid.hex32 + "]]")
        #expect(e.password.count == 36)
        #expect(e.password == e.password.lowercased())
        #expect(e.kind == .alias(base: base.uuid))
        e.makeShortcut(of: base.uuid)
        #expect(e.password == "[~" + base.uuid.hex32 + "~]")
        #expect(e.kind == .shortcut(base: base.uuid))
        #expect(base.kind == .normal)

        // Upper-case hex is still a reference.
        e.password = "[[" + base.uuid.hex32.uppercased() + "]]"
        #expect(e.kind == .alias(base: base.uuid))
        // Anything malformed is an ordinary password.
        for p in ["[[" + String(base.uuid.hex32.dropLast()) + "]]", "[[" + base.uuid.hex32 + "~]",
                  "[~" + base.uuid.hex32 + "]]", "[[" + base.uuid.uuidString + "]]",
                  "[[zz" + String(base.uuid.hex32.dropFirst(2)) + "]]", "[Shortcut]", ""] {
            e.password = p
            #expect(e.kind == .normal, "\(p)")
        }
    }

    @Test func Alias() throws {
        var al = Entry(title: "alias")
        al.username = "alias-user"; al.notes = "alias-notes"; al.group = "Galias"
        al.url = "http://alias-url.com"; al.email = "email@alias.com"
        al.customFields = [CustomField(name: "PIN", value: "alias-pin")]
        al.makeAlias(of: base.uuid)
        al.twoFactorKey = "ODAVH3CHB2ZBAVON"
        al.setRaw(FieldType.totpTimeStep, Data([60]))
        al.setRaw(FieldType.totpLength, Data([8]))

        var db = PasswordDatabase()
        db.update(base); db.update(al)
        #expect(db.entries.count == 2)
        let al2 = try #require(db.entry(al.uuid))

        // Password should be from base:
        #expect(db.resolvedPassword(al2) == base.password)
        #expect(db.base(of: al2) == base)
        // Everything else is the alias's own:
        #expect(al2.title == "alias" && al2.username == "alias-user" && al2.notes == "alias-notes")
        #expect(al2.customFields == al.customFields)
        // Alias has its own TOTP configuration, so it (not base's) is used:
        let totp = try #require(al2.totp)
        #expect(totp.base32Secret == "ODAVH3CHB2ZBAVON")
        #expect(totp.timeStep == 60 && totp.digits == 8)
        #expect(try totp.codeString(at: Date(timeIntervalSince1970: 1696146173)).count == 8)

        #expect(db.dependents(of: base.uuid).map(\.uuid) == [al.uuid])
        #expect(db.dependents(of: al.uuid).isEmpty)
    }

    @Test func baseTotpParameters() throws {
        let t = try #require(base.totp)
        #expect(t == TOTPParameters(base32Secret: "YRUTW6JLVKRXEC7ZA7QMPXCGBSOO6HHT", digits: 6, timeStep: 30, startTime: 1_000_000, algorithm: 0))
        #expect(try !t.codeString(at: Date(timeIntervalSince1970: 1696145984)).isEmpty)
    }

    @Test func Shortcut() throws {
        var sc = Entry(title: "shortcut")
        sc.username = "sc-user"; sc.group = "sc-group"
        sc.makeShortcut(of: base.uuid)

        var db = PasswordDatabase()
        db.update(base); db.update(sc)
        #expect(db.entries.count == 2)
        let sc2 = try #require(db.entry(sc.uuid))
        #expect(sc2.kind == .shortcut(base: base.uuid))
        #expect(sc2.title == "shortcut" && sc2.username == "sc-user" && sc2.group == "sc-group")
        #expect(db.resolvedPassword(sc2) == base.password)
        #expect(db.base(of: sc2) == base)
        #expect(db.dependents(of: base.uuid).map(\.uuid) == [sc.uuid])
    }

    @Test func dependentsAndDanglingReferences() {
        var a1 = Entry(title: "a1"); a1.makeAlias(of: base.uuid)
        var a2 = Entry(title: "a2"); a2.makeAlias(of: base.uuid)
        var s1 = Entry(title: "s1"); s1.makeShortcut(of: base.uuid)
        var other = Entry(title: "other"); other.password = "pw"
        var db = PasswordDatabase()
        for e in [base, a1, other, a2, s1] { db.update(e) }
        #expect(Set(db.dependents(of: base.uuid).map(\.uuid)) == [a1.uuid, a2.uuid, s1.uuid])
        #expect(db.resolvedPassword(other) == "pw")
        #expect(db.base(of: other) == nil)

        // If the base isn't in the database the reference is "just an unusual
        // password" (formatV3 notes [3], [4]).
        db.remove(base.uuid)
        #expect(db.base(of: a1) == nil)
        #expect(db.resolvedPassword(a1) == a1.password)
        #expect(db.resolvedPassword(s1) == "[~" + base.uuid.hex32 + "~]")
    }

    @Test func referencesSurviveSave() throws {
        var al = Entry(title: "alias"); al.makeAlias(of: base.uuid)
        var db = PasswordDatabase()
        db.update(base); db.update(al)
        let data = try db.fileForSaving().write(passphrase: "p")
        let back = PasswordDatabase(file: try PWSV3File.read(data, passphrase: "p"))
        let al2 = try #require(back.entry(al.uuid))
        #expect(al2.kind == .alias(base: base.uuid))
        #expect(back.resolvedPassword(al2) == "base-password")
    }
}
