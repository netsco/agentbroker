// V1/V2 export (upstream PWSfileV1V2.cpp, as File › Export To › V1.x / V2
// writes it), read back with the Swift reader. Cross-checked against the
// upstream reader in Tests/Interop/crosscheck.py.
import CryptoKit
import Foundation
import Testing
@testable import PasswordSafeCore

private let passphrase = "Old ✓ format"

@Suite struct FileV1V2Tests {
    func sampleDB() -> PasswordDatabase {
        var db = PasswordDatabase()
        db.preferencesString = "B 1 1 I 2 17 "
        var a = Entry(title: "Mail"); a.group = "Internet.Web"; a.username = "bob"; a.password = "s3cr€t"
        a.notes = "line one\r\nline two"; a.url = "https://mail.example"; a.autotype = "\\u\\t\\p\\n"
        var b = Entry(title: "No user"); b.password = "x"
        var alias = Entry(title: "Alias"); alias.makeAlias(of: a.uuid)
        var sc = Entry(title: "Shortcut"); sc.makeShortcut(of: a.uuid)
        var empty = Entry(title: "Empty password")
        empty.username = "u"
        db.entries = [a, b, alias, sc, empty]
        return db
    }

    @Test func sha1MatchesCryptoKit() {
        for n in [0, 1, 10, 55, 56, 63, 64, 65, 200] {
            let d = (0..<n).map { UInt8($0 & 0xff) }
            #expect(PWSV1V2.sha1(d) == Array(Insecure.SHA1.hash(data: d)))
        }
    }

    @Test func v2RoundTrip() throws {
        let db = sampleDB()
        let data = PWSV1V2.write(db, version: .v2, passphrase: passphrase)
        #expect(data.count % 8 == 0)
        #expect(throws: PWSError.wrongPassphrase) { try PWSV1V2.read(data, passphrase: "nope") }
        let (v, prefs, recs) = try PWSV1V2.read(data, passphrase: passphrase)
        #expect(v == .v2 && prefs == "B 1 1 I 2 17 ")
        let exported = PWSV1V2.exportedEntries(db)
        #expect(exported.count == 4) // no shortcut
        #expect(recs.map(\.uuid) == exported.map(\.uuid))
        let mail = try #require(recs.first { $0.title == "Mail" })
        #expect(mail.group == "Internet.Web" && mail.username == "bob" && mail.password == "s3cr€t")
        #expect(mail.notes == "line one\r\nline two\r\nhttps://mail.example\r\nautotype:\\u\\t\\p\\n")
        #expect(recs.first { $0.title == "Alias" }?.password == "s3cr€t")
        #expect(recs.first { $0.title == "Empty password" }?.password == "")
    }

    @Test func v1RoundTrip() throws {
        let db = sampleDB()
        for enc in [PWSV1V2.Encoding.utf8, .windows1252] {
            let data = PWSV1V2.write(db, version: .v1, passphrase: passphrase, encoding: enc)
            let (v, _, recs) = try PWSV1V2.read(data, passphrase: passphrase, encoding: enc)
            #expect(v == .v1)
            #expect(recs.count == 4)
            let mail = try #require(recs.first { $0.title == "Internet.Web.Mail" })
            #expect(mail.username == "bob" && mail.password == "s3cr€t" && mail.uuid == nil)
            #expect(recs.first { $0.title == "No user" }?.username == "")
        }
    }

    @Test func emptyDatabase() throws {
        let data = PWSV1V2.write(PasswordDatabase(), version: .v1, passphrase: passphrase)
        #expect(data.count == 56)
        #expect(try PWSV1V2.read(data, passphrase: passphrase).records.isEmpty)
    }
}
