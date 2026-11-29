// The legacy V1 (1.x) and V2 formats, as upstream's PWSfileV1V2.cpp writes
// them for File › Export To › V1.x / V2 (docs/formatV1.txt, formatV2.txt):
//
//   RND(8)|H(RND)(20)|SALT(20)|IP(8)|fields...
//
// Fields are Blowfish-CBC (8-byte blocks) under the key SHA1(passphrase|SALT):
// a length block (32-bit length, type byte, random padding) followed by the
// data rounded up to whole blocks; an empty field still takes one block. A V1
// record is three fields (name = [group.]title U+00AD user, password, notes);
// a V2 file starts with a V1-style header record and its records are typed
// fields ending in END. URL and AutoType are merged into the notes.
//
// Text is written in `encoding`: upstream converts with the C library's
// locale (Windows: the ANSI code page) for the text and the cipher key, but
// always UTF-8 for the passphrase hash. The default is UTF-8, matching upstream
// on macOS and Linux in a UTF-8 locale; Windows-1252 matches the Windows app
// in a Western-European locale.
//
// One deliberate difference: the last data block of a field is padded with
// zeros, where upstream pads with random bytes. Upstream's macOS/Linux reader
// converts text with mbstowcs, which runs to the first NUL and so picks up
// random padding; zero padding lets it read these files correctly (and the
// Windows reader, which uses the field length, reads either).

import CryptoKit
import Foundation

public enum PWSV1V2 {
    public enum Version: Sendable, Equatable { case v1, v2 }

    public enum Encoding: Sendable, Equatable {
        case utf8, windows1252
        func bytes(_ s: String) -> [UInt8] {
            switch self {
            case .utf8: Array(s.utf8)
            case .windows1252: Array(s.data(using: .windowsCP1252, allowLossyConversion: true) ?? Data(s.utf8))
            }
        }
        func string(_ b: [UInt8]) -> String {
            switch self {
            case .utf8: String(decoding: b, as: UTF8.self)
            case .windows1252: String(data: Data(b), encoding: .windowsCP1252) ?? String(decoding: b, as: UTF8.self)
            }
        }
    }

    /// PWSfileV1V2::V2ItemName and VersionString.
    static let v2HeaderName = " !!!Version 2 File Format!!! Upgrade to PasswordSafe 2.0 or later"
    static let v2VersionString = "2.0"
    static let splitChar: Character = "\u{AD}"   // SPLTCHR
    static let defaultUserChar: Character = "\u{A0}" // DEFUSERCHR
    static let autotypeLabel = "autotype:"         // IDSC_AUTOTYPE

    /// One record as read back.
    public struct Record: Equatable, Sendable {
        public var uuid: UUID?
        public var group = "", title = "", username = "", password = "", notes = "", url = "", autotype = ""
    }

    // MARK: Crypto helpers

    /// SHA-1 of `data` starting from `state` (normally the standard IV).
    static func sha1(_ data: [UInt8], state initial: [UInt32] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]) -> [UInt8] {
        var h = initial
        var msg = data
        let bitLen = UInt64(data.count) * 8
        msg.append(0x80)
        while msg.count % 64 != 56 { msg.append(0) }
        for i in (0..<8).reversed() { msg.append(UInt8(truncatingIfNeeded: bitLen >> (8 * UInt64(i)))) }
        var w = [UInt32](repeating: 0, count: 80)
        for chunk in stride(from: 0, to: msg.count, by: 64) {
            for i in 0..<16 {
                let o = chunk + 4 * i
                w[i] = UInt32(msg[o]) << 24 | UInt32(msg[o + 1]) << 16 | UInt32(msg[o + 2]) << 8 | UInt32(msg[o + 3])
            }
            for i in 16..<80 { let x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]; w[i] = x << 1 | x >> 31 }
            var a = h[0], b = h[1], c = h[2], d = h[3], e = h[4]
            for i in 0..<80 {
                let f: UInt32, k: UInt32
                switch i {
                case 0..<20: f = (b & c) | (~b & d); k = 0x5A827999
                case 20..<40: f = b ^ c ^ d; k = 0x6ED9EBA1
                case 40..<60: f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC
                default: f = b ^ c ^ d; k = 0xCA62C1D6
                }
                let t = (a << 5 | a >> 27) &+ f &+ e &+ k &+ w[i]
                e = d; d = c; c = b << 30 | b >> 2; b = a; a = t
            }
            h[0] &+= a; h[1] &+= b; h[2] &+= c; h[3] &+= d; h[4] &+= e
        }
        return h.flatMap { v in (0..<4).map { UInt8(truncatingIfNeeded: v >> (24 - 8 * UInt32($0))) } }
    }

    /// Util.cpp GenRandhash. Its second hash continues on the SHA1 context the
    /// first Final() zeroed (state and count all 0), so it is SHA-1 from an
    /// all-zero IV.
    static func randHash(passphrase: String, stuff: [UInt8]) -> [UInt8] {
        precondition(stuff.count == 10)
        var pass = Array(passphrase.utf8) // ConvertPasskey: UTF-8
        defer { pass.wipe() }
        var tempSalt = sha1(stuff + pass)
        defer { tempSalt.wipe() }
        let bf = try! Blowfish(key: tempSalt)
        var buf = stuff
        for _ in 0..<1000 { buf.replaceSubrange(0..<8, with: bf.encrypt(block: Array(buf[0..<8]))) }
        return sha1(buf, state: [0, 0, 0, 0, 0])
    }

    static func fileCipher(passphrase: String, salt: [UInt8], encoding: Encoding) -> Blowfish {
        var pass = encoding.bytes(passphrase)
        defer { pass.wipe() }
        var key = sha1(pass + salt) // makeFish<BlowFish, SHA1>
        defer { key.wipe() }
        return try! Blowfish(key: key)
    }

    // MARK: Writing

    /// The records upstream's PWScore::WriteFile writes for V1/V2: entries in
    /// UUID order, aliases with their base's password, shortcuts left out.
    public static func exportedEntries(_ db: PasswordDatabase) -> [Entry] {
        db.entries.sorted { $0.uuid.bytes.lexicographicallyPrecedes($1.uuid.bytes) }.compactMap { e in
            switch e.kind {
            case .shortcut: return nil
            case .alias:
                var c = e; c.password = db.resolvedPassword(e); return c
            case .normal: return e
            }
        }
    }

    /// ReMergeNotes: notes, then the URL and "autotype:" + AutoType on their own lines.
    static func mergedNotes(_ e: Entry) -> String {
        var n = e.notes
        if !e.url.isEmpty { n += "\r\n" + e.url }
        if !e.autotype.isEmpty { n += "\r\n" + autotypeLabel + e.autotype }
        return n
    }

    public static func write(_ db: PasswordDatabase, version: Version, passphrase: String, encoding: Encoding = .utf8) -> Data {
        var out = [UInt8]()
        var stuff = SecureRandom.bytes(8) + [0, 0]
        out += stuff[0..<8]
        out += randHash(passphrase: passphrase, stuff: stuff)
        stuff.wipe()
        let salt = SecureRandom.bytes(20)
        out += salt
        var iv = SecureRandom.bytes(8)
        out += iv
        let bf = fileCipher(passphrase: passphrase, salt: salt, encoding: encoding)

        func encrypt(_ plain: inout [UInt8]) {
            for i in 0..<8 { plain[i] ^= iv[i] }
            iv = bf.encrypt(block: plain)
            out += iv
            plain.wipe()
        }
        func field(_ type: UInt8, _ value: [UInt8]) {
            var first = SecureRandom.bytes(8)
            first[0] = UInt8(truncatingIfNeeded: value.count); first[1] = UInt8(truncatingIfNeeded: value.count >> 8)
            first[2] = UInt8(truncatingIfNeeded: value.count >> 16); first[3] = UInt8(truncatingIfNeeded: value.count >> 24)
            first[4] = type
            encrypt(&first)
            if value.isEmpty { var b = SecureRandom.bytes(8); encrypt(&b); return }
            for off in stride(from: 0, to: value.count, by: 8) {
                var b = [UInt8](repeating: 0, count: 8) // zero padding: see the file comment
                for i in 0..<min(8, value.count - off) { b[i] = value[off + i] }
                encrypt(&b)
            }
        }
        func text(_ type: UInt8, _ s: String) {
            var b = encoding.bytes(s); field(type, b); b.wipe()
        }
        func v1Record(name: String, password: String, notes: String) {
            // 1.x ignores the type byte, so upstream writes a random one for the name.
            text(SecureRandom.bytes(1)[0], name)
            text(FieldType.password, password)
            text(FieldType.notes, notes)
        }

        if version == .v2 { v1Record(name: v2HeaderName, password: v2VersionString, notes: db.preferencesString) }
        for e in exportedEntries(db) {
            switch version {
            case .v1:
                let title = e.group.isEmpty ? e.title : e.group + "." + e.title
                v1Record(name: title + String(splitChar) + e.username, password: e.password, notes: mergedNotes(e))
            case .v2:
                field(FieldType.uuid, e.uuid.bytes)
                text(FieldType.group, e.group)
                text(FieldType.title, e.title)
                text(FieldType.user, e.username)
                text(FieldType.password, e.password)
                text(FieldType.notes, mergedNotes(e))
                text(FieldType.end, "")
            }
        }
        return Data(out)
    }

    // MARK: Reading

    /// Reads a V1 or V2 file (V2 if it starts with the V2 header record).
    /// Returns the version, the V2 header's preferences string and the records.
    public static func read(_ data: Data, passphrase: String, encoding: Encoding = .utf8) throws(PWSError)
        -> (version: Version, preferences: String, records: [Record]) {
        let b = Array(data)
        guard b.count >= 56 else { throw .truncated }
        let stuff = Array(b[0..<8]) + [0, 0]
        guard randHash(passphrase: passphrase, stuff: stuff) == Array(b[8..<28]) else { throw .wrongPassphrase }
        let bf = fileCipher(passphrase: passphrase, salt: Array(b[28..<48]), encoding: encoding)
        var iv = Array(b[48..<56])
        var pos = 56

        func block() throws(PWSError) -> [UInt8] {
            guard pos + 8 <= b.count else { throw .truncated }
            let ct = Array(b[pos..<(pos + 8)])
            var p = bf.decrypt(block: ct)
            for i in 0..<8 { p[i] ^= iv[i] }
            iv = ct; pos += 8
            return p
        }
        func field() throws(PWSError) -> (type: UInt8, data: [UInt8])? {
            if pos == b.count { return nil }
            let first = try block()
            let len = Int(readUInt32(first, 0))
            guard len <= b.count - pos else { throw .corrupt("field length \(len) exceeds file size") }
            var v = [UInt8]()
            if len == 0 { _ = try block() }
            while v.count < len { let x = try block(); v += x[0..<min(8, len - v.count)] }
            return (first[4], v)
        }
        func v1Record() throws(PWSError) -> (String, String, String)? {
            guard let n = try field() else { return nil }
            guard let p = try field(), let no = try field() else { throw .truncated }
            return (encoding.string(n.data), encoding.string(p.data), encoding.string(no.data))
        }

        var version = Version.v1, prefs = "", records: [Record] = []
        let start = (pos, iv)
        if let (_, pw, notes) = try v1Record(), pw == v2VersionString || pw == "pre-2.0" {
            version = .v2; prefs = notes
        } else {
            (pos, iv) = start
        }
        switch version {
        case .v1:
            while let (name, pw, notes) = try v1Record() {
                var r = Record()
                if let i = name.firstIndex(of: defaultUserChar) { r.title = String(name[..<i]) }
                else if let i = name.firstIndex(of: splitChar) { r.title = String(name[..<i]); r.username = String(name[name.index(after: i)...]) }
                else { r.title = name }
                r.password = pw; r.notes = notes
                records.append(r)
            }
        case .v2:
            var r = Record(), any = false
            while let f = try field() {
                any = true
                let s = encoding.string(f.data)
                switch f.type {
                case FieldType.uuid: if f.data.count == 16 { r.uuid = UUID(bytes: f.data) }
                case FieldType.group: r.group = s
                case FieldType.title: r.title = s
                case FieldType.user: r.username = s
                case FieldType.password: r.password = s
                case FieldType.notes: r.notes = s
                case FieldType.url: r.url = s
                case FieldType.end: records.append(r); r = Record(); any = false
                default: break
                }
            }
            if any { throw .corrupt("last record has no END field") }
        }
        return (version, prefs, records)
    }
}
