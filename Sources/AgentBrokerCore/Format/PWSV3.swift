// Reader/writer for the Password Safe V3 database format (docs/formatV3.txt
// in the upstream repository):
//
//   TAG|SALT|ITER|H(P')|B1|B2|B3|B4|IV|HDR|R1|R2|...|Rn|EOF|HMAC
//
// This layer works purely in raw typed fields, so every field (including ones
// this app doesn't understand) survives a load/save round trip unchanged.

import CryptoKit
import Foundation

public struct RawField: Equatable, Hashable, Sendable {
    public var type: UInt8
    public var data: Data
    public init(type: UInt8, data: Data) { self.type = type; self.data = data }
}

public enum PWSError: Error, Equatable, Sendable, LocalizedError {
    case notPasswordSafe3
    case truncated
    case wrongPassphrase
    case unsupportedVersion(UInt8)
    case corrupt(String)
    /// Decryption succeeded but the HMAC didn't match: the file was modified
    /// or damaged after it was written.
    case integrityCheckFailed
    case fileChangedOnDisk
    case locked(by: String)
    case verificationFailed(String)
    case io(String)

    public var errorDescription: String? {
        switch self {
        case .notPasswordSafe3: "This isn't a Password Safe database."
        case .truncated: "The database file is truncated."
        case .wrongPassphrase: "Incorrect master password."
        case .unsupportedVersion(let v): "Unsupported database format version (major \(v))."
        case .corrupt(let why): "The database is damaged: \(why)."
        case .integrityCheckFailed: "The database failed its integrity check (HMAC mismatch). It may have been damaged or tampered with."
        case .fileChangedOnDisk: "The database was changed on disk by another program since it was opened."
        case .locked(let by): "The database is locked by \(by)."
        case .verificationFailed(let why): "The newly written file failed verification (\(why)); the original was left untouched."
        case .io(let why): why
        }
    }
}

public enum HeaderFieldType {
    public static let version: UInt8 = 0x00
    public static let uuid: UInt8 = 0x01
    public static let nonDefaultPrefs: UInt8 = 0x02
    public static let treeDisplayStatus: UInt8 = 0x03
    public static let lastSaveTime: UInt8 = 0x04
    public static let lastSaveUserHost: UInt8 = 0x05
    public static let lastSaveApp: UInt8 = 0x06
    public static let lastSaveUser: UInt8 = 0x07
    public static let lastSaveHost: UInt8 = 0x08
    public static let dbName: UInt8 = 0x09
    public static let dbDescription: UInt8 = 0x0a
    public static let filters: UInt8 = 0x0b
    public static let recentlyUsed: UInt8 = 0x0f
    public static let passwordPolicies: UInt8 = 0x10
    public static let emptyGroup: UInt8 = 0x11
    public static let yubiSK: UInt8 = 0x12
    public static let lastMasterPasswordChange: UInt8 = 0x13
    public static let end: UInt8 = 0xff
}

/// A decoded V3 database at the raw-field level.
public struct PWSV3File: Equatable, Sendable {
    /// Header fields in file order, excluding the END field.
    public var header: [RawField]
    /// Records, each a list of fields in file order, excluding END.
    public var records: [[RawField]]
    /// Key-stretching iterations read from (or to be written to) the file.
    public var iterations: UInt32

    public static let tag: [UInt8] = Array("PWS3".utf8)
    public static let terminalBlock: [UInt8] = Array("PWS3-EOFPWS3-EOF".utf8)
    public static let minIterations: UInt32 = 262_144
    /// Upstream MAX_USABLE_HASH_ITERS (1 << 25) with headroom.
    public static let maxIterations: UInt32 = 1 << 26
    /// Format version written: 0x0311 (little-endian 0x11, 0x03).
    public static let formatVersion: UInt16 = 0x0311
    static let minFileLength = 232

    public init(header: [RawField], records: [[RawField]], iterations: UInt32 = PWSV3File.minIterations) {
        self.header = header; self.records = records; self.iterations = iterations
    }

    // MARK: - Reading

    /// Cheap check: correct tag and passphrase, without decrypting the body.
    public static func checkPassphrase(_ data: Data, passphrase: String) throws(PWSError) {
        _ = try preamble(Array(data), passphrase: passphrase)
    }

    private static func preamble(_ bytes: [UInt8], passphrase: String) throws(PWSError) -> (stretched: [UInt8], iter: UInt32) {
        guard bytes.count >= 4, Array(bytes[0..<4]) == tag else { throw .notPasswordSafe3 }
        guard bytes.count >= minFileLength else { throw .truncated }
        let salt = Array(bytes[4..<36])
        let iter = readUInt32(bytes, 36)
        // Unauthenticated work factor: refuse absurd values (upstream's usable max is 2^25)
        // rather than freezing for hours on a crafted file.
        guard iter <= PWSV3File.maxIterations else { throw .corrupt("key-stretching iteration count \(iter) is unreasonably large") }
        var pass = Array(passphrase.utf8)
        defer { pass.wipe() }
        let p = KeyStretch.stretch(passphrase: pass, salt: salt, iterations: iter)
        guard KeyStretch.sha256(p) == Array(bytes[40..<72]) else { throw .wrongPassphrase }
        return (p, iter)
    }

    public static func read(_ data: Data, passphrase: String) throws(PWSError) -> PWSV3File {
        let bytes = Array(data)
        var (pPrime, iter) = try preamble(bytes, passphrase: passphrase)
        defer { pPrime.wipe() }

        let ecb: Twofish
        do { ecb = try Twofish(key: pPrime) } catch { throw .corrupt("key setup") }
        var k = ecb.decrypt(block: Array(bytes[72..<88])) + ecb.decrypt(block: Array(bytes[88..<104]))
        var l = ecb.decrypt(block: Array(bytes[104..<120])) + ecb.decrypt(block: Array(bytes[120..<136]))
        defer { k.wipe(); l.wipe() }
        var iv = Array(bytes[136..<152])

        let cipher: Twofish
        do { cipher = try Twofish(key: k) } catch { throw .corrupt("key setup") }
        var hmac = HMAC<SHA256>(key: SymmetricKey(data: l))

        // Locate the EOF marker: it sits in the last 48 bytes (EOF block + 32-byte HMAC).
        let eofOffset = bytes.count - 48
        guard eofOffset >= 152, Array(bytes[eofOffset..<(eofOffset + 16)]) == terminalBlock else {
            throw .truncated
        }
        guard (eofOffset - 152) % 16 == 0 else { throw .corrupt("encrypted body isn't a whole number of blocks") }

        var pos = 152
        var block = [UInt8](repeating: 0, count: 16)

        func nextBlock() throws(PWSError) -> [UInt8] {
            guard pos + 16 <= eofOffset else { throw .truncated }
            let ct = Array(bytes[pos..<(pos + 16)])
            block = cipher.decrypt(block: ct)
            for i in 0..<16 { block[i] ^= iv[i] }
            iv = ct
            pos += 16
            return block
        }

        func readField() throws(PWSError) -> RawField? {
            if pos == eofOffset { return nil }
            var first = try nextBlock()
            defer { first.wipe() }
            let length = Int(readUInt32(first, 0))
            let type = first[4]
            guard length <= eofOffset - pos + 11 else { throw .corrupt("field length \(length) exceeds file size") }
            var value = [UInt8]()
            value.reserveCapacity(length)
            value.append(contentsOf: first[5..<(5 + min(length, 11))])
            while value.count < length {
                var b = try nextBlock()
                value.append(contentsOf: b[0..<min(16, length - value.count)])
                b.wipe()
            }
            hmac.update(data: value)
            let f = RawField(type: type, data: Data(value))
            value.wipe()
            return f
        }

        // Header
        var header: [RawField] = []
        var sawEnd = false
        while let f = try readField() {
            if f.type == HeaderFieldType.end { sawEnd = true; break }
            header.append(f)
        }
        guard sawEnd else { throw .corrupt("header has no END field") }
        guard let ver = header.first, ver.type == HeaderFieldType.version, ver.data.count >= 2 else {
            throw .corrupt("header doesn't start with a version field")
        }
        guard ver.data[ver.data.startIndex + 1] == 0x03 else { throw .unsupportedVersion(ver.data[ver.data.startIndex + 1]) }

        // Records
        var records: [[RawField]] = []
        var current: [RawField] = []
        while let f = try readField() {
            if f.type == 0xff {
                records.append(current); current = []
            } else {
                current.append(f)
            }
        }
        guard current.isEmpty else { throw .corrupt("last record has no END field") }

        let expected = Array(bytes[(eofOffset + 16)..<(eofOffset + 48)])
        guard Array(hmac.finalize()) == expected else { throw .integrityCheckFailed }

        return PWSV3File(header: header, records: records, iterations: iter)
    }

    // MARK: - Writing

    /// Serialises the database with fresh salt, keys and IV. Iterations below
    /// the current minimum are raised to it, matching upstream behaviour.
    public func write(passphrase: String) throws(PWSError) -> Data {
        let iter = max(iterations, PWSV3File.minIterations)
        var out = [UInt8]()
        out.reserveCapacity(1024)
        out += PWSV3File.tag
        let salt = SecureRandom.bytes(32)
        out += salt
        appendUInt32(&out, iter)
        var pass = Array(passphrase.utf8)
        var pPrime = KeyStretch.stretch(passphrase: pass, salt: salt, iterations: iter)
        pass.wipe()
        defer { pPrime.wipe() }
        out += KeyStretch.sha256(pPrime)

        var k = SecureRandom.bytes(32), l = SecureRandom.bytes(32)
        defer { k.wipe(); l.wipe() }
        let ecb: Twofish, cipher: Twofish
        do { ecb = try Twofish(key: pPrime); cipher = try Twofish(key: k) } catch { throw .corrupt("key setup") }
        out += ecb.encrypt(block: Array(k[0..<16])) + ecb.encrypt(block: Array(k[16..<32]))
        out += ecb.encrypt(block: Array(l[0..<16])) + ecb.encrypt(block: Array(l[16..<32]))
        var iv = SecureRandom.bytes(16)
        out += iv

        var hmac = HMAC<SHA256>(key: SymmetricKey(data: l))

        func encryptBlock(_ plain: inout [UInt8]) {
            for i in 0..<16 { plain[i] ^= iv[i] }
            iv = cipher.encrypt(block: plain)
            out += iv
            plain.wipe()
        }

        func writeField(_ type: UInt8, _ data: Data) {
            let value = Array(data)
            hmac.update(data: value)
            var first = SecureRandom.bytes(16)
            first[0] = UInt8(truncatingIfNeeded: value.count)
            first[1] = UInt8(truncatingIfNeeded: value.count >> 8)
            first[2] = UInt8(truncatingIfNeeded: value.count >> 16)
            first[3] = UInt8(truncatingIfNeeded: value.count >> 24)
            first[4] = type
            let n1 = min(value.count, 11)
            for i in 0..<n1 { first[5 + i] = value[i] }
            encryptBlock(&first)
            var idx = n1
            while idx < value.count {
                var b = SecureRandom.bytes(16)
                let n = min(16, value.count - idx)
                for i in 0..<n { b[i] = value[idx + i] }
                encryptBlock(&b)
                idx += n
            }
        }

        // The version field must come first.
        var ver = RawField(type: HeaderFieldType.version, data: Data([UInt8(PWSV3File.formatVersion & 0xff), UInt8(PWSV3File.formatVersion >> 8)]))
        if let existing = header.first(where: { $0.type == HeaderFieldType.version }), existing.data.count == 2,
           UInt16(existing.data[existing.data.startIndex]) | UInt16(existing.data[existing.data.startIndex + 1]) << 8 > PWSV3File.formatVersion {
            ver = existing // never downgrade a newer minor version
        }
        writeField(ver.type, ver.data)
        for f in header where f.type != HeaderFieldType.version && f.type != HeaderFieldType.end {
            writeField(f.type, f.data)
        }
        writeField(HeaderFieldType.end, Data())

        for record in records {
            // UUID first, as upstream does.
            for f in record where f.type == FieldType.uuid { writeField(f.type, f.data) }
            for f in record where f.type != FieldType.uuid && f.type != 0xff { writeField(f.type, f.data) }
            writeField(0xff, Data())
        }

        out += PWSV3File.terminalBlock
        out += Array(hmac.finalize())
        return Data(out)
    }
}

@inline(__always) func readUInt32(_ b: [UInt8], _ o: Int) -> UInt32 {
    UInt32(b[o]) | UInt32(b[o+1]) << 8 | UInt32(b[o+2]) << 16 | UInt32(b[o+3]) << 24
}

@inline(__always) func appendUInt32(_ out: inout [UInt8], _ v: UInt32) {
    out += [UInt8(truncatingIfNeeded: v), UInt8(truncatingIfNeeded: v >> 8), UInt8(truncatingIfNeeded: v >> 16), UInt8(truncatingIfNeeded: v >> 24)]
}
