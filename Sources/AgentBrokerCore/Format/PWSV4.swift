// Reader/writer for the (experimental) Password Safe V4 format, as upstream's
// PWSfileV4.cpp and ItemAtt.cpp implement it (docs/formatV4.txt):
//
//   Nonce|KB1|...|KBn|endKB|IV|HDR|R1|R2|...|Rn|HMAC
//
// KBi = SALT|ITER|KW(Pi',K)|KW(Pi',L), with Pi' = PBKDF2-SHA256(passphrase,
// SALT, ITER) and KW the RFC 3394 key wrap under Twofish(Pi'). endKB =
// SHA256(Nonce)|HMAC(L, KB1..KBn|SHA256(Nonce)). Fields are Twofish-CBC under K
// as in V3, but the HMAC covers type, 32-bit length and data of every field.
// There's no EOF block: the body ends 32 bytes (the HMAC) before end of file.
//
// Attachment records (first field 0x60) carry their content out of band: the
// CONTENT field holds only the content length, and is followed directly by the
// content, CBC-encrypted under the record's own key (ATTEK) and IV (ATTIV),
// outside both the K chain and the database HMAC. CONTENTHMAC (HMAC-SHA256
// under ATTAK over the unpadded content) continues the K chain from the
// CONTENT length block.
//
// Like PWSV3File this works at the raw-field level, so unknown fields survive.
// Where upstream's code and the spec disagree, this follows the code.

import CryptoKit
import Foundation

/// Field types of V4 attachment records (formatV4.txt 3.4.1; ItemAtt.h).
public enum AttachmentFieldType {
    public static let uuid: UInt8 = 0x60
    public static let title: UInt8 = 0x61
    public static let ctime: UInt8 = 0x62
    public static let mediaType: UInt8 = 0x63
    public static let fileName: UInt8 = 0x64
    public static let filePath: UInt8 = 0x65
    public static let fileCTime: UInt8 = 0x66
    public static let fileMTime: UInt8 = 0x67
    public static let fileATime: UInt8 = 0x68
    public static let encryptionKey: UInt8 = 0x70
    public static let authenticationKey: UInt8 = 0x71
    public static let iv: UInt8 = 0x72
    public static let content: UInt8 = 0x73
    public static let contentHMAC: UInt8 = 0x74

    /// START_ATT..<LAST_ATT: a record containing any of these is an attachment.
    public static let range: ClosedRange<UInt8> = 0x60...0x74
    static let cryptoFields: Set<UInt8> = [encryptionKey, authenticationKey, iv, content, contentHMAC]
}

/// V4-only record field types (formatV4.txt 3.3).
public enum V4FieldType {
    public static let attRef: UInt8 = 0x1a
    public static let baseUUID: UInt8 = 0x41
    public static let aliasUUID: UInt8 = 0x42
    public static let shortcutUUID: UInt8 = 0x43
}

/// An attachment record: its non-cryptographic fields in file order (ATTUUID
/// first, unknown fields included) and the decrypted content. The per-record
/// keys, IV and content HMAC are regenerated on every write, as upstream does.
public struct PWSV4AttachmentRecord: Equatable, Hashable, Sendable {
    public var fields: [RawField]
    public var content: Data
    public init(fields: [RawField], content: Data) { self.fields = fields; self.content = content }
}

/// One key block: SALT|ITER|KW(P',K)|KW(P',L).
public struct PWSV4KeyBlock: Equatable, Hashable, Sendable {
    public var salt: [UInt8]
    public var iterations: UInt32
    public var wrappedK: [UInt8]
    public var wrappedL: [UInt8]
    static let length = 32 + 4 + 40 + 40

    var bytes: [UInt8] {
        var b = salt; appendUInt32(&b, iterations); return b + wrappedK + wrappedL
    }

    static func stretch(_ passphrase: String, salt: [UInt8], iterations: UInt32) -> [UInt8] {
        var pass = Array(passphrase.utf8)
        defer { pass.wipe() }
        return PBKDF2.sha256(password: pass, salt: salt, iterations: iterations)
    }

    /// K and L if `passphrase` unwraps this block.
    func keys(_ passphrase: String) -> (k: [UInt8], l: [UInt8])? {
        guard iterations <= PWSV3File.maxIterations else { return nil } // unauthenticated work factor
        var p = Self.stretch(passphrase, salt: salt, iterations: iterations)
        defer { p.wipe() }
        guard let fish = try? Twofish(key: p) else { return nil }
        let kw = KeyWrap(fish)
        guard let k = kw.unwrap(wrappedK) else { return nil }
        guard let l = kw.unwrap(wrappedL) else { var k = k; k.wipe(); return nil }
        return (k, l)
    }

    static func make(k: [UInt8], l: [UInt8], passphrase: String, iterations: UInt32) -> PWSV4KeyBlock {
        let salt = SecureRandom.bytes(32)
        var p = stretch(passphrase, salt: salt, iterations: iterations)
        defer { p.wipe() }
        let kw = KeyWrap(try! Twofish(key: p))
        return PWSV4KeyBlock(salt: salt, iterations: iterations, wrappedK: kw.wrap(k), wrappedL: kw.wrap(l))
    }
}

/// The key blocks of a V4 file (upstream PWSfileV4::CKeyBlocks). Every block
/// wraps the same K and L, each under its own passphrase, so a database can
/// have several independent master passwords.
public struct PWSV4KeyBlocks: Equatable, Hashable, Sendable {
    public var blocks: [PWSV4KeyBlock]
    public init(_ blocks: [PWSV4KeyBlock] = []) { self.blocks = blocks }

    public var isEmpty: Bool { blocks.isEmpty }
    public var count: Int { blocks.count }

    /// The first block `passphrase` opens, with its K and L.
    func find(_ passphrase: String) -> (index: Int, k: [UInt8], l: [UInt8])? {
        for (i, b) in blocks.enumerated() { if let (k, l) = b.keys(passphrase) { return (i, k, l) } }
        return nil
    }

    public func opens(with passphrase: String) -> Bool { find(passphrase) != nil }

    /// Adds a block for `newPassphrase`. With no blocks yet, fresh K and L are
    /// generated and wrapped under `currentPassphrase` (as upstream does);
    /// otherwise K and L come from the block `currentPassphrase` opens.
    @discardableResult
    public mutating func addKeyBlock(current currentPassphrase: String, new newPassphrase: String,
                                     iterations: UInt32 = PWSV4File.minIterations) -> Bool {
        if blocks.isEmpty {
            var k = SecureRandom.bytes(32), l = SecureRandom.bytes(32)
            defer { k.wipe(); l.wipe() }
            blocks.append(.make(k: k, l: l, passphrase: currentPassphrase, iterations: iterations))
            return true
        }
        guard var (_, k, l) = find(currentPassphrase) else { return false }
        defer { k.wipe(); l.wipe() }
        blocks.append(.make(k: k, l: l, passphrase: newPassphrase, iterations: iterations))
        return true
    }

    /// Removes the blocks `passphrase` opens. Fails if that would leave none,
    /// or if no block matches.
    @discardableResult
    public mutating func removeKeyBlock(_ passphrase: String) -> Bool {
        guard blocks.count > 1 else { return false }
        let before = blocks.count
        blocks.removeAll { $0.keys(passphrase) != nil }
        return blocks.count != before
    }

    /// Re-wraps the block `old` opens under `new`, leaving the others alone.
    @discardableResult
    public mutating func changePassphrase(old: String, new: String, iterations: UInt32? = nil) -> Bool {
        guard var (i, k, l) = find(old) else { return false }
        defer { k.wipe(); l.wipe() }
        blocks[i] = .make(k: k, l: l, passphrase: new, iterations: max(iterations ?? blocks[i].iterations, PWSV4File.minIterations))
        return true
    }
}

/// A decoded V4 database at the raw-field level.
public struct PWSV4File: Equatable, Sendable {
    /// Header fields in file order, excluding END.
    public var header: [RawField]
    /// Entry records (everything but attachments), each excluding END.
    public var records: [[RawField]]
    /// Attachment records.
    public var attachments: [PWSV4AttachmentRecord]
    /// ITER of the key block in use: the on-disk PBKDF2 count, which upstream
    /// reports multiplied by `hashFactor`.
    public var iterations: UInt32
    /// The key blocks read (or to write). On write, if `passphrase` opens one
    /// of them, all are written and K and L are kept; otherwise a single new
    /// block with fresh K and L replaces them.
    public var keyBlocks: PWSV4KeyBlocks

    /// PWSfileV4::HASH_FACTOR: one PBKDF2 iteration counts as 7 V3 ones.
    public static let hashFactor: UInt32 = 7
    /// MIN_HASH_ITERATIONS / HASH_FACTOR.
    public static let minIterations: UInt32 = PWSV3File.minIterations / hashFactor
    /// Format version written: 0x0402.
    public static let formatVersion: UInt16 = 0x0402
    static let minFileLength = 232

    public init(header: [RawField], records: [[RawField]], attachments: [PWSV4AttachmentRecord] = [],
                iterations: UInt32 = PWSV4File.minIterations, keyBlocks: PWSV4KeyBlocks = PWSV4KeyBlocks()) {
        self.header = header; self.records = records; self.attachments = attachments
        self.iterations = iterations; self.keyBlocks = keyBlocks
    }

    // MARK: - Reading

    /// Key blocks and the offset just past them (at endKB), or nil if the data
    /// isn't structured as a V4 file. Needs no passphrase: the key blocks end
    /// where SHA256(nonce) appears.
    static func scanKeyBlocks(_ bytes: [UInt8]) -> (blocks: [PWSV4KeyBlock], end: Int)? {
        guard bytes.count >= 32 else { return nil }
        let hnonce = KeyStretch.sha256(Array(bytes[0..<32]))
        var pos = 32
        var blocks: [PWSV4KeyBlock] = []
        repeat {
            guard pos + PWSV4KeyBlock.length + 32 <= bytes.count else { return nil }
            blocks.append(PWSV4KeyBlock(salt: Array(bytes[pos..<(pos + 32)]), iterations: readUInt32(bytes, pos + 32),
                                        wrappedK: Array(bytes[(pos + 36)..<(pos + 76)]), wrappedL: Array(bytes[(pos + 76)..<(pos + 116)])))
            pos += PWSV4KeyBlock.length
        } while Array(bytes[pos..<(pos + 32)]) != hnonce
        return (blocks, pos)
    }

    /// True if `data` is laid out as a V4 database (whatever the passphrase).
    public static func isV4(_ data: Data) -> Bool {
        let b = Array(data)
        return b.count >= minFileLength && scanKeyBlocks(b) != nil
    }

    /// Cheap check: a key block opens with `passphrase` (body not decrypted).
    public static func checkPassphrase(_ data: Data, passphrase: String) throws(PWSError) {
        let b = Array(data)
        guard let (blocks, _) = scanKeyBlocks(b) else { throw b.count < minFileLength ? .truncated : .notPasswordSafe3 }
        guard PWSV4KeyBlocks(blocks).opens(with: passphrase) else { throw .wrongPassphrase }
    }

    public static func read(_ data: Data, passphrase: String) throws(PWSError) -> PWSV4File {
        let bytes = Array(data)
        guard let (blocks, kbEnd) = scanKeyBlocks(bytes) else {
            throw bytes.count < minFileLength ? .truncated : .notPasswordSafe3
        }
        guard bytes.count >= minFileLength else { throw .truncated }
        let kbs = PWSV4KeyBlocks(blocks)
        guard var (index, k, l) = kbs.find(passphrase) else { throw .wrongPassphrase }
        defer { k.wipe(); l.wipe() }

        // endKB: SHA256(nonce) | HMAC(L, KB1..KBn | SHA256(nonce))
        var kbMAC = HMAC<SHA256>(key: SymmetricKey(data: l))
        for b in blocks { kbMAC.update(data: b.bytes) }
        kbMAC.update(data: bytes[kbEnd..<(kbEnd + 32)])
        guard kbEnd + 64 + 16 <= bytes.count else { throw .truncated }
        guard Array(kbMAC.finalize()) == Array(bytes[(kbEnd + 32)..<(kbEnd + 64)]) else { throw .integrityCheckFailed }

        var pos = kbEnd + 64
        var iv = Array(bytes[pos..<(pos + 16)])
        pos += 16
        let end = bytes.count - 32
        guard end >= pos else { throw .truncated }
        guard (end - pos) % 16 == 0 else { throw .corrupt("encrypted body isn't a whole number of blocks") }

        let cipher: Twofish
        do { cipher = try Twofish(key: k) } catch { throw .corrupt("key setup") }
        var hmac = HMAC<SHA256>(key: SymmetricKey(data: l))

        func nextBlock() throws(PWSError) -> [UInt8] {
            guard pos + 16 <= end else { throw .truncated }
            let ct = Array(bytes[pos..<(pos + 16)])
            var block = cipher.decrypt(block: ct)
            for i in 0..<16 { block[i] ^= iv[i] }
            iv = ct
            pos += 16
            return block
        }

        func readField() throws(PWSError) -> RawField {
            var first = try nextBlock()
            defer { first.wipe() }
            let length = Int(readUInt32(first, 0))
            let type = first[4]
            guard length <= end - pos + 11 else { throw .corrupt("field length \(length) exceeds file size") }
            var value = [UInt8]()
            value.reserveCapacity(length)
            value.append(contentsOf: first[5..<(5 + min(length, 11))])
            while value.count < length {
                var b = try nextBlock()
                value.append(contentsOf: b[0..<min(16, length - value.count)])
                b.wipe()
            }
            hmac.update(data: [type])
            var len = [UInt8](); appendUInt32(&len, UInt32(length))
            hmac.update(data: len)
            hmac.update(data: value)
            let f = RawField(type: type, data: Data(value))
            value.wipe()
            return f
        }

        // Header
        var header: [RawField] = []
        while true {
            let f = try readField()
            if f.type == HeaderFieldType.end { break }
            header.append(f)
        }
        if let ver = header.first(where: { $0.type == HeaderFieldType.version }) {
            guard ver.data.count == 2 || ver.data.count == 4 else { throw .corrupt("bad version field") }
            let major = ver.data[ver.data.startIndex + 1]
            guard major == 0x04 else { throw .unsupportedVersion(major) }
        }

        // Records
        var records: [[RawField]] = []
        var attachments: [PWSV4AttachmentRecord] = []
        while pos < end {
            var fields: [RawField] = []
            var isAttachment = false
            var attIV: [UInt8]?, attEK: [UInt8]?, attAK: [UInt8]?, digest: [UInt8]?
            var content: [UInt8]?
            defer { attEK?.wipe(); attAK?.wipe() }
            var sawEnd = false
            while pos < end {
                let f = try readField()
                if f.type == FieldType.end { sawEnd = true; break }
                if AttachmentFieldType.range.contains(f.type) { isAttachment = true }
                switch f.type {
                case AttachmentFieldType.iv:
                    guard attIV == nil, f.data.count == 16 else { throw .corrupt("bad attachment IV") }
                    attIV = Array(f.data)
                case AttachmentFieldType.encryptionKey:
                    guard attEK == nil, f.data.count == 32 else { throw .corrupt("bad attachment key") }
                    attEK = Array(f.data)
                case AttachmentFieldType.authenticationKey:
                    guard attAK == nil, f.data.count == 32 else { throw .corrupt("bad attachment key") }
                    attAK = Array(f.data)
                case AttachmentFieldType.contentHMAC:
                    guard digest == nil, f.data.count == 32 else { throw .corrupt("bad attachment HMAC") }
                    digest = Array(f.data)
                case AttachmentFieldType.content:
                    guard content == nil, let civ = attIV, let ek = attEK, f.data.count == 4 else {
                        throw .corrupt("attachment content out of order")
                    }
                    let clen = Int(readUInt32(Array(f.data), 0))
                    guard clen > 0 else { throw .corrupt("attachment with empty content") }
                    let blen = (clen + 15) / 16 * 16
                    guard blen <= end - pos else { throw .truncated }
                    let fish: Twofish
                    do { fish = try Twofish(key: ek) } catch { throw .corrupt("key setup") }
                    var c = [UInt8](), chain = civ
                    c.reserveCapacity(blen)
                    for off in stride(from: pos, to: pos + blen, by: 16) {
                        let ct = Array(bytes[off..<(off + 16)])
                        var p = fish.decrypt(block: ct)
                        for i in 0..<16 { p[i] ^= chain[i] }
                        chain = ct
                        c += p
                    }
                    pos += blen
                    content = Array(c[0..<clen])
                    c.wipe()
                default:
                    fields.append(f)
                }
            }
            guard sawEnd else { throw .corrupt("last record has no END field") }
            if isAttachment {
                guard let uuid = fields.first(where: { $0.type == AttachmentFieldType.uuid }), uuid.data.count == 16 else {
                    throw .corrupt("attachment record without a valid UUID")
                }
                guard let c = content, let ak = attAK, let d = digest else { throw .corrupt("attachment record without content") }
                var mac = HMAC<SHA256>(key: SymmetricKey(data: ak))
                mac.update(data: c)
                guard Array(mac.finalize()) == d else { throw .integrityCheckFailed }
                attachments.append(PWSV4AttachmentRecord(fields: fields, content: Data(c)))
                var cc = c; cc.wipe()
            } else {
                records.append(fields)
            }
        }

        guard Array(hmac.finalize()) == Array(bytes[end...]) else { throw .integrityCheckFailed }
        return PWSV4File(header: header, records: records, attachments: attachments,
                         iterations: blocks[index].iterations, keyBlocks: kbs)
    }

    // MARK: - Writing

    /// What `write` emits, field for field: the version first (upgraded to
    /// 0x0402 unless a newer 4.x), the UUID field first in each record.
    public func normalisedForWriting() -> PWSV4File {
        var ver = RawField(type: HeaderFieldType.version, data: Data([UInt8(Self.formatVersion & 0xff), UInt8(Self.formatVersion >> 8)]))
        if let e = header.first(where: { $0.type == HeaderFieldType.version }), e.data.count == 2, e.data[e.data.startIndex + 1] == 0x04,
           e.data[e.data.startIndex] > UInt8(Self.formatVersion & 0xff) { ver = e }
        let h = [ver] + header.filter { $0.type != HeaderFieldType.version && $0.type != HeaderFieldType.end }
        let uuidTypes: Set<UInt8> = [FieldType.uuid, V4FieldType.aliasUUID, V4FieldType.shortcutUUID]
        let r = records.map { rec in
            let first = rec.firstIndex { uuidTypes.contains($0.type) }
            var out = first.map { [rec[$0]] } ?? []
            for (i, f) in rec.enumerated() where i != first && f.type != FieldType.end { out.append(f) }
            return out
        }
        let a = attachments.map { att in
            let first = att.fields.firstIndex { $0.type == AttachmentFieldType.uuid }
            var out = first.map { [att.fields[$0]] } ?? []
            for (i, f) in att.fields.enumerated() where i != first && f.type != FieldType.end
                && !AttachmentFieldType.cryptoFields.contains(f.type) { out.append(f) }
            return PWSV4AttachmentRecord(fields: out, content: att.content)
        }
        return PWSV4File(header: h, records: r, attachments: a, iterations: max(iterations, Self.minIterations), keyBlocks: keyBlocks)
    }

    /// Serialises with a fresh nonce, IV and attachment keys. See `keyBlocks`
    /// for how the key blocks are chosen. Iterations below the minimum are
    /// raised to it, as upstream does.
    public func write(passphrase: String) throws(PWSError) -> Data {
        let n = normalisedForWriting()
        let iter = n.iterations
        var k: [UInt8], l: [UInt8], blocks: [PWSV4KeyBlock]
        if let (i, kk, ll) = keyBlocks.find(passphrase) {
            k = kk; l = ll; blocks = keyBlocks.blocks
            if blocks[i].iterations != iter { blocks[i] = .make(k: k, l: l, passphrase: passphrase, iterations: iter) }
        } else {
            k = SecureRandom.bytes(32); l = SecureRandom.bytes(32)
            blocks = [.make(k: k, l: l, passphrase: passphrase, iterations: iter)]
        }
        defer { k.wipe(); l.wipe() }

        var out = [UInt8]()
        out.reserveCapacity(1024 + n.attachments.reduce(0) { $0 + $1.content.count + 256 })
        let nonce = SecureRandom.bytes(32)
        out += nonce
        for b in blocks { out += b.bytes }
        let hnonce = KeyStretch.sha256(nonce)
        out += hnonce
        var kbMAC = HMAC<SHA256>(key: SymmetricKey(data: l))
        for b in blocks { kbMAC.update(data: b.bytes) }
        kbMAC.update(data: hnonce)
        out += Array(kbMAC.finalize())

        var iv = SecureRandom.bytes(16)
        out += iv
        let cipher: Twofish
        do { cipher = try Twofish(key: k) } catch { throw .corrupt("key setup") }
        var hmac = HMAC<SHA256>(key: SymmetricKey(data: l))

        func encryptBlock(_ plain: inout [UInt8]) {
            for i in 0..<16 { plain[i] ^= iv[i] }
            iv = cipher.encrypt(block: plain)
            out += iv
            plain.wipe()
        }

        func writeField(_ type: UInt8, _ data: some Collection<UInt8>) {
            let value = Array(data)
            hmac.update(data: [type])
            var len = [UInt8](); appendUInt32(&len, UInt32(value.count))
            hmac.update(data: len)
            hmac.update(data: value)
            var first = SecureRandom.bytes(16)
            for i in 0..<4 { first[i] = len[i] }
            first[4] = type
            let n1 = min(value.count, 11)
            for i in 0..<n1 { first[5 + i] = value[i] }
            encryptBlock(&first)
            var idx = n1
            while idx < value.count {
                var b = SecureRandom.bytes(16)
                let m = min(16, value.count - idx)
                for i in 0..<m { b[i] = value[idx + i] }
                encryptBlock(&b)
                idx += m
            }
        }

        for f in n.header { writeField(f.type, f.data) }
        writeField(HeaderFieldType.end, Data())
        for rec in n.records {
            for f in rec { writeField(f.type, f.data) }
            writeField(FieldType.end, Data())
        }
        for att in n.attachments {
            guard !att.content.isEmpty else { throw .corrupt("an attachment has no content") }
            guard UInt64(att.content.count) <= UInt64(UInt32.max) else { throw .corrupt("an attachment is larger than 4 GB") }
            for f in att.fields { writeField(f.type, f.data) }
            // PWSfileV4::WriteContentFields
            let aiv = SecureRandom.bytes(16)
            var ek = SecureRandom.bytes(32), ak = SecureRandom.bytes(32)
            defer { ek.wipe(); ak.wipe() }
            writeField(AttachmentFieldType.iv, aiv)
            writeField(AttachmentFieldType.encryptionKey, ek)
            writeField(AttachmentFieldType.authenticationKey, ak)
            var clen = [UInt8](); appendUInt32(&clen, UInt32(att.content.count))
            writeField(AttachmentFieldType.content, clen)
            let fish: Twofish
            do { fish = try Twofish(key: ek) } catch { throw .corrupt("key setup") }
            var chain = aiv
            let content = Array(att.content)
            for off in stride(from: 0, to: content.count, by: 16) {
                var b = content.count - off >= 16 ? Array(content[off..<(off + 16)]) : {
                    var r = SecureRandom.bytes(16)
                    for i in 0..<(content.count - off) { r[i] = content[off + i] }
                    return r
                }()
                for i in 0..<16 { b[i] ^= chain[i] }
                chain = fish.encrypt(block: b)
                out += chain
                b.wipe()
            }
            var mac = HMAC<SHA256>(key: SymmetricKey(data: ak))
            mac.update(data: content)
            writeField(AttachmentFieldType.contentHMAC, Array(mac.finalize()))
            writeField(FieldType.end, Data())
        }
        out += Array(hmac.finalize())
        return Data(out)
    }
}
