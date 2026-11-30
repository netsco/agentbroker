// Translation between V4 raw fields and the in-memory model, which keeps V3
// encodings throughout (Entry, PasswordDatabase). Applied at the V4 file
// boundary only; fields it doesn't know pass through untouched, and a field
// that can't be translated (malformed) is kept as it was.
//
//   records: AliasUUID/ShortcutUUID (0x42/0x43) + BaseUUID (0x41)
//              <-> UUID (0x01) + "[[base]]"/"[~base~]" password
//            40-bit times <-> 32-bit times
//   header:  40-bit times (0x04, 0x13) <-> 32-bit
//            Recently Used Entries (0x0f): count byte + binary UUIDs <-> hex text
//            Named Password Policies (0x10): binary <-> hex text
//            0x05 (who last saved, obsolete) is not written to V4

import Foundation

enum V4Translate {
    /// Record time fields (ItemData.cpp WriteCommon TimeFields).
    static let entryTimeFields: Set<UInt8> = [FieldType.ctime, FieldType.pmtime, FieldType.atime, FieldType.xtime,
                                              FieldType.rmtime, FieldType.totpStartTime, FieldType.attMTime]
    static let headerTimeFields: Set<UInt8> = [HeaderFieldType.lastSaveTime, HeaderFieldType.lastMasterPasswordChange]

    static func time5to4(_ d: Data) -> Data {
        guard d.count == 5, let v = decodeTime(d), v >= 0, v <= Int64(UInt32.max) else { return d }
        return Data(d.prefix(4))
    }

    static func time4to5(_ d: Data) -> Data { d.count == 4 ? d + Data([0]) : d }

    // MARK: Records

    static func entryFromV4(_ rec: [RawField]) -> [RawField] {
        let dep = rec.first { $0.type == V4FieldType.aliasUUID || $0.type == V4FieldType.shortcutUUID }
        let base = rec.first { $0.type == V4FieldType.baseUUID && $0.data.count == 16 }
        var out: [RawField] = []
        var sawUUID = rec.contains { $0.type == FieldType.uuid }
        for f in rec {
            switch f.type {
            case V4FieldType.aliasUUID, V4FieldType.shortcutUUID:
                if !sawUUID { out.append(RawField(type: FieldType.uuid, data: f.data)); sawUUID = true } else { out.append(f) }
            case V4FieldType.baseUUID where dep != nil && base != nil:
                continue
            case FieldType.password where dep != nil && base != nil:
                continue
            case let t where entryTimeFields.contains(t):
                out.append(RawField(type: t, data: time5to4(f.data)))
            default:
                out.append(f)
            }
        }
        if let dep, let base {
            let hex = UUID(bytes: Array(base.data)).hex32
            let pw = dep.type == V4FieldType.aliasUUID ? "[[\(hex)]]" : "[~\(hex)~]"
            out.append(RawField(type: FieldType.password, data: Data(pw.utf8)))
        }
        return out
    }

    static func entryToV4(_ fields: [RawField]) -> [RawField] {
        let e = Entry(fields: fields)
        var out: [RawField] = []
        let base: UUID?, uuidType: UInt8
        switch e.kind {
        case .alias(let b): base = b; uuidType = V4FieldType.aliasUUID
        case .shortcut(let b): base = b; uuidType = V4FieldType.shortcutUUID
        case .normal: base = nil; uuidType = FieldType.uuid
        }
        var wroteUUID = false
        for f in fields {
            switch f.type {
            case FieldType.uuid where !wroteUUID:
                out.append(RawField(type: uuidType, data: f.data)); wroteUUID = true
                if let base { out.append(RawField(type: V4FieldType.baseUUID, data: Data(base.bytes))) }
            case FieldType.password where base != nil:
                continue
            case let t where entryTimeFields.contains(t):
                out.append(RawField(type: t, data: time4to5(f.data)))
            default:
                out.append(f)
            }
        }
        return out
    }

    // MARK: Header

    static func headerFromV4(_ header: [RawField]) -> [RawField] {
        header.map { f in
            switch f.type {
            case let t where headerTimeFields.contains(t): RawField(type: t, data: time5to4(f.data))
            case HeaderFieldType.recentlyUsed: RawField(type: f.type, data: rueToText(f.data) ?? f.data)
            case HeaderFieldType.passwordPolicies: RawField(type: f.type, data: policiesToText(f.data) ?? f.data)
            default: f
            }
        }
    }

    static func headerToV4(_ header: [RawField]) -> [RawField] {
        header.compactMap { f in
            switch f.type {
            case HeaderFieldType.lastSaveUserHost: nil
            case let t where headerTimeFields.contains(t): RawField(type: t, data: time4to5(f.data))
            case HeaderFieldType.recentlyUsed: RawField(type: f.type, data: rueFromText(f.data) ?? f.data)
            case HeaderFieldType.passwordPolicies: RawField(type: f.type, data: policiesFromText(f.data) ?? f.data)
            default: f
            }
        }
    }

    /// [n][16 * n] -> "nn" + 32 hex characters per UUID.
    static func rueToText(_ d: Data) -> Data? {
        let b = Array(d)
        guard let n = b.first, b.count == 1 + 16 * Int(n) else { return nil }
        return Data((String(format: "%02x", n) + b.dropFirst().map { String(format: "%02x", $0) }.joined()).utf8)
    }

    static func rueFromText(_ d: Data) -> Data? {
        let s = Array(d)
        guard s.count >= 2, let n = hexValue(s[0..<2]), s.count == 2 + 32 * n else { return nil }
        var out = [UInt8(n)]
        var i = 2
        while i < s.count { guard let v = hexValue(s[i..<(i + 2)]) else { return nil }; out.append(UInt8(v)); i += 2 }
        return Data(out)
    }

    static func hexValue(_ s: ArraySlice<UInt8>) -> Int? {
        guard !s.isEmpty else { return nil }
        var v = 0
        for c in s {
            let d: Int
            switch c {
            case 0x30...0x39: d = Int(c) - 0x30
            case 0x61...0x66: d = Int(c) - 0x61 + 10
            case 0x41...0x46: d = Int(c) - 0x41 + 10
            default: return nil
            }
            v = v * 16 + d
        }
        return v
    }

    /// Binary policies (formatV4 header note [15]) -> V3 hex text (formatV3 [15]).
    /// Upstream on macOS/Linux counts a terminating NUL in the name and symbol
    /// lengths (its wcstombs(nullptr, ...) returns length + 1); one trailing
    /// NUL is dropped. Windows, and this writer, don't include it.
    static func policiesToText(_ d: Data) -> Data? {
        func strip(_ s: ArraySlice<UInt8>) -> ArraySlice<UInt8> { s.last == 0 ? s.dropLast() : s }
        let b = Array(d)
        guard let n = b.first else { return nil }
        var out = Array(String(format: "%02x", n).utf8)
        var i = 1
        for _ in 0..<n {
            guard i < b.count else { return nil }
            let nl = Int(b[i]); i += 1
            guard i + nl + 12 + 1 <= b.count else { return nil }
            let name = strip(b[i..<(i + nl)])
            out += Array(String(format: "%02x", name.count).utf8) + name; i += nl
            let flags = Int(b[i]) | Int(b[i + 1]) << 8; i += 2
            out += Array(String(format: "%04x", flags).utf8)
            for _ in 0..<5 {
                let v = min(Int(b[i]) | Int(b[i + 1]) << 8, 0xfff); i += 2
                out += Array(String(format: "%03x", v).utf8)
            }
            let sl = Int(b[i]); i += 1
            guard i + sl <= b.count else { return nil }
            let syms = strip(b[i..<(i + sl)])
            out += Array(String(format: "%02x", syms.count).utf8) + syms; i += sl
        }
        guard i == b.count else { return nil }
        return Data(out)
    }

    static func policiesFromText(_ d: Data) -> Data? {
        let s = Array(d)
        var i = 0
        func hex(_ n: Int) -> Int? {
            guard i + n <= s.count, let v = hexValue(s[i..<(i + n)]) else { return nil }
            i += n; return v
        }
        guard let n = hex(2) else { return nil }
        var out: [UInt8] = [UInt8(n)]
        for _ in 0..<n {
            guard let nl = hex(2), i + nl <= s.count else { return nil }
            out.append(UInt8(nl)); out += s[i..<(i + nl)]; i += nl
            guard let flags = hex(4) else { return nil }
            out += [UInt8(flags & 0xff), UInt8(flags >> 8)]
            for _ in 0..<5 {
                guard let v = hex(3) else { return nil }
                out += [UInt8(v & 0xff), UInt8(v >> 8)]
            }
            guard let sl = hex(2), i + sl <= s.count else { return nil }
            out.append(UInt8(sl)); out += s[i..<(i + sl)]; i += sl
        }
        guard i == s.count else { return nil }
        return Data(out)
    }
}

// MARK: - Model

public enum DatabaseFormat: String, Sendable, Hashable, CaseIterable {
    case v3, v4
}

extension PasswordDatabase {
    /// A database read from a V4 file.
    public init(v4 file: PWSV4File) {
        self.init(file: PWSV3File(header: V4Translate.headerFromV4(file.header),
                                  records: file.records.map(V4Translate.entryFromV4),
                                  iterations: Self.v3Iterations(fromV4: file.iterations)))
        format = .v4
        attachments = file.attachments.map(Attachment.init(record:))
        // Upstream converts in-record (V3-style) attachments whenever it writes
        // V4; doing it now keeps the in-memory database as it will be saved.
        self = converted(to: .v4)
    }

    /// The model keeps iterations in V3 terms; V4's PBKDF2 count is 1/7 of that.
    static func v3Iterations(fromV4 n: UInt32) -> UInt32 {
        let (v, o) = n.multipliedReportingOverflow(by: PWSV4File.hashFactor)
        return o ? UInt32.max : v
    }

    /// Raw V4 form, stamping last-save metadata.
    public func v4FileForSaving(now: Date = Date(), user: String = NSUserName(), host: String = systemHostName(),
                                keyBlocks: PWSV4KeyBlocks = PWSV4KeyBlocks()) -> PWSV4File {
        var db = converted(to: .v4).stamped(now: now, user: user, host: host)
        // An ATTREF to an attachment that isn't there (e.g. an entry merged in
        // from another database) would make the file unreadable upstream.
        let ids = Set(db.attachments.filter { !$0.content.isEmpty }.map(\.uuid))
        for i in db.entries.indices where db.entries[i].attachmentRef.map({ !ids.contains($0) }) ?? false { db.entries[i].attachmentRef = nil }
        return PWSV4File(header: V4Translate.headerToV4(db.header),
                         records: db.entries.map { V4Translate.entryToV4($0.fields) },
                         attachments: db.attachments.filter { !$0.content.isEmpty }.map(\.record),
                         iterations: max(db.iterations / PWSV4File.hashFactor, PWSV4File.minIterations),
                         keyBlocks: keyBlocks)
    }

    static func versionField(_ format: DatabaseFormat) -> RawField {
        let v = format == .v4 ? PWSV4File.formatVersion : PWSV3File.formatVersion
        return RawField(type: HeaderFieldType.version, data: Data([UInt8(v & 0xff), UInt8(v >> 8)]))
    }

    /// The same database in `target` format, converting attachments as upstream
    /// does when it writes the other version:
    /// - to V4: in-record attachments become attachment records (an empty one is
    ///   dropped, as PWScore's RecordWriter does);
    /// - to V3: each entry's attachment record is copied into its V3 attachment
    ///   fields (upstream drops V4 attachments on a V3 export; this keeps them).
    public func converted(to target: DatabaseFormat) -> PasswordDatabase {
        var db = self
        if db.formatVersion?.major != (target == .v4 ? 4 : 3) { db.setHeaderRaw(HeaderFieldType.version, Self.versionField(target).data) }
        if db.header.first?.type != HeaderFieldType.version, let v = db.headerRaw(HeaderFieldType.version) {
            db.header.removeAll { $0.type == HeaderFieldType.version }
            db.header.insert(RawField(type: HeaderFieldType.version, data: v), at: 0)
        }
        switch target {
        case .v4:
            // As RecordWriter: only entries whose media type is set; one without
            // content loses its (empty) attachment.
            for i in db.entries.indices where !(db.entries[i].raw(FieldType.attMediaType)?.isEmpty ?? true) {
                let e = db.entries[i]
                if !e.attachmentContent.isEmpty {
                    let mtime = e.attachmentModified
                    let a = Attachment(title: e.attachmentTitle, mediaType: e.attachmentMediaType, fileName: e.attachmentFileName,
                                       content: e.attachmentContent, fileCreated: mtime, fileModified: mtime, fileAccessed: mtime)
                    db.attachments.append(a)
                    db.entries[i].attachmentRef = a.uuid
                }
                db.entries[i].clearV3Attachment()
            }
        case .v3:
            let byID = Dictionary(db.attachments.map { ($0.uuid, $0) }, uniquingKeysWith: { a, _ in a })
            for i in db.entries.indices where db.entries[i].attachmentRef != nil {
                db.entries[i] = Self.embedding(byID[db.entries[i].attachmentRef!], in: db.entries[i])
            }
            db.attachments = []
        }
        db.format = target
        return db
    }

    /// `e` as V3 would store it: its V4 attachment copied into the in-entry
    /// attachment fields (unless it has those already) and ATTREF removed.
    public func withEmbeddedAttachment(_ e: Entry) -> Entry {
        guard let ref = e.attachmentRef else { return e }
        return Self.embedding(attachment(ref), in: e)
    }

    static func embedding(_ a: Attachment?, in entry: Entry) -> Entry {
        var e = entry
        if let a, !e.hasV3Attachment {
            e.setText(FieldType.attTitle, a.title)
            e.setText(FieldType.attMediaType, a.mediaType.isEmpty ? "unknown" : a.mediaType)
            e.setText(FieldType.attFileName, a.fileName)
            e.setTime(FieldType.attMTime, a.fileModified)
            e.setRaw(FieldType.attContent, a.content)
        }
        e.attachmentRef = nil
        return e
    }

    public func attachment(_ id: UUID) -> Attachment? { attachments.first { $0.uuid == id } }

    /// The V4 attachment an entry refers to, if any.
    public func attachment(for e: Entry) -> Attachment? { e.attachmentRef.flatMap(attachment) }

    /// Entries referring to attachment `id`.
    public func attachmentReferences(_ id: UUID) -> Int { entries.filter { $0.attachmentRef == id }.count }

    /// Applies an entry's pending attachment change; drops the attachment it
    /// replaces once nothing refers to it (upstream's refcount).
    mutating func applyAttachmentChange(_ e: inout Entry) {
        guard let change = e.pendingAttachmentChange else { return }
        e.pendingAttachmentChange = nil
        let old = entry(e.uuid)?.attachmentRef ?? e.attachmentRef
        switch change {
        case .set(let a):
            if let i = attachments.firstIndex(where: { $0.uuid == a.uuid }) { attachments[i] = a } else { attachments.append(a) }
            e.attachmentRef = a.uuid
        case .remove:
            e.attachmentRef = nil
        }
        if let old, old != e.attachmentRef, !entries.contains(where: { $0.uuid != e.uuid && $0.attachmentRef == old }) {
            attachments.removeAll { $0.uuid == old }
        }
    }
}
