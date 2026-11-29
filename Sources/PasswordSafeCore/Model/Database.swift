import Foundation

/// An in-memory database: header fields plus entries, with typed helpers.
public struct PasswordDatabase: Equatable, Sendable {
    public var header: [RawField]
    public var entries: [Entry]
    /// Key-stretching iterations in V3 terms (a V4 file stores 1/7 of this,
    /// as upstream's PWSfileV4 reports it).
    public var iterations: UInt32
    /// The file format this database is saved in.
    public var format: DatabaseFormat = .v3
    /// V4 attachment records (always empty for V3, whose attachments live in
    /// the entries' own fields).
    public var attachments: [Attachment] = []

    public static let applicationName = "Password Safe for macOS V1.00"

    public init(file: PWSV3File) {
        header = file.header
        entries = file.records.map(Entry.init(fields:))
        iterations = file.iterations
    }

    /// A new, empty database.
    public init(name: String = "", now: Date = Date()) {
        header = [
            RawField(type: HeaderFieldType.version, data: Data([UInt8(PWSV3File.formatVersion & 0xff), UInt8(PWSV3File.formatVersion >> 8)])),
            RawField(type: HeaderFieldType.uuid, data: Data(UUID().bytes)),
            RawField(type: HeaderFieldType.nonDefaultPrefs, data: Data()),
        ]
        entries = []
        iterations = PWSV3File.minIterations
        if !name.isEmpty { self.name = name }
        setHeaderRaw(HeaderFieldType.lastMasterPasswordChange, encodeTime32(now))
    }

    // MARK: Header access

    public func headerRaw(_ type: UInt8) -> Data? { header.first { $0.type == type }?.data }

    public mutating func setHeaderRaw(_ type: UInt8, _ data: Data?) {
        let i = header.firstIndex { $0.type == type } ?? header.endIndex
        header.removeAll { $0.type == type }
        if let data { header.insert(RawField(type: type, data: data), at: min(i, header.endIndex)) }
    }

    private func headerText(_ t: UInt8) -> String { headerRaw(t).map { String(decoding: $0, as: UTF8.self) } ?? "" }
    private mutating func setHeaderText(_ t: UInt8, _ v: String) { setHeaderRaw(t, v.isEmpty ? nil : Data(v.utf8)) }

    public var name: String { get { headerText(HeaderFieldType.dbName) } set { setHeaderText(HeaderFieldType.dbName, newValue) } }
    public var databaseDescription: String {
        get { headerText(HeaderFieldType.dbDescription) } set { setHeaderText(HeaderFieldType.dbDescription, newValue) }
    }

    public var fileUUID: UUID? {
        guard let d = headerRaw(HeaderFieldType.uuid), d.count == 16 else { return nil }
        return UUID(bytes: Array(d))
    }

    public var formatVersion: (major: UInt8, minor: UInt8)? {
        guard let d = headerRaw(HeaderFieldType.version), d.count >= 2 else { return nil }
        return (d[d.startIndex + 1], d[d.startIndex])
    }

    public var lastSaved: Date? {
        guard let d = headerRaw(HeaderFieldType.lastSaveTime) else { return nil }
        if d.count == 8, let s = String(data: d, encoding: .ascii), let v = Int64(s, radix: 16) {
            return Date(timeIntervalSince1970: TimeInterval(v)) // pre-3.09 hex form
        }
        return decodeTime(d).map { Date(timeIntervalSince1970: TimeInterval($0)) }
    }

    public var lastSavedBy: String { headerText(HeaderFieldType.lastSaveUser) }
    public var lastSavedOn: String { headerText(HeaderFieldType.lastSaveHost) }
    public var lastSavedWith: String { headerText(HeaderFieldType.lastSaveApp) }

    public var lastMasterPasswordChange: Date? {
        headerRaw(HeaderFieldType.lastMasterPasswordChange).flatMap(decodeTime).map { Date(timeIntervalSince1970: TimeInterval($0)) }
    }

    /// Database-level preferences string (HDR_NDPREFS), preserved verbatim.
    public var preferencesString: String {
        get { headerText(HeaderFieldType.nonDefaultPrefs) }
        set { setHeaderRaw(HeaderFieldType.nonDefaultPrefs, Data(newValue.utf8)) }
    }

    public var emptyGroups: [String] {
        get { header.filter { $0.type == HeaderFieldType.emptyGroup }.map { String(decoding: $0.data, as: UTF8.self) }.sorted() }
        set {
            header.removeAll { $0.type == HeaderFieldType.emptyGroup }
            for g in Set(newValue).sorted() where !g.isEmpty {
                header.append(RawField(type: HeaderFieldType.emptyGroup, data: Data(g.utf8)))
            }
        }
    }

    public var namedPolicies: [String: PasswordPolicy] {
        get {
            // A 20-byte 0x10 field may be a pre-3.30 YubiKey secret (upstream's own test).
            guard let d = headerRaw(HeaderFieldType.passwordPolicies), !Self.isOldYubiSecretKey(d) else { return [:] }
            return NamedPolicies.decode(String(decoding: d, as: UTF8.self))
        }
        set { setHeaderRaw(HeaderFieldType.passwordPolicies, newValue.isEmpty ? nil : Data(NamedPolicies.encode(newValue).utf8)) }
    }

    /// Recently used entry UUIDs (HDR_RUE), most recent first.
    public var recentlyUsed: [UUID] {
        get {
            guard let d = headerRaw(HeaderFieldType.recentlyUsed) else { return [] }
            let s = String(decoding: d, as: UTF8.self)
            guard s.count >= 2, let n = Int(s.prefix(2), radix: 16), s.count == 2 + n * 32 else { return [] }
            let c = Array(s)
            return (0..<n).compactMap { UUID(hex32: String(c[(2 + $0 * 32)..<(2 + ($0 + 1) * 32)])) }
        }
        set {
            let list = Array(newValue.prefix(255))
            setHeaderRaw(HeaderFieldType.recentlyUsed, list.isEmpty ? nil : Data((String(format: "%02x", list.count) + list.map(\.hex32).joined()).utf8))
        }
    }

    // MARK: Entries

    public func entry(_ id: UUID) -> Entry? { entries.first { $0.uuid == id } }

    /// Adds or replaces an entry, applying any pending V4 attachment change.
    public mutating func update(_ e: Entry) {
        var e = e
        applyAttachmentChange(&e)
        if let i = entries.firstIndex(where: { $0.uuid == e.uuid }) { entries[i] = e } else { entries.append(e) }
    }

    /// Removes an entry, and its V4 attachment if nothing else refers to it
    /// (as upstream's DeleteEntryCommand does).
    public mutating func remove(_ id: UUID) {
        let ref = entry(id)?.attachmentRef
        entries.removeAll { $0.uuid == id }
        if let ref, !entries.contains(where: { $0.attachmentRef == ref }) { attachments.removeAll { $0.uuid == ref } }
    }

    /// The entry an alias or shortcut points at, if it exists.
    public func base(of e: Entry) -> Entry? {
        switch e.kind {
        case .normal: nil
        case .alias(let b), .shortcut(let b): entry(b)
        }
    }

    /// Password with alias/shortcut references resolved. An unresolvable
    /// reference is treated as a literal password, per the spec.
    public func resolvedPassword(_ e: Entry) -> String { base(of: e)?.password ?? e.password }

    /// All entries that depend on `id` (aliases and shortcuts).
    public func dependents(of id: UUID) -> [Entry] {
        entries.filter { switch $0.kind { case .alias(let b), .shortcut(let b): b == id; case .normal: false } }
    }

    /// Every group path in use, including empty groups and their ancestors.
    public var allGroups: [String] {
        var set = Set<String>()
        for g in entries.map(\.group) + emptyGroups where !g.isEmpty {
            let parts = Entry.splitGroup(g)
            for i in 1...parts.count { set.insert(Entry.joinGroup(Array(parts[0..<i]))) }
        }
        return set.sorted()
    }

    // MARK: Serialisation

    /// Raw V3 file form, stamping last-save metadata as upstream does. A V4
    /// database is converted first (see `converted(to:)`).
    public func fileForSaving(now: Date = Date(), user: String = NSUserName(), host: String = systemHostName()) -> PWSV3File {
        // converted(to:) also drops any ATTREF, which V3 has no records for.
        // A V3 file may legitimately carry an opaque 0x1a field (reserved for V4): keep it.
        // Only references to V4 attachment records we actually hold are translated.
        let needsConversion = format != .v3 || entries.contains { e in e.attachmentRef.map { attachment($0) != nil } ?? false }
        let db = (needsConversion ? converted(to: .v3) : self).stamped(now: now, user: user, host: host)
        return PWSV3File(header: db.header, records: db.entries.map(\.fields), iterations: db.iterations)
    }

    func stamped(now: Date, user: String, host: String) -> PasswordDatabase {
        var db = self
        if db.headerRaw(HeaderFieldType.uuid) == nil { db.setHeaderRaw(HeaderFieldType.uuid, Data(UUID().bytes)) }
        if db.headerRaw(HeaderFieldType.nonDefaultPrefs) == nil { db.setHeaderRaw(HeaderFieldType.nonDefaultPrefs, Data()) }
        db.setHeaderRaw(HeaderFieldType.lastSaveTime, encodeTime32(now))
        db.setHeaderRaw(HeaderFieldType.lastSaveUserHost, nil) // deprecated; replaced by 0x07/0x08
        db.setHeaderRaw(HeaderFieldType.lastSaveUser, Data(user.utf8))
        db.setHeaderRaw(HeaderFieldType.lastSaveHost, Data(host.utf8))
        db.setHeaderRaw(HeaderFieldType.lastSaveApp, Data(PasswordDatabase.applicationName.utf8))
        return db
    }
}
