import Foundation

/// Record field type codes (formatV3.txt section 3.3).
public enum FieldType {
    public static let uuid: UInt8 = 0x01
    public static let group: UInt8 = 0x02
    public static let title: UInt8 = 0x03
    public static let user: UInt8 = 0x04
    public static let notes: UInt8 = 0x05
    public static let password: UInt8 = 0x06
    public static let ctime: UInt8 = 0x07
    public static let pmtime: UInt8 = 0x08
    public static let atime: UInt8 = 0x09
    public static let xtime: UInt8 = 0x0a
    public static let rmtime: UInt8 = 0x0c
    public static let url: UInt8 = 0x0d
    public static let autotype: UInt8 = 0x0e
    public static let pwHistory: UInt8 = 0x0f
    public static let policy: UInt8 = 0x10
    public static let xtimeInterval: UInt8 = 0x11
    public static let runCommand: UInt8 = 0x12
    public static let dca: UInt8 = 0x13
    public static let email: UInt8 = 0x14
    public static let protected: UInt8 = 0x15
    public static let symbols: UInt8 = 0x16
    public static let shiftDCA: UInt8 = 0x17
    public static let policyName: UInt8 = 0x18
    public static let kbShortcut: UInt8 = 0x19
    public static let twoFactorKey: UInt8 = 0x1b
    public static let ccNumber: UInt8 = 0x1c
    public static let ccExpiry: UInt8 = 0x1d
    public static let ccVerifValue: UInt8 = 0x1e
    public static let ccPIN: UInt8 = 0x1f
    public static let qrCode: UInt8 = 0x20
    public static let totpConfig: UInt8 = 0x21
    public static let totpLength: UInt8 = 0x22
    public static let totpTimeStep: UInt8 = 0x23
    public static let totpStartTime: UInt8 = 0x24
    public static let attTitle: UInt8 = 0x25
    public static let attMediaType: UInt8 = 0x26
    public static let attFileName: UInt8 = 0x27
    public static let attMTime: UInt8 = 0x28
    public static let attContent: UInt8 = 0x29
    public static let passkeyCredentialID: UInt8 = 0x2a
    public static let passkeyRelyingParty: UInt8 = 0x2b
    public static let passkeyUserHandle: UInt8 = 0x2c
    public static let passkeyAlgorithm: UInt8 = 0x2d
    public static let passkeyPrivateKey: UInt8 = 0x2e
    public static let passkeySignCount: UInt8 = 0x2f
    public static let customText: UInt8 = 0x30
    public static let end: UInt8 = 0xff
}

/// One database entry, a typed view over its raw fields. Setters only
/// touch the field they own, so unknown or unsupported fields are kept.
public struct Entry: Identifiable, Hashable, Sendable {
    public var fields: [RawField]
    /// A V4 attachment change from the editor, never written to disk:
    /// `PasswordDatabase.update(_:)` applies it to `attachments` and ATTREF.
    public var pendingAttachmentChange: AttachmentChange?

    public init(fields: [RawField]) { self.fields = fields }

    /// A new entry with a fresh UUID and creation time.
    public init(title: String = "", now: Date = Date()) {
        fields = []
        uuid = UUID()
        self.title = title
        created = now
        modified = now
        passwordModified = now
    }

    public var id: UUID { uuid }

    // MARK: Raw access

    public func raw(_ type: UInt8) -> Data? { fields.first { $0.type == type }?.data }

    public mutating func setRaw(_ type: UInt8, _ data: Data?) {
        if let data, !data.isEmpty {
            let i = fields.firstIndex(where: { $0.type == type }) ?? fields.endIndex
            fields.removeAll { $0.type == type }
            fields.insert(RawField(type: type, data: data), at: min(i, fields.endIndex))
        } else {
            fields.removeAll { $0.type == type }
        }
    }

    public func text(_ type: UInt8) -> String {
        guard let d = raw(type) else { return "" }
        return String(decoding: d, as: UTF8.self)
    }

    public mutating func setText(_ type: UInt8, _ value: String) {
        setRaw(type, value.isEmpty ? nil : Data(value.utf8))
    }

    public func time(_ type: UInt8) -> Date? {
        guard let d = raw(type), let t = decodeTime(d), t != 0 else { return nil }
        return Date(timeIntervalSince1970: TimeInterval(t))
    }

    public mutating func setTime(_ type: UInt8, _ date: Date?) {
        guard let date else { setRaw(type, nil); return }
        setRaw(type, encodeTime32(date))
    }

    // MARK: Identity

    public var uuid: UUID {
        get {
            guard let d = raw(FieldType.uuid), d.count == 16 else { return UUID(uuid: (0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0)) }
            return UUID(bytes: Array(d))
        }
        set { setRaw(FieldType.uuid, Data(newValue.bytes)) }
    }

    // MARK: Text fields

    public var group: String { get { text(FieldType.group) } set { setText(FieldType.group, newValue) } }
    public var title: String { get { text(FieldType.title) } set { setText(FieldType.title, newValue) } }
    public var username: String { get { text(FieldType.user) } set { setText(FieldType.user, newValue) } }
    /// The stored password. For aliases and shortcuts this is the
    /// `[[uuid]]` / `[~uuid~]` reference; use `Database.resolvedPassword`.
    public var password: String { get { text(FieldType.password) } set { setText(FieldType.password, newValue) } }
    public var notes: String { get { text(FieldType.notes) } set { setText(FieldType.notes, newValue) } }
    public var url: String { get { text(FieldType.url) } set { setText(FieldType.url, newValue) } }
    public var email: String { get { text(FieldType.email) } set { setText(FieldType.email, newValue) } }
    public var autotype: String { get { text(FieldType.autotype) } set { setText(FieldType.autotype, newValue) } }
    public var runCommand: String { get { text(FieldType.runCommand) } set { setText(FieldType.runCommand, newValue) } }
    public var symbols: String { get { text(FieldType.symbols) } set { setText(FieldType.symbols, newValue) } }
    public var policyName: String { get { text(FieldType.policyName) } set { setText(FieldType.policyName, newValue) } }
    /// Base32-encoded TOTP shared secret (stored as text, as upstream does).
    public var twoFactorKey: String { get { text(FieldType.twoFactorKey) } set { setText(FieldType.twoFactorKey, newValue) } }
    public var creditCardNumber: String { get { text(FieldType.ccNumber) } set { setText(FieldType.ccNumber, newValue) } }
    public var creditCardExpiry: String { get { text(FieldType.ccExpiry) } set { setText(FieldType.ccExpiry, newValue) } }
    public var creditCardCVV: String { get { text(FieldType.ccVerifValue) } set { setText(FieldType.ccVerifValue, newValue) } }
    public var creditCardPIN: String { get { text(FieldType.ccPIN) } set { setText(FieldType.ccPIN, newValue) } }

    // MARK: Times

    public var created: Date? { get { time(FieldType.ctime) } set { setTime(FieldType.ctime, newValue) } }
    public var passwordModified: Date? { get { time(FieldType.pmtime) } set { setTime(FieldType.pmtime, newValue) } }
    public var lastAccessed: Date? { get { time(FieldType.atime) } set { setTime(FieldType.atime, newValue) } }
    public var expires: Date? { get { time(FieldType.xtime) } set { setTime(FieldType.xtime, newValue) } }
    public var modified: Date? { get { time(FieldType.rmtime) } set { setTime(FieldType.rmtime, newValue) } }

    /// Recurring expiry interval in days (1...3650), or 0 for none.
    public var expiryIntervalDays: Int {
        get {
            guard let d = raw(FieldType.xtimeInterval), d.count >= 4 else { return 0 }
            let v = Int(Int32(bitPattern: readUInt32(Array(d), 0)))
            return (1...3650).contains(v) ? v : 0
        }
        set {
            guard (1...3650).contains(newValue) else { setRaw(FieldType.xtimeInterval, nil); return }
            var b = [UInt8](); appendUInt32(&b, UInt32(newValue)); setRaw(FieldType.xtimeInterval, Data(b))
        }
    }

    public var isProtected: Bool {
        get { (raw(FieldType.protected)?.first ?? 0) != 0 }
        set { setRaw(FieldType.protected, newValue ? Data([1]) : nil) }
    }

    // MARK: Structured fields

    public var passwordHistory: PasswordHistory {
        get { PasswordHistory(encoded: text(FieldType.pwHistory)) ?? PasswordHistory() }
        set { setText(FieldType.pwHistory, newValue.isEmptyAndOff ? "" : newValue.encoded) }
    }

    public var passwordPolicy: PasswordPolicy? {
        get { PasswordPolicy(encoded: text(FieldType.policy)) }
        set { setText(FieldType.policy, newValue?.encoded ?? "") }
    }

    public var customFields: [CustomField] {
        get { CustomField.decode(text(FieldType.customText)) }
        set { setText(FieldType.customText, CustomField.encode(newValue)) }
    }

    public var totp: TOTPParameters? {
        let key = twoFactorKey
        guard !key.isEmpty else { return nil }
        let digits = raw(FieldType.totpLength)?.first.map(Int.init) ?? 6
        let step = raw(FieldType.totpTimeStep)?.first.map(Int.init) ?? 30
        let start = raw(FieldType.totpStartTime).flatMap(decodeTime) ?? 0
        let algo = (raw(FieldType.totpConfig)?.first ?? 0) & 0x03
        // Damaged metadata (e.g. a 0-second step) mustn't crash the countdown or codes.
        guard step > 0, (1...10).contains(digits), start >= 0, start < 1 << 40 else { return nil }
        return TOTPParameters(base32Secret: key, digits: digits, timeStep: step, startTime: start, algorithm: algo)
    }

    /// A V3 in-record attachment, or a reference to a V4 attachment record.
    public var hasAttachment: Bool { !(raw(FieldType.attMediaType)?.isEmpty ?? true) || attachmentRef != nil }
    public var attachmentTitle: String { text(FieldType.attTitle) }
    public var attachmentFileName: String { text(FieldType.attFileName) }
    public var attachmentMediaType: String { text(FieldType.attMediaType) }
    public var attachmentContent: Data { raw(FieldType.attContent) ?? Data() }
    public var hasPasskey: Bool { raw(FieldType.passkeyCredentialID) != nil }
    public var passkeyRelyingParty: String { text(FieldType.passkeyRelyingParty) }

    // MARK: Aliases and shortcuts (formatV3 3.3 notes [3], [4])

    public enum Kind: Equatable, Sendable { case normal, alias(base: UUID), shortcut(base: UUID) }

    public var kind: Kind {
        let p = password
        if p.count == 36, p.hasPrefix("[["), p.hasSuffix("]]"), let u = UUID(hex32: String(p.dropFirst(2).dropLast(2))) {
            return .alias(base: u)
        }
        if p.count == 36, p.hasPrefix("[~"), p.hasSuffix("~]"), let u = UUID(hex32: String(p.dropFirst(2).dropLast(2))) {
            return .shortcut(base: u)
        }
        return .normal
    }

    public mutating func makeAlias(of base: UUID) { password = "[[\(base.hex32)]]" }
    public mutating func makeShortcut(of base: UUID) { password = "[~\(base.hex32)~]" }

    /// Group path split into elements using upstream's rule: '.' separates,
    /// and in a run of dots all but the last belong to the preceding element.
    public var groupPath: [String] { Entry.splitGroup(group) }

    public static func splitGroup(_ g: String) -> [String] {
        var path = Substring(g), out = [String]()
        while !path.isEmpty {
            guard var dot = path.firstIndex(of: ".") else { out.append(String(path)); break }
            while dot < path.endIndex, path[dot] == "." { dot = path.index(after: dot) }
            if dot < path.endIndex {
                out.append(String(path[path.startIndex..<path.index(before: dot)]))
                path = path[dot...]
            } else {
                out.append(String(path)); break
            }
        }
        return out
    }

    public static func joinGroup(_ elements: [String]) -> String { elements.joined(separator: ".") }

    // MARK: Password change with history

    /// Sets a new password, recording the old one in history if enabled and
    /// updating the password-modified time.
    public mutating func changePassword(_ newPassword: String, now: Date = Date(), defaultHistory: Bool = false, defaultHistoryMax: Int = 3) {
        guard newPassword != password else { return }
        var h = passwordHistory
        if raw(FieldType.pwHistory) == nil && defaultHistory { h.enabled = true; h.maxEntries = defaultHistoryMax }
        if h.enabled, !password.isEmpty, case .normal = kind {
            h.entries.append(.init(changed: passwordModified ?? created ?? now, password: password))
            h.trim()
        }
        if h.enabled || raw(FieldType.pwHistory) != nil { passwordHistory = h }
        password = newPassword
        passwordModified = now
        if expiryIntervalDays > 0 {
            expires = now.addingTimeInterval(TimeInterval(expiryIntervalDays) * 86_400)
        }
    }
}

// MARK: - Time and UUID helpers

/// Decodes a 4-, 5- or 8-byte little-endian time_t, as PWSUtil::pull_time.
func decodeTime(_ d: Data) -> Int64? {
    guard [4, 5, 8].contains(d.count) else { return nil }
    var v: UInt64 = 0
    for (i, b) in d.enumerated() { v |= UInt64(b) << (8 * UInt64(i)) }
    if d.count == 8 { return Int64(bitPattern: v) }
    return Int64(v)
}

func encodeTime32(_ date: Date) -> Data {
    let t = UInt32(truncatingIfNeeded: Int64(date.timeIntervalSince1970.rounded(.down)))
    var b = [UInt8](); appendUInt32(&b, t); return Data(b)
}

extension UUID {
    /// RFC 4122 byte order, which is what upstream's uuid_array_t stores.
    public var bytes: [UInt8] {
        let u = uuid
        return [u.0,u.1,u.2,u.3,u.4,u.5,u.6,u.7,u.8,u.9,u.10,u.11,u.12,u.13,u.14,u.15]
    }

    public init(bytes b: [UInt8]) {
        precondition(b.count == 16)
        self.init(uuid: (b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]))
    }

    /// 32 lowercase hex characters, no hyphens.
    public var hex32: String { bytes.map { String(format: "%02x", $0) }.joined() }

    public init?(hex32 s: String) {
        guard s.count == 32 else { return nil }
        var b = [UInt8](); var it = s.makeIterator()
        while let a = it.next(), let c = it.next() {
            guard let v = UInt8(String([a, c]), radix: 16) else { return nil }
            b.append(v)
        }
        self.init(bytes: b)
    }
}
