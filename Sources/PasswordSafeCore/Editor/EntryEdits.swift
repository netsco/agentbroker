// The values the Add/Edit property sheet edits, and how they are written
// back to an entry (upstream CAddEdit_PropertySheet::OnApply). Only fields
// whose value actually changed are written, so an untouched entry comes back
// byte-for-byte equal (callers compare for changes).
import Foundation

// MARK: - Entry fields used by the editor

extension Entry {
    /// Per-entry double-click action (0x13), or nil to use the application default.
    /// Upstream stores a little-endian int16; -1 (0xffff) means "use default".
    public var doubleClickAction: Int? {
        get { Entry.decodeDCA(raw(FieldType.dca)) }
        set { setDCA(FieldType.dca, newValue) }
    }

    /// Per-entry shift-double-click action (0x17).
    public var shiftDoubleClickAction: Int? {
        get { Entry.decodeDCA(raw(FieldType.shiftDCA)) }
        set { setDCA(FieldType.shiftDCA, newValue) }
    }

    public static let dcaRange = 0...9

    static func decodeDCA(_ d: Data?) -> Int? {
        guard let d, d.count >= 2 else { return nil }
        let v = Int(Int16(bitPattern: UInt16(d[d.startIndex]) | UInt16(d[d.startIndex + 1]) << 8))
        return dcaRange.contains(v) ? v : nil
    }

    private mutating func setDCA(_ type: UInt8, _ v: Int?) {
        if let v, Entry.dcaRange.contains(v) { setRaw(type, Data([UInt8(v), 0])) }
        else if raw(type) != nil { setRaw(type, Data([0xff, 0xff])) }
    }

    /// Keyboard shortcut (0x19): low byte virtual key code, high word modifiers
    /// (PWS_HOTKEYF_*: 0x01 Alt, 0x02 Ctrl, 0x04 Shift, 0x08 Ext, 0x10 Meta, 0x20 Win). 0 = none.
    public var keyboardShortcut: Int32 {
        get {
            guard let d = raw(FieldType.kbShortcut), d.count >= 4 else { return 0 }
            return Int32(bitPattern: readUInt32(Array(d), 0))
        }
        set {
            if newValue == 0 { setRaw(FieldType.kbShortcut, nil) }
            else { var b = [UInt8](); appendUInt32(&b, UInt32(bitPattern: newValue)); setRaw(FieldType.kbShortcut, Data(b)) }
        }
    }

    /// TOTP code length (0x22), default 6.
    public var totpDigits: Int {
        get { raw(FieldType.totpLength)?.first.map(Int.init) ?? 6 }
        set { setRaw(FieldType.totpLength, Data([UInt8(clamping: newValue)])) }
    }

    /// TOTP time step in seconds (0x23), default 30.
    public var totpTimeStep: Int {
        get { raw(FieldType.totpTimeStep)?.first.map(Int.init) ?? 30 }
        set { setRaw(FieldType.totpTimeStep, Data([UInt8(clamping: newValue)])) }
    }

    /// Entry size as upstream's CItem::GetSize (sum of field lengths).
    public var size: Int { fields.reduce(0) { $0 + $1.data.count } }

    public var attachmentModified: Date? { time(FieldType.attMTime) }
}

/// An entry's attachment as the editor's Attachment tab shows it: the V3
/// in-entry attachment (fields 0x25–0x29) or a V4 attachment record.
public struct EntryAttachment: Equatable, Sendable {
    public var title: String
    public var mediaType: String
    public var fileName: String
    /// The attached file's modification time ("Last Modified date").
    public var modified: Date?
    /// The attached file's creation time ("Creation date", upstream's
    /// FILECTIME). V3 doesn't store it, so for V3 it's known only for a file
    /// imported in this editing session.
    public var created: Date?
    public var content: Data
    /// V4: the record this came from or will be saved as (keeps its UUID,
    /// file path, other times and unknown fields).
    public var record: Attachment?

    public init(title: String, mediaType: String, fileName: String, modified: Date?, content: Data, created: Date? = nil) {
        self.title = title; self.mediaType = mediaType.isEmpty ? "unknown" : mediaType
        self.fileName = fileName; self.modified = modified; self.content = content; self.created = created
    }

    public init?(entry e: Entry) {
        guard !(e.raw(FieldType.attMediaType)?.isEmpty ?? true) || e.raw(FieldType.attContent) != nil || !e.attachmentTitle.isEmpty else { return nil }
        title = e.attachmentTitle; mediaType = e.attachmentMediaType; fileName = e.attachmentFileName
        modified = e.attachmentModified; content = e.attachmentContent
    }

    /// A V4 attachment record.
    public init(attachment a: Attachment) {
        title = a.title; mediaType = a.mediaType.isEmpty ? "unknown" : a.mediaType; fileName = a.fileName
        modified = a.fileModified; created = a.fileCreated; content = a.content; record = a
    }

    /// A file being attached (CItemAtt::Import): content, name, media type,
    /// times and, for V4, a new record.
    public init(importing url: URL, now: Date = Date()) throws {
        self.init(attachment: try Attachment.importing(url, now: now))
    }

    /// The V4 record to save: the original one updated with these values, or
    /// a new one stamped as added at `now`.
    public func attachmentRecord(now: Date = Date()) -> Attachment {
        var a = record ?? Attachment(mediaType: mediaType, content: content, created: now)
        if a.title != title { a.title = title }
        if a.mediaType != mediaType { a.mediaType = mediaType }
        if a.fileName != fileName { a.fileName = fileName }
        if a.content != content { a.content = content }
        if a.fileModified != modified { a.fileModified = modified }
        if a.fileCreated != created { a.fileCreated = created }
        return a
    }
}

// MARK: - Expiry (CAddEdit_DateTimes::SetXTime)

public enum ExpiryCalc {
    /// 23:59:59 local time on `d`'s day.
    public static func endOfDay(_ d: Date, calendar: Calendar = .current) -> Date {
        calendar.date(bySettingHour: 23, minute: 59, second: 59, of: d) ?? d
    }

    /// "In N days": end of today plus N days.
    public static func inDays(_ n: Int, now: Date = Date(), calendar: Calendar = .current) -> Date {
        calendar.date(byAdding: .day, value: n, to: endOfDay(now, calendar: calendar)) ?? now
    }

    /// Whole days from now until `date` (as the "In" box shows for an absolute date).
    public static func days(until date: Date, now: Date = Date(), calendar: Calendar = .current) -> Int {
        let a = calendar.startOfDay(for: now), b = calendar.startOfDay(for: date)
        return calendar.dateComponents([.day], from: a, to: b).day ?? 0
    }
}

// MARK: - Edits

public struct EntryEdits: Equatable, Sendable {
    public enum PasswordValue: Equatable, Sendable {
        case literal(String)
        case alias(of: UUID)
    }

    public var group: String
    public var title: String
    public var username: String
    public var password: PasswordValue
    public var notes: String
    public var url: String
    public var email: String
    public var customFields: [CustomField]
    public var autotype: String
    public var runCommand: String
    public var doubleClickAction: Int?
    public var shiftDoubleClickAction: Int?
    public var keyboardShortcut: Int32
    public var twoFactorKey: String
    public var totpDigits: Int
    public var totpTimeStep: Int
    public var history: PasswordHistory
    public var clearHistory: Bool
    public var expires: Date?
    public var expiryIntervalDays: Int
    public var policy: EntryPolicyChoice
    public var attachment: EntryAttachment?
    /// Set by `init(entry:in:)` for a V4 database: the attachment lives in its
    /// own record, and `apply` hands the change to `PasswordDatabase.update`.
    public private(set) var v4Attachment = false
    private var originalV4Attachment: EntryAttachment?

    /// Edits for an entry of `db`, with its V4 attachment if `db` is V4.
    public init(entry e: Entry, in db: PasswordDatabase) {
        self.init(entry: e)
        if db.format == .v4 {
            v4Attachment = true
            attachment = db.attachment(for: e).map(EntryAttachment.init(attachment:))
            originalV4Attachment = attachment
        }
    }

    public init(entry e: Entry) {
        group = e.group; title = e.title; username = e.username
        switch e.kind {
        case .alias(let b): password = .alias(of: b)
        default: password = .literal(e.password)
        }
        notes = e.notes; url = e.url; email = e.email; customFields = e.customFields
        autotype = e.autotype; runCommand = e.runCommand
        doubleClickAction = e.doubleClickAction; shiftDoubleClickAction = e.shiftDoubleClickAction
        keyboardShortcut = e.keyboardShortcut
        twoFactorKey = e.twoFactorKey; totpDigits = e.totpDigits; totpTimeStep = e.totpTimeStep
        history = e.passwordHistory; clearHistory = false
        expires = e.expires; expiryIntervalDays = e.expiryIntervalDays
        policy = EntryPolicyChoice(entry: e)
        attachment = EntryAttachment(entry: e)
    }

    /// Writes changed values into `original`. When anything changed, the
    /// record-modified time is stamped; a password change goes through
    /// `Entry.changePassword` (history, password-modified time, recurring expiry).
    public func apply(to original: Entry, now: Date = Date()) -> Entry {
        var e = original
        func text(_ get: (Entry) -> String, _ set: (inout Entry, String) -> Void, _ v: String) {
            if get(e) != v { set(&e, v) }
        }
        text({ $0.group }, { $0.group = $1 }, group)
        text({ $0.title }, { $0.title = $1 }, title)
        text({ $0.username }, { $0.username = $1 }, username)
        text({ $0.notes }, { $0.notes = $1 }, notes)
        text({ $0.url }, { $0.url = $1 }, url)
        text({ $0.email }, { $0.email = $1 }, email)
        text({ $0.autotype }, { $0.autotype = $1 }, autotype)
        text({ $0.runCommand }, { $0.runCommand = $1 }, runCommand)
        text({ $0.twoFactorKey }, { $0.twoFactorKey = $1 }, twoFactorKey)
        if e.customFields != customFields { e.customFields = customFields }
        if e.doubleClickAction != doubleClickAction { e.doubleClickAction = doubleClickAction }
        if e.shiftDoubleClickAction != shiftDoubleClickAction { e.shiftDoubleClickAction = shiftDoubleClickAction }
        if e.keyboardShortcut != keyboardShortcut { e.keyboardShortcut = keyboardShortcut }
        if e.totpDigits != totpDigits { e.totpDigits = totpDigits }
        if e.totpTimeStep != totpTimeStep { e.totpTimeStep = totpTimeStep }

        // History settings first, so a password change below records under them.
        var h = history
        if clearHistory { h.entries = [] }
        let oldH = e.passwordHistory
        if h != oldH && !(h.isEmptyAndOff && oldH.isEmptyAndOff) { e.passwordHistory = h }

        if EntryPolicyChoice(entry: e) != policy {
            switch policy {
            case .databaseDefault:
                e.passwordPolicy = nil; e.policyName = ""; e.symbols = ""
            case .named(let n):
                e.passwordPolicy = nil; e.policyName = n; e.symbols = ""
            case .specific(let p):
                var q = p; q.symbols = ""
                e.passwordPolicy = q; e.policyName = ""; e.symbols = p.symbols
            }
        }

        if e.expiryIntervalDays != expiryIntervalDays { e.expiryIntervalDays = expiryIntervalDays }

        var passwordChanged = false
        switch password {
        case .alias(let b):
            if e.kind != .alias(base: b) { e.makeAlias(of: b); e.passwordModified = now; passwordChanged = true }
        case .literal(let p):
            if e.password != p { e.changePassword(p, now: now); passwordChanged = true }
        }

        if !(passwordChanged && expiryIntervalDays > 0) && e.expires != expires.map(Self.wholeSeconds) {
            e.expires = expires
        }

        if v4Attachment {
            if attachment != originalV4Attachment {
                e.pendingAttachmentChange = attachment.map { .set($0.attachmentRecord(now: now)) } ?? .remove
            }
        } else if EntryAttachment(entry: e) != attachment {
            for t in [FieldType.attTitle, FieldType.attMediaType, FieldType.attFileName, FieldType.attMTime, FieldType.attContent] {
                e.setRaw(t, nil)
            }
            if let a = attachment {
                e.setText(FieldType.attTitle, a.title)
                e.setText(FieldType.attMediaType, a.mediaType.isEmpty ? "unknown" : a.mediaType)
                e.setText(FieldType.attFileName, a.fileName)
                e.setTime(FieldType.attMTime, a.modified)
                e.setRaw(FieldType.attContent, a.content)
            }
        }

        if e != original { e.modified = now }
        return e
    }

    static func wholeSeconds(_ d: Date) -> Date { Date(timeIntervalSince1970: d.timeIntervalSince1970.rounded(.down)) }
}
