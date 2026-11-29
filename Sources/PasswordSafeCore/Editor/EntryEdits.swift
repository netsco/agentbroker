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

/// The V3 in-entry attachment (fields 0x25–0x29).
public struct EntryAttachment: Equatable, Sendable {
    public var title: String
    public var mediaType: String
    public var fileName: String
    public var modified: Date?
    public var content: Data

    public init(title: String, mediaType: String, fileName: String, modified: Date?, content: Data) {
        self.title = title; self.mediaType = mediaType.isEmpty ? "unknown" : mediaType
        self.fileName = fileName; self.modified = modified; self.content = content
    }

    public init?(entry e: Entry) {
        guard e.hasAttachment || e.raw(FieldType.attContent) != nil || !e.attachmentTitle.isEmpty else { return nil }
        title = e.attachmentTitle; mediaType = e.attachmentMediaType; fileName = e.attachmentFileName
        modified = e.attachmentModified; content = e.attachmentContent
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

        let oldAtt = EntryAttachment(entry: e)
        if oldAtt != attachment {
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
