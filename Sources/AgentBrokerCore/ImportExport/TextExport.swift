// Plain-text export (PWScore::WritePlaintextFile, CItemData::GetPlaintext).

import Foundation

public struct ExportResult: Sendable {
    /// File contents (UTF-8).
    public var data: Data
    public var numExported: Int
    /// One «group» «title» «user» line per exported entry (plus XML error notes).
    public var report: ImpExpReport
    /// Entries with characters XML can't carry (XML export only).
    public var numXMLErrors = 0
}

public enum PlainTextExport {
    /// Upstream EXPORTHEADER (every field).
    public static let fullHeader = "Group/Title\tUsername\tPassword\tTwo Factor Key\tTOTP Config\tTOTP Start Time\tTOTP Time Step\tTOTP Length\tURL\tAutoType\tCreated Time\tPassword Modified Time\tLast Access Time\tPassword Expiry Date\tPassword Expiry Interval\tRecord Modified Time\tPassword Policy\tPassword Policy Name\tHistory\tRun Command\tDCA\tShift+DCA\te-mail\tProtected\tSymbols\tKeyboard Shortcut\tCustom Fields\tNotes"

    /// Field order of a subset line (BuildHeader / GetPlaintext).
    static let subsetOrder: [UInt8] = [
        FieldType.user, FieldType.password, FieldType.twoFactorKey, FieldType.totpConfig, FieldType.totpStartTime,
        FieldType.totpTimeStep, FieldType.totpLength, FieldType.url, FieldType.autotype, FieldType.ctime,
        FieldType.pmtime, FieldType.atime, FieldType.xtime, FieldType.xtimeInterval, FieldType.rmtime,
        FieldType.policy, FieldType.policyName, FieldType.pwHistory, FieldType.runCommand, FieldType.dca,
        FieldType.shiftDCA, FieldType.email, FieldType.protected, FieldType.symbols, FieldType.kbShortcut,
        FieldType.customText,
    ]

    /// PWScore::BuildHeader. `included` false lists the fields left out (used by the XML comment).
    public static func buildHeader(_ f: ExportFields, included: Bool = true) -> String {
        func t(_ ft: UInt8) -> Bool { f.has(ft) == included }
        var cols = [String]()
        if t(FieldType.group) && t(FieldType.title) { cols.append(ImpExpField.fieldName(ImpExpField.groupTitle)) }
        else if t(FieldType.group) { cols.append(ImpExpField.fieldName(FieldType.group)) }
        else if t(FieldType.title) { cols.append(ImpExpField.fieldName(FieldType.title)) }
        for ft in subsetOrder where t(ft) { cols.append(ImpExpField.fieldName(ft)) }
        if t(FieldType.notes) { cols.append(ImpExpField.fieldName(FieldType.notes)) }
        return cols.joined(separator: "\t")
    }

    /// Exports `entries` in the order given (upstream with no ordered list
    /// iterates by UUID; the app passes tree order). `db` resolves aliases.
    public static func export(_ entries: [Entry], db: PasswordDatabase, fields: ExportFields = .all,
                              subset: EntrySubset? = nil, delimiter: Character = "»") -> ExportResult {
        var out = (fields.isAll ? fullHeader : buildHeader(fields)) + "\n"
        var rpt = ImpExpReport(), n = 0
        for e in entries {
            if let s = subset, !s.text.isEmpty, !s.matches(e) { continue }
            let line = plaintext(e, db: db, fields: fields, delimiter: delimiter)
            guard !line.isEmpty else { continue }
            rpt.line(chevrons(e.group, e.title, e.username))
            out += line + "\n"
            n += 1
        }
        return ExportResult(data: Data(out.utf8), numExported: n, report: rpt)
    }

    /// CleanNotes: drop CR, LF becomes the delimiter.
    static func cleanNotes(_ s: String, _ delim: Character?) -> String {
        guard let delim else { return s }
        var r = ""
        for ch in s.unicodeScalars {
            if ch == "\r" { continue }
            if ch == "\n" { r.append(delim) } else { r.unicodeScalars.append(ch) }
        }
        return r
    }

    /// The "[[g:t:u]]" / "[~g:t:u~]" placeholder for a dependent, else the password.
    static func placeholderPassword(_ e: Entry, db: PasswordDatabase) -> String {
        switch e.kind {
        case .normal: return e.password
        case .alias, .shortcut:
            guard let b = db.base(of: e) else { return e.password }
            let core = b.group + ":" + b.title + ":" + b.username
            if case .alias = e.kind { return "[[" + core + "]]" }
            return "[~" + core + "~]"
        }
    }

    struct TOTPText { var key = "", config = "", start = "", step = "", length = "" }

    static func totpText(_ e: Entry) -> TOTPText {
        var t = TOTPText()
        guard !e.twoFactorKey.isEmpty else { return t }
        t.key = e.twoFactorKey
        let cfg = e.byteField(FieldType.totpConfig, 0), len = e.byteField(FieldType.totpLength, 6), st = e.byteField(FieldType.totpTimeStep, 30)
        let start = e.timeT(FieldType.totpStartTime)
        if cfg != 0 { t.config = String(cfg) }
        if start != 0 { t.start = PWSTime.format(start, .asc, utc: true, convertEpoch: true) }
        if st != 30 { t.step = String(st) }
        if len != 6 { t.length = String(len) }
        return t
    }

    static func timeText(_ e: Entry, _ ft: UInt8) -> String { PWSTime.format(e.timeT(ft), .exportImport) }

    /// CItemData::GetPlaintext with a tab separator.
    static func plaintext(_ e: Entry, db: PasswordDatabase, fields: ExportFields, delimiter: Character?) -> String {
        let sep = "\t"
        let title = e.title, group = e.group, user = e.username, url = e.url
        let notes = cleanNotes(e.notes, delimiter)
        var grouptitle = title
        if title.contains(".") {
            if let d = delimiter { grouptitle = String(title.map { $0 == "." ? d : $0 }) }
            else { grouptitle = "\"" + title + "\"" }
        }
        if !group.isEmpty { grouptitle = group + "." + grouptitle }
        let history = fields.has(FieldType.pwHistory) ? HistList(storedHistory(e)).textExport : ""
        let custom = fields.has(FieldType.customText) ? CustomFieldText.escape(e.text(FieldType.customText)) : ""
        let password = placeholderPassword(e, db: db)
        let totp = totpText(e)
        let xint = e.rawExpiryInterval
        let xintText = xint == 0 ? "" : String(xint)
        let prot = e.isProtected ? "Y" : "N"
        let kbs = KBShortcutText.string(e.kbShortcutValue)

        if fields.isAll {
            return [grouptitle, user, password, totp.key, totp.config, totp.start, totp.step, totp.length,
                    url, e.autotype, timeText(e, FieldType.ctime), timeText(e, FieldType.pmtime),
                    timeText(e, FieldType.atime), timeText(e, FieldType.xtime), xintText,
                    timeText(e, FieldType.rmtime), e.text(FieldType.policy), e.policyName, history,
                    e.runCommand, String(e.dcaValue(FieldType.dca)), String(e.dcaValue(FieldType.shiftDCA)),
                    e.email, prot, e.symbols, kbs, custom, "\"" + notes + "\""].joined(separator: sep)
        }
        var r = ""
        if fields.has(FieldType.group) && fields.has(FieldType.title) { r += grouptitle + sep }
        else if fields.has(FieldType.group) { r += group + sep }
        else if fields.has(FieldType.title) { r += title + sep }
        let simple: [(UInt8, String)] = [
            (FieldType.user, user), (FieldType.password, password), (FieldType.twoFactorKey, totp.key),
            (FieldType.totpConfig, totp.config), (FieldType.totpStartTime, totp.start),
            (FieldType.totpTimeStep, totp.step), (FieldType.totpLength, totp.length), (FieldType.url, url),
            (FieldType.autotype, e.autotype), (FieldType.ctime, timeText(e, FieldType.ctime)),
            (FieldType.pmtime, timeText(e, FieldType.pmtime)), (FieldType.atime, timeText(e, FieldType.atime)),
            (FieldType.xtime, timeText(e, FieldType.xtime)), (FieldType.xtimeInterval, xintText),
            (FieldType.rmtime, timeText(e, FieldType.rmtime)),
        ]
        for (ft, v) in simple where fields.has(ft) { r += v + sep }
        if e.policyName.isEmpty {
            if fields.has(FieldType.policy) { r += e.text(FieldType.policy) + sep }
            if fields.has(FieldType.policyName) { r += sep }
        } else {
            if fields.has(FieldType.policy) { r += sep }
            if fields.has(FieldType.policyName) { r += e.policyName + sep }
        }
        let tail: [(UInt8, String)] = [
            (FieldType.pwHistory, history), (FieldType.runCommand, e.runCommand),
            (FieldType.dca, String(e.dcaValue(FieldType.dca))), (FieldType.shiftDCA, String(e.dcaValue(FieldType.shiftDCA))),
            (FieldType.email, e.email), (FieldType.protected, prot), (FieldType.symbols, e.symbols),
            (FieldType.kbShortcut, kbs), (FieldType.customText, custom),
        ]
        for (ft, v) in tail where fields.has(ft) { r += v + sep }
        if fields.has(FieldType.notes) { r += "\"" + notes + "\"" }
        if r.hasSuffix(sep) { r.removeLast() }
        return r
    }
}
