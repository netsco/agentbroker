import Foundation

/// Field-by-field comparison of two entries (upstream CShowCompareDlg).
public enum EntryComparison {
    public struct Row: Identifiable, Equatable, Sendable {
        public var id: Int
        public var field: String
        public var value1: String
        public var value2: String
        public var sensitive: Bool
        public var differs: Bool { value1 != value2 }
    }

    /// Field order of ShowCompareDlg.
    static let order: [UInt8] = [
        FieldType.group, FieldType.title, FieldType.user, FieldType.password, FieldType.twoFactorKey, 0xF0 /* entry type */,
        FieldType.url, FieldType.autotype, FieldType.runCommand, FieldType.email, FieldType.dca, FieldType.shiftDCA,
        FieldType.protected, FieldType.symbols, FieldType.policy, FieldType.policyName, FieldType.kbShortcut,
        FieldType.ctime, FieldType.pmtime, FieldType.atime, FieldType.xtime, FieldType.rmtime, FieldType.xtimeInterval,
        FieldType.pwHistory, FieldType.notes, FieldType.customText,
        FieldType.ccNumber, FieldType.ccExpiry, FieldType.ccVerifValue, FieldType.ccPIN,
        FieldType.attTitle, FieldType.attMediaType, FieldType.attFileName, FieldType.attMTime, FieldType.attContent,
    ]

    public static func rows(_ a: Entry, in dbA: PasswordDatabase, _ b: Entry, in dbB: PasswordDatabase,
                            formatDate: (Date) -> String, dcaName: (Int, Bool) -> String) -> [Row] {
        var out = [Row]()
        func value(_ e: Entry, _ db: PasswordDatabase, _ ft: UInt8) -> String {
            let pw = e.isDependent ? (db.base(of: e) ?? e) : e
            switch ft {
            case 0xF0: return e.entryType(in: db).label
            case FieldType.password: return pw.password
            case FieldType.twoFactorKey: return (e.kind == .normal ? e : pw).twoFactorKey
            case FieldType.ctime, FieldType.pmtime, FieldType.atime, FieldType.xtime, FieldType.rmtime, FieldType.attMTime:
                return e.time(ft).map(formatDate) ?? ""
            case FieldType.xtimeInterval: return e.expiryIntervalDays == 0 ? "" : String(e.expiryIntervalDays)
            case FieldType.protected: return e.isProtected ? "Yes" : "No"
            case FieldType.dca, FieldType.shiftDCA: return dcaName(e.dcaValue(shift: ft == FieldType.shiftDCA), ft == FieldType.shiftDCA)
            case FieldType.kbShortcut: return e.keyboardShortcut == 0 ? "" : String(format: "%08x", UInt32(bitPattern: e.keyboardShortcut))
            case FieldType.policy:
                if let p = e.passwordPolicy { return p.encoded }
                return e.policyName.isEmpty ? "[default]" : ""
            case FieldType.pwHistory:
                guard let h = PasswordHistory(encoded: e.text(ft)) else { return "" }
                return "\(h.enabled ? "Active" : "Inactive"), max \(h.maxEntries): " + h.entries.map { "\(formatDate($0.changed)) \($0.password)" }.joined(separator: "; ")
            case FieldType.customText:
                return e.customFields.map { "\($0.name)=\($0.value)" }.joined(separator: "; ")
            case FieldType.attContent: return e.raw(ft).map { "\($0.count) bytes" } ?? ""
            default: return e.text(ft)
            }
        }
        for ft in order {
            let label = ft == 0xF0 ? "Entry type" : ft == FieldType.twoFactorKey ? "Authentication Secret" : DatabaseCompare.fieldName(ft)
            let v1 = value(a, dbA, ft), v2 = value(b, dbB, ft)
            if v1.isEmpty && v2.isEmpty && ft != FieldType.title { continue }
            // Custom fields: masked if either side has any field marked sensitive.
            let sensitive = [FieldType.password, FieldType.twoFactorKey, FieldType.pwHistory, FieldType.ccNumber,
                             FieldType.ccVerifValue, FieldType.ccPIN].contains(ft)
                || (ft == FieldType.customText && (a.customFields + b.customFields).contains { $0.sensitive })
            out.append(Row(id: out.count, field: label, value1: v1, value2: v2, sensitive: sensitive))
        }
        return out
    }
}
