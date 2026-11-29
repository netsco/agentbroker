// Port of upstream PWScore::DoUpdatePasswordHistory and its HistoryUpdater
// functors (Options › Password History › "Manage password history of current
// entries"). They work on the raw "fmmnn..." history string exactly as
// upstream does, so the conditions differ per action.

import Foundation

public enum PasswordHistoryUpdate: Int, Sendable, CaseIterable {
    /// IDC_RESETPWHISTORYOFF: "Stop saving previous passwords".
    case stopSaving = 1
    /// IDC_RESETPWHISTORYON: "Start saving previous passwords".
    case startSaving = 2
    /// IDC_SETMAXPWHISTORY: "Set maximum number of passwords saved to above value".
    case setMaximum = 3
    /// IDC_CLEARPWHISTORY: "Clear password history for ALL entries".
    case clearAll = 4

    /// Applies the action to every entry (protected entries only if
    /// `includeProtected`). Returns the UUIDs of the entries altered.
    @discardableResult
    public func apply(to db: inout PasswordDatabase, newDefaultMax: Int, includeProtected: Bool) -> [UUID] {
        var altered: [UUID] = []
        let maxHex = String(format: "%02x", min(max(newDefaultMax, 0), 255))
        for i in db.entries.indices {
            var e = db.entries[i]
            guard includeProtected || !e.isProtected else { continue }
            let h = e.text(FieldType.pwHistory)
            let chars = Array(h)
            var newValue: String?
            switch self {
            case .stopSaving:
                if chars.count >= 5, chars[0] == "1" { newValue = "0" + String(chars.dropFirst()) }
            case .startSaving:
                if chars.count < 5 { newValue = "1" + maxHex + "00" }
                else if chars[0] == "0" { newValue = "1" + String(chars.dropFirst()) }
            case .setMaximum:
                if chars.count >= 5,
                   let status = Int(String(chars[0])),
                   let numSaved = Int(String(chars[3..<5]), radix: 16),
                   Int(String(chars[1..<3]), radix: 16) != nil,
                   status == 1, numSaved <= newDefaultMax {
                    newValue = "1" + maxHex + String(chars.dropFirst(3))
                }
            case .clearAll:
                if !h.isEmpty, h != "00000" { newValue = "" }
            }
            guard let newValue else { continue }
            e.setText(FieldType.pwHistory, newValue)
            db.entries[i] = e
            altered.append(e.uuid)
        }
        return altered
    }
}
