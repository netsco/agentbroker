// Preference tables mirroring upstream PWSprefs.cpp (same names, defaults,
// ranges and storage class). Database-class preferences live in the file
// header (HDR_NDPREFS) in upstream's "B n v I n v S n <d>str<d>" encoding, so
// a database configured on Windows behaves the same here and vice versa.
// Application-class preferences are stored in UserDefaults under the same names.

import Foundation

public enum PrefStorage: Sendable { case obsolete, database, application, deprecatedDB, deprecatedApp }

public struct BoolPrefDef: Sendable { public let name: String; public let def: Bool; public let storage: PrefStorage }
public struct IntPrefDef: Sendable { public let name: String; public let def: Int; public let storage: PrefStorage; public let min: Int; public let max: Int }
public struct StringPrefDef: Sendable { public let name: String; public let def: String; public let storage: PrefStorage }

/// Order matters: the index in each table is the number stored in files.
public enum PrefTables {
    public static let bools: [BoolPrefDef] = [
        .init(name: "AlwaysOnTop", def: false, storage: .application),
        .init(name: "ShowPWDefault", def: false, storage: .database),
        .init(name: "ShowPasswordInTree", def: false, storage: .database),
        .init(name: "SortAscending", def: true, storage: .obsolete),
        .init(name: "UseDefaultUser", def: false, storage: .database),
        .init(name: "SaveImmediately", def: true, storage: .database),
        .init(name: "PWUseLowercase", def: true, storage: .database),
        .init(name: "PWUseUppercase", def: true, storage: .database),
        .init(name: "PWUseDigits", def: true, storage: .database),
        .init(name: "PWUseSymbols", def: true, storage: .database),
        .init(name: "PWUseHexDigits", def: false, storage: .database),
        .init(name: "PWUseEasyVision", def: false, storage: .database),
        .init(name: "dontaskquestion", def: false, storage: .application),
        .init(name: "deletequestion", def: false, storage: .application),
        .init(name: "DCShowsPassword", def: false, storage: .application),
        .init(name: "DontAskMinimizeClearYesNo", def: true, storage: .obsolete),
        .init(name: "DatabaseClear", def: false, storage: .application),
        .init(name: "DontAskSaveMinimize", def: false, storage: .obsolete),
        .init(name: "QuerySetDef", def: true, storage: .application),
        .init(name: "UseNewToolbar", def: true, storage: .application),
        .init(name: "UseSystemTray", def: true, storage: .application),
        .init(name: "LockOnWindowLock", def: true, storage: .application),
        .init(name: "LockOnIdleTimeout", def: true, storage: .obsolete),
        .init(name: "EscExits", def: true, storage: .application),
        .init(name: "IsUTF8", def: false, storage: .database),
        .init(name: "HotKeyEnabled", def: false, storage: .application),
        .init(name: "MRUOnFileMenu", def: true, storage: .application),
        .init(name: "DisplayExpandedAddEditDlg", def: true, storage: .obsolete),
        .init(name: "MaintainDateTimeStamps", def: false, storage: .database),
        .init(name: "SavePasswordHistory", def: false, storage: .database),
        .init(name: "FindWraps", def: false, storage: .obsolete),
        .init(name: "ShowNotesDefault", def: false, storage: .database),
        .init(name: "BackupBeforeEverySave", def: true, storage: .application),
        .init(name: "PreExpiryWarn", def: false, storage: .application),
        .init(name: "ExplorerTypeTree", def: false, storage: .application),
        .init(name: "ListViewGridLines", def: false, storage: .application),
        .init(name: "MinimizeOnAutotype", def: true, storage: .application),
        .init(name: "ShowUsernameInTree", def: true, storage: .database),
        .init(name: "PWMakePronounceable", def: false, storage: .database),
        .init(name: "ClearClipoardOnMinimize", def: true, storage: .obsolete),
        .init(name: "ClearClipoardOneExit", def: true, storage: .obsolete),
        .init(name: "ShowToolbar", def: true, storage: .application),
        .init(name: "ShowNotesAsToolTipsInViews", def: false, storage: .application),
        .init(name: "DefaultOpenRO", def: false, storage: .application),
        .init(name: "MultipleInstances", def: true, storage: .application),
        .init(name: "ShowDragbar", def: true, storage: .application),
        .init(name: "ClearClipboardOnMinimize", def: true, storage: .application),
        .init(name: "ClearClipboardOnExit", def: true, storage: .application),
        .init(name: "ShowFindToolBarOnOpen", def: false, storage: .deprecatedApp),
        .init(name: "NotesWordWrap", def: false, storage: .application),
        .init(name: "LockDBOnIdleTimeout", def: true, storage: .database),
        .init(name: "HighlightChanges", def: true, storage: .application),
        .init(name: "HideSystemTray", def: false, storage: .application),
        .init(name: "UsePrimarySelectionForClipboard", def: false, storage: .application),
        .init(name: "CopyPasswordWhenBrowseToURL", def: false, storage: .database),
        .init(name: "UseAltAutoType", def: false, storage: .application),
        .init(name: "IgnoreHelpLoadError", def: false, storage: .application),
        .init(name: "VKPlaySound", def: false, storage: .application),
        .init(name: "ListSortAscending", def: true, storage: .application),
        .init(name: "EnableWindowTransparency", def: false, storage: .application),
        .init(name: "ShowMenuSeparator", def: true, storage: .application),
        .init(name: "AutoAdjColWidth", def: false, storage: .application),
        .init(name: "ToolbarShowText", def: true, storage: .application),
        .init(name: "DragAndDropShowRoot", def: false, storage: .application),
        .init(name: "ShowAliasSelection", def: false, storage: .application),
        .init(name: "ExcludeFromClipboardHistory", def: true, storage: .database),
        .init(name: "FindToolBarActive", def: false, storage: .application),
        .init(name: "ExcludeFromScreenCapture", def: true, storage: .database),
        .init(name: "VKShowTooltips", def: true, storage: .application),
    ]

    public static let ints: [IntPrefDef] = [
        .init(name: "column1width", def: -1, storage: .application, min: -1, max: -1),
        .init(name: "column2width", def: -1, storage: .application, min: -1, max: -1),
        .init(name: "column3width", def: -1, storage: .application, min: -1, max: -1),
        .init(name: "column4width", def: -1, storage: .application, min: -1, max: -1),
        .init(name: "sortedcolumn", def: 1, storage: .application, min: 0, max: 15),
        .init(name: "PWDefaultLength", def: 12, storage: .database, min: 4, max: 1024),
        .init(name: "maxmruitems", def: 4, storage: .application, min: 0, max: 20),
        .init(name: "IdleTimeout", def: 5, storage: .database, min: 1, max: 600),
        .init(name: "DoubleClickAction", def: 0, storage: .application, min: 0, max: 9),
        .init(name: "HotKey", def: 0, storage: .application, min: -1, max: -1),
        .init(name: "MaxREItems", def: 25, storage: .application, min: 0, max: 25),
        .init(name: "TreeDisplayStatusAtOpen", def: 0, storage: .database, min: 0, max: 2),
        .init(name: "NumPWHistoryDefault", def: 3, storage: .database, min: 0, max: 255),
        .init(name: "BackupSuffix", def: 2, storage: .application, min: 0, max: 2),
        .init(name: "BackupMaxIncremented", def: 3, storage: .application, min: 1, max: 999),
        .init(name: "PreExpiryWarnDays", def: 1, storage: .application, min: 1, max: 30),
        .init(name: "ClosedTrayIconColour", def: 0, storage: .obsolete, min: -1, max: -1),
        .init(name: "PWDigitMinLength", def: 0, storage: .database, min: 0, max: 1024),
        .init(name: "PWLowercaseMinLength", def: 0, storage: .database, min: 0, max: 1024),
        .init(name: "PWSymbolMinLength", def: 0, storage: .database, min: 0, max: 1024),
        .init(name: "PWUppercaseMinLength", def: 0, storage: .database, min: 0, max: 1024),
        .init(name: "OptShortcutColumnWidth", def: 92, storage: .application, min: 10, max: 512),
        .init(name: "ShiftDoubleClickAction", def: 5, storage: .application, min: 0, max: 9),
        .init(name: "DefaultAutotypeDelay", def: 10, storage: .application, min: 1, max: 60000),
        .init(name: "DlgOrientation", def: 0, storage: .application, min: 0, max: 2),
        .init(name: "TimedTaskChainDelay", def: 100, storage: .application, min: -1, max: -1),
        .init(name: "AutotypeSelectAllKeyCode", def: 0, storage: .application, min: 0, max: 255),
        .init(name: "AutotypeSelectAllModMask", def: 0, storage: .application, min: 0, max: 255),
        .init(name: "TreeFontPtSz", def: 0, storage: .application, min: 0, max: -1),
        .init(name: "PasswordFontPtSz", def: 0, storage: .application, min: 0, max: -1),
        .init(name: "NotesFontPtSz", def: 0, storage: .application, min: 0, max: -1),
        .init(name: "AddEditFontPtSz", def: 0, storage: .application, min: 0, max: -1),
        .init(name: "VKFontPtSz", def: 0, storage: .application, min: 0, max: -1),
        .init(name: "WindowTransparency", def: 0, storage: .application, min: 0, max: 50),
        .init(name: "DefaultExpiryDays", def: 90, storage: .application, min: 1, max: 3650),
        .init(name: "DNDMaximumMemorySize", def: 14000, storage: .application, min: -1, max: Int(Int32.max)),
        .init(name: "DisplayMode", def: 0, storage: .application, min: 0, max: 2),
    ]

    public static let strings: [StringPrefDef] = [
        .init(name: "currentbackup", def: "", storage: .application),
        .init(name: "currentfile", def: "", storage: .application),
        .init(name: "lastview", def: "tree", storage: .application),
        .init(name: "DefaultUsername", def: "", storage: .database),
        .init(name: "treefont", def: "", storage: .application),
        .init(name: "BackupPrefixValue", def: "", storage: .application),
        .init(name: "BackupDir", def: "", storage: .application),
        .init(name: "AltBrowser", def: "", storage: .application),
        .init(name: "ListColumns", def: "", storage: .application),
        .init(name: "ColumnWidths", def: "", storage: .application),
        .init(name: "DefaultAutotypeString", def: "", storage: .database),
        .init(name: "AltBrowserCmdLineParms", def: "", storage: .application),
        .init(name: "MainToolBarButtons", def: "", storage: .application),
        .init(name: "PasswordFont", def: "", storage: .application),
        .init(name: "TreeListSampleText", def: "AaBbYyZz 0O1IlL", storage: .application),
        .init(name: "PswdSampleText", def: "AaBbYyZz 0O1IlL", storage: .application),
        .init(name: "LastUsedKeyboard", def: "", storage: .application),
        .init(name: "VKeyboardFontName", def: "", storage: .application),
        .init(name: "VKSampleText", def: "AaBbYyZz 0O1IlL", storage: .application),
        .init(name: "AltNotesEditor", def: "", storage: .application),
        .init(name: "LanguageFile", def: "", storage: .application),
        .init(name: "DefaultSymbols", def: "", storage: .database),
        .init(name: "NotesFont", def: "", storage: .application),
        .init(name: "NotesSampleText", def: "AaBbYyZz 0O1IlL", storage: .application),
        .init(name: "AutotypeTaskDelays", def: "100,100,100", storage: .application),
        .init(name: "AddEditFont", def: "", storage: .application),
        .init(name: "AddEditSampleText", def: "AaBbYyZz 0O1IlL", storage: .application),
        .init(name: "AltNotesEditorCmdLineParms", def: "", storage: .application),
        .init(name: "TreeSort", def: "group", storage: .application),
        .init(name: "ActiveFilterName", def: "", storage: .database),
    ]

    public static func boolIndex(_ name: String) -> Int { bools.firstIndex { $0.name == name }! }
    public static func intIndex(_ name: String) -> Int { ints.firstIndex { $0.name == name }! }
    public static func stringIndex(_ name: String) -> Int { strings.firstIndex { $0.name == name }! }
}

/// Database-stored preferences (HDR_NDPREFS). Unknown/out-of-range entries are kept.
public struct DatabasePreferences: Equatable, Sendable {
    public var bools: [Int: Bool] = [:]
    public var ints: [Int: Int] = [:]
    public var strings: [Int: String] = [:]
    /// Tokens we couldn't map (unknown indices), re-emitted verbatim.
    public var unknownTokens: [String] = []

    public init() {}

    public init(encoded s: String) {
        let c = Array(s)
        var i = 0
        func skipWS() { while i < c.count, c[i].isWhitespace { i += 1 } }
        func word() -> String? {
            skipWS(); guard i < c.count else { return nil }
            let st = i
            while i < c.count, !c[i].isWhitespace { i += 1 }
            return String(c[st..<i])
        }
        while true {
            guard let t = word(), let idxS = word(), let idx = Int(idxS) else { break }
            switch t {
            case "B":
                guard let v = word(), let n = Int(v) else { return }
                if idx < PrefTables.bools.count, PrefTables.isDB(PrefTables.bools[idx].storage) { bools[idx] = n != 0 }
                else { unknownTokens.append("B \(idx) \(n)") }
            case "I":
                guard let v = word(), let n = Int(v) else { return }
                if idx < PrefTables.ints.count, PrefTables.isDB(PrefTables.ints[idx].storage) { ints[idx] = n }
                else { unknownTokens.append("I \(idx) \(n)") }
            case "S":
                skipWS(); guard i < c.count else { return }
                let delim = c[i]; i += 1
                let st = i
                while i < c.count, c[i] != delim { i += 1 }
                guard i < c.count else { return }
                let v = String(c[st..<i]); i += 1
                if idx < PrefTables.strings.count, PrefTables.isDB(PrefTables.strings[idx].storage) { strings[idx] = v }
                else { unknownTokens.append("S \(idx) \(delim)\(v)\(delim)") }
            default:
                return
            }
        }
    }

    public func bool(_ name: String) -> Bool {
        let i = PrefTables.boolIndex(name); return bools[i] ?? PrefTables.bools[i].def
    }
    public func int(_ name: String) -> Int {
        let i = PrefTables.intIndex(name); return ints[i] ?? PrefTables.ints[i].def
    }
    public func string(_ name: String) -> String {
        let i = PrefTables.stringIndex(name); return strings[i] ?? PrefTables.strings[i].def
    }
    public mutating func set(_ name: String, _ v: Bool) { bools[PrefTables.boolIndex(name)] = v }
    public mutating func set(_ name: String, _ v: Int) {
        let i = PrefTables.intIndex(name), d = PrefTables.ints[i]
        ints[i] = d.max >= d.min ? Swift.min(Swift.max(v, d.min), d.max) : v
    }
    public mutating func set(_ name: String, _ v: String) { strings[PrefTables.stringIndex(name)] = v }

    /// Upstream Store(): only non-default values, bools, then ints, then strings.
    public var encoded: String {
        var out = ""
        for (i, d) in PrefTables.bools.enumerated() where d.storage == .database {
            if let v = bools[i], v != d.def { out += "B \(i) \(v ? 1 : 0) " }
        }
        for (i, d) in PrefTables.ints.enumerated() where d.storage == .database {
            if let v = ints[i], v != d.def { out += "I \(i) \(v) " }
        }
        let delims = Array("\"'#?!%&*+=:;@~<>?,.{}[]()\u{bb}")
        for (i, d) in PrefTables.strings.enumerated() where d.storage == .database {
            guard let v = strings[i], v != d.def, let delim = delims.first(where: { !v.contains($0) }) else { continue }
            out += "S \(i) \(delim)\(v)\(delim) "
        }
        for t in unknownTokens { out += t + " " }
        return out
    }

    public var defaultPolicy: PasswordPolicy {
        var f: PasswordPolicy.Flags = []
        if bool("PWUseLowercase") { f.insert(.lowercase) }
        if bool("PWUseUppercase") { f.insert(.uppercase) }
        if bool("PWUseDigits") { f.insert(.digits) }
        if bool("PWUseSymbols") { f.insert(.symbols) }
        if bool("PWUseHexDigits") { f.insert(.hexDigits) }
        if bool("PWUseEasyVision") { f.insert(.easyVision) }
        if bool("PWMakePronounceable") { f.insert(.pronounceable) }
        return PasswordPolicy(flags: f, length: int("PWDefaultLength"),
                              minLowercase: int("PWLowercaseMinLength"), minUppercase: int("PWUppercaseMinLength"),
                              minDigits: int("PWDigitMinLength"), minSymbols: int("PWSymbolMinLength"),
                              symbols: string("DefaultSymbols"))
    }

    public mutating func setDefaultPolicy(_ p: PasswordPolicy) {
        set("PWUseLowercase", p.flags.contains(.lowercase)); set("PWUseUppercase", p.flags.contains(.uppercase))
        set("PWUseDigits", p.flags.contains(.digits)); set("PWUseSymbols", p.flags.contains(.symbols))
        set("PWUseHexDigits", p.flags.contains(.hexDigits)); set("PWUseEasyVision", p.flags.contains(.easyVision))
        set("PWMakePronounceable", p.flags.contains(.pronounceable))
        set("PWDefaultLength", p.length); set("PWLowercaseMinLength", p.minLowercase)
        set("PWUppercaseMinLength", p.minUppercase); set("PWDigitMinLength", p.minDigits)
        set("PWSymbolMinLength", p.minSymbols); set("DefaultSymbols", p.symbols)
    }
}

extension PrefTables {
    static func isDB(_ s: PrefStorage) -> Bool { s == .database || s == .deprecatedDB }
}

extension PasswordDatabase {
    public var preferences: DatabasePreferences {
        get { DatabasePreferences(encoded: preferencesString) }
        set {
            // Only rewrite the header string when something actually changed,
            // so untouched files keep their exact preference encoding.
            if newValue != DatabasePreferences(encoded: preferencesString) { preferencesString = newValue.encoded }
        }
    }
}
