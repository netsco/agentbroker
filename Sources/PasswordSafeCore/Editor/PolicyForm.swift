// The editable state behind upstream's password policy controls
// (CPasswordPolicyDlg and CAddEdit_PasswordPolicy): the mutual-exclusion
// rules (hex vs. everything else, easy-vision vs. pronounceable), the saved
// state that unchecking hex restores, symbol-set resets and Validate().
import Foundation

public struct PolicyForm: Equatable, Sendable {
    public var useLowercase: Bool
    public var useUppercase: Bool
    public var useDigits: Bool
    public var useSymbols: Bool
    public var easyVision: Bool
    public var pronounceable: Bool
    public private(set) var hexOnly: Bool
    public var length: Int
    public var minLowercase: Int
    public var minUppercase: Int
    public var minDigits: Int
    public var minSymbols: Int
    /// The "own symbols" edit box. Always shows a set (upstream fills it
    /// with the default for the current mode).
    public var symbols: String
    /// The database's DefaultSymbols preference ("" = standard set).
    public let databaseSymbols: String

    /// The symbols the policy came with, kept when symbols are off (so editing
    /// the database default with symbols unticked doesn't clear DefaultSymbols).
    private let incomingSymbols: String
    private var savedFlags: [Bool] = []
    private var savedMins: [Int] = []

    public enum Notice: Equatable, Sendable {
        /// IDS_PROVISMUTUALLYEXCL: the change was refused.
        case pronounceableAndEasyVisionExclusive
        /// IDS_PR_MUSTHAVECHARACTERS: the change was refused.
        case pronounceableNeedsLetters
        /// IDS_CANTSPECIFYMINNUMBER: accepted, minimums ignored.
        case minimumsIgnoredForPronounceable
        /// IDS_OWNSYMBOLSMISSING: symbols were turned off.
        case ownSymbolsMissing
    }

    public enum ValidationError: Equatable, Sendable {
        case hexExclusive            // IDS_HEXMUTUALLYEXCL
        case hexLengthOdd            // IDS_HEXMUSTBEEVEN
        case noCharacterClass        // IDS_MUSTHAVEONEOPTION
        case lengthOutOfRange(min: Int, max: Int) // IDS_DEFAULTPWLENGTH
        case minimumsExceedLength    // IDS_DEFAULTPWLENGTHTOOSMALL
        case nameBlank               // IDS_INVALIDPOLICYNAME1
        case nameInUse               // IDS_INVALIDPOLICYNAME2
        case nameTooLong             // header stores the length in one byte
        case symbolsTooLong          // ditto
    }

    public static var lengthRange: ClosedRange<Int> {
        let d = PrefTables.ints[PrefTables.intIndex("PWDefaultLength")]
        return d.min...d.max
    }

    public init(_ p: PasswordPolicy, databaseSymbols: String = "") {
        let f = p.flags
        useLowercase = f.contains(.lowercase); useUppercase = f.contains(.uppercase)
        useDigits = f.contains(.digits); useSymbols = f.contains(.symbols)
        easyVision = f.contains(.easyVision); pronounceable = f.contains(.pronounceable)
        hexOnly = f.contains(.hexDigits)
        length = p.length
        minLowercase = p.minLowercase; minUppercase = p.minUppercase
        minDigits = p.minDigits; minSymbols = p.minSymbols
        self.databaseSymbols = databaseSymbols
        incomingSymbols = p.symbols
        symbols = ""
        resetSymbols()
        if useSymbols && !p.symbols.isEmpty { symbols = p.symbols }
        if hexOnly {
            savedFlags = [useLowercase, useUppercase, useDigits, useSymbols, easyVision, pronounceable]
            savedMins = [minLowercase, minUppercase, minDigits, minSymbols]
        }
    }

    /// The symbol set the reset button restores for the current mode.
    public var defaultSymbolsForMode: String {
        if easyVision { return PasswordGenerator.easySymbols }
        if pronounceable { return PasswordGenerator.pronounceableSymbols }
        return databaseSymbols.isEmpty ? PasswordGenerator.stdSymbols : databaseSymbols
    }

    public mutating func resetSymbols() { symbols = defaultSymbolsForMode }

    // MARK: Control enablement (as upstream enables/disables them)

    public var classesEnabled: Bool { !hexOnly }
    public var minimumsEnabled: Bool { !hexOnly && !pronounceable }
    public var symbolsEditEnabled: Bool { !hexOnly && useSymbols }

    // MARK: Toggles with upstream's rules

    /// do_hex: checking hex clears (and remembers) the other options; unchecking restores them.
    public mutating func setHexOnly(_ on: Bool) {
        guard on != hexOnly else { return }
        if on {
            savedFlags = [useLowercase, useUppercase, useDigits, useSymbols, easyVision, pronounceable]
            savedMins = [minLowercase, minUppercase, minDigits, minSymbols]
            useLowercase = false; useUppercase = false; useDigits = false; useSymbols = false
            easyVision = false; pronounceable = false
            minLowercase = 0; minUppercase = 0; minDigits = 0; minSymbols = 0
        } else if savedFlags.count == 6, savedMins.count == 4 {
            useLowercase = savedFlags[0]; useUppercase = savedFlags[1]; useDigits = savedFlags[2]
            useSymbols = savedFlags[3]; easyVision = savedFlags[4]; pronounceable = savedFlags[5]
            minLowercase = savedMins[0]; minUppercase = savedMins[1]; minDigits = savedMins[2]; minSymbols = savedMins[3]
        }
        hexOnly = on
    }

    @discardableResult
    public mutating func setEasyVision(_ on: Bool) -> Notice? {
        if on && pronounceable { return .pronounceableAndEasyVisionExclusive }
        easyVision = on
        resetSymbols()
        return nil
    }

    @discardableResult
    public mutating func setPronounceable(_ on: Bool) -> Notice? {
        if on && easyVision { return .pronounceableAndEasyVisionExclusive }
        if on && !useLowercase && !useUppercase { return .pronounceableNeedsLetters }
        pronounceable = on
        resetSymbols()
        if on && (minDigits > 1 || minLowercase > 1 || minSymbols > 1 || minUppercase > 1) {
            return .minimumsIgnoredForPronounceable
        }
        return nil
    }

    /// OnENOwnSymbols: an emptied own-symbols box turns symbols off.
    @discardableResult
    public mutating func ownSymbolsEdited() -> Notice? {
        if useSymbols && symbols.isEmpty { useSymbols = false; resetSymbols(); return .ownSymbolsMissing }
        return nil
    }

    // MARK: Result

    /// The policy as stored. Symbols are kept only when they differ from the
    /// mode's default set (which the generator uses for an empty set anyway).
    /// When editing the database default policy itself (whose symbols are the
    /// DefaultSymbols preference), build the form with `databaseSymbols: ""`.
    public var policy: PasswordPolicy {
        var f: PasswordPolicy.Flags = []
        if hexOnly { f.insert(.hexDigits) } else {
            if useLowercase { f.insert(.lowercase) }
            if useUppercase { f.insert(.uppercase) }
            if useDigits { f.insert(.digits) }
            if useSymbols { f.insert(.symbols) }
            if easyVision { f.insert(.easyVision) }
            if pronounceable { f.insert(.pronounceable) }
        }
        let ownSymbols = (useSymbols && !hexOnly) ? (symbols != defaultSymbolsForMode ? symbols : "") : incomingSymbols
        return PasswordPolicy(flags: f, length: length, minLowercase: minLowercase, minUppercase: minUppercase,
                              minDigits: minDigits, minSymbols: minSymbols, symbols: ownSymbols)
    }

    /// CPasswordPolicyDlg::Validate (minus the policy-name checks; see `validateName`).
    public func validate() -> ValidationError? {
        if hexOnly && (useLowercase || useUppercase || useDigits || useSymbols || easyVision || pronounceable) {
            return .hexExclusive
        }
        if hexOnly {
            if length % 2 != 0 { return .hexLengthOdd }
        } else if !useLowercase && !useUppercase && !useDigits && !useSymbols {
            return .noCharacterClass
        }
        let r = Self.lengthRange
        if !r.contains(length) { return .lengthOutOfRange(min: r.lowerBound, max: r.upperBound) }
        if !hexOnly && !pronounceable {
            let sum = (useDigits ? minDigits : 0) + (useLowercase ? minLowercase : 0)
                + (useSymbols ? minSymbols : 0) + (useUppercase ? minUppercase : 0)
            if sum > length { return .minimumsExceedLength }
        }
        if policy.symbols.count > 255 { return .symbolsTooLong }
        return nil
    }

    public static func validateName(_ name: String, oldName: String, existing: some Collection<String>) -> ValidationError? {
        if name.isEmpty { return .nameBlank }
        if name.count > 255 { return .nameTooLong }
        if name != oldName && existing.contains(name) { return .nameInUse }
        return nil
    }
}

// MARK: - Entry policy choice

/// An entry's password policy: the database default, a named policy, or its own.
public enum EntryPolicyChoice: Equatable, Hashable, Sendable {
    case databaseDefault
    case named(String)
    /// The policy's `symbols` come from the entry's own symbols field (0x16).
    case specific(PasswordPolicy)

    public init(entry e: Entry) {
        if !e.policyName.isEmpty { self = .named(e.policyName) }
        else if var p = e.passwordPolicy { p.symbols = e.symbols; self = .specific(p) }
        else { self = .databaseDefault }
    }

    /// The policy to generate with (upstream CAddEdit_Basic::OnGeneratePassword).
    /// An unknown name falls back to the default.
    public func effectivePolicy(databaseDefault: PasswordPolicy, named: [String: PasswordPolicy]) -> PasswordPolicy {
        switch self {
        case .databaseDefault: databaseDefault
        case .named(let n): named[n] ?? databaseDefault
        case .specific(let p): p
        }
    }
}

extension PasswordDatabase {
    /// Entries using a named policy (ManagePSWDPols "List"), sorted by group/title/user.
    public func entries(usingPolicy name: String) -> [Entry] {
        entries.filter { $0.policyName == name }
            .sorted { ($0.group, $0.title, $0.username) < ($1.group, $1.title, $1.username) }
    }

    public func policyUseCount(_ name: String) -> Int { entries.reduce(0) { $0 + ($1.policyName == name ? 1 : 0) } }
}
