import Foundation

// Port of upstream core/PWSAuxParse.cpp: the two small "languages" used for
// AutoType sequences and Run Command strings. Strings are handled as arrays
// of Unicode scalars (upstream works in wchar_t, UTF-32 on macOS), so that
// "\r\n" stays two characters as it does upstream.

/// The values AutoType and Run Command substitute, after alias/shortcut
/// resolution (upstream PWSAuxParse::GetEffectiveValues).
public struct EffectiveValues: Equatable, Sendable {
    public var group = "", title = "", user = "", password = "", previousPassword = ""
    public var notes = "", url = "", email = "", autotype = "", runCommand = ""
    public var totpCode = ""
    public var customFields: [CustomField] = []

    public init() {}

    /// Alias: password, history and TOTP come from the base; everything else is the alias's own.
    /// Shortcut: everything except group, title and user comes from the base.
    public init(entry e: Entry, in db: PasswordDatabase, now: Date = Date()) {
        let base = db.base(of: e)
        var src = e          // fields other than group/title/user
        var pwSrc = e        // password, history, TOTP
        switch e.kind {
        case .alias: if let b = base { pwSrc = b }
        case .shortcut: if let b = base { src = b; pwSrc = b }
        case .normal: break
        }
        group = e.group; title = e.title; user = e.username
        password = pwSrc.password
        notes = src.notes; url = src.url; email = src.email
        autotype = src.autotype; runCommand = src.runCommand
        customFields = src.customFields
        previousPassword = EffectiveValues.previousPassword(pwSrc.text(FieldType.pwHistory))
        // UseBaseTotp: shortcuts always, aliases when they have no key of their own.
        let totpSrc: Entry
        switch e.kind {
        case .shortcut: totpSrc = base ?? e
        case .alias: totpSrc = e.totp == nil ? (base ?? e) : e
        case .normal: totpSrc = e
        }
        totpCode = (try? totpSrc.totp?.codeString(at: now)) ?? ""
    }

    /// PWHistList::GetPreviousPassword.
    public static func previousPassword(_ pwh: String) -> String {
        if pwh == "0" || pwh == "00000" { return "" }
        guard let h = PasswordHistory(encoded: pwh), !h.entries.isEmpty else { return "" }
        return h.entries.sorted { $0.changed < $1.changed }.last!.password
    }
}

public enum AutoTypeParser {
    /// Upstream DEFAULT_AUTOTYPE (PWSAuxParse.h). The help text describes
    /// "user TAB password TAB ENTER", but the code sends \u\t\p\n.
    public static let defaultSequence = "\\u\\t\\p\\n"

    typealias S = [Unicode.Scalar]

    static func scalars(_ s: String) -> S { Array(s.unicodeScalars) }
    static func string(_ s: S) -> String { var v = String.UnicodeScalarView(); v.append(contentsOf: s); return String(v) }

    private static func dupBackslash(_ s: String) -> S {
        var out = S()
        for c in s.unicodeScalars { out.append(c); if c == "\\" { out.append(c) } }
        return out
    }

    private static func isDigit(_ c: Unicode.Scalar) -> Bool { c >= "0" && c <= "9" }

    /// Picks the sequence to use for an entry: its own, the database default
    /// (DefaultAutotypeString), else `\u\t\p\n` / `\p\n` / nothing.
    public static func sequence(for v: EffectiveValues, databaseDefault: String) -> String {
        if !v.autotype.isEmpty { return v.autotype }
        if !databaseDefault.isEmpty { return databaseDefault }
        if v.password.isEmpty { return "" }
        return v.user.isEmpty ? "\\p\\n" : defaultSequence
    }

    /// PWSAuxParse::GetAutoTypeString: substitutes fields, returning the
    /// string and the offsets of the action verbs (\b \d \w \W \z \c \j \k)
    /// left in it for the sender.
    public static func expand(_ input: String, values v: EffectiveValues, databaseDefault: String = "") -> (text: String, actionOffsets: [Int]) {
        var at = scalars(input)
        if at.isEmpty {
            at = scalars(databaseDefault)
            if at.isEmpty, !v.password.isEmpty { at = scalars(v.user.isEmpty ? "\\p\\n" : defaultSequence) }
        }
        var out = S()
        var offsets = [Int]()

        // Notes: split on \r, \n or \r\n; "\t" (two characters) becomes a tab.
        var noteLines = [S]()
        var notes = scalars(v.notes)
        if !notes.isEmpty {
            func replaceTabs(_ l: S) -> S {
                var r = S(), i = 0
                while i < l.count {
                    if l[i] == "\\", i + 1 < l.count, l[i + 1] == "t" { r.append("\t"); i += 2 } else { r.append(l[i]); i += 1 }
                }
                return r
            }
            var start = 0
            while true {
                var end = start
                while end < notes.count, notes[end] != "\r", notes[end] != "\n" { end += 1 }
                noteLines.append(replaceTabs(Array(notes[start..<end])))
                if end >= notes.count { break }
                start = end + ((end + 1 < notes.count && notes[end] == "\r" && notes[end + 1] == "\n") ? 2 : 1)
                if start >= notes.count { break }
            }
            // Whole notes: "\r\n" -> "\r", "\t" -> tab
            var n2 = S(), i = 0
            while i < notes.count {
                if notes[i] == "\r", i + 1 < notes.count, notes[i + 1] == "\n" { n2.append("\r"); i += 2 } else { n2.append(notes[i]); i += 1 }
            }
            notes = replaceTabs(n2)
        }

        let N = at.count
        var n = 0
        while n < N {
            var cur = at[n]
            if cur == "\\" {
                n += 1
                if n < N { cur = at[n] }
                switch cur {
                case "\\": out.append("\\")
                case "n", "r": out.append("\r")
                case "t": out.append("\t")
                case "s": out.append("\u{0B}")
                case "g": out += dupBackslash(v.group)
                case "i": out += dupBackslash(v.title)
                case "u": out += dupBackslash(v.user)
                case "p": out += dupBackslash(v.password)
                case "q": out += dupBackslash(v.previousPassword)
                case "l": out += dupBackslash(v.url)
                case "m": out += dupBackslash(v.email)
                case "2": out += dupBackslash(v.totpCode)
                case "o":
                    var sxN = S()
                    var send = true
                    if n == N - 1 {
                        sxN = notes
                    } else {
                        var line = 0, its = 0
                        n += 1
                        while n < N, its < 3 {
                            if isDigit(at[n]) { line = line * 10 + Int(at[n].value - 48) } else { break }
                            its += 1; n += 1
                        }
                        if line == 0 { sxN = notes }
                        else if line <= noteLines.count { sxN = noteLines[line - 1] }
                        else { send = false }
                        n -= 1
                    }
                    if send {
                        var r = S(), i = 0
                        while i < sxN.count {
                            if sxN[i] == "\r", i + 1 < sxN.count, sxN[i + 1] == "\n" { r.append("\r"); i += 2 }
                            else { r.append(sxN[i] == "\n" ? "\r" : sxN[i]); i += 1 }
                        }
                        out += r
                    }
                case "b", "z", "c", "j", "k":
                    offsets.append(out.count)
                    out.append("\\"); out.append(cur)
                case "#":
                    out.append("\\"); out.append(cur)
                case "d", "w", "W":
                    offsets.append(out.count)
                    out.append("\\"); out.append(cur)
                    var its = 0, i = n + 1
                    while i < N, its < 3 { if !isDigit(at[i]) { break }; its += 1; i += 1 }
                    for _ in 0..<(3 - its) { out.append("0") }
                case "{":
                    out.append("\\"); out.append(cur)
                    if let (vk, alt, ctrl, shift, end) = specialCommand(at, n) {
                        if alt { out.append("!") }
                        if ctrl { out.append("^") }
                        if shift { out.append("+") }
                        out.append(vk)
                        n = end - 1
                    }
                case "e": out.append("\u{1B}")
                case "v":
                    if let (value, end) = customField(at, n, v.customFields) { out += value; n = end; break }
                    out.append("\\"); out.append(cur)
                default:
                    out.append("\\"); out.append(cur)
                }
            } else {
                out.append(cur)
            }
            n += 1
        }
        return (string(out), offsets)
    }

    /// \v{Name}: value of the named custom field (nothing if absent).
    private static func customField(_ at: S, _ n: Int, _ fields: [CustomField]) -> (S, Int)? {
        guard n + 1 < at.count, at[n + 1] == "{" else { return nil }
        guard let end = at[(n + 2)...].firstIndex(of: "}") else { return nil }
        let name = string(Array(at[(n + 2)..<end]))
        let value = fields.first { $0.name == name }.map { dupBackslash($0.value) } ?? []
        return (value, end)
    }

    // MARK: Special keys \{Name} (upstream CKeySend::LookupVirtualKey names)

    public enum VirtualKey: UInt32, CaseIterable, Sendable {
        case enter = 0xE000, up, down, left, right, home, end, pageUp, pageDown, tab, space
        static let names: [String: VirtualKey] = [
            "ENTER": .enter, "UP": .up, "DOWN": .down, "LEFT": .left, "RIGHT": .right, "HOME": .home,
            "END": .end, "PGUP": .pageUp, "PGDN": .pageDown, "TAB": .tab, "SPACE": .space,
        ]
        var scalar: Unicode.Scalar { Unicode.Scalar(rawValue)! }
    }

    private static func specialCommand(_ at: S, _ n: Int) -> (Unicode.Scalar, Bool, Bool, Bool, Int)? {
        guard n < at.count, at[n] == "{", let end = at[n...].firstIndex(of: "}") else { return nil }
        var code = string(Array(at[(n + 1)..<end])).uppercased()
        guard let firstAlpha = code.firstIndex(where: { $0.isASCII && $0.isLetter }) else { return nil }
        var alt = false, ctrl = false, shift = false
        let prefix = code.distance(from: code.startIndex, to: firstAlpha)
        for _ in 0..<prefix {
            guard code.count > 1, let f = code.first else { break }
            if f == "!" { alt = true; code.removeFirst() }
            else if f == "^" { ctrl = true; code.removeFirst() }
            else if f == "+" { shift = true; code.removeFirst() }
        }
        guard let vk = VirtualKey.names[code] else { return nil }
        return (vk.scalar, alt, ctrl, shift, end)
    }

    // MARK: Sending (PWSAuxParse::SendAutoTypeString, as a list of actions)

    public enum Key: Equatable, Sendable { case tab, shiftTab, enter, backspace, escape, virtual(VirtualKey, alt: Bool, ctrl: Bool, shift: Bool) }

    public enum Action: Equatable, Sendable {
        /// Characters to type with the current per-character delay.
        case text(String)
        case key(Key)
        /// \dNNN: set the delay between characters (ms).
        case setDelay(Int)
        /// \wNNN (ms) or \WNNN (s): wait once.
        case wait(milliseconds: Int)
    }

    /// Turns the expanded string into actions. Tab, CR, VT (Shift+Tab), BS
    /// and ESC become keys; action verbs not at a recorded offset are typed
    /// as-is. \z, \# (old send method) and \c \j \k have no macOS meaning
    /// and are dropped.
    public static func actions(_ expanded: String, actionOffsets: [Int]) -> [Action] {
        let s = scalars(expanded)
        let offs = Set(actionOffsets)
        let oldMethodForced = { () -> Bool in
            var i = 0
            while i + 1 < s.count { if s[i] == "\\", s[i + 1] == "z", offs.contains(i) { return true }; i += 1 }
            return false
        }()
        var out = [Action]()
        var buf = S()
        func flush() {
            var text = S()
            for c in buf {
                let key: Key? = switch c {
                case "\t": .tab
                case "\r", "\n": .enter
                case "\u{0B}": .shiftTab
                case "\u{08}": .backspace
                case "\u{1B}": .escape
                default: nil
                }
                if let key {
                    if !text.isEmpty { out.append(.text(string(text))); text = [] }
                    out.append(.key(key))
                } else { text.append(c) }
            }
            if !text.isEmpty { out.append(.text(string(text))) }
            buf = []
        }
        let N = s.count
        var n = 0
        while n < N {
            var cur = s[n]
            if cur == "\\" {
                n += 1
                if n < N { cur = s[n] }
                switch cur {
                case "d", "w", "W":
                    guard offs.contains(n - 1) else { buf.append("\\"); buf.append(cur); break }
                    flush()
                    var value = 0, its = 0
                    n += 1
                    while n < N, its < 3 {
                        if isDigit(s[n]) { value = value * 10 + Int(s[n].value - 48) } else { break }
                        its += 1; n += 1
                    }
                    n -= 1
                    if cur == "d" { out.append(.setDelay(value)) }
                    else { out.append(.wait(milliseconds: value * (cur == "w" ? 1 : 1000))) }
                case "z", "c", "j", "k":
                    if !offs.contains(n - 1) { buf.append("\\"); buf.append(cur) }
                case "#":
                    if oldMethodForced { buf.append("\\"); buf.append(cur) }
                case "b":
                    if !offs.contains(n - 1) { buf.append("\\"); buf.append(cur) } else { buf.append("\u{08}") }
                case "{":
                    flush()
                    let rest = Array(s[(n + 1)...])
                    guard let close = rest.firstIndex(of: "}") else { buf.append("\\"); buf.append(cur); break }
                    var special = Array(rest[..<close])
                    var alt = false, ctrl = false, shift = false
                    var modLen = 0
                    if let last = special.lastIndex(where: { $0 == "!" || $0 == "^" || $0 == "+" }) {
                        modLen = last + 1
                        for _ in 0..<modLen {
                            guard let f = special.first else { break }
                            if f == "!" { alt = true; special.removeFirst() }
                            else if f == "^" { ctrl = true; special.removeFirst() }
                            else if f == "+" { shift = true; special.removeFirst() }
                        }
                    }
                    let vkIndex = n + modLen + 1
                    if vkIndex < N, let vk = VirtualKey(rawValue: s[vkIndex].value) {
                        out.append(.key(.virtual(vk, alt: alt, ctrl: ctrl, shift: shift)))
                    }
                    n += close + 1
                default:
                    buf.append(cur)
                }
            } else {
                buf.append(cur)
            }
            n += 1
        }
        flush()
        return out
    }
}
