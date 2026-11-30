import Foundation

/// Port of upstream PWSAuxParse::GetExpandedString / ParseRunCommand:
/// `$variable`, `${variable}`, `$var[i]` index values, `\$` escapes and the
/// `$a` / `$autotype(...)` AutoType variable.
public enum RunCommandParser {
    public enum ErrorKind: Equatable, Sendable {
        case inputEmpty, varNameEmpty, firstNotAlpha, varNameInvalid, missingCurlyBracket
        case missingSquareBracket, invalidIndex, indexNotNumeric, unmatchedQuotes, invalidBrackets, missingRoundBracket

        /// Upstream's English message (core.rc2 IDSC_EXS_*).
        public var message: String {
            switch self {
            case .inputEmpty: "Input string is empty"
            case .varNameEmpty: "Variable name is empty"
            case .firstNotAlpha: "First character of variable name must be alphabetic"
            case .varNameInvalid: "Variable name must be alphanumeric"
            case .missingCurlyBracket: "Missing ending curly bracket for variable name"
            case .missingSquareBracket: "Missing ending square bracket for index value"
            case .invalidIndex: "Index is invalid or missing"
            case .indexNotNumeric: "Index not numeric"
            case .unmatchedQuotes: "There are unmatched quotes in the run command"
            case .invalidBrackets: "Characters present between end of index ']' and '}'"
            case .missingRoundBracket: "Missing ending round bracket for Autotype value"
            }
        }
    }

    public struct ParseError: Error, Equatable, Sendable {
        public var kind: ErrorKind
        public var column: Int
    }

    public struct Result: Equatable, Sendable {
        public var command: String
        /// `$a` / `$autotype` present.
        public var doAutoType: Bool
        /// The `(value)` of `$a(value)`, or empty for the entry's own sequence.
        public var autoTypeOverride: String
        /// The URL contained [alt], [ssh] or {alt}.
        public var urlSpecial: Bool
    }

    /// Paths and directories substituted for $appdir, $dbdir etc.
    public struct Context: Sendable {
        public var databasePath: String
        public var appDirectory: String
        public init(databasePath: String, appDirectory: String) {
            self.databasePath = databasePath; self.appDirectory = appDirectory
        }
    }

    typealias S = [Unicode.Scalar]
    struct Token { var name: S; var index: S = []; var indexValue = 0; var isVariable: Bool; var hasBrackets = false }

    private static func str(_ s: S) -> String { AutoTypeParser.string(s) }
    private static func isAlpha(_ c: Unicode.Scalar) -> Bool { (c >= "a" && c <= "z") || (c >= "A" && c <= "Z") }
    private static func isAlnum(_ c: Unicode.Scalar) -> Bool { isAlpha(c) || (c >= "0" && c <= "9") }

    static func parse(_ input: String) -> Swift.Result<(tokens: [Token], doAutoType: Bool, autoType: S), ParseError> {
        let s = Array(input.unicodeScalars)
        guard !s.isEmpty else { return .failure(ParseError(kind: .inputEmpty, column: 0)) }
        if s.filter({ $0 == "\"" }).count % 2 != 0 {
            return .failure(ParseError(kind: .unmatchedQuotes, column: s.firstIndex(of: "\"") ?? 0))
        }
        var tokens = [Token](), pos = [Int]()
        var start = 0
        while start < s.count {
            let next = s[start...].firstIndex(of: "$") ?? s.count
            if next > 0 {
                tokens.append(Token(name: Array(s[start..<next]), isVariable: start != 0))
                pos.append(start)
            }
            start = next + 1
        }

        // Escapes: a token ending in "\" makes the following "$" literal; "\\" is one backslash.
        var idx = tokens.count - 1
        while idx > 0 {
            let len = tokens[idx - 1].name.count
            if len == 0 { idx -= 1; continue }
            if len >= 2, tokens[idx - 1].name[len - 2] == "\\", tokens[idx - 1].name[len - 1] == "\\" {
                tokens[idx - 1].name.remove(at: len - 2)
                idx -= 1; continue
            }
            if tokens[idx - 1].name[len - 1] == "\\" {
                tokens[idx - 1].name = Array(tokens[idx - 1].name[0..<(len - 1)]) + ["$"] + tokens[idx].name
                tokens.remove(at: idx)
            }
            idx -= 1
        }
        func posAt(_ i: Int) -> Int { i < pos.count ? pos[i] : 0 }

        // ${name} and ${name[i]}
        var i = 0
        while i < tokens.count {
            defer { i += 1 }
            guard let first = tokens[i].name.first, first == "{" else { continue }
            tokens[i].hasBrackets = true
            let name = tokens[i].name
            guard let cb = name.firstIndex(of: "}") else {
                return .failure(ParseError(kind: .missingCurlyBracket, column: posAt(i) + name.count))
            }
            var variable: S, nonvar: S
            if let sb = name.firstIndex(of: "[") {
                if sb > cb {
                    variable = Array(name[1..<cb]); nonvar = Array(name[(cb + 1)...])
                    tokens[i].name = variable
                    if !nonvar.isEmpty {
                        tokens.insert(Token(name: nonvar, isVariable: false), at: i + 1)
                        pos.insert(posAt(i) + cb, at: min(i + 1, pos.count))
                    }
                    continue
                }
                guard let esb = name[sb...].firstIndex(of: "]") else {
                    return .failure(ParseError(kind: .missingSquareBracket, column: posAt(i) + 1))
                }
                if cb != esb + 1 { return .failure(ParseError(kind: .invalidBrackets, column: posAt(i) + esb + 1)) }
                let index = Array(name[(sb + 1)..<esb])
                tokens[i].index = index
                switch processIndex(index) {
                case .failure(let e): return .failure(ParseError(kind: e.kind, column: e.column + posAt(i)))
                case .success(let v): tokens[i].indexValue = v
                }
                variable = Array(name[1..<sb]); nonvar = Array(name[(cb + 1)...])
            } else {
                variable = Array(name[1..<cb]); nonvar = Array(name[(cb + 1)...])
            }
            tokens[i].name = variable
            if !nonvar.isEmpty {
                tokens.insert(Token(name: nonvar, isVariable: false), at: i + 1)
                pos.insert(posAt(i) + cb, at: min(i + 1, pos.count))
            }
        }

        // Variable names are alphabetic then alphanumeric; anything after is text (or an [index]).
        i = 0
        while i < tokens.count {
            defer { i += 1 }
            guard tokens[i].isVariable else { continue }
            let name = tokens[i].name
            guard let first = name.first else { return .failure(ParseError(kind: .varNameEmpty, column: posAt(i))) }
            guard isAlpha(first) else { return .failure(ParseError(kind: .firstNotAlpha, column: posAt(i))) }
            guard let next = name.firstIndex(where: { !isAlnum($0) }) else { continue }
            let variable = Array(name[..<next])
            var nonvar = Array(name[next...])
            tokens[i].name = variable
            if nonvar.first == "[" {
                guard let esb = nonvar.firstIndex(of: "]") else {
                    return .failure(ParseError(kind: .missingSquareBracket, column: posAt(i) + variable.count + 2))
                }
                let index = Array(nonvar[1..<esb])
                tokens[i].index = index
                switch processIndex(index) {
                case .failure(let e): return .failure(ParseError(kind: e.kind, column: e.column + posAt(i) + variable.count))
                case .success(let v): tokens[i].indexValue = v
                }
                nonvar = Array(nonvar[(esb + 1)...])
            } else if tokens[i].hasBrackets {
                return .failure(ParseError(kind: .varNameInvalid, column: posAt(i) + next + 1))
            }
            if !nonvar.isEmpty {
                tokens.insert(Token(name: nonvar, isVariable: false), at: i + 1)
                pos.insert(posAt(i) + next, at: min(i + 1, pos.count))
            }
        }

        // $a / $autotype, optionally followed by "(sequence)"
        var doAutoType = false
        var autoType = S()
        i = 0
        while i < tokens.count {
            defer { i += 1 }
            guard tokens[i].isVariable, str(tokens[i].name) == "a" || str(tokens[i].name) == "autotype" else { continue }
            doAutoType = true
            if i + 1 < tokens.count, !tokens[i + 1].isVariable, tokens[i + 1].name.first == "(" {
                let t = tokens[i + 1].name
                guard let rb = t.firstIndex(of: ")") else {
                    return .failure(ParseError(kind: .missingRoundBracket, column: posAt(i + 1) + t.count + 2))
                }
                autoType = Array(t[1..<rb])
                tokens[i + 1].name = Array(t[(rb + 1)...])
                if tokens[i + 1].name.isEmpty { tokens.remove(at: i + 1) }
                tokens.remove(at: i)
                break
            }
        }
        return .success((tokens, doAutoType, autoType))
    }

    static func processIndex(_ index: S) -> Swift.Result<Int, ParseError> {
        var s = index
        guard !s.isEmpty else { return .failure(ParseError(kind: .invalidIndex, column: 2)) }
        var negative = false
        if s[0] == "-" || s[0] == "+" {
            guard s.count > 1 else { return .failure(ParseError(kind: .invalidIndex, column: 2)) }
            negative = s[0] == "-"
            s.removeFirst()
        }
        if let nd = s.firstIndex(where: { !($0 >= "0" && $0 <= "9") }) {
            return .failure(ParseError(kind: .indexNotNumeric, column: nd + 1))
        }
        let v = Int(str(s)) ?? Int.max
        if negative && v == 0 { return .failure(ParseError(kind: .invalidIndex, column: 2)) }
        return .success(negative ? -v : v)
    }

    /// Validates without substituting (upstream: called with a null entry).
    public static func validate(_ command: String) -> ParseError? {
        if case .failure(let e) = parse(command) { return e }
        return nil
    }

    /// Notes lines for $n[i] (upstream ParseNotes: split on \n, drop "\t"
    /// sequences). A trailing CR is removed, as the help describes.
    static func notesLines(_ notes: String) -> [String] {
        guard !notes.isEmpty else { return [] }
        return notes.components(separatedBy: "\n").map { line in
            var l = Array(line.unicodeScalars)
            var from = 0
            while from + 1 < l.count {
                guard let i = (from..<(l.count - 1)).first(where: { l[$0] == "\\" && l[$0 + 1] == "t" }) else { break }
                l.removeSubrange(i..<(i + 2)); from = i + 1
            }
            if l.last == "\r" { l.removeLast() }
            return str(l)
        }
    }

    public static func expand(_ command: String, values v: EffectiveValues, context: Context) -> Swift.Result<Result, ParseError> {
        let parsed: (tokens: [Token], doAutoType: Bool, autoType: S)
        switch parse(command) {
        case .failure(let e): return .failure(e)
        case .success(let p): parsed = p
        }
        // splitpath / makepath as upstream (unix): directory keeps its trailing "/",
        // extension keeps its leading ".".
        let path = context.databasePath
        let lastSlash = path.lastIndex(of: "/")
        let dir = lastSlash.map { String(path[...$0]) } ?? ""
        let fileAndExt = lastSlash.map { String(path[path.index(after: $0)...]) } ?? path
        var fname = fileAndExt, ext = ""
        if let dot = fileAndExt.lastIndex(of: ".") { fname = String(fileAndExt[..<dot]); ext = String(fileAndExt[dot...]) }

        var out = ""
        var urlSpecial = false
        for t in parsed.tokens {
            let name = str(t.name)
            guard t.isVariable else { out += name; continue }
            switch name {
            case "appdir": out += context.appDirectory
            case "dbdir": out += dir
            case "fulldb": out += path
            case "dbname": out += fname
            case "dbextn": out += ext
            case "g", "group": out += v.group
            case "G", "GROUP":
                if let dot = v.group.lastIndex(of: ".") { out += String(v.group[v.group.index(after: dot)...]) } else { out += v.group }
            case "t", "title": out += v.title
            case "u", "user": out += v.username
            case "p", "password": out += v.password
            case "e", "email": out += v.email
            case "a", "autotype": break
            case "url":
                var u = v.url
                for (marker, special) in [("[alt]", true), ("[ssh]", true), ("{alt}", true), ("[autotype]", false), ("[xa]", false)] {
                    if let r = u.range(of: marker) { if special { urlSpecial = true }; u.removeSubrange(r) }
                }
                out += u
            case "n", "notes":
                if t.indexValue == 0 { out += v.notes } else {
                    let lines = notesLines(v.notes)
                    if t.indexValue > 0, t.indexValue <= lines.count { out += lines[t.indexValue - 1] }
                    else if t.indexValue < 0, -t.indexValue <= lines.count { out += lines[lines.count + t.indexValue] }
                }
            default:
                out += "$" + (t.hasBrackets ? "(" : "") + name + (t.indexValue != 0 ? str(t.index) : "") + (t.hasBrackets ? ")" : "")
            }
        }
        return .success(Result(command: out, doAutoType: parsed.doAutoType, autoTypeOverride: str(parsed.autoType), urlSpecial: urlSpecial))
    }
}

extension EffectiveValues {
    var username: String { user }
}
