// XML import of upstream's format (PWScore::ImportXMLFile with the Pugi
// processor: PFileXMLProcessor.cpp and XMLFileHandlers.cpp). As upstream, the
// file is checked first (element hierarchy and values, hard-coded rather than
// via the XSD) and only then imported.

import Foundation

// MARK: - A small DOM (what pugixml gives upstream)

final class XNode {
    let name: String
    var attributes: [String: String]
    var children: [XNode] = []
    /// Concatenated direct text (PCDATA and CDATA), as m_sxElemContent.
    var text = ""
    var hasText = false
    init(_ name: String, _ attributes: [String: String]) { self.name = name; self.attributes = attributes }
}

final class XDOMBuilder: NSObject, XMLParserDelegate {
    var root: XNode?
    private var stack: [XNode] = []
    private var pending = ""   // PCDATA since the last node boundary
    var error: String?

    private func flushText() {
        // pugixml drops PCDATA that is only whitespace.
        if let top = stack.last, !pending.isEmpty,
           !pending.unicodeScalars.allSatisfy({ [" ", "\t", "\n", "\r"].contains($0) }) {
            top.text += pending; top.hasText = true
        }
        pending = ""
    }

    func parser(_ parser: XMLParser, didStartElement name: String, namespaceURI: String?, qualifiedName: String?, attributes: [String: String] = [:]) {
        flushText()
        let n = XNode(name, attributes)
        if let top = stack.last { top.children.append(n) } else if root == nil { root = n }
        stack.append(n)
    }
    func parser(_ parser: XMLParser, didEndElement name: String, namespaceURI: String?, qualifiedName: String?) {
        flushText(); stack.removeLast()
    }
    func parser(_ parser: XMLParser, foundCharacters s: String) { pending += s }
    func parser(_ parser: XMLParser, foundCDATA d: Data) {
        flushText()
        if let top = stack.last { top.text += String(decoding: d, as: UTF8.self); top.hasText = true }
    }
    func parser(_ parser: XMLParser, foundComment comment: String) { flushText() }
    func parser(_ parser: XMLParser, parseErrorOccurred e: Error) {
        if error == nil { error = "\(e.localizedDescription) (line \(parser.lineNumber), column \(parser.columnNumber))" }
    }
}

// MARK: - Element table (XMLFileValidation.cpp) and checks (PFileXMLProcessor.cpp)

enum XMLSchema {
    static let prefBools = ["MaintainDateTimeStamps", "PWUseDigits", "PWUseEasyVision", "PWUseHexDigits", "PWUseLowercase",
                            "PWUseSymbols", "PWUseUppercase", "PWMakePronounceable", "SaveImmediately", "SavePasswordHistory",
                            "ShowNotesDefault", "ShowPWDefault", "ShowPasswordInTree", "ShowUsernameInTree", "SortAscending",
                            "UseDefaultUser", "LockDBOnIdleTimeout", "CopyPasswordWhenBrowseToURL", "ExcludeFromScreenCapture"]
    static let prefInts = ["PWDefaultLength", "IdleTimeout", "TreeDisplayStatusAtOpen", "NumPWHistoryDefault",
                           "PWLowercaseMinLength", "PWUppercaseMinLength", "PWDigitMinLength", "PWSymbolMinLength"]
    static let prefStrings = ["DefaultUsername", "DefaultAutotypeString", "DefaultSymbols"]
    /// Preference elements that are also entry PasswordPolicy elements.
    static let entryPolicyPrefs: Set<String> = ["PWUseDigits", "PWUseEasyVision", "PWUseHexDigits", "PWUseLowercase",
                                                "PWUseSymbols", "PWUseUppercase", "PWMakePronounceable",
                                                "PWLowercaseMinLength", "PWUppercaseMinLength", "PWDigitMinLength", "PWSymbolMinLength"]
    static let entryFields = ["group", "title", "username", "password", "twofactorkey", "totpconfig", "totpstarttime",
                              "totptimestep", "totplength", "url", "autotype", "runcommand", "dca", "shiftdca", "email",
                              "protected", "notes", "uuid", "ctimex", "atimex", "xtimex", "pmtimex", "rmtimex",
                              "xtime_interval", "pwhistory", "kbshortcut", "custom_fields", "custom_field", "name",
                              "value", "sensitive", "status", "max", "num", "history_entries", "history_entry",
                              "changedx", "oldpassword"]

    /// (element code, entry code); codes are "pref.X" for preferences,
    /// "epol.X" for entry policy members, "epol" for PasswordPolicy, else the tag.
    static let table: [String: (String?, String?)] = {
        var t: [String: (String?, String?)] = [
            "passwordsafe": ("passwordsafe", nil), "Preferences": ("Preferences", nil), "entry": ("entry", "entry"),
            "PasswordPolicy": (nil, "epol"), "symbols": ("symbols", "symbols"), "PWLength": (nil, "epol.PWLength"),
            "NamedPasswordPolicies": ("NamedPasswordPolicies", "NamedPasswordPolicies"), "Policy": ("Policy", nil),
            "PWName": ("PWName", nil), "PasswordPolicyName": (nil, "PasswordPolicyName"),
            "EmptyGroups": ("EmptyGroups", nil), "EGName": ("EGName", nil),
        ]
        for p in prefBools + prefInts + prefStrings { t[p] = ("pref." + p, entryPolicyPrefs.contains(p) ? "epol." + p : nil) }
        for f in entryFields { t[f] = (nil, f) }
        return t
    }()

    static func allowed(_ parent: String, _ child: String) -> Bool {
        switch parent {
        case "passwordsafe": return ["Preferences", "entry", "NamedPasswordPolicies", "EmptyGroups"].contains(child)
        case "Preferences": return child.hasPrefix("pref.")
        case "entry":
            return ["group", "title", "username", "password", "twofactorkey", "totpconfig", "totpstarttime", "totptimestep",
                    "totplength", "url", "autotype", "notes", "uuid", "ctimex", "atimex", "xtimex", "pmtimex", "rmtimex",
                    "xtime_interval", "pwhistory", "runcommand", "dca", "shiftdca", "email", "protected", "symbols",
                    "kbshortcut", "custom_fields", "epol", "PasswordPolicyName"].contains(child)
        case "NamedPasswordPolicies": return child == "Policy"
        case "EmptyGroups": return child == "EGName"
        case "Policy":
            return child == "PWName" || child == "symbols" || child == "pref.PWDefaultLength"
                || (child.hasPrefix("pref.") && entryPolicyPrefs.contains(String(child.dropFirst(5))))
        case "epol": return child == "symbols" || child.hasPrefix("epol.")
        case "pwhistory": return ["status", "max", "num", "history_entries"].contains(child)
        case "history_entries": return child == "history_entry"
        case "history_entry": return child == "changedx" || child == "oldpassword"
        case "custom_fields": return child == "custom_field"
        case "custom_field": return ["name", "value", "sensitive"].contains(child)
        default: return false
        }
    }

    /// CheckElementValue.
    static func valueOK(_ v: String, _ code: String) -> Bool {
        let lval: Int = {
            guard let f = v.unicodeScalars.first, ("0"..."9").contains(f) else { return -1 }
            return Int(String(v.unicodeScalars.prefix { ("0"..."9").contains($0) })) ?? Int.max
        }()
        let boolCodes = Set(prefBools.filter { !["PWDefaultLength"].contains($0) }.map { "pref." + $0 } + ["protected", "status", "sensitive"])
        if boolCodes.contains(code) { return ["1", "true", "0", "false"].contains(v) }
        switch code {
        case "pref.IdleTimeout": return (1...600).contains(lval)
        case "epol.PWLength", "pref.PWDefaultLength": return (4...1024).contains(lval)
        case "max", "num", "pref.NumPWHistoryDefault": return (0...255).contains(lval)
        case "pref.PWDigitMinLength", "pref.PWLowercaseMinLength", "pref.PWSymbolMinLength", "pref.PWUppercaseMinLength":
            return (0...1024).contains(lval)
        case "pref.TreeDisplayStatusAtOpen": return ["AllCollapsed", "AllExpanded", "AsPerLastSave"].contains(v)
        case "uuid": return v.unicodeScalars.count == 32 && v.unicodeScalars.allSatisfy { Int(String($0), radix: 16) != nil }
        case "ctimex", "atimex", "xtimex", "pmtimex", "rmtimex", "changedx":
            guard let t = PWSTime.parseXML(v), t != -1 else { return false }
            return true
        case "xtime_interval": return (1...3650).contains(lval)
        case "kbshortcut":
            let c = Array(v.unicodeScalars)
            return c.count == 6 && "ACSEMWD".unicodeScalars.contains(c[0]) && c[1] == ":"
                && c[2...].allSatisfy { Int(String($0), radix: 16) != nil }
        case "dca", "shiftdca": return (0...9).contains(lval)
        default: return true
        }
    }
}

// MARK: - Import

public enum XMLImport {
    struct PWEntry {
        var id = 0
        var group = "", title = "", username = "", password = ""
        var twofactorkey = "", totpconfig = "", totpstarttime = "", totptimestep = "", totplength = ""
        var url = "", autotype = "", ctime = "", atime = "", xtime = "", xtimeInterval = "", pmtime = "", rmtime = ""
        var pwhistory = "", notes = "", uuid = "", runCommand = "", dca = "", shiftdca = "", email = "", symbols = ""
        var policyName = "", kbshortcut = ""
        var pwp = UpstreamPolicy()
        var customFields: [[CustomFieldText.Prop]] = []
        var protected = false
        var dependent: DependentKind? = nil
        var forceNormal = false
    }

    /// Imports upstream XML into `db`. `fileName` only appears in error text.
    public static func importXML(_ data: Data, into db: PasswordDatabase, options: ImportOptions = ImportOptions(),
                                 fileName: String = "") -> ImportResult {
        var r = ImportResult(status: .failed, database: db)
        let b = XDOMBuilder()
        let p = XMLParser(data: data)
        p.delegate = b
        p.shouldProcessNamespaces = false
        if !p.parse() || b.root == nil {
            r.xmlErrors = "XML error:\n\(b.error ?? p.parserError?.localizedDescription ?? "no root element")\n\(fileName)"
            r.error = r.xmlErrors
            return r
        }
        let root = b.root!
        guard root.name == "passwordsafe" else {
            r.xmlErrors = "Error in XML structure: excpected \"passwordsafe\", found \"\(root.name)\""
            r.error = r.xmlErrors; return r
        }
        guard let delimAttr = root.attributes["delimiter"], let delim = delimAttr.first else {
            r.xmlErrors = "Missing delimiter attribute in <passwordsafe>"
            r.error = r.xmlErrors; return r
        }

        // Validation pass.
        var inEntry = false
        func validate(_ node: XNode, _ code: String) -> String? {
            for c in node.children {
                guard let info = XMLSchema.table[c.name] else { return "Unknown XML tag <\(c.name)> in <\(node.name)>" }
                let cc = (inEntry ? info.1 : info.0) ?? ""
                guard XMLSchema.allowed(code, cc) else { return "Not allowed XML tag <\(c.name)> in <\(node.name)>" }
                if let e = validate(c, cc) { return e }
            }
            if node.hasText && !XMLSchema.valueOK(node.text, code) { return "Wrong XML value \"\(node.text)\" for <\(node.name)>" }
            return nil
        }
        for c in root.children {
            guard let info = XMLSchema.table[c.name], let cc = info.0 else {
                r.xmlErrors = "Unknown XML tag <\(c.name)> in <passwordsafe>"; r.error = r.xmlErrors; return r
            }
            if cc == "entry" { inEntry = true }
            guard XMLSchema.allowed("passwordsafe", cc) else {
                r.xmlErrors = "Not allowed XML tag <\(c.name)> in <passwordsafe>"; r.error = r.xmlErrors; return r
            }
            if let e = validate(c, cc) { r.xmlErrors = e; r.error = e; return r }
            if cc == "entry" { r.numValidated += 1 }
        }

        // Import pass: collect what XMLFileHandlers collects.
        var entries = [PWEntry]()
        var xmlPrefs = DatabasePreferences()   // the "copy" prefs: defaults plus what the file sets
        var namedAdd = [(String, UpstreamPolicy)]()
        var renamedPolicies = [String: String]()
        let existingPolicies = UpstreamNamedPolicies.decode(db)
        let stamp = PWSTime.stamp(options.now)
        var emptyGroups = [String]()

        // Upstream quirk, reproduced: the validation pass leaves "policy being
        // processed" set once the file has a named <Policy>, so until the first
        // </Policy> of the import pass the password-policy preferences are read
        // into the named-policy scratch area and lost.
        var policyLeftover = root.children.contains { $0.name == "NamedPasswordPolicies" && $0.children.contains { $0.name == "Policy" } }
        let policyPrefs: Set<String> = XMLSchema.entryPolicyPrefs.union(["PWDefaultLength"])
        func readPrefs(_ n: XNode) {
            for c in n.children {
                let v = c.text
                if policyLeftover && policyPrefs.contains(c.name) { continue }
                if XMLSchema.prefBools.contains(c.name) {
                    if c.name != "SortAscending" { xmlPrefs.set(c.name, (Int(v.prefix { $0.isNumber }) ?? 0) != 0) }
                } else if c.name == "TreeDisplayStatusAtOpen" {
                    if let i = ["AllCollapsed", "AllExpanded", "AsPerLastSave"].firstIndex(of: v) { xmlPrefs.set(c.name, i) }
                } else if XMLSchema.prefInts.contains(c.name) {
                    xmlPrefs.set(c.name, Int(v.prefix { $0.isNumber }) ?? 0)
                } else if XMLSchema.prefStrings.contains(c.name) {
                    xmlPrefs.set(c.name, v)
                }
            }
        }
        func readPolicy(_ n: XNode) {
            var pol = UpstreamPolicy(), name = ""
            for c in n.children {
                let v = c.text, i = Int(v.prefix { $0.isNumber }) ?? 0
                switch c.name {
                case "PWName": name = v
                case "PWDefaultLength": pol.length = i
                case "PWLowercaseMinLength": pol.lowerMin = i
                case "PWUppercaseMinLength": pol.upperMin = i
                case "PWDigitMinLength": pol.digitMin = i
                case "PWSymbolMinLength": pol.symbolMin = i
                case "symbols": pol.symbols = v
                default:
                    if let bit = XMLExport.policyFlagTags.first(where: { $0.1 == c.name })?.0 {
                        if v == "1" { pol.flags |= bit } else { pol.flags &= ~bit }
                    }
                }
            }
            policyLeftover = false
            if let cur = existingPolicies.first(where: { $0.0 == name })?.1 {
                if cur != pol {
                    if let done = renamedPolicies[name] { name = done } else {
                        let nn = "\(name) - Imported \(stamp)"
                        renamedPolicies[name] = nn; name = nn
                    }
                    namedAdd.removeAll { $0.0 == name }; namedAdd.append((name, pol))
                    r.numRenamedPolicies += 1
                }
            } else {
                namedAdd.removeAll { $0.0 == name }; namedAdd.append((name, pol))
            }
        }
        func readEntry(_ n: XNode) -> PWEntry {
            var e = PWEntry()
            e.id = Int(n.attributes["id"] ?? "") ?? 0
            let nv = n.attributes["normal"] ?? ""
            e.forceNormal = nv == "1" || nv == "true"
            for c in n.children {
                let v = c.text
                switch c.name {
                case "group": e.group = v
                case "title": e.title = v
                case "username": e.username = v
                case "url": e.url = v
                case "autotype": e.autotype = v
                case "notes": e.notes = v
                case "uuid": e.uuid = v
                case "password":
                    e.password = v
                    e.dependent = possibleDependent(v)
                    if !options.group.isEmpty, e.dependent != nil {
                        // Add the import group to the base's group in "[[g:t:u]]".
                        let s = Array(v.unicodeScalars)
                        let inner = String(String.UnicodeScalarView(s.dropFirst(2).dropLast(2)))
                        let parts = inner.split(separator: ":", maxSplits: 2, omittingEmptySubsequences: false).map(String.init)
                        let g = parts.count > 0 ? parts[0] : "", t = parts.count > 1 ? parts[1] : "", u = parts.count > 2 ? parts[2] : ""
                        let ng = options.group + (g.isEmpty ? "" : ".") + g
                        e.password = String(String.UnicodeScalarView(s.prefix(2))) + ng + ":" + t + ":" + u
                            + String(String.UnicodeScalarView(s.suffix(2)))
                    }
                case "twofactorkey": e.twofactorkey = v
                case "totpconfig": e.totpconfig = v
                case "totpstarttime": e.totpstarttime = v
                case "totptimestep": e.totptimestep = v
                case "totplength": e.totplength = v
                case "ctimex": e.ctime = v
                case "atimex": e.atime = v
                case "xtimex": e.xtime = v
                case "pmtimex": e.pmtime = v
                case "rmtimex": e.rmtime = v
                case "xtime_interval": e.xtimeInterval = v.trimmingCharacters(in: .whitespacesAndNewlines)
                case "runcommand": e.runCommand = v
                case "dca": e.dca = v.trimmingCharacters(in: .whitespacesAndNewlines)
                case "shiftdca": e.shiftdca = v.trimmingCharacters(in: .whitespacesAndNewlines)
                case "email": e.email = v
                case "protected": if v == "1" { e.protected = true }
                case "symbols": e.symbols = v
                case "PasswordPolicyName": e.policyName = v
                case "kbshortcut": e.kbshortcut = v
                case "PasswordPolicy":
                    for pc in c.children {
                        let pv = pc.text, i = Int(pv.prefix { $0.isNumber }) ?? 0
                        switch pc.name {
                        case "PWLength": e.pwp.length = i
                        case "PWLowercaseMinLength": e.pwp.lowerMin = i
                        case "PWUppercaseMinLength": e.pwp.upperMin = i
                        case "PWDigitMinLength": e.pwp.digitMin = i
                        case "PWSymbolMinLength": e.pwp.symbolMin = i
                        default:
                            if let bit = XMLExport.policyFlagTags.first(where: { $0.1 == pc.name })?.0 {
                                if pv == "1" { e.pwp.flags |= bit } else { e.pwp.flags &= ~bit }
                            }
                        }
                    }
                case "pwhistory":
                    var h = ""
                    for hc in c.children {
                        let i = Int(hc.text.prefix { $0.isNumber }) ?? 0
                        switch hc.name {
                        case "status": h = String(format: "%01x", i)
                        case "max", "num": h += String(format: "%02x", i)
                        case "history_entries":
                            for he in hc.children where he.name == "history_entry" {
                                let changed = he.children.first { $0.name == "changedx" }?.text ?? ""
                                let old = he.children.first { $0.name == "oldpassword" }?.text ?? ""
                                h += "\u{ff}" + changed + "\u{ff}" + String(format: "%04lx", old.unicodeScalars.count) + "\u{ff}" + old
                            }
                        default: break
                        }
                    }
                    e.pwhistory = h
                case "custom_fields":
                    for cf in c.children where cf.name == "custom_field" {
                        var name = "", value = "", sens: String? = nil
                        for x in cf.children {
                            switch x.name {
                            case "name": name = normalizeLineEndings(x.text)
                            case "value": value = normalizeLineEndings(x.text)
                            case "sensitive": sens = (x.text == "1" || x.text == "true") ? "1" : "0"
                            default: break
                            }
                        }
                        guard !name.isEmpty else { continue }
                        var props = [CustomFieldText.Prop(id: 1, value: name), .init(id: 2, value: value)]
                        if let s = sens { props.append(.init(id: 3, value: s)) }
                        e.customFields.append(props)
                    }
                default: break
                }
            }
            return e
        }

        for c in root.children {
            switch c.name {
            case "Preferences": readPrefs(c)
            case "NamedPasswordPolicies": for pc in c.children where pc.name == "Policy" { readPolicy(pc) }
            case "EmptyGroups":
                for g in c.children where g.name == "EGName" && !g.text.isEmpty && !emptyGroups.contains(g.text) {
                    emptyGroups.append(g.text); r.numEmptyGroupsImported += 1
                }
            case "entry": entries.append(readEntry(c))
            default: break
            }
        }

        // AddXMLEntries.
        var out = db
        var policyMap = existingPolicies
        for (n, p) in namedAdd where !policyMap.contains(where: { $0.0 == n }) { policyMap.append((n, p)) }
        if policyMap.count != existingPolicies.count {
            out.setHeaderRaw(HeaderFieldType.passwordPolicies, Data(UpstreamNamedPolicies.encode(policyMap).utf8))
        }
        let curDefault = UpstreamPolicy(prefs: db.preferences), impDefault = UpstreamPolicy(prefs: xmlPrefs)
        let defaultsDiffer = curDefault != impDefault
        let maintain = db.preferences.bool("MaintainDateTimeStamps")
        var gtu = GTUSet(db)
        var uuids = Set(db.entries.map(\.uuid))
        var aliases = [UUID](), shortcuts = [UUID]()
        var changedPolicyEntries = ""
        var numEntries = entries.count
        var rpt = ImpExpReport()

        for var ce in entries {
            let title = emptyIfWhitespace(ce.title)
            if title.isEmpty || ce.password.isEmpty {
                var parts = [String]()
                if title.isEmpty { parts.append("Title") }
                if ce.password.isEmpty { parts.append("Password") }
                r.skippedList += "Entry id=\(ce.id) with Group=\"\(ce.group)\", Title=\"\(ce.title)\", User=\"\(ce.username)\" has an empty \(parts.joined(separator: " & ")).\n"
                r.numSkipped += 1; numEntries -= 1
                continue
            }
            if options.passwordsOnly {
                if let i = out.findGTU(ce.group, ce.title, ce.username) {
                    out.entries[i].importPassword(ce.password, prefs: out.preferences, now: options.now)
                    if maintain { out.entries[i].setTimeT(FieldType.atime, Int64(options.now.timeIntervalSince1970)) }
                    r.touched.append(out.entries[i].uuid)
                } else {
                    r.skippedList += "Entry id=\(ce.id) with Group=\"\(ce.group)\", Title=\"\(ce.title)\", User=\"\(ce.username)\" not found. Cannot update entry's password.\n\n"
                    r.numSkipped += 1; numEntries -= 1
                }
                continue
            }

            var e = Entry(fields: [])
            var uuid: UUID? = nil
            if ce.uuid.unicodeScalars.count == 32, let u = UUID(hex32: ce.uuid.lowercased()), u.bytes.contains(where: { $0 != 0 }),
               !uuids.contains(u) { uuid = u }
            let id = uuid ?? UUID()
            uuids.insert(id)
            e.uuid = id

            var group = options.group.isEmpty ? "" : options.group + (ce.group.isEmpty ? "" : ".")
            group += ce.group
            group = emptyIfWhitespace(group)
            let (newTitle, conflict) = gtu.makeUnique(group, title, ce.username)
            if conflict {
                let head = ce.group.isEmpty ? "Entry with no group" : "Entry with Group=\"\(ce.group)\""
                r.renameList += "\(head), Title=\"\(ce.title)\", User=\"\(ce.username)\" already exists in your database or in the Import file. Added imported entry with title=\"\(newTitle)\".\n"
                r.numRenamed += 1
            }
            e.group = group
            if !newTitle.isEmpty { e.title = String(newTitle.map { $0 == delim ? "." : $0 }) }
            let user = emptyIfWhitespace(ce.username)
            if !user.isEmpty { e.username = user }
            e.password = ce.password
            if !ce.twofactorkey.isEmpty {
                e.twoFactorKey = ce.twofactorkey
                for (ft, v) in [(FieldType.totpConfig, ce.totpconfig), (FieldType.totpTimeStep, ce.totptimestep), (FieldType.totpLength, ce.totplength)] where !v.isEmpty {
                    if v.unicodeScalars.allSatisfy({ ("0"..."9").contains($0) }), let n = Int(v), (0...255).contains(n) { e.setRaw(ft, Data([UInt8(n)])) }
                }
                if !ce.totpstarttime.isEmpty, let t = PWSTime.parseAny(ce.totpstarttime, utc: true) { e.setTimeT(FieldType.totpStartTime, t) }
            }
            let url = emptyIfWhitespace(ce.url)
            if !url.isEmpty { e.url = url }
            let at = emptyIfWhitespace(ce.autotype)
            if !at.isEmpty { e.autotype = at }
            for (ft, v) in [(FieldType.ctime, ce.ctime), (FieldType.pmtime, ce.pmtime), (FieldType.atime, ce.atime), (FieldType.xtime, ce.xtime)] where !v.isEmpty {
                if let t = PWSTime.parseAny(v) { e.setTimeT(ft, t) }
            }
            if let n = Int(ce.xtimeInterval.prefix { $0.isNumber }), n > 0 && n <= 3650 {
                var bb = [UInt8](); appendUInt32(&bb, UInt32(n)); e.setRaw(FieldType.xtimeInterval, Data(bb))
            }
            if !ce.rmtime.isEmpty, let t = PWSTime.parseAny(ce.rmtime) { e.setTimeT(FieldType.rmtime, t) }
            if !ce.runCommand.isEmpty { e.runCommand = ce.runCommand }
            func setPolicy(_ p: UpstreamPolicy) {
                e.setText(FieldType.policy, p.string)
                if !p.symbols.isEmpty { e.symbols = p.symbols }
            }
            if ce.pwp.flags != 0 { setPolicy(ce.pwp) }
            for (ft, v) in [(FieldType.dca, ce.dca), (FieldType.shiftDCA, ce.shiftdca)] where !v.isEmpty {
                if v.unicodeScalars.allSatisfy({ ("0"..."9").contains($0) }), let n = Int(v), (0...9).contains(n) { e.setDCAValue(ft, n) }
            }
            if !ce.email.isEmpty { e.email = ce.email }
            if ce.protected { e.isProtected = true }
            if !ce.symbols.isEmpty { e.symbols = ce.symbols }
            var missingPolicy = ""
            if ce.policyName.isEmpty {
                if ce.pwp.flags == 0 { if defaultsDiffer { setPolicy(impDefault) } } else { setPolicy(ce.pwp) }
            } else {
                if !namedAdd.contains(where: { $0.0 == ce.policyName }) {
                    if let nn = renamedPolicies[ce.policyName] {
                        ce.policyName = nn
                        changedPolicyEntries += "\r\n«" + ce.group + "» «" + ce.title + "» «" + ce.username + "»"
                    } else if !existingPolicies.contains(where: { $0.0 == ce.policyName }) {
                        missingPolicy = ce.policyName
                        ce.policyName = ""
                        r.numNoPolicy += 1
                    }
                }
                e.policyName = ce.policyName
            }
            if !ce.kbshortcut.isEmpty { e.setKBShortcutValue(KBShortcutText.value(ce.kbshortcut)) }
            if !ce.customFields.isEmpty { e.setText(FieldType.customText, CustomFieldText.encode(ce.customFields)) }
            switch PWHVerify.xml(ce.pwhistory) {
            case .ok(let h): e.setText(FieldType.pwHistory, h)
            case .ignore: break
            case .error(let msg):
                r.pwhErrorList += "\nError in Password History for entry: »\(ce.group)»\(ce.title)»\(ce.username)»: " + msg
                r.numPWHErrors += 1
            }
            let notes = emptyIfWhitespace(ce.notes)
            if !notes.isEmpty {
                var n = ""
                for ch in notes.unicodeScalars { if Character(ch) == delim { n += "\r\n" } else { n.unicodeScalars.append(ch) } }
                e.notes = n
            }
            if !ce.forceNormal, let k = ce.dependent { if k == .alias { aliases.append(id) } else { shortcuts.append(id) } }

            let imported = chevrons(group, ce.title, ce.username)
            rpt.line(imported)
            if !missingPolicy.isEmpty { rpt.line("\tPassword policy name '\(missingPolicy)' is not in the database.") }
            r.numShortcutsRemoved += checkKBShortcut(&e, in: db, imported: imported, appHotKey: options.appHotKey, report: &rpt)
            out.entries.append(e)
            r.touched.append(id)
        }
        r.numWarnings += resolveDependents(&out, aliases, .alias, &rpt)
        r.numWarnings += resolveDependents(&out, shortcuts, .shortcut, &rpt)
        r.touched.removeAll { id in !out.entries.contains { $0.uuid == id } }

        // Empty groups: drop any that have an empty sub-group, add the prefix, add new ones.
        var eg = emptyGroups.sorted()
        if eg.count > 1 {
            var del = [Int]()
            for i in 0..<(eg.count - 1) where eg[i + 1].hasPrefix(eg[i] + ".") { del.append(i) }
            for i in del.reversed() { eg.remove(at: i) }
        }
        if !eg.isEmpty {
            if !options.group.isEmpty { eg = eg.map { options.group + "." + $0 } }
            out.emptyGroups = Array(Set(out.emptyGroups).union(eg))
        }
        pruneEmptyGroups(&out)

        if !changedPolicyEntries.isEmpty {
            rpt.line()
            rpt.line("The following entries had a policy name that already existed in this database but with different settings.\nA new named policy has been created with the current date/time (\(stamp)) appended:\(changedPolicyEntries)")
            rpt.line()
        }
        // Upstream means to copy the file's preferences into an empty database
        // (AddDBPreferences), but PFileXMLProcessor::Process tests m_bValidation
        // before setting it for the import pass, so it never does. Nor do we.

        r.numImported = numEntries
        r.report = rpt
        r.database = out
        r.status = (r.numRenamed + r.numPWHErrors + r.numSkipped + r.numRenamedPolicies) == 0 ? .success : .okWithErrors
        return r
    }

    /// NormalizeXMLLineEndings: a bare LF becomes CRLF.
    static func normalizeLineEndings(_ s: String) -> String {
        var o = String.UnicodeScalarView(), prev: Unicode.Scalar? = nil
        for ch in s.unicodeScalars {
            if ch == "\n" && prev != "\r" { o.append("\r") }
            o.append(ch); prev = ch
        }
        return String(o)
    }

    /// The report and summary upstream's OnImportXML builds around the core's output.
    public static func finishReport(_ r: ImportResult, fileName: String, filePath: String, database: String,
                                    now: Date = Date()) -> (title: String, message: String, report: String) {
        var rpt = ImpExpReport()
        rpt.start("Import XML", database: database, now: now)
        rpt.line("XML file being imported: \(filePath)")
        rpt.line()
        var title = "Import XML failed", msg = ""
        if r.status == .failed {
            rpt.line(r.xmlErrors)
            msg = "File: \(fileName) failed validation against XML Schema:\n\n\(r.xmlErrors)"
        } else {
            title = r.status == .success ? "Completed successfully" : "Completed but ...."
            rpt.append(r.report)
            if !r.xmlErrors.isEmpty || r.numRenamed > 0 || r.numPWHErrors > 0 || r.numSkipped > 0 {
                if !r.xmlErrors.isEmpty { rpt.line(r.xmlErrors + "\n") }
                var sk = "", pw = "", rn = ""
                if r.numSkipped > 0 {
                    rpt.line("The following records were skipped:"); sk = " / skipped \(r.numSkipped)"
                    rpt.line(r.skippedList); rpt.line()
                }
                if r.numPWHErrors > 0 {
                    rpt.line("The following records had errors in their Password History:"); pw = " / with Password History errors \(r.numPWHErrors)"
                    rpt.line(r.pwhErrorList); rpt.line()
                }
                if r.numRenamed > 0 {
                    rpt.line("The following records were renamed as an entry already exists in your database or in the Import file:"); rn = " / renamed \(r.numRenamed)"
                    rpt.line(r.renameList); rpt.line()
                }
                msg = "File: \(fileName) was imported (entries validated \(r.numValidated) / imported \(r.numImported)\(sk)\(rn)\(pw)). See report for details."
            } else {
                msg = "Validated \(r.numValidated) \(r.numValidated == 1 ? "entry" : "entries")\n\nImported \(r.numImported) \(r.numImported == 1 ? "entry" : "entries")"
            }
        }
        rpt.line(msg)
        if r.numNoPolicy != 0 || r.numRenamedPolicies != 0 || r.numShortcutsRemoved != 0 {
            msg += "\nwith warnings"
            if r.numNoPolicy != 0 { rpt.line(); rpt.line("\tOne or more Password Policy Names were not found in the database. The affected entries have been changed to use the database's default policy.") }
            if r.numRenamedPolicies != 0 { rpt.line(); rpt.line("\tOne or more Password Policy Names were already in this database but had different settings. They have been renamed.") }
            if r.numShortcutsRemoved != 0 { rpt.line(); rpt.line("\tOne or more entry keyboard shortcuts were already assigned to entries in this database. They have been removed from the imported entries.") }
        }
        if r.status != .failed && r.numEmptyGroupsImported != 0 { rpt.line("including \(r.numEmptyGroupsImported) empty group(s).") }
        rpt.end()
        return (title, msg, rpt.text)
    }
}
