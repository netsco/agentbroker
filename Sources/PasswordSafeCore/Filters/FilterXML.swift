import Foundation

/// Filter XML (upstream PWSFilters::WriteFilterXMLFile / PFilterXMLProcessor,
/// schema xml/pwsafe_filter.xsd). Databases store this text in HDR_FILTERS.
public enum FilterXML {
    public static let version = 1
    public static let schemaFileName = "pwsafe_filter.xsd"

    // MARK: Writing

    /// Header details written into an exported file (omitted for the copy stored in the database).
    public struct ExportInfo: Sendable {
        public var databasePath: String
        public var formatMajor: Int, formatMinor: Int
        public var lastSavedBy: String, lastSavedOn: String, whatSaved: String
        public var whenLastSaved: Int64
        public var fileUUID: UUID?
        public var now: Date
        public init(databasePath: String, formatMajor: Int = 3, formatMinor: Int = 0x11, lastSavedBy: String = "", lastSavedOn: String = "",
                    whatSaved: String = "", whenLastSaved: Int64 = 0, fileUUID: UUID? = nil, now: Date = Date()) {
            self.databasePath = databasePath; self.formatMajor = formatMajor; self.formatMinor = formatMinor
            self.lastSavedBy = lastSavedBy; self.lastSavedOn = lastSavedOn; self.whatSaved = whatSaved
            self.whenLastSaved = whenLastSaved; self.fileUUID = fileUUID; self.now = now
        }
        public init(db: PasswordDatabase, path: String, now: Date = Date()) {
            let v = db.formatVersion
            self.init(databasePath: path, formatMajor: Int(v?.major ?? 3), formatMinor: Int(v?.minor ?? 0x11),
                      lastSavedBy: db.lastSavedBy, lastSavedOn: db.lastSavedOn, whatSaved: db.lastSavedWith,
                      whenLastSaved: db.lastSaved.map { Int64($0.timeIntervalSince1970) } ?? 0, fileUUID: db.fileUUID, now: now)
        }
    }

    /// The whole document. `formatted` adds tabs and newlines (files); the
    /// database copy is written unformatted, as upstream does.
    public static func write(_ filters: [DisplayFilter], formatted: Bool, export: ExportInfo? = nil) -> String {
        var o = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\n<filters version=\"\(version)\"\n"
        if let e = export, !e.databasePath.isEmpty {
            o += "Database=\"\(e.databasePath.replacingOccurrences(of: "&", with: "&amp;"))\"\n"
            o += "ExportTimeStamp=\"\(PWSTime.format(Int64(e.now.timeIntervalSince1970), .xml))\"\n"
            o += "FromDatabaseFormat=\"\(e.formatMajor).\(String(format: "%02d", e.formatMinor))\"\n"
            if !e.lastSavedBy.isEmpty || !e.lastSavedOn.isEmpty { o += "WhoSaved=\"\(attr("\(e.lastSavedBy) on \(e.lastSavedOn)"))\"\n" }
            if !e.whatSaved.isEmpty { o += "WhatSaved=\"\(attr(e.whatSaved))\"\n" }
            if e.whenLastSaved != 0 { o += "WhenLastSaved=\"\(PWSTime.format(e.whenLastSaved, .xml))\"\n" }
            o += "Database_uuid=\"\((e.fileUUID ?? UUID(uuid: (0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0))).uuidString.lowercased())\"\n"
        }
        o += "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"\n"
        o += "xsi:noNamespaceSchemaLocation=\"\(schemaFileName)\">\n\n"
        for f in filters { o += filterXML(f, formatted) }
        o += "</filters>"
        return o
    }

    private static func attr(_ s: String) -> String {
        s.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "\"", with: "&quot;")
            .replacingOccurrences(of: "<", with: "&lt;").replacingOccurrences(of: ">", with: "&gt;")
    }

    private static func isValidXMLScalar(_ c: Unicode.Scalar) -> Bool {
        let v = c.value
        return v == 0x09 || v == 0x0A || v == 0x0D || (0x20...0xD7FF).contains(v) || (0xE000...0xFFFD).contains(v) || (0x10000...0x10FFFF).contains(v)
    }

    /// PWSUtil::WriteXMLField (always ends with a newline, CDATA split at "]]>").
    private static func xmlField(_ name: String, _ value: String, _ tabs: String) -> String {
        let sc = Array(value.unicodeScalars)
        let bad = sc.indices.filter { !isValidXMLScalar(sc[$0]) }
        if !bad.isEmpty {
            return "\(tabs)<!-- Field '<\(name)>' contains invalid XML character(s)\n\(tabs)   at position(s): \(bad.map(String.init).joined(separator: ", "))\n\(tabs)   and has been skipped -->\n"
        }
        let parts = value.components(separatedBy: "]]>")
        if parts.count == 1 { return "\(tabs)<\(name)><![CDATA[\(value)]]></\(name)>\n" }
        var s = "\(tabs)<\(name)>"
        for (i, p) in parts.enumerated() {
            let slice = (i == 0 ? "" : ">") + p + (i < parts.count - 1 ? "]]" : "")
            s += "<![CDATA[\(slice)]]>"
        }
        return s + "</\(name)>\n"
    }

    private static func testXML(_ r: FilterRow, _ fmt: Bool) -> String {
        let t4 = fmt ? "\t\t\t\t" : "", t5 = fmt ? "\t\t\t\t\t" : "", nl = fmt ? "\n" : ""
        var o = ""
        if r.matchType != .bool { o += t4 + "<test>" + nl }
        let cs = r.caseSensitive ? "1" : "0"
        switch r.matchType {
        case .string, .mediaType:
            o += r.string.isEmpty ? t5 + "<string></string>" + nl : xmlField("string", r.string, t5)
            o += t5 + "<case>\(cs)</case>" + nl
        case .password:
            o += xmlField("string", r.string, t5)
            o += t5 + "<case>\(cs)</case>" + nl
            // Upstream writes the case flag here, but reads <warn> back as the
            // "will expire within N days" value; writing that value keeps it.
            o += t5 + "<warn>\(r.num1)</warn>" + nl
        case .integer:
            o += t5 + "<num1>\(r.num1)</num1>\n" + t5 + "<num2>\(r.num2)</num2>\n"
        case .date:
            if r.dateType == 0 {
                o += t5 + "<date1>\(PWSTime.format(r.date1, .xml).prefix(10))</date1>" + nl
                o += t5 + "<date2>\(PWSTime.format(r.date2, .xml).prefix(10))</date2>" + nl
            } else {
                o += t5 + "<num1>\(r.num1)</num1>\n" + t5 + "<num2>\(r.num2)</num2>\n"
            }
        case .entryType: o += t5 + "<type>\((r.entryType ?? .normal).xmlName)</type>" + nl
        case .dca: o += t5 + "<dca>\(r.dca)</dca>" + nl
        case .shiftDCA: o += t5 + "<shiftdca>\(r.dca)</shiftdca>" + nl
        case .entryStatus: o += t5 + "<status>\((r.entryStatus ?? .clean).xmlName)</status>" + nl
        case .entrySize: o += t5 + "<num1>\(r.num1)</num1>\n" + t5 + "<num2>\(r.num2)</num2>\n" + t5 + "<unit>\(r.unit)</unit>\n"
        default: break
        }
        if r.matchType != .bool { o += t4 + "</test>" + nl }
        return o
    }

    private static func filterXML(_ f: DisplayFilter, _ fmt: Bool) -> String {
        let t1 = fmt ? "\t" : "", t2 = fmt ? "\t\t" : "", t3 = fmt ? "\t\t\t" : "", t4 = fmt ? "\t\t\t\t" : "", nl = fmt ? "\n" : ""
        var o = t1 + "<filter filtername=\"\(attr(f.name))\">" + nl
        for (rows, isMain) in [(f.main, true), (f.history, false), (f.policy, false), (f.attachment, false)] {
            for r in rows where r.complete {
                o += t2 + "<filter_entry active=\"\(r.active ? "yes" : "no")\">" + nl
                let name = r.field.xmlName
                o += t3 + "<\(name)>" + nl
                let logic = t4 + "<logic>\(r.logic != .and ? "or" : "and")</logic>" + nl
                if isMain && (r.field == .pwHistory || r.field == .policy || r.field == .attachment) {
                    o += logic
                } else {
                    o += t4 + "<rule>\(r.rule.mnemonic)</rule>" + nl + logic + testXML(r, fmt)
                }
                o += t3 + "</\(name)>" + nl + t2 + "</filter_entry>" + nl
            }
        }
        return o + t1 + "</filter>" + nl + nl
    }

    // MARK: Reading

    public struct ParseError: Error, Equatable, Sendable { public var message: String }

    final class Node {
        let name: String
        var attributes: [String: String]
        var children: [Node] = []
        var text = ""          // concatenated character data and CDATA
        init(name: String, attributes: [String: String]) { self.name = name; self.attributes = attributes }
    }

    final class DOMBuilder: NSObject, XMLParserDelegate {
        var stack: [Node] = []
        var root: Node?
        var error: String?
        func parser(_ p: XMLParser, didStartElement name: String, namespaceURI: String?, qualifiedName: String?, attributes: [String: String]) {
            let n = Node(name: name, attributes: attributes)
            if let top = stack.last { top.children.append(n) } else if root == nil { root = n }
            stack.append(n)
        }
        func parser(_ p: XMLParser, didEndElement name: String, namespaceURI: String?, qualifiedName: String?) { _ = stack.popLast() }
        func parser(_ p: XMLParser, foundCharacters s: String) { stack.last?.text += s }
        func parser(_ p: XMLParser, foundCDATA d: Data) { stack.last?.text += String(decoding: d, as: UTF8.self) }
        func parser(_ p: XMLParser, parseErrorOccurred e: Error) { error = error ?? e.localizedDescription }
    }

    /// Parses a filters document. Duplicate names: the later one replaces
    /// the earlier (upstream's default without an asker).
    public static func parse(_ xml: String) -> Result<[DisplayFilter], ParseError> {
        let b = DOMBuilder()
        let p = XMLParser(data: Data(xml.utf8))
        p.delegate = b
        let ok = p.parse()
        guard ok, b.error == nil, let root = b.root else {
            return .failure(ParseError(message: "XML error:\n\(b.error ?? p.parserError?.localizedDescription ?? "")\noffset approximately at line \(p.lineNumber)"))
        }
        guard root.name == "filters" else {
            return .failure(ParseError(message: "Error in filter XML structure: excpected \"filters\", found \"\(root.name)\""))
        }
        guard let v = root.attributes["version"].flatMap({ Int($0) }) else {
            return .failure(ParseError(message: "Missing XML version"))
        }
        if v > version { return .failure(ParseError(message: "Filter XML version \(v) is newer than supported version \(version)")) }
        var out = [DisplayFilter]()
        for child in root.children {
            guard child.name == "filter" else {
                return .failure(ParseError(message: "Unexpected XML tag \"\(child.name)\", expected tag is \"filter\""))
            }
            let name = child.attributes["filtername"] ?? ""
            guard !name.isEmpty else { return .failure(ParseError(message: "Missing filtername")) }
            switch readFilter(child, name: name) {
            case .failure(let e): return .failure(e)
            case .success(let f):
                out.removeAll { $0.name == f.name }
                out.append(f)
            }
        }
        return .success(out)
    }

    private static func readFilter(_ froot: Node, name fname: String) -> Result<DisplayFilter, ParseError> {
        var f = DisplayFilter(name: fname)
        for (i, entry) in froot.children.enumerated() {
            let idx = i + 1
            guard entry.name == "filter_entry" else {
                return .failure(ParseError(message: "Unexpected XML tag \"\(entry.name)\", expected tag is \"filter_entry\""))
            }
            var row = FilterRow()
            switch entry.attributes["active"] ?? "" {
            case "": return .failure(ParseError(message: "Missing active attribute in filter entry \(idx) of filter '\(fname)'"))
            case "yes": row.active = true
            case "no": row.active = false
            case let other: return .failure(ParseError(message: "Unexpected attribute value \"\(other)\" (expected \"yes\" or \"no\") in filter entry \(idx) of '\(fname)'"))
            }
            guard let fe = entry.children.first else {
                return .failure(ParseError(message: "Missing XML tag for field type in filter entry \(idx) of '\(fname)'"))
            }
            guard let ft = FilterFieldType.byXMLName[fe.name] else {
                return .failure(ParseError(message: "Unknown XML tag \"\(fe.name)\" for field type in filter entry \(idx) of '\(fname)'"))
            }
            row.field = ft
            row.matchType = ft.matchType
            var haveLogic = false, haveRule = false
            for c in fe.children {
                let val = c.text
                switch c.name {
                case "rule":
                    guard !val.isEmpty else { return .failure(ParseError(message: "Missing rule in filter entry \(idx) of filter '\(fname)'")) }
                    guard let r = PWSMatchRule(mnemonic: val), r != .invalid else {
                        return .failure(ParseError(message: "Unknown rule \"\(val)\" in filter entry \(idx) of filter '\(fname)'"))
                    }
                    row.rule = r; haveRule = true
                case "logic":
                    switch val {
                    case "": return .failure(ParseError(message: "Missing logic in filter entry \(idx) of filter '\(fname)'"))
                    case "or": row.logic = .or
                    case "and": row.logic = .and
                    default: return .failure(ParseError(message: "Unknown logic \"\(val)\" in filter entry \(idx) of filter '\(fname)'"))
                    }
                    haveLogic = true
                case "test":
                    if let e = readTest(c, fname, idx, &row) { return .failure(e) }
                    if ft == .symbols { row.string = dedup(row.string) }
                default:
                    return .failure(ParseError(message: "Unknown XML tag \"\(c.name)\" in field type in filter entry \(idx) of '\(fname)'"))
                }
            }
            if !haveLogic || (ft != .pwHistory && ft != .policy && ft != .attachment && !haveRule) {
                return .failure(ParseError(message: "Missing logic or rule XML tag in filter entry \(idx) of '\(fname)'"))
            }
            if row.matchType == .date && row.rule != .present && row.rule != .notPresent && row.date1 == 0 && row.date2 == 0 {
                row.dateType = 1
            }
            switch ft.part {
            case .main: f.numMainActive += 1; f.main.append(row)
            case .history: f.numHistoryActive += 1; f.history.append(row)
            case .policy: f.numPolicyActive += 1; f.policy.append(row)
            case .attachment: f.numAttachmentActive += 1; f.attachment.append(row)
            }
        }
        // Completion, as upstream checks after reading all rows.
        for i in f.main.indices {
            let r = f.main[i]
            if r.logic != .invalid && r.field != .invalid &&
                ((r.matchType != .invalid && r.rule != .invalid) ||
                 (r.field == .pwHistory && !f.history.isEmpty) || (r.field == .policy && !f.policy.isEmpty) ||
                 (r.field == .attachment && !f.attachment.isEmpty)) {
                f.main[i].complete = true
            }
        }
        func complete(_ rows: inout [FilterRow]) {
            for i in rows.indices where rows[i].logic != .invalid && rows[i].field != .invalid && rows[i].matchType != .invalid && rows[i].rule != .invalid {
                rows[i].complete = true
            }
        }
        complete(&f.history); complete(&f.policy); complete(&f.attachment)
        return .success(f)
    }

    private static func readTest(_ troot: Node, _ fname: String, _ idx: Int, _ row: inout FilterRow) -> ParseError? {
        for c in troot.children {
            let val = c.text
            switch c.name {
            case "string": row.string += val
            case "case": row.caseSensitive = val == "1"
            case "warn", "num1": row.num1 = atoi(val)
            case "num2": row.num2 = atoi(val)
            case "unit": row.unit = atoi(val)
            case "date1": row.date1 = xmlDate(val)
            case "date2": row.date2 = xmlDate(val)
            case "DCA", "dca", "shiftdca": row.dca = Int(Int16(truncatingIfNeeded: atoi(val)))
            case "type": row.entryType = EntryType(xmlName: val)
            case "status": row.entryStatus = EntryStatus(xmlName: val).flatMap { $0 == .deleted ? nil : $0 }
            default:
                return ParseError(message: "Unknown XML tag \"\(c.name)\" in test in filter entry \(idx) of '\(fname)'")
            }
        }
        return nil
    }

    /// _ttoi: leading whitespace, optional sign, digits.
    static func atoi(_ s: String) -> Int {
        let t = s.drop { $0 == " " || $0 == "\t" || $0 == "\n" }
        var sign = 1, digits = Substring(t)
        if let f = digits.first, f == "-" || f == "+" { sign = f == "-" ? -1 : 1; digits = digits.dropFirst() }
        // Bounded like C's 32-bit int: huge values can't overflow later arithmetic.
        let v = Int(digits.prefix(10).prefix { $0.isASCII && $0.isNumber }) ?? 0
        return sign * min(v, Int(Int32.max))
    }

    /// VerifyXMLDateString "yyyy-mm-dd" (local midnight; 1970-01-01 means unset).
    static func xmlDate(_ s: String) -> Int64 {
        let c = Array(s.unicodeScalars)
        guard c.count == 10, c[4] == "-", c[7] == "-",
              [0, 1, 2, 3, 5, 6, 8, 9].allSatisfy({ ("0"..."9").contains(c[$0]) }) else { return 0 }
        let y = Int(s.prefix(4))!, m = Int(s.dropFirst(5).prefix(2))!, d = Int(s.suffix(2))!
        guard PWSTime.verifyDT(y, m, d, 1, 2, 3) else { return 0 }
        if y == 1970 && m == 1 && d == 1 { return 0 }
        let t = PWSTime.make(y, m, d, 0, 0, 0, utc: false).0
        return t == -1 ? 0 : t
    }

    /// PWSUtil::DeDupString: keep the first occurrence of each character.
    static func dedup(_ s: String) -> String {
        var seen = Set<Unicode.Scalar>(), out = String.UnicodeScalarView()
        for c in s.unicodeScalars where seen.insert(c).inserted { out.append(c) }
        return String(out)
    }

    // MARK: Database storage (HDR_FILTERS)

    /// The filters stored in the database, or nil if HDR_FILTERS is absent
    /// or can't be parsed (it is then left untouched).
    public static func databaseFilters(_ db: PasswordDatabase) -> [DisplayFilter]? {
        guard let d = db.headerRaw(HeaderFieldType.filters), !d.isEmpty else { return [] }
        if case .success(let f) = parse(String(decoding: d, as: UTF8.self)) { return f }
        return nil
    }

    /// Replaces HDR_FILTERS (removed when empty). Filters are written sorted by name.
    public static func setDatabaseFilters(_ filters: [DisplayFilter], in db: inout PasswordDatabase) {
        let sorted = filters.sorted { FilterKey(pool: .database, name: $0.name) < FilterKey(pool: .database, name: $1.name) }
        db.setHeaderRaw(HeaderFieldType.filters, sorted.isEmpty ? nil : Data(write(sorted, formatted: false).utf8))
    }
}
