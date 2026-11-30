// XML export (PWScore::WriteXMLFile, CItemData::GetXML, PWSprefs::GetXMLPreferences,
// PWScore::GetXMLPWPolicies). Output follows upstream byte for byte apart from
// the export time stamp, and validates against upstream's pwsafe.xsd.

import Foundation

public enum XMLExport {
    /// - Parameters:
    ///   - entries: what to export, in order. `wholeDatabase` false means a
    ///     selection (named policies are then limited to those in use).
    ///   - databasePath: written as the Database attribute.
    ///   - exportGroup: when exporting a group, "Group." — only empty groups under it are written.
    ///   - filterActive: adds upstream's "A filter was active" comment.
    public static func export(_ entries: [Entry], db: PasswordDatabase, wholeDatabase: Bool = true,
                              databasePath: String = "", fields: ExportFields = .all,
                              subset: EntrySubset? = nil, delimiter: Character = "»",
                              exportGroup: String = "", filterActive: Bool = false,
                              now: Date = Date()) -> ExportResult {
        var o = ""
        func attr(_ s: String) -> String {
            s.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;")
                .replacingOccurrences(of: "\"", with: "&quot;")
        }
        o += "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        o += "<?xml-stylesheet type=\"text/xsl\" href=\"pwsafe.xsl\"?>\n\n"
        o += "<passwordsafe\n"
        o += "delimiter=\"" + attr(String(delimiter)) + "\"\n"
        o += "Database=\"" + attr(databasePath) + "\"\n"
        o += "ExportTimeStamp=\"" + PWSTime.format(Int64(now.timeIntervalSince1970), .xml, convertEpoch: true) + "\"\n"
        let v = db.formatVersion ?? (3, 0x11)
        o += "FromDatabaseFormat=\"" + String(format: "%d.%02d", v.major, v.minor) + "\"\n"
        let who = db.lastSavedBy, on = db.lastSavedOn
        if !who.isEmpty || !on.isEmpty { o += "WhoSaved=\"" + attr(who + " on " + on) + "\"\n" }
        if !db.lastSavedWith.isEmpty { o += "WhatSaved=\"" + attr(db.lastSavedWith) + "\"\n" }
        if let t = db.lastSaved.map({ Int64($0.timeIntervalSince1970) }), t != 0 {
            o += "WhenLastSaved=\"" + PWSTime.format(t, .xml) + "\"\n"
        }
        if let t = db.lastMasterPasswordChange.map({ Int64($0.timeIntervalSince1970) }), t != 0 {
            o += "WhenPwdLastChanged=\"" + PWSTime.format(t, .xml) + "\"\n"
        }
        o += "Database_uuid=\"" + (db.fileUUID ?? UUID(uuid: (0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0))).uuidString.lowercased() + "\"\n"
        o += "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"\n"
        o += "xsi:noNamespaceSchemaLocation=\"pwsafe.xsd\">\n\n"

        o += " <!-- Note: These preferences are only used when importing into an empty database. --> \n"
        o += preferencesXML(db.preferences)

        let pol = policiesXML(db, entries: entries, wholeDatabase: wholeDatabase)
        if !pol.isEmpty {
            o += " <!-- Note: These Password Policies will not replace existing policies with the same name in the current database. --> \n"
            o += pol + "\n"
        }

        let eg = db.header.filter { $0.type == HeaderFieldType.emptyGroup }.map { String(decoding: $0.data, as: UTF8.self) }
        let sub = exportGroup.isEmpty ? eg : eg.filter { $0.hasPrefix(exportGroup) }
        if !sub.isEmpty {
            o += "\t<EmptyGroups>\n"
            for g in sub { o += "\t\t<EGName>" + XMLText.cdata(g) + "</EGName>\n" }
            o += "\t</EmptyGroups>\n\n"
        }

        var comment = false
        func startComment() { if !comment { comment = true; o += " <!-- \n" } }
        if filterActive {
            startComment()
            o += "     A filter was active. Export of data was restricted to include only those displayed.\n"
        }
        let subsetOn = subset.map { !$0.text.isEmpty } ?? false
        if subsetOn || !fields.isAll {
            startComment()
            o += "     Export of data was restricted to certain fields by the user.\n"
            if let s = subset, subsetOn {
                o += "     Subset of entries restricted by the following rule:\n"
                o += "      '" + ImpExpField.engFieldName(s.field) + "'  '" + s.rule.englishName + "'  '" + s.text + "' "
                    + (s.caseSensitive ? "(case sensitive)" : "(case insensitive)") + "\n"
            }
            if !fields.isAll {
                o += "     The user specified that the following fields be excluded from the export:\n"
                o += "     " + PlainTextExport.buildHeader(fields, included: false).replacingOccurrences(of: "\t", with: ", ") + "\n"
            }
        }
        if comment { o += " --> \n\n" }

        var rpt = ImpExpReport(), n = 0, errors = 0, id = 0
        for e in entries {
            id += 1
            if let s = subset, subsetOn, !s.matches(e) { continue }
            var forceNormal = false
            if case .normal = e.kind {
                var pw = e.password
                if pw.isEmpty { pw = "*MISSING*" }
                let colons = pw.unicodeScalars.filter { $0 == ":" }.count + 1
                if pw.unicodeScalars.count > 1, pw.unicodeScalars.first == "[", pw.unicodeScalars.last == "]", colons <= 3 {
                    forceNormal = true
                }
            }
            rpt.write(chevrons(e.group, e.title, e.username))
            var bad = false
            o += entryXML(e, id: id, db: db, fields: fields, delimiter: delimiter, forceNormal: forceNormal, errors: &bad)
            if bad {
                rpt.write("\t")
                rpt.line("*** Invalid XML characters found - see exported XML file for more details ***")
                errors += 1
            } else {
                rpt.line()
            }
            n += 1
        }
        o += "</passwordsafe>\n"
        var r = ExportResult(data: Data(o.utf8), numExported: n, report: rpt)
        r.numXMLErrors = errors
        return r
    }

    /// PWSprefs::GetXMLPreferences: database preferences that differ from their defaults.
    static func preferencesXML(_ p: DatabasePreferences) -> String {
        var o = "\t<Preferences>\n"
        for d in PrefTables.bools where d.storage == .database {
            let v = p.bool(d.name)
            if v != d.def { o += "\t\t<\(d.name)>\(v ? 1 : 0)</\(d.name)>\n" }
        }
        for d in PrefTables.ints where d.storage == .database {
            let v = p.int(d.name)
            guard v != d.def else { continue }
            if d.name == "TreeDisplayStatusAtOpen" {
                o += "\t\t<\(d.name)>" + (v == 1 ? "AllExpanded" : v == 2 ? "AsPerLastSave" : "AllCollapsed") + "</\(d.name)>\n"
            } else {
                o += "\t\t<\(d.name)>\(v)</\(d.name)>\n"
            }
        }
        for d in PrefTables.strings where d.storage == .database {
            let v = p.string(d.name)
            if v != d.def { o += "\t\t<\(d.name)>" + XMLText.cdata(v) + "</\(d.name)>\n" }
        }
        return o + "\t</Preferences>\n\n"
    }

    /// PWScore::GetXMLPWPolicies. As upstream, the minimum lengths are not written.
    static func policiesXML(_ db: PasswordDatabase, entries: [Entry], wholeDatabase: Bool) -> String {
        let all = UpstreamNamedPolicies.decode(db)
        guard !all.isEmpty else { return "" }
        let subset = !wholeDatabase && entries.count != db.entries.count
        let used = Set(entries.map(\.policyName))
        let list = subset ? all.filter { used.contains($0.0) } : all
        guard !list.isEmpty else { return "" }
        var o = "\t<NamedPasswordPolicies>\n"
        for (name, p) in list {
            o += "\t\t<Policy>\n"
            o += "\t\t\t<PWName>" + XMLText.cdata(name) + "</PWName>\n"
            o += "\t\t\t<PWDefaultLength>\(p.length)</PWDefaultLength>\n"
            for (bit, tag) in policyFlagTags where p.flags & bit != 0 { o += "\t\t\t<\(tag)>1</\(tag)>\n" }
            if !p.symbols.isEmpty { o += "\t\t\t<symbols>" + XMLText.cdata(p.symbols) + "</symbols>\n" }
            o += "\t\t</Policy>\n"
        }
        return o + "\t</NamedPasswordPolicies>\n"
    }

    static let policyFlagTags: [(UInt16, String)] = [
        (UpstreamPolicy.lower, "PWUseLowercase"), (UpstreamPolicy.upper, "PWUseUppercase"),
        (UpstreamPolicy.digits, "PWUseDigits"), (UpstreamPolicy.symbol, "PWUseSymbols"),
        (UpstreamPolicy.hex, "PWUseHexDigits"), (UpstreamPolicy.easy, "PWUseEasyVision"),
        (UpstreamPolicy.pron, "PWMakePronounceable"),
    ]

    static func time(_ name: String, _ t: Int64, utc: Bool = false, convertEpoch: Bool = false) -> String {
        "\t\t<\(name)>" + PWSTime.format(t, .xml, utc: utc, convertEpoch: convertEpoch) + "</\(name)>\n"
    }

    /// CItemData::GetXML.
    static func entryXML(_ e: Entry, id: Int, db: PasswordDatabase, fields f: ExportFields, delimiter: Character,
                         forceNormal: Bool, errors: inout Bool) -> String {
        var o = "\t<entry id=\"\(id)\"" + (forceNormal ? " normal=\"true\"" : "") + ">\n"
        func cond(_ ft: UInt8, _ name: String, _ v: String) {
            if f.has(ft) && !v.isEmpty && !XMLText.field(&o, name, v) { errors = true }
        }
        func always(_ name: String, _ v: String, tabs: String = "\t\t") {
            if !XMLText.field(&o, name, v, tabs: tabs) { errors = true }
        }
        cond(FieldType.group, "group", e.group)
        always("title", e.title)
        cond(FieldType.user, "username", e.username)
        always("password", PlainTextExport.placeholderPassword(e, db: db))
        if !e.twoFactorKey.isEmpty {
            cond(FieldType.twoFactorKey, "twofactorkey", e.twoFactorKey)
            let cfg = e.byteField(FieldType.totpConfig, 0)
            if cfg != 0 { cond(FieldType.twoFactorKey, "totpconfig", String(cfg)) }
            let start = e.timeT(FieldType.totpStartTime)
            if start != 0 && f.has(FieldType.totpStartTime) { o += time("totpstarttime", start, utc: true, convertEpoch: true) }
            let step = e.byteField(FieldType.totpTimeStep, 30)
            if step != 30 && f.has(FieldType.totpTimeStep) { always("totptimestep", String(step)) }
            let len = e.byteField(FieldType.totpLength, 6)
            if len != 6 && f.has(FieldType.totpLength) { always("totplength", String(len)) }
        }
        cond(FieldType.url, "url", e.url)
        cond(FieldType.autotype, "autotype", e.autotype)
        if f.has(FieldType.notes) && !e.notes.isEmpty { always("notes", PlainTextExport.cleanNotes(e.notes, delimiter)) }
        o += "\t\t<uuid><![CDATA[" + e.uuid.hex32 + "]]></uuid>\n"
        for (ft, name) in [(FieldType.ctime, "ctimex"), (FieldType.atime, "atimex"), (FieldType.xtime, "xtimex")] {
            let t = e.timeT(ft)
            if f.has(ft) && t != 0 { o += time(name, t) }
        }
        let xi = e.rawExpiryInterval
        if f.has(FieldType.xtimeInterval) && xi > 0 && xi <= 3650 { o += "\t\t<xtime_interval>\(xi)</xtime_interval>\n" }
        for (ft, name) in [(FieldType.pmtime, "pmtimex"), (FieldType.rmtime, "rmtimex")] {
            let t = e.timeT(ft)
            if f.has(ft) && t != 0 { o += time(name, t) }
        }
        if e.policyName.isEmpty {
            if f.has(FieldType.policy), let p = UpstreamPolicy(string: e.text(FieldType.policy)), p.flags != 0 {
                o += "\t\t<PasswordPolicy>\n"
                o += "\t\t\t<PWLength>\(p.length)</PWLength>\n"
                for (bit, tag) in policyFlagTags where p.flags & bit != 0 { o += "\t\t\t<\(tag)>1</\(tag)>\n" }
                if p.lowerMin > 0 { o += "\t\t\t<PWLowercaseMinLength>\(p.lowerMin)</PWLowercaseMinLength>\n" }
                if p.upperMin > 0 { o += "\t\t\t<PWUppercaseMinLength>\(p.upperMin)</PWUppercaseMinLength>\n" }
                if p.digitMin > 0 { o += "\t\t\t<PWDigitMinLength>\(p.digitMin)</PWDigitMinLength>\n" }
                if p.symbolMin > 0 { o += "\t\t\t<PWSymbolMinLength>\(p.symbolMin)</PWSymbolMinLength>\n" }
                o += "\t\t</PasswordPolicy>\n"
            }
        } else if f.has(FieldType.policy) || f.has(FieldType.policyName) {
            always("PasswordPolicyName", e.policyName)
        }
        if f.has(FieldType.pwHistory) {
            let h = HistList(storedHistory(e))
            if h.saving || h.max > 0 || !h.entries.isEmpty {
                o += "\t\t<pwhistory>\n"
                o += "\t\t\t<status>\(h.saving ? 1 : 0)</status>\n"
                o += "\t\t\t<max>\(h.max)</max>\n"
                o += "\t\t\t<num>\(h.entries.count)</num>\n"
                if !h.entries.isEmpty {
                    o += "\t\t\t<history_entries>\n"
                    for (i, he) in h.entries.enumerated() {
                        o += "\t\t\t\t<history_entry num=\"\(i + 1)\">\n"
                        o += "\t\t\t\t\t<changedx>" + PWSTime.format(he.time, .xml) + "</changedx>\n"
                        always("oldpassword", he.password, tabs: "\t\t\t\t\t")
                        o += "\t\t\t\t</history_entry>\n"
                    }
                    o += "\t\t\t</history_entries>\n"
                }
                o += "\t\t</pwhistory>\n"
            }
        }
        cond(FieldType.runCommand, "runcommand", e.runCommand)
        let dca = e.dcaValue(FieldType.dca), sdca = e.dcaValue(FieldType.shiftDCA)
        if f.has(FieldType.dca) && (0...9).contains(dca) { o += "\t\t<dca>\(dca)</dca>\n" }
        if f.has(FieldType.shiftDCA) && (0...9).contains(sdca) { o += "\t\t<shiftdca>\(sdca)</shiftdca>\n" }
        cond(FieldType.email, "email", e.email)
        if f.has(FieldType.protected) && e.isProtected { o += "\t\t<protected>1</protected>\n" }
        cond(FieldType.symbols, "symbols", e.symbols)
        cond(FieldType.kbShortcut, "kbshortcut", KBShortcutText.string(e.kbShortcutValue))
        if f.has(FieldType.customText) {
            let cf = CustomFieldText.parse(e.text(FieldType.customText))
            if !cf.isEmpty {
                o += "\t\t<custom_fields>\n"
                for props in cf {
                    o += "\t\t\t<custom_field>\n"
                    always("name", props.first { $0.id == 1 }?.value ?? "", tabs: "\t\t\t\t")
                    always("value", props.first { $0.id == 2 }?.value ?? "", tabs: "\t\t\t\t")
                    if let s = props.first(where: { $0.id == 3 }) {
                        let sens = s.value.unicodeScalars.count == 1 && s.value != "0"
                        o += "\t\t\t\t<sensitive>\(sens ? 1 : 0)</sensitive>\n"
                    }
                    o += "\t\t\t</custom_field>\n"
                }
                o += "\t\t</custom_fields>\n"
            }
        }
        o += "\t</entry>\n\n"
        return o
    }
}
