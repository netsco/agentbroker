import Foundation

/// Port of upstream PWSFilterManager (CreateGroups / PassesFiltering and the
/// history, policy and attachment sub-filters), kept literal including its
/// quirks (group sizes padded for sub-filters, sticky status/type flags).
public struct FilterEvaluator {
    public struct Context {
        public var db: PasswordDatabase
        public var now: Date
        /// Entry status (clean / added / modified) for ENTRYSTATUS rows.
        public var status: (Entry) -> EntryStatus
        /// Application DoubleClickAction / ShiftDoubleClickAction, used when an entry has none.
        public var defaultDCA: Int
        public var defaultShiftDCA: Int
        let types: [UUID: EntryType]
        func type(_ e: Entry) -> EntryType { types[e.uuid] ?? e.entryType(in: db) }
        public init(db: PasswordDatabase, now: Date = Date(), status: @escaping (Entry) -> EntryStatus = { _ in .clean },
                    defaultDCA: Int = 0, defaultShiftDCA: Int = 5) {
            self.db = db; self.now = now; self.status = status; self.defaultDCA = defaultDCA; self.defaultShiftDCA = defaultShiftDCA
            types = db.entryTypes()
        }
    }

    public let filter: DisplayFilter
    let mainGroups: [[Int]], historyGroups: [[Int]], policyGroups: [[Int]], attachmentGroups: [[Int]]

    public init(_ filter: DisplayFilter) {
        self.filter = filter
        func groups(_ rows: [FilterRow], padding: (FilterRow) -> Int) -> [[Int]] {
            var out = [[Int]](), g = [Int]()
            for (i, r) in rows.enumerated() where r.active {
                if r.logic == .or && !g.isEmpty { out.append(g); g = [] }
                g.append(i)
                for _ in 0..<max(0, padding(r) - 1) { g.append(-1) }
            }
            if !g.isEmpty { out.append(g) }
            return out.enumerated().sorted { ($0.element.count, $0.offset) < ($1.element.count, $1.offset) }.map(\.element)
        }
        mainGroups = groups(filter.main) { r in
            switch r.field {
            case .pwHistory: filter.numHistoryActive
            case .policy: filter.numPolicyActive
            case .attachment: filter.numAttachmentActive
            default: 0
            }
        }
        historyGroups = groups(filter.history) { _ in 0 }
        policyGroups = groups(filter.policy) { _ in 0 }
        attachmentGroups = groups(filter.attachment) { _ in 0 }
    }

    /// Runs `body` over each group: within a group tests are ANDed, groups are ORed.
    private static func evaluate(_ groups: [[Int]], _ test: (Int, inout Int) -> Bool) -> Bool {
        for g in groups {
            var tests = 0, groupRC = false
            for num in g where num != -1 {
                let rc = test(num, &tests)
                groupRC = tests <= 1 ? rc : (rc && groupRC)
            }
            if groupRC { return true }
        }
        return false
    }

    // MARK: Main

    public func passes(_ ci: Entry, _ ctx: Context) -> Bool {
        guard filter.isActive else { return true }
        let entryType = ctx.type(ci)
        var filterForStatus = false, filterForType = false
        let nowT = Int64(ctx.now.timeIntervalSince1970)
        return Self.evaluate(mainGroups) { num, tests in
            let row = filter.main[num]
            let ft = row.field
            var mt = PWSMatchType.invalid
            var bValue = false
            switch ft {
            case .groupTitle, .group, .title, .user, .notes, .customText, .url, .autotype, .runCommand, .email, .symbols, .policyName, .twoFactorKey: mt = .string
            case .password: mt = .password
            case .dca: mt = .dca
            case .shiftDCA: mt = .shiftDCA
            case .ctime, .pmtime, .atime, .xtime, .rmtime: mt = .date
            case .pwHistory: mt = .pwHistory
            case .policy: mt = .policy
            case .xtimeInterval, .passwordLength: mt = .integer
            case .kbShortcut: bValue = ci.keyboardShortcut != 0; mt = .bool
            case .unknownFields: bValue = ci.unknownFieldCount > 0; mt = .bool
            case .protected: bValue = ci.isProtected; mt = .bool
            case .entryType: mt = .entryType
            case .entryStatus: mt = .entryStatus
            case .entrySize: mt = .entrySize
            case .attachment: mt = .attachment
            default: break
            }
            if ft == .entryStatus { filterForStatus = true }
            if ft == .entryType { filterForType = true }
            var pci = ci
            if ft == .password && entryType == .alias { pci = ctx.db.base(of: ci) ?? ci }
            if entryType == .shortcut && !filterForStatus && !filterForType && ft.rawValue > FilterFieldType.user.rawValue {
                pci = ctx.db.base(of: ci) ?? ci
            }
            var rc = false
            switch mt {
            case .password where row.rule == .expired:
                rc = pci.xtimeT != 0 && pci.xtimeT < nowT; tests += 1
            case .password where row.rule == .willExpire:
                rc = Self.willExpire(pci, days: row.num1, now: ctx.now); tests += 1
            case .password, .string:
                rc = Self.matchesString(pci, ft, row.string, row.rule, row.caseSensitive); tests += 1
            case .integer, .entrySize:
                rc = Self.matchesInteger(pci, ft, row.num1, row.num2, row.rule); tests += 1
            case .date:
                var t1 = row.date1, t2 = row.date2
                if row.dateType == 1 {
                    // Clamp to ±100 years so crafted values can't overflow.
                    let d1 = Int64(max(-36_500, min(36_500, row.num1))), d2 = Int64(max(-36_500, min(36_500, row.num2)))
                    t1 = nowT + d1 * 86400
                    if row.rule == .between { t2 = nowT + d2 * 86400 }
                }
                rc = Self.matchesTime(Self.time(pci, ft), t1, t2, row.rule); tests += 1
            case .pwHistory:
                if filter.numHistoryActive != 0 { rc = passesHistory(pci); tests += 1 }
            case .policy:
                if filter.numPolicyActive != 0 { rc = passesPolicy(pci); tests += 1 }
            case .bool:
                rc = PWSMatch.match(bValue, row.rule); tests += 1
            case .entryType:
                let t = ctx.type(pci)
                rc = row.rule == .is ? t == row.entryType : row.rule == .isNot ? t != row.entryType : false; tests += 1
            case .dca, .shiftDCA:
                let shift = mt == .shiftDCA
                var v = pci.dcaValue(shift: shift)
                if v < 0 { v = shift ? ctx.defaultShiftDCA : ctx.defaultDCA }
                switch row.rule {
                case .is: rc = v == row.dca
                case .isNot: rc = v != row.dca
                case .present: rc = pci.isDCASet(shift: shift)
                case .notPresent: rc = !pci.isDCASet(shift: shift)
                default: rc = false
                }
                tests += 1
            case .entryStatus:
                let s = ctx.status(pci)
                rc = row.rule == .is ? s == row.entryStatus : row.rule == .isNot ? s != row.entryStatus : false; tests += 1
            case .attachment:
                if filter.numAttachmentActive != 0 { rc = passesAttachment(pci, ctx); tests += 1 }
            default: break
            }
            return rc
        }
    }

    /// PassesEmptyGroupFiltering: only GROUP string rows are tested.
    public func passesEmptyGroup(_ group: String) -> Bool {
        guard filter.isActive else { return true }
        return Self.evaluate(mainGroups) { num, tests in
            let row = filter.main[num]
            if row.field != .group || row.rule == .present || row.rule == .notPresent { return false }
            tests += 1
            return PWSMatch.match(row.string, group, row.rule, caseSensitive: row.caseSensitive)
        }
    }

    // MARK: Field tests (CItemData::Matches*)

    static func matchesString(_ e: Entry, _ ft: FilterFieldType, _ value: String, _ rule: PWSMatchRule, _ cs: Bool) -> Bool {
        if ft == .customText {
            let cf = e.customFields
            if rule == .present || rule == .notPresent { return PWSMatch.match(!cf.isEmpty, rule) }
            return cf.contains { PWSMatch.match(value, $0.name, rule, caseSensitive: cs) || PWSMatch.match(value, $0.value, rule, caseSensitive: cs) }
        }
        let obj = ft == .groupTitle ? e.group + "." + e.title : e.text(UInt8(ft.rawValue))
        if rule == .present || rule == .notPresent { return PWSMatch.match(!obj.isEmpty, rule) }
        return PWSMatch.match(value, obj, rule, caseSensitive: cs)
    }

    static func matchesInteger(_ e: Entry, _ ft: FilterFieldType, _ n1: Int, _ n2: Int, _ rule: PWSMatchRule) -> Bool {
        let v: Int
        switch ft {
        case .xtimeInterval: v = e.expiryIntervalDays
        case .entrySize: v = e.size
        case .passwordLength: v = e.password.count
        case .kbShortcut: v = Int(e.keyboardShortcut)
        default: return false
        }
        if rule == .present || rule == .notPresent { return PWSMatch.match(v != 0, rule) }
        return v != 0 && PWSMatch.match(n1, n2, v, rule)
    }

    static func time(_ e: Entry, _ ft: FilterFieldType) -> Int64 {
        e.raw(UInt8(ft.rawValue)).flatMap(decodeTime) ?? 0
    }

    /// CItemData::MatchesTime: the value is truncated to local midnight.
    static func matchesTime(_ value: Int64, _ t1: Int64, _ t2: Int64, _ rule: PWSMatchRule) -> Bool {
        if rule == .present || rule == .notPresent { return PWSMatch.match(value != 0, rule) }
        guard value != 0 else { return false }
        return PWSMatch.match(t1, t2, localMidnight(value), rule)
    }

    static func localMidnight(_ t: Int64) -> Int64 {
        var tt = time_t(t), st = tm()
        guard localtime_r(&tt, &st) != nil else { return 0 }
        st.tm_hour = 0; st.tm_min = 0; st.tm_sec = 0
        return Int64(mktime(&st))
    }

    static func willExpire(_ e: Entry, days: Int, now: Date) -> Bool {
        let x = e.xtimeT
        let n = Int64(now.timeIntervalSince1970)
        guard x != 0, x > n else { return false }
        var tt = time_t(n), st = tm()
        var exp = n
        if localtime_r(&tt, &st) != nil { st.tm_mday += Int32(clamping: max(0, min(days, 36_500))); let r = mktime(&st); exp = r == -1 ? n : Int64(r) }
        return x < exp
    }

    // MARK: Sub-filters

    func passesHistory(_ e: Entry) -> Bool {
        let h = PasswordHistory(encoded: e.text(FieldType.pwHistory)) ?? PasswordHistory()
        let present = h.maxEntries > 0 || !h.entries.isEmpty
        return Self.evaluate(historyGroups) { num, tests in
            let row = filter.history[num]
            switch row.field {
            case .historyPresent: tests += 1; return PWSMatch.match(present, row.rule)
            case .historyActive: tests += 1; return PWSMatch.match(h.enabled, row.rule)
            case .historyNumber: tests += 1; return PWSMatch.match(row.num1, row.num2, h.entries.count, row.rule)
            case .historyMaximum: tests += 1; return PWSMatch.match(row.num1, row.num2, h.maxEntries, row.rule)
            case .historyChangeDate:
                var rc = false
                for item in h.entries {
                    let t = Int64(item.changed.timeIntervalSince1970)
                    rc = PWSMatch.match(row.date1, row.date2, t - (t % 86400), row.rule)
                    tests += 1
                    if rc { break }
                }
                return rc
            case .historyPasswords:
                var rc = false
                for item in h.entries {
                    rc = PWSMatch.match(row.string, item.password, row.rule, caseSensitive: row.caseSensitive)
                    tests += 1
                    if rc { break }
                }
                return rc
            default: return false
            }
        }
    }

    func passesPolicy(_ e: Entry) -> Bool {
        let p = e.passwordPolicy
        let flags = p?.flags ?? []
        let present = !flags.isEmpty
        return Self.evaluate(policyGroups) { num, tests in
            let row = filter.policy[num]
            func int(_ v: Int) -> Bool { tests += 1; return PWSMatch.match(row.num1, row.num2, v, row.rule) }
            func bool(_ v: Bool) -> Bool { tests += 1; return PWSMatch.match(v, row.rule) }
            switch row.field {
            case .policyPresent: return bool(present)
            case .policyLength: return int(p?.length ?? 0)
            case .policyLowercase: return int(p?.minLowercase ?? 0)
            case .policyUppercase: return int(p?.minUppercase ?? 0)
            case .policyDigits: return int(p?.minDigits ?? 0)
            case .policySymbols: return int(p?.minSymbols ?? 0)
            case .policyHexadecimal: return bool(flags.contains(.hexDigits))
            case .policyEasyVision: return bool(flags.contains(.easyVision))
            case .policyPronounceable: return bool(flags.contains(.pronounceable))
            default: return false
            }
        }
    }

    /// V3 attachments: title, file name and media type from the entry; the
    /// file times are the attachment's modification time.
    func passesAttachment(_ e: Entry, _ ctx: Context) -> Bool {
        let present = e.hasAttachment
        let mtime = e.raw(FieldType.attMTime).flatMap(decodeTime) ?? 0
        let nowT = Int64(ctx.now.timeIntervalSince1970)
        return Self.evaluate(attachmentGroups) { num, tests in
            let row = filter.attachment[num]
            tests += 1
            switch row.field {
            case .attPresent: return PWSMatch.match(present, row.rule)
            case .attTitle, .attFileName, .attFilePath, .attMediaType:
                guard present else { return false }
                let obj = switch row.field {
                case .attTitle: e.attachmentTitle
                case .attFileName: e.attachmentFileName
                case .attMediaType: e.attachmentMediaType
                default: ""
                }
                if row.rule == .present || row.rule == .notPresent { return PWSMatch.match(!obj.isEmpty, row.rule) }
                return PWSMatch.match(row.string, obj, row.rule, caseSensitive: row.caseSensitive)
            case .attCTime, .attFileCTime, .attFileMTime, .attFileATime:
                guard present else { return false }
                var t1 = row.date1, t2 = row.date2
                if row.dateType == 1 {
                    // Clamp to ±100 years so crafted values can't overflow.
                    let d1 = Int64(max(-36_500, min(36_500, row.num1))), d2 = Int64(max(-36_500, min(36_500, row.num2)))
                    t1 = nowT + d1 * 86400
                    if row.rule == .between { t2 = nowT + d2 * 86400 }
                }
                return Self.matchesTime(row.field == .attCTime ? 0 : mtime, t1, t2, row.rule)
            default: return false
            }
        }
    }
}
