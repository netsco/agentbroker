// Tests for the Add/Edit dialog logic (Sources/PasswordSafeCore/Editor).
// Upstream has no gtest cases for these dialogs; expectations follow the
// upstream sources cited in each file.
import Foundation
import Testing
@testable import PasswordSafeCore

@Suite struct PasswordSubsetTests {
    let pw = "abcdefgh"

    @Test func positiveAndNegative() {
        let r = PasswordSubset.evaluate("1,3,-1", password: pw)
        #expect(r.subset == "ach")
        #expect(r.problem == nil)
        #expect(r.spaced == "a c h ")
    }

    @Test func separatorsAndRepeats() {
        #expect(PasswordSubset.evaluate("2 2;;8, -8", password: pw).subset == "bbha")
    }

    @Test func wildcard() {
        #expect(PasswordSubset.evaluate("*", password: pw).subset == pw)
        #expect(PasswordSubset.evaluate("1 *", password: "xy").subset == "xxy")
    }

    @Test func upstreamSkipsUnterminatedLastToken() {
        let r = PasswordSubset.evaluate("1,3", password: pw, requireTrailingSeparator: true)
        #expect(r.subset == "a")
        #expect(r.incomplete)
        #expect(PasswordSubset.evaluate("1,3,", password: pw, requireTrailingSeparator: true).subset == "ac")
    }

    @Test func trailingMinusIsIncomplete() {
        let r = PasswordSubset.evaluate("1,3,-", password: pw)
        #expect(r.problem == nil && r.incomplete && r.subset == "ac")
    }

    @Test func outOfRange() {
        let big = PasswordSubset.evaluate("1,9", password: pw)
        #expect(big.problem == .indexTooBig)
        #expect(big.problemRange == 2..<3)
        #expect(big.subset == "a")
        #expect(PasswordSubset.evaluate("-9", password: pw).problem == .indexTooSmall)
    }

    @Test func invalidTokensDoNotCrash() {
        #expect(PasswordSubset.evaluate("0", password: pw).problem == .invalid)
        #expect(PasswordSubset.evaluate("1,x", password: pw).problem == .invalid)
        #expect(PasswordSubset.evaluate("-,1", password: pw).problem == .invalid)
        #expect(PasswordSubset.evaluate("1", password: "").problem == .indexTooBig)
        #expect(PasswordSubset.evaluate("", password: pw).subset == "")
    }
}

@Suite struct AliasSyntaxTests {
    static func entry(_ g: String, _ t: String, _ u: String) -> Entry {
        var e = Entry(title: t); e.group = g; e.username = u; e.password = "pw-\(t)"; return e
    }
    func entry(_ g: String, _ t: String, _ u: String) -> Entry { Self.entry(g, t, u) }

    let db: PasswordDatabase = {
        var d = PasswordDatabase()
        d.entries = [entry("G", "Mail", "me"), entry("G", "Bank", "me"), entry("H", "Bank", "you"), entry("", "Root", "")]
        return d
    }()

    @Test func notAliasFormat() {
        #expect(AliasSyntax.parse("secret", in: db.entries) == nil)
        #expect(AliasSyntax.parse("[a:b:c:d]", in: db.entries) == nil)
        #expect(AliasSyntax.parse("[", in: db.entries) == nil)
    }

    @Test func titleOnly() throws {
        let p = try #require(AliasSyntax.parse("[Mail]", in: db.entries))
        #expect(p.target == db.entries[0].uuid)
        #expect(p.group == "G" && p.user == "me")
        #expect(AliasSyntax.check(p, in: db, selfGroup: "", selfTitle: "New", selfUser: "") == nil)

        let multi = try #require(AliasSyntax.parse("[Bank]", in: db.entries))
        #expect(multi.target == nil && multi.multiple)
        let problem = AliasSyntax.check(multi, in: db, selfGroup: "", selfTitle: "New", selfUser: "")
        #expect(problem == .titleNotFound(title: "Bank", multiple: true))
        #expect(problem?.allowsLiteral == true)
    }

    @Test func twoElementsMatchGroupTitleOrTitleUser() throws {
        let gt = try #require(AliasSyntax.parse("[H:Bank]", in: db.entries))
        #expect(gt.target == db.entries[2].uuid)
        let tu = try #require(AliasSyntax.parse("[Mail:me]", in: db.entries))
        #expect(tu.target == db.entries[0].uuid)
        #expect(tu.group == "G" && tu.title == "Mail" && tu.user == "me")
        let none = try #require(AliasSyntax.parse("[X:Y]", in: db.entries))
        #expect(AliasSyntax.check(none, in: db, selfGroup: "", selfTitle: "N", selfUser: "") == .twoNotFound(first: "X", second: "Y", multiple: false))
    }

    @Test func threeElementsExact() throws {
        let p = try #require(AliasSyntax.parse("[G:Bank:me]", in: db.entries))
        #expect(p.target == db.entries[1].uuid)
        let root = try #require(AliasSyntax.parse("[:Root:]", in: db.entries))
        #expect(root.target == db.entries[3].uuid)
        let miss = try #require(AliasSyntax.parse("[G:Bank:you]", in: db.entries))
        #expect(AliasSyntax.check(miss, in: db, selfGroup: "", selfTitle: "N", selfUser: "") == .threeNotFound(group: "G", title: "Bank", user: "you"))
        // Upstream treats an empty title as "valid" (literal password).
        let noTitle = try #require(AliasSyntax.parse("[G::me]", in: db.entries))
        #expect(AliasSyntax.check(noTitle, in: db, selfGroup: "", selfTitle: "N", selfUser: "") == nil)
    }

    @Test func selfReferenceAndBadTargets() throws {
        var d = db
        let p = try #require(AliasSyntax.parse("[G:Mail:me]", in: d.entries))
        #expect(AliasSyntax.check(p, in: d, selfGroup: "G", selfTitle: "Mail", selfUser: "me") == .selfReference)

        var alias = entry("A", "Al", ""); alias.makeAlias(of: d.entries[0].uuid)
        var sc = entry("A", "Sc", ""); sc.makeShortcut(of: d.entries[1].uuid)
        d.entries += [alias, sc]
        let toAlias = try #require(AliasSyntax.parse("[A:Al:]", in: d.entries))
        #expect(AliasSyntax.check(toAlias, in: d, selfGroup: "", selfTitle: "N", selfUser: "") == .targetNotNormal(group: "A", title: "Al", user: ""))
        let toShortcutBase = try #require(AliasSyntax.parse("[G:Bank:me]", in: d.entries))
        #expect(AliasSyntax.check(toShortcutBase, in: d, selfGroup: "", selfTitle: "N", selfUser: "")?.allowsLiteral == false)
        // An alias base (normal entry with aliases) is fine.
        let toAliasBase = try #require(AliasSyntax.parse("[G:Mail:me]", in: d.entries))
        #expect(AliasSyntax.check(toAliasBase, in: d, selfGroup: "", selfTitle: "N", selfUser: "") == nil)
    }

    @Test func reference() {
        #expect(AliasSyntax.reference(to: db.entries[0]) == "[G:Mail:me]")
    }
}

@Suite struct PolicyFormTests {
    @Test func hexClearsAndRestores() {
        var f = PolicyForm(PasswordPolicy(flags: [.lowercase, .digits, .easyVision], length: 10, minLowercase: 2, minUppercase: 0, minDigits: 3, minSymbols: 0))
        f.setHexOnly(true)
        #expect(!f.useLowercase && !f.useDigits && !f.easyVision)
        #expect(f.minLowercase == 0 && f.minDigits == 0)
        #expect(f.policy.flags == [.hexDigits])
        #expect(f.validate() == nil)
        f.length = 11
        #expect(f.validate() == .hexLengthOdd)
        f.setHexOnly(false)
        #expect(f.useLowercase && f.useDigits && f.easyVision && f.minDigits == 3 && f.minLowercase == 2)
    }

    @Test func easyVisionAndPronounceableExclusive() {
        var f = PolicyForm(PasswordPolicy())
        #expect(f.setEasyVision(true) == nil)
        #expect(f.symbols == PasswordGenerator.easySymbols)
        #expect(f.setPronounceable(true) == .pronounceableAndEasyVisionExclusive)
        #expect(!f.pronounceable)
        f.setEasyVision(false)
        #expect(f.symbols == PasswordGenerator.stdSymbols)
        f.minDigits = 2
        #expect(f.setPronounceable(true) == .minimumsIgnoredForPronounceable)
        #expect(f.pronounceable && f.symbols == PasswordGenerator.pronounceableSymbols)
        #expect(f.setEasyVision(true) == .pronounceableAndEasyVisionExclusive)
    }

    @Test func pronounceableNeedsLetters() {
        var f = PolicyForm(PasswordPolicy(flags: [.digits], length: 8, minLowercase: 0, minUppercase: 0, minDigits: 0, minSymbols: 0))
        #expect(f.setPronounceable(true) == .pronounceableNeedsLetters)
        #expect(!f.pronounceable)
    }

    @Test func validation() {
        var f = PolicyForm(PasswordPolicy(flags: [], length: 12))
        #expect(f.validate() == .noCharacterClass)
        f.useLowercase = true
        f.length = 3
        #expect(f.validate() == .lengthOutOfRange(min: 4, max: 1024))
        f.length = 4; f.minLowercase = 5
        #expect(f.validate() == .minimumsExceedLength)
        f.minLowercase = 4
        #expect(f.validate() == nil)
    }

    @Test func symbolsStoredOnlyWhenOwn() {
        var f = PolicyForm(PasswordPolicy())
        #expect(f.policy.symbols == "")
        f.symbols = "!@"
        #expect(f.policy.symbols == "!@")
        f.resetSymbols()
        #expect(f.policy.symbols == "")
        let g = PolicyForm(PasswordPolicy(symbols: "#$"), databaseSymbols: "%")
        #expect(g.symbols == "#$" && g.policy.symbols == "#$")
        let h = PolicyForm(PasswordPolicy(), databaseSymbols: "%")
        #expect(h.symbols == "%" && h.policy.symbols == "")
    }

    @Test func symbolsKeptWhenSymbolsOff() {
        // Editing the database default (symbols = DefaultSymbols) with symbols unticked.
        var f = PolicyForm(PasswordPolicy(flags: [.lowercase, .symbols], symbols: "#%"))
        f.useSymbols = false
        #expect(f.policy.symbols == "#%")
        f.setHexOnly(true)
        #expect(f.policy.symbols == "#%")
        #expect(PolicyForm(PasswordPolicy(flags: [.lowercase], symbols: "#%")).policy.symbols == "#%")
    }

    @Test func emptiedOwnSymbolsTurnsSymbolsOff() {
        var f = PolicyForm(PasswordPolicy())
        f.symbols = ""
        #expect(f.ownSymbolsEdited() == .ownSymbolsMissing)
        #expect(!f.useSymbols)
    }

    @Test func names() {
        #expect(PolicyForm.validateName("", oldName: "", existing: ["a"]) == .nameBlank)
        #expect(PolicyForm.validateName("a", oldName: "", existing: ["a"]) == .nameInUse)
        #expect(PolicyForm.validateName("a", oldName: "a", existing: ["a"]) == nil)
        #expect(PolicyForm.validateName(String(repeating: "x", count: 256), oldName: "", existing: [String]()) == .nameTooLong)
    }

    @Test func entryPolicyChoice() {
        var e = Entry(title: "t")
        #expect(EntryPolicyChoice(entry: e) == .databaseDefault)
        e.policyName = "Web"
        #expect(EntryPolicyChoice(entry: e) == .named("Web"))
        let named = ["Web": PasswordPolicy(length: 20)]
        #expect(EntryPolicyChoice(entry: e).effectivePolicy(databaseDefault: .default, named: named).length == 20)
        #expect(EntryPolicyChoice.named("Gone").effectivePolicy(databaseDefault: .default, named: named) == .default)
        e.policyName = ""
        e.passwordPolicy = PasswordPolicy(length: 9)
        e.symbols = "!"
        #expect(EntryPolicyChoice(entry: e) == .specific(PasswordPolicy(length: 9, symbols: "!")))
    }
}

@Suite struct EntryEditsTests {
    let now = Date(timeIntervalSince1970: 1_700_000_000)

    /// An entry with fields set the way other implementations write them.
    var unusual: Entry {
        var e = Entry(title: "T", now: Date(timeIntervalSince1970: 1_600_000_000))
        e.password = "old"
        e.setRaw(FieldType.dca, Data([0xff, 0xff]))
        e.setRaw(FieldType.totpLength, Data([6]))
        e.setRaw(FieldType.pwHistory, Data("00300".utf8))
        e.setRaw(FieldType.attMediaType, Data("image/png".utf8))
        e.setRaw(FieldType.attContent, Data([1, 2, 3]))
        e.customFields = [CustomField(name: "PIN", value: "1234", sensitive: true)]
        e.expiryIntervalDays = 30
        e.expires = Date(timeIntervalSince1970: 1_650_000_000.7)
        e.fields.append(RawField(type: 0x7e, data: Data([9, 9]))) // unknown field
        return e
    }

    @Test func untouchedEntryIsUnchanged() {
        for e in [unusual, Entry(title: "plain")] {
            #expect(EntryEdits(entry: e).apply(to: e, now: now) == e)
        }
    }

    @Test func textChangeStampsModified() {
        let e = unusual
        var ed = EntryEdits(entry: e); ed.notes = "hello"
        let out = ed.apply(to: e, now: now)
        #expect(out.notes == "hello")
        #expect(out.modified == now)
        #expect(out.passwordModified == e.passwordModified)
        #expect(out.raw(0x7e) == Data([9, 9]))
    }

    @Test func passwordChangeRecordsHistoryUnderNewSettings() {
        let e = unusual
        var ed = EntryEdits(entry: e)
        ed.history.enabled = true; ed.history.maxEntries = 2
        ed.password = .literal("new")
        let out = ed.apply(to: e, now: now)
        #expect(out.password == "new")
        #expect(out.passwordModified == now)
        #expect(out.passwordHistory.entries.map(\.password) == ["old"])
        #expect(out.passwordHistory.maxEntries == 2)
        // Recurring expiry moves forward with the password change.
        #expect(out.expires == now.addingTimeInterval(30 * 86_400))
    }

    @Test func clearHistory() {
        var e = unusual
        e.passwordHistory = PasswordHistory(enabled: true, maxEntries: 3, entries: [.init(changed: now, password: "x")])
        var ed = EntryEdits(entry: e); ed.clearHistory = true
        #expect(ed.apply(to: e, now: now).passwordHistory.entries.isEmpty)
    }

    @Test func aliasConversion() {
        let base = Entry(title: "base")
        var ed = EntryEdits(entry: unusual)
        ed.password = .alias(of: base.uuid)
        let out = ed.apply(to: unusual, now: now)
        #expect(out.kind == .alias(base: base.uuid))
        // Re-applying the same alias is a no-op.
        #expect(EntryEdits(entry: out).apply(to: out, now: now.addingTimeInterval(5)) == out)
    }

    @Test func dcaAndShortcut() {
        var e = Entry(title: "d")
        #expect(e.doubleClickAction == nil)
        e.doubleClickAction = 3
        #expect(e.raw(FieldType.dca) == Data([3, 0]))
        e.doubleClickAction = nil
        #expect(e.raw(FieldType.dca) == Data([0xff, 0xff]))
        #expect(e.doubleClickAction == nil)
        e.keyboardShortcut = Int32(0x0003_0041)
        #expect(e.raw(FieldType.kbShortcut) == Data([0x41, 0, 3, 0]))
        e.keyboardShortcut = 0
        #expect(e.raw(FieldType.kbShortcut) == nil)
    }

    @Test func policyChoices() {
        let e = Entry(title: "p")
        var ed = EntryEdits(entry: e)
        ed.policy = .specific(PasswordPolicy(length: 16, symbols: "!?"))
        var out = ed.apply(to: e, now: now)
        #expect(out.passwordPolicy?.length == 16)
        #expect(out.symbols == "!?")
        #expect(EntryPolicyChoice(entry: out) == ed.policy)
        ed = EntryEdits(entry: out); ed.policy = .named("Web")
        out = ed.apply(to: out, now: now)
        #expect(out.passwordPolicy == nil && out.symbols == "" && out.policyName == "Web")
    }

    @Test func attachment() {
        let e = unusual
        var ed = EntryEdits(entry: e)
        #expect(ed.attachment?.content == Data([1, 2, 3]))
        ed.attachment = nil
        let out = ed.apply(to: e, now: now)
        #expect(!out.hasAttachment && out.raw(FieldType.attContent) == nil)
        ed.attachment = EntryAttachment(title: "", mediaType: "", fileName: "a.bin", modified: nil, content: Data([7]))
        let back = ed.apply(to: out, now: now)
        #expect(back.hasAttachment && back.attachmentMediaType == "unknown" && back.attachmentFileName == "a.bin")
    }

    @Test func expiry() {
        var cal = Calendar(identifier: .gregorian); cal.timeZone = TimeZone(identifier: "UTC")!
        let d = ExpiryCalc.inDays(10, now: now, calendar: cal)
        #expect(ExpiryCalc.days(until: d, now: now, calendar: cal) == 10)
        #expect(cal.component(.hour, from: d) == 23 && cal.component(.second, from: d) == 59)
    }
}
