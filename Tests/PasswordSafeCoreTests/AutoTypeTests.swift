// Ported from upstream src/test/AuxParseTest.cpp, plus AutoType/Run Command cases from the help.
import Foundation
import Testing
@testable import PasswordSafeCore

@Suite struct AuxParseTests {
    @Test func effectiveValuesNoBase() {
        var item = Entry(title: "")
        let db0 = PasswordDatabase()
        var v = EffectiveValues(entry: item, in: db0)
        #expect(v.group == "" && v.title == "" && v.user == "" && v.password == "" && v.previousPassword.isEmpty && v.totpCode.isEmpty)
        item.group = "goldfish"; item.title = "tuna"; item.username = "uncombed blenny"; item.password = "pirahna"
        item.notes = "northern hog sucker"; item.url = "unicorn icefish"; item.email = "eel"
        item.autotype = "aden splitfin"; item.runCommand = "red bellied dace"
        item.customFields = [CustomField(name: "PIN", value: "1234")]
        v = EffectiveValues(entry: item, in: db0)
        #expect(v.group == item.group && v.title == item.title && v.user == item.username && v.password == item.password)
        #expect(v.notes == item.notes && v.url == item.url && v.email == item.email && v.autotype == item.autotype)
        #expect(v.runCommand == item.runCommand && v.customFields == item.customFields && v.previousPassword.isEmpty)
    }

    @Test func expandedString() throws {
        var v = EffectiveValues()
        let ctx = RunCommandParser.Context(databasePath: "", appDirectory: "")
        #expect(try RunCommandParser.expand("runme simple", values: v, context: ctx).get().command == "runme simple")
        v.user = "Joe"
        #expect(try RunCommandParser.expand("runme \\\\$u", values: v, context: ctx).get().command == "runme \\Joe")
    }

    @Test func customFieldExpansion() {
        var v = EffectiveValues()
        v.customFields = [CustomField(name: "PIN", value: "12\\34", sensitive: true)]
        #expect(AutoTypeParser.expand("prefix \\v{PIN} suffix \\v{Missing}", values: v).text == "prefix 12\\\\34 suffix ")
    }

    @Test func usesItemCustomFields() {
        var item = Entry(title: "t")
        item.autotype = "\\v{PIN}"
        item.customFields = [CustomField(name: "PIN", value: "1234", sensitive: true)]
        let v = EffectiveValues(entry: item, in: PasswordDatabase())
        #expect(AutoTypeParser.expand(AutoTypeParser.sequence(for: v, databaseDefault: ""), values: v).text == "1234")
    }

    @Test func customFieldEdgeCases() {
        var item = Entry(title: "t")
        item.autotype = "\\v{} and/or \\v"
        item.customFields = [CustomField(name: "PIN", value: "1234", sensitive: true)]
        let v = EffectiveValues(entry: item, in: PasswordDatabase())
        #expect(AutoTypeParser.expand(v.autotype, values: v).text == " and/or \\v")
    }
}

@Suite struct AutoTypeTests {
    func values() -> EffectiveValues {
        var v = EffectiveValues()
        v.group = "G.Sub"; v.title = "T"; v.user = "me"; v.password = "p\\w"; v.previousPassword = "old"
        v.url = "http://x"; v.email = "a@b"; v.totpCode = "123456"; v.notes = "line1\r\nline2\\tx\nline3"
        return v
    }

    @Test func defaultSequence() {
        var v = values()
        #expect(AutoTypeParser.sequence(for: v, databaseDefault: "") == "\\u\\t\\p\\n")
        #expect(AutoTypeParser.sequence(for: v, databaseDefault: "\\p") == "\\p")
        v.user = ""
        #expect(AutoTypeParser.sequence(for: v, databaseDefault: "") == "\\p\\n")
        v.password = ""
        #expect(AutoTypeParser.sequence(for: v, databaseDefault: "") == "")
    }

    @Test func fieldCodes() {
        let v = values()
        #expect(AutoTypeParser.expand("\\u\\t\\p\\n", values: v).text == "me\tp\\\\w\r")
        #expect(AutoTypeParser.expand("\\g|\\i|\\l|\\m|\\2|\\q|\\\\|\\s|\\e", values: v).text == "G.Sub|T|http://x|a@b|123456|old|\\|\u{0B}|\u{1B}")
        #expect(AutoTypeParser.expand("\\o", values: v).text == "line1\rline2\tx\rline3")
        #expect(AutoTypeParser.expand("\\o2!", values: v).text == "line2\tx!")
        #expect(AutoTypeParser.expand("\\o0", values: v).text == "line1\rline2\tx\rline3")
        #expect(AutoTypeParser.expand("\\o9x", values: v).text == "x")
    }

    @Test func actionVerbs() {
        let v = values()
        let (s, offs) = AutoTypeParser.expand("a\\d5b\\w500c\\W2d\\b", values: v)
        #expect(s == "a\\d005b\\w500c\\W002d\\b")  // padded to three digits
        #expect(offs == [1, 7, 13, 19])
        let a = AutoTypeParser.actions(s, actionOffsets: offs)
        #expect(a == [.text("a"), .setDelay(5), .text("b"), .wait(milliseconds: 500), .text("c"), .wait(milliseconds: 2000), .text("d"), .key(.backspace)])
        // At most three digits are read
        let (s2, o2) = AutoTypeParser.expand("x\\w5000", values: v)
        #expect(AutoTypeParser.actions(s2, actionOffsets: o2) == [.text("x"), .wait(milliseconds: 500), .text("0")])
    }

    @Test func keys() {
        let v = values()
        let (s, o) = AutoTypeParser.expand("\\u\\t\\s\\e\\n", values: v)
        #expect(AutoTypeParser.actions(s, actionOffsets: o) == [.text("me"), .key(.tab), .key(.shiftTab), .key(.escape), .key(.enter)])
        let (s2, o2) = AutoTypeParser.expand("\\{+Tab}x", values: v)
        #expect(AutoTypeParser.actions(s2, actionOffsets: o2) == [.key(.virtual(.tab, alt: false, ctrl: false, shift: true)), .text("x")])
        // A literal backslash in the password is typed once.
        let (s3, o3) = AutoTypeParser.expand("\\p", values: v)
        #expect(AutoTypeParser.actions(s3, actionOffsets: o3) == [.text("p\\w")])
    }
}

@Suite struct RunCommandTests {
    let ctx = RunCommandParser.Context(databasePath: "/Users/x/My Safe.psafe3", appDirectory: "/Applications/")

    func v() -> EffectiveValues {
        var v = EffectiveValues()
        v.group = "A.B"; v.title = "T"; v.user = "u"; v.password = "pw"; v.email = "e@x"
        v.url = "[alt]https://h/"; v.notes = "n1\nn2\nn3"
        return v
    }

    func run(_ s: String) -> String? { try? RunCommandParser.expand(s, values: v(), context: ctx).get().command }

    @Test func variables() {
        #expect(run("$g $G $t $u $p $e") == "A.B B T u pw e@x")
        #expect(run("$group $GROUP $title $user $password $email") == "A.B B T u pw e@x")
        #expect(run("$dbdir|$fulldb|$dbname|$dbextn|$appdir") == "/Users/x/|/Users/x/My Safe.psafe3|My Safe|.psafe3|/Applications/")
        #expect(run("${u}x") == "ux")
        #expect(run("\\$u") == "$u")
        #expect(run("$n[1] $n[-1] $notes[2] ${n[3]}") == "n1 n3 n2 n3")
        #expect(run("$n") == "n1\nn2\nn3")
        #expect(run("$zz") == "$zz")
        #expect(run("${zz}") == "$(zz)")
    }

    @Test func url() throws {
        let r = try RunCommandParser.expand("open $url", values: v(), context: ctx).get()
        #expect(r.command == "open https://h/")
        #expect(r.urlSpecial)
    }

    @Test func autotype() throws {
        var r = try RunCommandParser.expand("cmd $a", values: v(), context: ctx).get()
        #expect(r.doAutoType && r.autoTypeOverride.isEmpty && r.command == "cmd ")
        r = try RunCommandParser.expand("cmd $a(\\u\\n) end", values: v(), context: ctx).get()
        #expect(r.doAutoType && r.autoTypeOverride == "\\u\\n" && r.command == "cmd  end")
        r = try RunCommandParser.expand("cmd ${autotype}(\\p)", values: v(), context: ctx).get()
        #expect(r.autoTypeOverride == "\\p" && r.command == "cmd ")
    }

    @Test func errors() {
        #expect(RunCommandParser.validate("")?.kind == .inputEmpty)
        #expect(RunCommandParser.validate("a \"b")?.kind == .unmatchedQuotes)
        #expect(RunCommandParser.validate("${u")?.kind == .missingCurlyBracket)
        #expect(RunCommandParser.validate("$1x")?.kind == .firstNotAlpha)
        #expect(RunCommandParser.validate("$n[2")?.kind == .missingSquareBracket)
        #expect(RunCommandParser.validate("$n[x]")?.kind == .indexNotNumeric)
        #expect(RunCommandParser.validate("$n[-0]")?.kind == .invalidIndex)
        #expect(RunCommandParser.validate("${n[1]x}")?.kind == .invalidBrackets)
        #expect(RunCommandParser.validate("${u-}")?.kind == .varNameInvalid)
        #expect(RunCommandParser.validate("$a(abc")?.kind == .missingRoundBracket)
        #expect(RunCommandParser.validate("$") == nil)
        #expect(RunCommandParser.validate("x $ y")?.kind == .firstNotAlpha)
    }
}
