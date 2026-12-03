import AppKit
import SwiftUI
import AgentBrokerCore

/// State behind the Add/Edit property sheet (upstream st_AE_master_data).
@MainActor
final class EntryEditorModel: ObservableObject {
    enum Tab: Hashable { case basic, additional, dates, policy, attachment }
    enum ExpiryHow: Hashable { case onDate, inDays, never }

    let session: DatabaseSession
    let original: Entry
    let isNew: Bool
    let readOnly: Bool
    let db: PasswordDatabase
    let groups: [String]
    let namedPolicies: [String: PasswordPolicy]
    let defaultPolicy: PasswordPolicy
    let databaseSymbols: String
    /// For an alias: its base, whose "[g:t:u]" is shown as the password.
    let aliasBase: Entry?

    @Published var tab: Tab = .basic
    @Published var edits: EntryEdits

    // Basic
    @Published var password: String
    @Published var confirm: String
    @Published var showPassword: Bool
    let originalPasswordText: String

    // Additional
    @Published var showTOTPKey = false
    @Published var keepHistory: Bool
    @Published var maxHistory: Int

    // Dates and Times
    @Published var expiryHow: ExpiryHow
    @Published var expiryDate: Date
    @Published var expiryDays: Int
    @Published var recurring: Bool

    // Password Policy
    @Published var useSpecificPolicy: Bool
    /// "" = the database default policy (combo item 0).
    @Published var namedPolicy: String
    @Published var policyForm: PolicyForm

    /// `restoring`: edits kept through a lock. The fields show its edited entry and typed
    /// passwords, compared against its baseline as when editing started.
    init(session: DatabaseSession, entry: Entry, isNew: Bool, readOnly: Bool, restoring: DatabaseSession.EditorDraft? = nil) {
        let entry = restoring?.entry ?? entry
        self.session = session
        original = restoring?.baseline ?? entry
        self.isNew = isNew
        self.readOnly = readOnly
        db = session.db
        groups = session.db.allGroups
        namedPolicies = session.db.namedPolicies
        let prefs = session.prefs
        defaultPolicy = prefs.defaultPolicy
        databaseSymbols = prefs.string("DefaultSymbols")
        var ed = EntryEdits(entry: entry, in: session.db)
        let baseline = original
        aliasBase = session.db.base(of: baseline).flatMap { b in if case .alias = baseline.kind { b } else { nil } }
        let shown = aliasBase.map(AliasSyntax.reference(to:)) ?? baseline.password
        originalPasswordText = shown
        password = restoring?.password ?? shown; confirm = restoring?.confirm ?? shown
        showPassword = prefs.bool("ShowPWDefault")

        let h = ed.history
        keepHistory = h.enabled
        maxHistory = h.maxEntries == 0 ? prefs.int("NumPWHistoryDefault") : h.maxEntries

        let defDays = AppPrefs.shared.int("DefaultExpiryDays")
        if ed.expiryIntervalDays > 0 { expiryHow = .inDays; recurring = true; expiryDays = ed.expiryIntervalDays }
        else { expiryHow = ed.expires == nil ? .never : .onDate; recurring = false
            expiryDays = ed.expires.map { max(ExpiryCalc.days(until: $0), 1) } ?? defDays }
        expiryDate = ed.expires ?? ExpiryCalc.inDays(defDays)

        switch ed.policy {
        case .databaseDefault:
            useSpecificPolicy = false; namedPolicy = ""
            policyForm = PolicyForm(prefs.defaultPolicy, databaseSymbols: prefs.string("DefaultSymbols"))
        case .named(let n):
            useSpecificPolicy = false; namedPolicy = n
            policyForm = PolicyForm(session.db.namedPolicies[n] ?? prefs.defaultPolicy, databaseSymbols: prefs.string("DefaultSymbols"))
        case .specific(let p):
            useSpecificPolicy = true; namedPolicy = ""
            policyForm = PolicyForm(p, databaseSymbols: prefs.string("DefaultSymbols"))
        }
        ed.clearHistory = false
        // Restored: the stored password is the baseline's, so typing the original back (which
        // OK treats as untouched) saves the original, not the abandoned draft value.
        if restoring != nil { ed.password = EntryEdits(entry: baseline, in: session.db).password }
        edits = ed
    }

    // MARK: Derived

    var isAlias: Bool { aliasBase != nil }
    var dependents: [Entry] { isNew ? [] : db.dependents(of: original.uuid) }
    var isShortcutBase: Bool { dependents.contains { if case .shortcut = $0.kind { true } else { false } } }

    var headerTitle: String {
        if isNew { return L("Add Entry") }
        return (readOnly ? L("View Entry") : L("Edit Entry")) + ":   " +
            [original.group, original.title, original.username].map { "«\($0)»" }.joined(separator: " ")
    }

    var defaultAutotypeText: String {
        let s = session.prefs.string("DefaultAutotypeString")
        return s.isEmpty ? "\\u\\t\\p\\n" : String(format: L("%@ (database-specific)"), s)
    }

    /// The policy the Generate button uses (current Password Policy tab state).
    var currentPolicy: PasswordPolicy {
        if useSpecificPolicy { return policyForm.policy }
        return namedPolicy.isEmpty ? defaultPolicy : (namedPolicies[namedPolicy] ?? defaultPolicy)
    }

    func selectNamedPolicy(_ name: String) {
        namedPolicy = name
        policyForm = PolicyForm(name.isEmpty ? defaultPolicy : (namedPolicies[name] ?? defaultPolicy), databaseSymbols: databaseSymbols)
    }

    // MARK: Actions

    func generate() {
        if useSpecificPolicy, let err = policyForm.validate() {
            EditorAlerts.message(EditorText.policyError(err)); tab = .policy; return
        }
        guard let p = session.generatePassword(currentPolicy) else { return }
        password = p; confirm = p
    }

    func copyPassword() {
        let p: String
        if password == originalPasswordText, let b = aliasBase { p = b.password } else { p = password }
        Clipboard.shared.copy(p, sensitive: true, action: L("Password copied to clipboard"),
                              excludeFromHistory: session.prefs.bool("ExcludeFromClipboardHistory"))
    }

    func recomputeExpiry() {
        expiryTouched = true
        switch expiryHow {
        case .never: break
        case .onDate:
            expiryDate = ExpiryCalc.endOfDay(expiryDate)
            expiryDays = max(ExpiryCalc.days(until: expiryDate), 1)
        case .inDays:
            let maxDays = recurring ? 3650 : 365 * 50
            if expiryDays < 1 || expiryDays > maxDays { expiryDays = min(max(expiryDays, 1), maxDays) }
            expiryDate = ExpiryCalc.inDays(expiryDays)
        }
    }

    // MARK: OK

    private func fail(_ msg: String, _ t: Tab, info: String = "") -> Entry? {
        tab = t; EditorAlerts.message(msg, info: info); return nil
    }

    private static func emptyIfWhitespace(_ s: String) -> String {
        s.allSatisfy(\.isWhitespace) ? "" : s
    }

    /// The edits as they stand, unvalidated: kept through a lock and reopened in the editor
    /// after unlocking (where OK validates them as usual).
    func draftEntry(now: Date = Date()) -> Entry {
        // The stored password stays as it was: the typed boxes are kept separately, and the
        // change (with its password-history entry) is made only when OK saves it.
        var ed = edits
        if keepHistory != ed.history.enabled || (keepHistory && maxHistory != ed.history.maxEntries) {
            ed.history.enabled = keepHistory; ed.history.maxEntries = maxHistory
        }
        if case .alias = ed.password {} else {
            if !useSpecificPolicy { ed.policy = namedPolicy.isEmpty ? .databaseDefault : .named(namedPolicy) }
            else if policyForm.validate() == nil { ed.policy = .specific(policyForm.policy) }
        }
        if !isAlias && expiryTouched {
            switch expiryHow {
            case .never: ed.expires = nil; ed.expiryIntervalDays = 0
            case .onDate: ed.expires = ExpiryCalc.endOfDay(expiryDate); ed.expiryIntervalDays = 0
            case .inDays:
                ed.expires = ExpiryCalc.inDays(expiryDays, now: now)
                ed.expiryIntervalDays = recurring ? expiryDays : 0
            }
        }
        return ed.apply(to: original, now: now)
    }

    /// Validates as upstream's OnApply handlers do and returns the edited entry,
    /// or nil (after telling the user) when something needs fixing.
    func validatedEntry(now: Date = Date()) -> Entry? {
        var ed = edits
        ed.group = Self.emptyIfWhitespace(ed.group)
        ed.title = Self.emptyIfWhitespace(ed.title)
        ed.username = Self.emptyIfWhitespace(ed.username)
        ed.url = Self.emptyIfWhitespace(ed.url)
        ed.email = Self.emptyIfWhitespace(ed.email)
        ed.notes = Self.emptyIfWhitespace(ed.notes)
        ed.autotype = Self.emptyIfWhitespace(ed.autotype)
        ed.runCommand = Self.emptyIfWhitespace(ed.runCommand)
        ed.twoFactorKey = ed.twoFactorKey.trimmingCharacters(in: .whitespaces)
        let pw = Self.emptyIfWhitespace(password)
        if pw.isEmpty { confirm = "" }

        // Basic (CAddEdit_Basic::OnApply)
        if ed.title.isEmpty { return fail(L("This entry must have a title."), .basic) }
        // A GitHub App token source keeps its credential in the Private Key field instead.
        func field(_ n: String) -> String? { ed.customFields.first { $0.name.caseInsensitiveCompare(n) == .orderedSame }?.value }
        let keyElsewhere = field(TokenSource.fieldName).map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() } == TokenProvider.githubApp.rawValue
            && ed.customFields.contains { $0.name.caseInsensitiveCompare("Private Key") == .orderedSame && $0.value.contains("PRIVATE KEY-----") }
        if pw.isEmpty && !keyElsewhere { return fail(L("This entry must have a password."), .basic) }
        if ed.group.hasPrefix(".") { return fail(L("A dot cannot be used as the first character of the Group field."), .basic) }
        if !showPassword && pw != confirm { return fail(L("The entered passwords do not match.  Please re-enter."), .basic) }
        if db.entries.contains(where: { $0.uuid != original.uuid && $0.group == ed.group && $0.title == ed.title && $0.username == ed.username }) {
            return fail(L("An entry or shortcut with the same Group, Title and Username already exists."), .basic)
        }

        if pw == originalPasswordText {
            // Untouched: keep the stored form (alias reference or literal).
        } else if let parsed = AliasSyntax.parse(pw, in: db.entries) {
            let problem = parsed.target == original.uuid ? .selfReference
                : AliasSyntax.check(parsed, in: db, selfGroup: ed.group, selfTitle: ed.title, selfUser: ed.username)
            if let problem {
                let msg = Self.aliasMessage(problem)
                if problem.allowsLiteral {
                    tab = .basic
                    guard EditorAlerts.yesNo(msg) else { return nil }
                } else { return fail(msg, .basic) }
                ed.password = .literal(pw)
            } else if let target = parsed.target {
                if !dependents.isEmpty {
                    let base = isShortcutBase ? L("Shortcut Base entry") : L("Alias Base entry")
                    return fail(String(format: L("Change a %@ to a %@"), base, L("Alias entry")), .basic,
                                info: L("This entry is the base of other entries, so it can't be made an alias here. Remove or change its dependents first."))
                }
                ed.password = .alias(of: target)
            } else {
                ed.password = .literal(pw)
            }
        } else {
            ed.password = .literal(pw)
        }

        // Additional (CAddEdit_Additional::OnApply)
        let hr = PrefTables.ints[PrefTables.intIndex("NumPWHistoryDefault")]
        if keepHistory && !(hr.min...hr.max).contains(maxHistory) {
            return fail(String(format: L("Default number of saved password history entries must be between %d and %d."), hr.min, hr.max), .additional)
        }
        if !ed.twoFactorKey.isEmpty && (Base32.decode(ed.twoFactorKey)?.isEmpty ?? true) {
            return fail(L("Authentication Code Error"), .additional,
                        info: String(format: L("Problem with authenticator secret: %@"), L("The key is not valid Base32.")))
        }
        if keepHistory != ed.history.enabled || (keepHistory && maxHistory != ed.history.maxEntries) {
            ed.history.enabled = keepHistory
            ed.history.maxEntries = maxHistory
        }

        // Password Policy
        if case .alias = ed.password {} else {
            if useSpecificPolicy {
                if let err = policyForm.validate() { return fail(EditorText.policyError(err), .policy) }
                let p = policyForm.policy
                // Keep an untouched specific policy exactly as stored.
                if case .specific(let old) = ed.policy, PolicyForm(old, databaseSymbols: databaseSymbols).policy == p {} else {
                    ed.policy = .specific(p)
                }
            } else {
                ed.policy = namedPolicy.isEmpty ? .databaseDefault : .named(namedPolicy)
            }
        }

        // Dates and Times: only when the user changed them ("In N days" is relative to now).
        if !isAlias && expiryTouched {
            switch expiryHow {
            case .never: ed.expires = nil; ed.expiryIntervalDays = 0
            case .onDate: ed.expires = ExpiryCalc.endOfDay(expiryDate); ed.expiryIntervalDays = 0
            case .inDays:
                ed.expires = ExpiryCalc.inDays(expiryDays, now: now)
                ed.expiryIntervalDays = recurring ? expiryDays : 0
            }
        }

        var out = ed.apply(to: original, now: now)
        if isNew {
            // Upstream Add: creation time is when OK is pressed; aliases get no expiry.
            out.created = now; out.modified = now
            if case .alias = out.kind { out.expires = nil; out.expiryIntervalDays = 0 }
            out.passwordModified = now
        }
        return out
    }

    /// Set when the user changes any expiry control.
    var expiryTouched = false

    static func aliasMessage(_ p: AliasSyntax.Problem) -> String {
        let a = L("Password implies this is an alias entry, but ")
        let z = L("\n\nSelect Yes to continue with this password or No to cancel")
        switch p {
        case .selfReference: return L("An alias cannot refer to itself!")
        case .targetNotNormal(let g, let t, let u):
            return String(format: L("The referenced entry '%@:%@:%@' is itself an alias or shortcut. This is not supported."), g, t, u)
        case .titleNotFound(let t, let multi):
            return a + String(format: multi ? L("multiple entries exist with title=%@.") : L("no entry exists with title=%@."), t) + z
        case .twoNotFound(let x, let y, let multi):
            return a + String(format: multi
                ? L("multiple entries exist with title=%@ and username=%@ or with group=%@ and title=%@.")
                : L("no entry exists with title=%@ and username=%@ or with group=%@, title=%@."), x, y, x, y) + z
        case .threeNotFound(let g, let t, let u):
            let m: String
            if !g.isEmpty && !u.isEmpty { m = String(format: L("no entry exists with group=%@, title=%@ and username=%@."), g, t, u) }
            else if !g.isEmpty { m = String(format: L("no entry exists with group=%@, title=%@ and empty username."), g, t) }
            else if !u.isEmpty { m = String(format: L("no entry exists in the root with title=%@ and username=%@."), t, u) }
            else { m = String(format: L("no entry exists with title=%@."), t) }
            return a + m + z
        }
    }
}
