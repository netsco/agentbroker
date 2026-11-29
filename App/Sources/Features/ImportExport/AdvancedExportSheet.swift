import AppKit
import SwiftUI
import PasswordSafeCore

/// The Windows export wizard's Advanced page (IDD_WZADVANCED / IDD_WZADVANCEDBOTTOM):
/// restrict to a subset of entries, and choose the fields to export.
struct AdvancedExportValues: Equatable {
    var subsetOn = false
    var subsetField: UInt8 = FieldType.group
    var subsetRule: MatchRule = .equals
    var subsetText = ""
    var caseSensitive = false
    /// Selected field codes (upstream FieldType), in display order.
    var selected: [UInt8]

    var subset: EntrySubset? {
        guard subsetOn, !subsetText.isEmpty, subsetText != "*" else { return nil }
        return EntrySubset(field: subsetField, rule: subsetRule, text: subsetText, caseSensitive: caseSensitive)
    }

    /// The export field set. Selecting the authentication secret also selects
    /// the TOTP parameters (upstream's dialog can't list them, which drops
    /// them from an "Advanced" export).
    var fields: ExportFields {
        var s = Set(selected)
        if s.contains(FieldType.twoFactorKey) {
            s.formUnion([FieldType.totpConfig, FieldType.totpStartTime, FieldType.totpTimeStep, FieldType.totpLength])
        }
        return ExportFields(s)
    }
}

enum AdvancedExportKind: String, Hashable {
    case text, xml
}

enum AdvancedFieldCatalog {
    struct Field: Identifiable, Hashable { let id: UInt8; let name: String; let mandatory: Bool }

    /// Upstream's lists (WZAdvanced.cpp), with the time names stripped of quotes.
    static func fields(_ kind: AdvancedExportKind) -> [Field] {
        var f: [Field] = [
            .init(id: FieldType.ctime, name: L("Creation Time"), mandatory: false),
            .init(id: FieldType.pmtime, name: L("Password Modification Time"), mandatory: false),
            .init(id: FieldType.atime, name: L("Last Access Time"), mandatory: false),
            .init(id: FieldType.rmtime, name: L("Record Modification Time"), mandatory: false),
            .init(id: FieldType.xtime, name: L("Password Expiry Time"), mandatory: false),
            .init(id: FieldType.xtimeInterval, name: L("Password Expiry Interval"), mandatory: false),
            .init(id: FieldType.policy, name: L("Password Policy"), mandatory: false),
            .init(id: FieldType.policyName, name: L("Policy Name"), mandatory: false),
            .init(id: FieldType.dca, name: L("Double-Click Action"), mandatory: false),
            .init(id: FieldType.shiftDCA, name: L("Shift+Double-Click Action"), mandatory: false),
            .init(id: FieldType.protected, name: L("Protected"), mandatory: false),
            .init(id: FieldType.kbShortcut, name: L("Keyboard Shortcut"), mandatory: false),
            .init(id: FieldType.notes, name: L("Notes"), mandatory: false),
            .init(id: FieldType.url, name: L("URL"), mandatory: false),
            .init(id: FieldType.autotype, name: L("Autotype"), mandatory: false),
            .init(id: FieldType.pwHistory, name: L("Password History"), mandatory: false),
            .init(id: FieldType.runCommand, name: L("Run Command"), mandatory: false),
            .init(id: FieldType.email, name: L("E-mail"), mandatory: false),
            .init(id: FieldType.symbols, name: L("Symbols"), mandatory: false),
            .init(id: FieldType.customText, name: L("Custom Fields"), mandatory: false),
            .init(id: FieldType.group, name: L("Group"), mandatory: false),
            .init(id: FieldType.user, name: L("User Name"), mandatory: false),
            .init(id: FieldType.twoFactorKey, name: L("Authentication Secret"), mandatory: false),
        ]
        switch kind {
        case .text:
            f += [.init(id: FieldType.title, name: L("Title"), mandatory: false),
                  .init(id: FieldType.password, name: L("Password"), mandatory: false)]
        case .xml:
            f += [.init(id: FieldType.title, name: L("Title [Mandatory Field]"), mandatory: true),
                  .init(id: FieldType.password, name: L("Password [Mandatory Field]"), mandatory: true)]
        }
        // AdvCompareFunc: mandatory fields first, then by name.
        return f.sorted { ($0.mandatory ? 0 : 1, $0.name.localizedLowercase) < ($1.mandatory ? 0 : 1, $1.name.localizedLowercase) }
    }

    static func defaults(_ kind: AdvancedExportKind) -> AdvancedExportValues {
        AdvancedExportValues(selected: fields(kind).map(\.id))
    }

    static func name(of field: UInt8, _ kind: AdvancedExportKind) -> String {
        fields(kind).first { $0.id == field }?.name ?? ImpExpField.fieldName(field)
    }

    /// Subset "where" choices, in the dialog's (unsorted) order.
    static let subsetObjects: [(UInt8, String)] = [
        (FieldType.group, "Group"), (ImpExpField.groupTitle, "Group/Title"), (FieldType.title, "Title"),
        (FieldType.user, "User Name"), (FieldType.url, "URL"), (FieldType.notes, "Notes"),
    ]
}

struct AdvancedExportView: View {
    let title: String
    let kind: AdvancedExportKind
    /// Single-entry and group exports show only the field lists.
    let showSubset: Bool
    @State var values: AdvancedExportValues
    /// Returns an error to show, or nil to accept.
    let validate: (AdvancedExportValues) -> String?
    let done: (AdvancedExportValues?) -> Void

    @State private var availSel = Set<UInt8>()
    @State private var selSel = Set<UInt8>()
    @State private var error: String?

    private var all: [AdvancedFieldCatalog.Field] { AdvancedFieldCatalog.fields(kind) }
    private var selected: [AdvancedFieldCatalog.Field] { all.filter { values.selected.contains($0.id) } }
    private var available: [AdvancedFieldCatalog.Field] { all.filter { !values.selected.contains($0.id) } }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title).font(.headline)
            if showSubset {
                GroupBox {
                    VStack(alignment: .leading, spacing: 8) {
                        Toggle(L("Restrict to a subset of entries:"), isOn: $values.subsetOn)
                        HStack {
                            Text(L("where"))
                            Picker("", selection: $values.subsetField) {
                                ForEach(AdvancedFieldCatalog.subsetObjects, id: \.0) { Text(L($0.1)).tag($0.0) }
                            }.labelsHidden().frame(width: 140)
                            Picker("", selection: $values.subsetRule) {
                                ForEach(MatchRule.allCases, id: \.self) { Text(L($0.englishName)).tag($0) }
                            }.labelsHidden().frame(width: 190)
                        }.disabled(!values.subsetOn).padding(.leading, 18)
                        Text(L("the following text:")).padding(.leading, 18)
                        TextField("", text: $values.subsetText).frame(width: 240).padding(.leading, 18).disabled(!values.subsetOn)
                        Toggle(L("Case Sensitive"), isOn: $values.caseSensitive).padding(.leading, 18).disabled(!values.subsetOn)
                    }.frame(maxWidth: .infinity, alignment: .leading).padding(4)
                }
            }
            HStack(alignment: .center, spacing: 8) {
                fieldList(L("Available Fields:"), available, $availSel)
                VStack(spacing: 6) {
                    Button(">") { move(availSel, in: true); availSel = [] }.help(L("Select some entries"))
                    Button(">>") { values.selected = all.map(\.id); availSel = [] }.help(L("Select all entries"))
                    Spacer().frame(height: 24)
                    Button("<") { move(selSel, in: false); selSel = [] }.help(L("Deselect some entries"))
                    Button("<<") { values.selected = all.filter(\.mandatory).map(\.id); selSel = [] }.help(L("Deselect all entries"))
                }.frame(width: 44)
                fieldList(L("Selected Fields:"), selected, $selSel)
            }
            if let error { Text(error).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true) }
            HStack {
                Button(L("Reset")) { values = AdvancedFieldCatalog.defaults(kind); error = nil }
                Spacer()
                Button(L("Cancel"), role: .cancel) { done(nil) }.keyboardShortcut(.cancelAction)
                Button(L("OK")) {
                    if let e = validate(values) { error = e } else { done(values) }
                }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 560)
    }

    private func fieldList(_ label: String, _ items: [AdvancedFieldCatalog.Field], _ sel: Binding<Set<UInt8>>) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label)
            List(items, selection: sel) { f in
                Text(f.name).foregroundStyle(f.mandatory ? .secondary : .primary).tag(f.id)
            }
            .frame(width: 220, height: 260)
            .border(Color(nsColor: .separatorColor))
        }
    }

    private func move(_ ids: Set<UInt8>, in into: Bool) {
        if into {
            values.selected += all.map(\.id).filter { ids.contains($0) && !values.selected.contains($0) }
        } else {
            let keep = Set(all.filter(\.mandatory).map(\.id))
            values.selected.removeAll { ids.contains($0) && !keep.contains($0) }
        }
        values.selected = all.map(\.id).filter { values.selected.contains($0) }
    }
}
