import AppKit
import SwiftUI
import PasswordSafeCore

/// "Import Text Settings" (IDD_IMPORT_TEXT) and "Import XML Settings" (IDD_IMPORT_XML).
struct ImportSettings {
    var separator: Character = "\t"
    var delimiter: Character = "\u{bb}"
    var group = ""
    var passwordsOnly = false
}

struct ImportSettingsView: View {
    let text: Bool
    let done: (ImportSettings?) -> Void

    private enum Sep: Hashable { case tab, comma, other }
    @State private var sep: Sep = .tab
    @State private var other = "|"
    @State private var underGroup = false
    @State private var groupName = L("Imported")
    @State private var delimiter = "\u{bb}"
    @State private var passwordsOnly = false
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(text ? L("Import Text Settings") : L("Import XML Settings")).font(.headline)
            HStack(alignment: .top, spacing: 16) {
                if text {
                    GroupBox(L("Field Separator")) {
                        VStack(alignment: .leading) {
                            Picker("", selection: $sep) {
                                Text(L("Tab")).tag(Sep.tab)
                                Text(L("Comma")).tag(Sep.comma)
                                HStack {
                                    Text(L("Other:"))
                                    TextField("", text: $other).frame(width: 28).disabled(sep != .other)
                                        .onChange(of: other) { _, v in if v.count > 1 { other = String(v.suffix(1)) } }
                                }.tag(Sep.other)
                            }.pickerStyle(.radioGroup).labelsHidden()
                        }.padding(4).frame(minWidth: 130, alignment: .leading)
                    }
                }
                GroupBox(L("Import under Group?")) {
                    VStack(alignment: .leading) {
                        Picker("", selection: $underGroup) {
                            Text(L("No")).tag(false)
                            HStack {
                                Text(L("Yes:"))
                                TextField("", text: $groupName).frame(width: 150).disabled(!underGroup || passwordsOnly)
                            }.tag(true)
                        }.pickerStyle(.radioGroup).labelsHidden().disabled(passwordsOnly)
                    }.padding(4).frame(minWidth: 220, alignment: .leading)
                }
            }
            if text {
                HStack(alignment: .firstTextBaseline) {
                    Text(L("Line delimiter in Notes field:"))
                    TextField("", text: $delimiter).frame(width: 28)
                        .onChange(of: delimiter) { _, v in if v.count > 1 { delimiter = String(v.suffix(1)) } }
                    Text(L("(Also used to replace periods in Title field)")).foregroundStyle(.secondary)
                }
            }
            Toggle(L("Import to change passwords of existing entries ONLY"), isOn: $passwordsOnly)
            if let error { Text(error).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true) }
            HStack {
                Spacer()
                Button(L("Cancel"), role: .cancel) { done(nil) }.keyboardShortcut(.cancelAction)
                Button(L("OK")) { finish() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: text ? 470 : 380)
    }

    private func finish() {
        var s = ImportSettings()
        if text {
            switch sep {
            case .tab: s.separator = "\t"
            case .comma: s.separator = ","
            case .other:
                guard let c = other.first else { error = L("If requested, then a delimiter character must be entered."); return }
                s.separator = c
            }
            guard let d = delimiter.first else { error = L("If requested, then a delimiter character must be entered."); return }
            if d == "\"" {
                error = L("As the double quote character is used to delimit the whole notes field, it cannot be used within it to delimit multiple lines. Select another character.")
                return
            }
            s.delimiter = d
        }
        s.passwordsOnly = passwordsOnly
        s.group = underGroup && !passwordsOnly ? groupName : ""
        done(s)
    }
}
