import AppKit
import SwiftUI
import UniformTypeIdentifiers
import PasswordSafeCore

/// The first page of the Windows export wizard (IDD_WZSELECTDB for exports):
/// current master password, the advanced-options switch, the notes line
/// delimiter, the export file and, for a database export, the new master
/// password. Shows upstream's warning for plain-text and XML exports.
enum ExportKind { case text, xml, database }

struct ExportChoice {
    var advanced: Bool
    var delimiter: Character
    var url: URL
    var newPassphrase: String
    var includeFilters: Bool
}

struct ExportSheetView: View {
    let kind: ExportKind
    /// "ALL of the passwords and data", "this entry's password and data", ...
    let scopeText: String
    let defaultURL: URL
    let showFilters: Bool
    let initialAdvanced: Bool
    let verify: (String) -> Bool
    /// For a database export: the file extension offered, and a title other
    /// than "Export" (Export To › V4 / V1.x / V2).
    var fileExtension = "psafe3"
    var customTitle: String? = nil
    let done: (ExportChoice?) -> Void

    @State private var passkey = ""
    @State private var newPass = ""
    @State private var confirm = ""
    @State private var advanced = false
    @State private var includeFilters = false
    @State private var delimiter = "\u{bb}"
    @State private var path = ""
    @State private var askedOverwrite = false
    @State private var error: String?

    private var title: String {
        switch kind { case .text: L("Export Text"); case .xml: L("Export XML"); case .database: customTitle ?? L("Export") }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title).font(.headline)
            VStack(alignment: .leading, spacing: 4) {
                Text(L("Current Master Password:"))
                SecureField("", text: $passkey).frame(width: 320)
            }
            if kind != .database {
                Toggle(L("Advanced field selection criteria"), isOn: $advanced)
                HStack(alignment: .firstTextBaseline) {
                    Text(L("Line delimiter in Notes field:"))
                    TextField("", text: $delimiter).frame(width: 28)
                        .onChange(of: delimiter) { _, v in if v.count > 1 { delimiter = String(v.suffix(1)) } }
                    if kind == .text { Text(L("Also used to replace periods in the Title field.")).foregroundStyle(.secondary) }
                }
            } else if showFilters {
                Toggle(L("Include filters stored in this database in the new database"), isOn: $includeFilters)
            }
            VStack(alignment: .leading, spacing: 4) {
                Text(L("Export file:"))
                HStack {
                    TextField("", text: $path).frame(width: 380)
                    Button("…") { browse() }
                }
            }
            if kind == .database {
                Text(L("Please enter the master password for the NEW database to contain exported entry/entries."))
                    .fixedSize(horizontal: false, vertical: true)
                Grid(alignment: .leading) {
                    GridRow { Text(L("Master Password:")).gridColumnAlignment(.trailing); SecureField("", text: $newPass).frame(width: 260) }
                    GridRow { Text(L("Confirmation:")); SecureField("", text: $confirm).frame(width: 260) }
                }
            } else {
                Text(String(format: L("WARNING: This operation will create an unprotected copy of %@ in the database. Deleting this copy after use is NOT sufficient.\n\nDo not use this option unless you understand and accept the risks. This option bypasses the security provided by this program."), scopeText))
                    .font(.body.bold()).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            if let error { Text(error).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true) }
            HStack {
                Spacer()
                Button(L("Cancel"), role: .cancel) { done(nil) }.keyboardShortcut(.cancelAction)
                Button(advanced && kind != .database ? L("Next >") : title) { finish() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(kind == .database && (newPass.isEmpty || newPass != confirm))
            }
        }
        .padding(20)
        .frame(width: 500)
        .onAppear { path = defaultURL.path; advanced = initialAdvanced }
    }

    private func browse() {
        let p = NSSavePanel()
        p.directoryURL = URL(fileURLWithPath: path).deletingLastPathComponent()
        p.nameFieldStringValue = URL(fileURLWithPath: path).lastPathComponent
        switch kind {
        case .text: p.allowedContentTypes = [.plainText]
        case .xml: p.allowedContentTypes = [.xml]
        case .database: p.allowedContentTypes = [UTType(filenameExtension: fileExtension) ?? .data]
        }
        p.allowsOtherFileTypes = true
        if p.runModal() == .OK, let u = p.url { path = u.path; askedOverwrite = true }
    }

    private func finish() {
        error = nil
        guard !passkey.isEmpty else { error = L("The master password cannot be blank."); return }
        if kind == .database {
            guard newPass == confirm else { error = L("The two entries do not match."); return }
            guard !newPass.isEmpty else { error = L("Enter the key and verify it."); return }
        } else {
            guard let d = delimiter.first else { error = L("If requested, then a delimiter character must be entered."); return }
            if d == "\"" {
                error = L("As the double quote character is used to delimit the whole notes field, it cannot be used within it to delimit multiple lines. Select another character.")
                return
            }
        }
        let p = (path as NSString).expandingTildeInPath
        guard !p.isEmpty else { error = L("Export file:"); return }
        let url = URL(fileURLWithPath: p)
        if FileManager.default.fileExists(atPath: url.path) {
            if !askedOverwrite && !Alerts.confirm(String(format: L("Export file: '%@' already exists.\nDo you want to replace it?"), url.path), ok: L("Replace")) {
                return
            }
        } else {
            do { try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true) }
            catch { self.error = L("Unable to create the directory for the export file."); return }
        }
        guard verify(passkey) else { error = L("Incorrect master password."); passkey = ""; return }
        done(ExportChoice(advanced: advanced && kind != .database, delimiter: delimiter.first ?? "\u{bb}", url: url,
                          newPassphrase: newPass, includeFilters: includeFilters))
    }
}
