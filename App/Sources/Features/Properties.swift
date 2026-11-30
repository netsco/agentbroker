import AppKit
import SwiftUI
import AgentBrokerCore

/// File › Properties (Windows IDD_PROPERTIES / CProperties, PWScore::GetDBProperties).
/// The database name and description are editable; OK saves them via `session.perform`.
@MainActor
enum DatabasePropertiesPanel {
    static func present(on w: NSWindow, session: DatabaseSession) {
        guard !session.isLocked else { NSSound.beep(); return }
        let host = HostedSheet()
        let view = PropertiesView(info: .init(session: session), editable: !session.isReadOnly) { result in
            w.endSheet(host.window!)
            guard let (name, desc) = result else { return }
            if name != session.db.name || desc != session.db.databaseDescription {
                session.perform(L("Change Database Properties")) { db in
                    db.name = name
                    db.databaseDescription = desc
                }
            }
        }
        host.setView(view)
        w.beginSheet(host.window!)
    }
}

struct DatabasePropertiesInfo {
    var file: String
    var format: String
    var groups: Int
    var emptyGroups: Int
    var entries: Int
    var attachments: Int
    var savedBy: String
    var savedOn: String
    var savedWith: String
    var uuid: String
    var passwordSet: String
    var unknownFields: String
    var name: String
    var description: String

    /// Header field types defined in formatV3 (0x0c–0x0e are reserved).
    static let knownHeaderTypes: Set<UInt8> = Set((0x00...0x13).map(UInt8.init)).subtracting([0x0c, 0x0d, 0x0e]).union([0xff])
    /// Record field types defined in formatV3 (0x0b and 0x1a are reserved).
    static let knownRecordTypes: Set<UInt8> = Set((0x01...0x30).map(UInt8.init)).subtracting([0x0b, 0x1a]).union([0xff])

    @MainActor init(session: DatabaseSession) {
        let db = session.db
        let unknown = L("Unknown")
        func date(_ d: Date?) -> String {
            guard let d else { return unknown }
            return DateFormatter.localizedString(from: d, dateStyle: .medium, timeStyle: .medium)
        }
        file = session.url?.path ?? L("Untitled")
        if let v = db.formatVersion { format = String(format: "%d.%02d", v.major, v.minor) } else { format = unknown }
        groups = db.allGroups.count
        emptyGroups = db.emptyGroups.count
        entries = db.entries.count
        // As upstream: V4 counts attachment records, V3 entries with an attachment.
        attachments = db.format == .v4 ? db.attachments.count : db.entries.filter(\.hasAttachment).count
        if db.lastSavedBy.isEmpty && db.lastSavedOn.isEmpty {
            savedBy = unknown
        } else {
            savedBy = String(format: L("%@ on %@"), db.lastSavedBy.isEmpty ? "?" : db.lastSavedBy, db.lastSavedOn.isEmpty ? "?" : db.lastSavedOn)
        }
        savedOn = date(db.lastSaved)
        savedWith = db.lastSavedWith.isEmpty ? unknown : db.lastSavedWith
        uuid = db.fileUUID.map { $0.uuidString.uppercased() } ?? "N/A"
        passwordSet = date(db.lastMasterPasswordChange)
        // Upstream: "In Headers(Yes|No)/In Entries(<number of records with unknown fields>|No)", or "None".
        let hdrUnknown = db.header.contains { !Self.knownHeaderTypes.contains($0.type) }
        let knownRecord = db.format == .v4 ? Self.knownRecordTypes.union([V4FieldType.attRef]) : Self.knownRecordTypes
        let recUnknown = db.entries.filter { $0.fields.contains { !knownRecord.contains($0.type) } }.count
        if hdrUnknown || recUnknown > 0 {
            unknownFields = String(format: L("In Headers(%@)/In Entries("), hdrUnknown ? L("Yes") : L("No"))
                + (recUnknown == 0 ? L("No") : "\(recUnknown)") + ")"
        } else {
            unknownFields = L("None")
        }
        name = db.name
        description = db.databaseDescription
    }
}

struct PropertiesView: View {
    let info: DatabasePropertiesInfo
    let editable: Bool
    let done: ((String, String)?) -> Void
    @State private var name = ""
    @State private var desc = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(L("Properties")).font(.headline)
            Text(info.file).font(.callout).lineLimit(2).truncationMode(.middle).textSelection(.enabled)
            Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 6) {
                row(L("Database format:"), info.format)
                row(L("Number of Groups:"), info.emptyGroups > 0 ? String(format: L("%d (%d empty)"), info.groups, info.emptyGroups) : "\(info.groups)")
                row(L("Number of Entries:"), "\(info.entries)")
                row(L("Number of Attachments:"), "\(info.attachments)")
                row(L("Last saved by:"), info.savedBy)
                row(L("Last saved on:"), info.savedOn)
                row(L("Using application:"), info.savedWith)
                row(L("Master Password last set on:"), info.passwordSet)
                row(L("Database Unique ID:"), info.uuid)
                row(L("Unknown fields:"), info.unknownFields)
                GridRow {
                    Text(L("Colour:")).foregroundStyle(.secondary)
                    DatabaseColourPicker(url: URL(fileURLWithPath: info.file))
                }
                GridRow {
                    Text(L("Name:")).foregroundStyle(.secondary)
                    TextField("", text: $name).disabled(!editable).frame(width: 300)
                }
                GridRow(alignment: .top) {
                    Text(L("Description:")).foregroundStyle(.secondary)
                    TextEditor(text: $desc)
                        .font(.body).frame(width: 300, height: 64)
                        .overlay(RoundedRectangle(cornerRadius: 4).stroke(Color(nsColor: .separatorColor)))
                        .disabled(!editable)
                }
            }
            HStack {
                Spacer()
                Button(L("Cancel")) { done(nil) }.keyboardShortcut(.cancelAction)
                Button(L("OK")) { done(editable ? (name, desc) : nil) }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 520)
        .onAppear { name = info.name; desc = info.description }
    }

    func row(_ label: String, _ value: String) -> some View {
        GridRow {
            Text(label).foregroundStyle(.secondary)
            Text(value).textSelection(.enabled)
        }
    }
}
