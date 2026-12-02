import AppKit
import SwiftUI
import AgentBrokerCore

/// Right-hand detail pane: the selected entry's fields with copy/reveal/open actions.
@MainActor
final class DetailModel: ObservableObject {
    @Published var entry: Entry?
    @Published var groupCount: Int?
    @Published var groupName: String?
    weak var owner: MainWindowController?

    var db: PasswordDatabase? { owner?.session.db }
}

struct EntryDetailView: View {
    @ObservedObject var model: DetailModel
    @State private var reveal = false
    @State private var revealCode = false
    @State private var revealNotes = false

    var body: some View {
        Group {
            if let e = model.entry, let owner = model.owner {
                EntryDetailContent(entry: e, owner: owner, reveal: $reveal, revealCode: $revealCode, revealNotes: $revealNotes)
                    .id(e.uuid)
                    .onAppear { revealNotes = owner.session.prefs.bool("ShowNotesDefault") }
                    .onChange(of: e.uuid) { reveal = false; revealCode = false; revealNotes = owner.session.prefs.bool("ShowNotesDefault") }
            } else if let g = model.groupName {
                placeholder(symbol: "folder", title: g.isEmpty ? L("All Entries") : g,
                            subtitle: String(format: L("%d entries"), model.groupCount ?? 0))
            } else {
                placeholder(symbol: "key.horizontal", title: L("No Selection"), subtitle: L("Select an entry to see its details."))
            }
        }
        .frame(minWidth: 240, maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(nsColor: .textBackgroundColor))
    }

    func placeholder(symbol: String, title: String, subtitle: String) -> some View {
        VStack(spacing: 8) {
            Image(systemName: symbol).font(.system(size: 40, weight: .light)).foregroundStyle(.tertiary)
            Text(title).font(.title3.weight(.medium)).foregroundStyle(.secondary)
            Text(subtitle).font(.callout).foregroundStyle(.tertiary)
        }.frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

private struct EntryDetailContent: View {
    let entry: Entry
    let owner: MainWindowController
    @Binding var reveal: Bool
    @Binding var revealCode: Bool
    /// Notes start hidden unless Options › Display › Show Notes is on.
    @Binding var revealNotes: Bool

    var db: PasswordDatabase { owner.session.db }
    var src: Entry { owner.resolvedForUse(entry) }
    var password: String { db.resolvedPassword(entry) }
    var noteLines: [String] {
        src.notes.replacingOccurrences(of: "\r\n", with: "\n").components(separatedBy: "\n")
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                header
                VStack(spacing: 0) {
                    if !src.username.isEmpty {
                        FieldRow(label: L("Username"), value: src.username) { owner.copyUsername(nil) }
                    }
                    FieldRow(label: L("Password"), value: reveal ? password : String(repeating: "•", count: min(max(password.count, 8), 16)),
                             monospaced: reveal, copy: { owner.copyPassword(nil) }) {
                        Button { owner.showPasswordCharacters(nil) } label: { Image(systemName: "number") }
                            .buttonStyle(.borderless).help(L("Characters by position (e.g. 2nd, 5th and 9th)…"))
                        Button { reveal.toggle() } label: { Image(systemName: reveal ? "eye.slash" : "eye") }
                            .buttonStyle(.borderless).help(reveal ? L("Hide password") : L("Show password"))
                    }
                    if let t = TOTPSupport.parameters(for: entry, in: db) {
                        TOTPRow(params: t, reveal: $revealCode) { owner.copyAuthCode(nil) }
                    }
                    if !src.url.isEmpty {
                        FieldRow(label: L("URL"), value: src.url, copy: { owner.copyURL(nil) }) {
                            Button { owner.browseToURL(nil) } label: { Image(systemName: "arrow.up.forward.app") }
                                .buttonStyle(.borderless).help(L("Browse to URL"))
                        }
                    }
                    if !src.email.isEmpty {
                        FieldRow(label: L("Email"), value: src.email, copy: { owner.copyEmail(nil) }) {
                            Button { owner.sendEmail(nil) } label: { Image(systemName: "envelope") }
                                .buttonStyle(.borderless).help(L("Send Email"))
                        }
                    }
                    ForEach(Array(src.customFields.enumerated()), id: \.offset) { i, f in
                        FieldRow(label: f.name, value: f.sensitive && !reveal ? "••••••••" : f.value) {
                            Clipboard.shared.copy(f.value, sensitive: f.sensitive, action: String(format: L("%@ copied"), f.name),
                                                  excludeFromHistory: owner.session.prefs.bool("ExcludeFromClipboardHistory"))
                        }
                    }
                }
                .background(RoundedRectangle(cornerRadius: 10).fill(Color(nsColor: .controlBackgroundColor)))
                .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color(nsColor: .separatorColor)))

                if !src.notes.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text(L("Notes")).font(.callout.weight(.semibold)).foregroundStyle(.secondary)
                            Spacer()
                            Button { owner.copyNotes(nil) } label: { Image(systemName: "doc.on.doc") }
                                .buttonStyle(.borderless).help(L("Copy Notes"))
                            Button { revealNotes.toggle() } label: { Image(systemName: revealNotes ? "eye.slash" : "eye") }
                                .buttonStyle(.borderless).help(revealNotes ? L("Hide notes") : L("Show notes"))
                        }
                        Group {
                            if revealNotes {
                                // One row per line, each with its own copy button (notes often hold
                                // extra credentials: PINs, recovery codes, security answers).
                                VStack(alignment: .leading, spacing: 2) {
                                    ForEach(Array(noteLines.enumerated()), id: \.offset) { _, line in
                                        NoteLine(text: line) {
                                            Clipboard.shared.copy(line, sensitive: true, action: L("Line copied"),
                                                                  excludeFromHistory: owner.session.prefs.bool("ExcludeFromClipboardHistory"))
                                        }
                                    }
                                }
                            } else {
                                Text("••••••••").font(Font(Fonts.notes))
                            }
                        }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(10)
                            .background(RoundedRectangle(cornerRadius: 10).fill(Color(nsColor: .controlBackgroundColor)))
                            .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color(nsColor: .separatorColor)))
                    }
                }

                dates
            }
            .padding(20)
        }
    }

    var header: some View {
        HStack(alignment: .center, spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 10).fill(Color.accentColor.gradient).frame(width: 44, height: 44)
                Text(String(entry.title.prefix(1)).uppercased()).font(.title2.weight(.semibold)).foregroundStyle(.white)
            }
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(entry.title).font(.title2.weight(.semibold)).lineLimit(2).truncationMode(.tail)
                        .minimumScaleFactor(0.8).allowsTightening(true)
                    if entry.isProtected { Image(systemName: "lock.fill").foregroundStyle(.secondary).help(L("Protected entry")) }
                    if AgentAccess.isAllowed(entry.uuid, in: owner.session) {
                        Image(systemName: "sparkles").foregroundStyle(.purple).help(L("AI agents may request this entry (each request needs your approval)"))
                    }
                }
                Group {
                    switch entry.kind {
                    case .alias where db.base(of: entry) != nil: Text(String(format: L("Alias of %@"), db.base(of: entry)!.title))
                    case .shortcut where db.base(of: entry) != nil:
                        let b = db.base(of: entry)!
                        Label((entry.groupPath.isEmpty ? "" : entry.groupPath.joined(separator: " › ") + "  ") + "→ " + (b.group.isEmpty ? b.title : b.group + " › " + b.title),
                              systemImage: "link")
                    default: Text(entry.groupPath.isEmpty ? " " : entry.groupPath.joined(separator: " › "))
                    }
                }.font(.callout).foregroundStyle(.secondary)
            }
            Spacer()
            Button(L("Edit")) { owner.editEntry(nil) }.controlSize(.regular)
        }
    }

    var dates: some View {
        VStack(alignment: .leading, spacing: 3) {
            if let d = entry.expires {
                Label(String(format: L("Password expires %@"), Fmt.date(d)), systemImage: d < Date() ? "exclamationmark.triangle.fill" : "calendar")
                    .foregroundStyle(d < Date() ? .red : .secondary)
            }
            if let d = entry.modified ?? entry.created { Text(String(format: L("Modified %@"), Fmt.date(d))) }
            if let d = entry.passwordModified { Text(String(format: L("Password changed %@"), Fmt.date(d))) }
        }.font(.callout).foregroundStyle(.secondary)
    }
}

private struct FieldRow<Accessory: View>: View {
    let label: String
    let value: String
    var monospaced = false
    let copy: () -> Void
    @ViewBuilder var accessory: () -> Accessory
    @State private var hover = false

    init(label: String, value: String, monospaced: Bool = false, copy: @escaping () -> Void, @ViewBuilder accessory: @escaping () -> Accessory) {
        self.label = label; self.value = value; self.monospaced = monospaced; self.copy = copy; self.accessory = accessory
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(alignment: .center, spacing: 8) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(label).font(.callout).foregroundStyle(.secondary)
                    Text(value).font(monospaced ? .body.monospaced() : .body).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                }
                Spacer(minLength: 4)
                accessory()
                Button(action: copy) { Image(systemName: "doc.on.doc") }
                    .buttonStyle(.borderless).help(L("Copy")).opacity(hover ? 1 : 0.55)
            }
            .padding(.horizontal, 12).padding(.vertical, 8)
            .contentShape(Rectangle())
            .onHover { hover = $0 }
            .onTapGesture(count: 2, perform: copy)
            Divider().padding(.leading, 12)
        }
    }
}

extension FieldRow where Accessory == EmptyView {
    init(label: String, value: String, monospaced: Bool = false, copy: @escaping () -> Void) {
        self.init(label: label, value: value, monospaced: monospaced, copy: copy) { EmptyView() }
    }
}

/// A line of the notes with a copy button that appears on hover (blank lines have none).
private struct NoteLine: View {
    let text: String
    let copy: () -> Void
    @State private var hover = false
    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Text(text.isEmpty ? " " : text).font(Font(Fonts.notes)).textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
            if !text.trimmingCharacters(in: .whitespaces).isEmpty {
                Button(action: copy) { Image(systemName: "doc.on.doc").font(.callout) }
                    .buttonStyle(.borderless).help(L("Copy this line"))
                    .opacity(hover ? 1 : 0)
            }
        }
        .contentShape(Rectangle())
        .onHover { hover = $0 }
    }
}

private struct TOTPRow: View {
    let params: TOTPParameters
    /// Hidden until revealed, like the password (its own toggle).
    @Binding var reveal: Bool
    let copy: () -> Void
    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { ctx in
            let code = (try? params.codeString(at: ctx.date)) ?? "—"
            let left = params.secondsRemaining(at: ctx.date)
            let shown = !reveal ? "••• •••" : code.count == 6 ? code.prefix(3) + " " + code.suffix(3) : code
            FieldRow(label: L("Authentication Code"), value: shown, monospaced: reveal, copy: copy) {
                Button { reveal.toggle() } label: { Image(systemName: reveal ? "eye.slash" : "eye") }
                    .buttonStyle(.borderless).help(reveal ? L("Hide code") : L("Show code"))
                ZStack {
                    Circle().stroke(Color.secondary.opacity(0.25), lineWidth: 3)
                    Circle().trim(from: 0, to: CGFloat(left) / CGFloat(params.timeStep))
                        .stroke(left <= 5 ? Color.red : Color.accentColor, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                        .rotationEffect(.degrees(-90))
                    Text("\(left)").font(.system(size: 11).monospacedDigit())
                }.frame(width: 22, height: 22)
            }
        }
    }
}
