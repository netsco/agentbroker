import AppKit
import SwiftUI
import AgentBrokerCore

/// "Enter characters 2, 5 and 9 of your password": shows only those characters, numbered and
/// large, with a hint for lookalikes (0/O, l/1/I) and a copy button for each. The rest of the
/// password is never shown.
struct PasswordCharactersView: View {
    /// The secrets to choose from: the password, then any other secret fields (a memorable word…).
    let sources: [(name: String, value: String)]
    let copy: (String) -> Void
    let close: () -> Void

    @State private var source = 0
    @State private var positions = ""
    @FocusState private var focused: Bool

    private var value: String { sources.indices.contains(source) ? sources[source].value : "" }
    private var picked: [(position: Int, character: String?)] {
        PasswordCharacters.pick(value, at: PasswordCharacters.positions(positions))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(L("Characters by Position")).font(.headline)
            if sources.count > 1 {
                Picker(L("From"), selection: $source) {
                    ForEach(sources.indices, id: \.self) { i in Text(sources[i].name).tag(i) }
                }
            }
            HStack {
                TextField(L("Positions"), text: $positions, prompt: Text(L("e.g. 2, 5 and 9")))
                    .textFieldStyle(.roundedBorder).focused($focused).font(.title3)
                Text(String(format: L("%d characters long"), Array(value).count)).font(.callout).foregroundStyle(.secondary)
            }
            if picked.isEmpty {
                Text(L("Type the positions the site asks for. Only those characters are shown."))
                    .font(.callout).foregroundStyle(.secondary).frame(maxWidth: .infinity, minHeight: 110, alignment: .center)
            } else {
                ScrollView(.horizontal) {
                    HStack(spacing: 10) {
                        ForEach(Array(picked.enumerated()), id: \.offset) { _, p in cell(p.position, p.character) }
                    }.padding(.vertical, 4)
                }
            }
            HStack {
                Spacer()
                Button(L("Done"), action: close).keyboardShortcut(.cancelAction)
            }
        }
        .padding(20).frame(width: 520)
        .onAppear { focused = true }
        .onChange(of: source) { positions = "" }
    }

    private func cell(_ position: Int, _ c: String?) -> some View {
        VStack(spacing: 6) {
            Text(ordinal(position)).font(.callout).foregroundStyle(.secondary)
            Text(c.map { $0 == " " ? "␣" : $0 } ?? "—")
                .font(.system(size: 34, weight: .medium, design: .monospaced))
                .frame(minWidth: 56, minHeight: 50)
                .background(RoundedRectangle(cornerRadius: 8).fill(Color.secondary.opacity(0.12)))
                .textSelection(.disabled)
            Text(c.flatMap(PasswordCharacters.describe) ?? (c == nil ? L("too short") : " "))
                .font(.caption).foregroundStyle(.secondary).lineLimit(1)
            Button { if let c { copy(c) } } label: { Image(systemName: "doc.on.doc") }
                .buttonStyle(.borderless).disabled(c == nil).help(L("Copy this character"))
        }
        .frame(minWidth: 72)
    }

    private func ordinal(_ n: Int) -> String {
        let suffix: String
        switch (n % 10, n % 100) {
        case (1, let t) where t != 11: suffix = "st"
        case (2, let t) where t != 12: suffix = "nd"
        case (3, let t) where t != 13: suffix = "rd"
        default: suffix = "th"
        }
        return "\(n)\(suffix)"
    }
}

extension MainWindowController {
    /// Edit › Characters by Position… for the selected entry.
    @objc func showPasswordCharacters(_ sender: Any?) {
        guard let w = window, let e = selectedEntry, !session.isLocked else { return }
        let src = resolvedForUse(e)
        var sources: [(name: String, value: String)] = []
        let pw = session.db.resolvedPassword(e)
        if !pw.isEmpty { sources.append((L("Password"), pw)) }
        for f in src.customFields where f.sensitive && !f.value.isEmpty && !f.value.contains("\n") { sources.append((f.name, f.value)) }
        guard !sources.isEmpty else { NSSound.beep(); return }
        session.noteAccess(e.uuid)
        var sheet: EditorSheet?
        sheet = EditorSheet.present(on: w, title: L("Characters by Position")) { s in
            PasswordCharactersView(sources: sources, copy: { c in
                Clipboard.shared.copy(c, sensitive: true, action: L("Character copied"), excludeFromHistory: true)
            }, close: { s.close() })
        }
        sheet?.closeOnLock(session) { sheet?.close() }
    }
}
