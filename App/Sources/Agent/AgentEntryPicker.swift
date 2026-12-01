import AppKit
import Combine
import SwiftUI
import AgentBrokerCore

// MARK: - Choosing an entry for a request that matched none

/// When agentbroker-cli asks for a name that matches no entry agents may use (or several), the
/// user can pick the entry in a Quick Find-style search instead of marking one beforehand.
/// Picking only chooses the entry: the request still goes through the normal approval.
@MainActor
enum AgentEntryPicker {
    /// `returnFocus`: the app to give focus back to once the whole request is answered.
    struct Choice { let entry: Entry; let remember: Bool; var returnFocus: NSRunningApplication? = nil }

    /// `tokenSources`: choose among token sources (for --token) rather than ordinary entries.
    static func choose(service: String, what: String, tokenSources: Bool, peer: PeerInfo,
                       request: AgentProtocol.Request, session: DatabaseSession) -> Choice? {
        // One prompt at a time, shared with the approval prompt.
        guard !AgentAuthorization.inProgress else { return nil }
        AgentAuthorization.inProgress = true
        let previous = NSWorkspace.shared.frontmostApplication
        var result: Choice?
        defer {
            AgentAuthorization.inProgress = false
            // Chosen: the approval prompt comes next and hands focus back when it's answered.
            if result == nil { AgentAuthorization.restoreFocus(previous) }
        }
        NSApp.activate(ignoringOtherApps: true)
        let pool = session.db.entries.filter { e in
            let src = session.db.base(of: e).flatMap { b -> Entry? in if case .shortcut = e.kind { b } else { nil } } ?? e
            return tokenSources ? TokenSource.isTokenSource(src) : AutoFillShared.fillable(e, in: session.db)
        }
        let host = HostedSheet()
        let view = AgentEntryPickerView(
            service: service, what: what,
            pool: pool.map { .init(entry: $0, label: AgentAuthorization.label($0, in: session.db),
                                   detail: detail($0, in: session.db)) },
            requester: peer.isBundledAgentHelper ? (request.client ?? "agentbroker-cli") : peer.summary,
            reason: request.reason, database: session.displayName,
            databaseColour: DatabaseColours.colour(for: session.url).color) { choice in
            result = choice; NSApp.stopModal()
        }
        host.setView(view)
        host.window!.title = L("Choose an Entry")
        host.window!.level = .modalPanel
        host.window!.hidesOnDeactivate = false
        host.window!.collectionBehavior.insert(.canJoinAllSpaces)
        host.window!.center()
        host.window!.makeKeyAndOrderFront(nil)
        host.window!.orderFrontRegardless()
        let timer = Timer.scheduledTimer(withTimeInterval: 120, repeats: false) { _ in MainActor.assumeIsolated { NSApp.abortModal() } }
        RunLoop.main.add(timer, forMode: .modalPanel)
        // Locking ends the picker at once: no entry names stay on screen.
        let lockWatch = session.$isLocked.filter { $0 }.sink { _ in result = nil; NSApp.abortModal() }
        NSApp.runModal(for: host.window!)
        lockWatch.cancel()
        timer.invalidate()
        host.window!.orderOut(nil)
        host.window!.contentViewController = nil
        if session.isLocked { result = nil }
        result?.returnFocus = previous
        return result
    }

    /// Username and host of the entry whose values are used (an alias's or shortcut's base).
    static func detail(_ e: Entry, in db: PasswordDatabase) -> String {
        let r: Entry = { if case .shortcut = e.kind, let b = db.base(of: e) { return b }; return e }()
        return [r.username, AutoFillShared.host(r.url) ?? ""].filter { !$0.isEmpty }.joined(separator: " · ")
    }
}

struct AgentEntryPickerView: View {
    struct Item { let entry: Entry; let label: String; let detail: String }
    let service: String
    let what: String
    let pool: [Item]
    let requester: String
    let reason: String?
    let database: String
    let databaseColour: Color?
    let done: (AgentEntryPicker.Choice?) -> Void

    @State private var query: String
    @State private var selection = 0
    @State private var remember = false
    @FocusState private var focused: Bool

    init(service: String, what: String, pool: [Item], requester: String, reason: String?, database: String,
         databaseColour: Color?, done: @escaping (AgentEntryPicker.Choice?) -> Void) {
        self.service = service; self.what = what; self.pool = pool; self.requester = requester; self.reason = reason
        self.database = database; self.databaseColour = databaseColour; self.done = done
        _query = State(initialValue: service)
    }

    var hits: [Item] {
        let words = query.lowercased().split(whereSeparator: { $0 == " " }).map(String.init)
        let out = pool.filter { i in
            let hay = [i.entry.title, i.entry.group, i.label, i.detail, i.entry.url].joined(separator: " ").lowercased()
            return words.allSatisfy(hay.contains)
        }
        let q = query.lowercased()
        return Array(out.sorted { a, b in
            let aStarts = a.entry.title.lowercased().hasPrefix(q), bStarts = b.entry.title.lowercased().hasPrefix(q)
            if aStarts != bStarts { return aStarts }
            return a.entry.title.localizedStandardCompare(b.entry.title) == .orderedAscending
        }.prefix(50))
    }

    var body: some View {
        let list = hits
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                Image(systemName: "questionmark.key.filled").font(.system(size: 28)).foregroundStyle(Color.accentColor)
                VStack(alignment: .leading, spacing: 2) {
                    Text(String(format: L("An AI agent asked for “%@”"), service)).font(.headline)
                    Text(String(format: L("%@ from %@. No entry agents may use matches it: choose the one it means, or Cancel."), what, requester))
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            HStack(spacing: 6) {
                if let c = databaseColour { Circle().fill(c).frame(width: 9, height: 9) }
                Text(database).font(.caption)
                if let reason, !reason.isEmpty { Text("· “\(reason)”").font(.caption).foregroundStyle(.secondary).lineLimit(1) }
            }
            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                TextField("", text: $query, prompt: Text(L("Search AgentBroker")))
                    .textFieldStyle(.plain).font(.system(size: 16))
                    .focused($focused)
                    .onChange(of: query) { selection = 0 }
                    .onKeyPress(.downArrow) { selection = min(selection + 1, max(list.count - 1, 0)); return .handled }
                    .onKeyPress(.upArrow) { selection = max(selection - 1, 0); return .handled }
                    .onKeyPress(.return) { pick(list); return .handled }
            }
            .padding(8).background(RoundedRectangle(cornerRadius: 8).fill(Color.secondary.opacity(0.1)))
            ScrollViewReader { proxy in
                ScrollView {
                    VStack(spacing: 2) {
                        if list.isEmpty {
                            Text(L("No matching entries")).foregroundStyle(.secondary).padding(.top, 20)
                        }
                        ForEach(Array(list.enumerated()), id: \.element.entry.uuid) { i, e in
                            row(e, selected: i == selection).id(i)
                                .onTapGesture { selection = i }
                                .simultaneousGesture(TapGesture(count: 2).onEnded { selection = i; pick(list) })
                        }
                    }
                }
                .onChange(of: selection) { proxy.scrollTo(selection) }
            }
            .frame(height: 260)
            Toggle(L("Let agents use this entry from now on"), isOn: $remember).font(.callout)
                .help(L("Adds it to the entries agents may request (Options › AI Agents), once the request is approved."))
            HStack {
                Text(L("You'll still be asked to approve the request.")).font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button(L("Cancel")) { done(nil) }.keyboardShortcut(.cancelAction)
                Button(L("Choose")) { pick(list) }.keyboardShortcut(.defaultAction).disabled(list.isEmpty)
            }
        }
        .padding(20).frame(width: 560)
        .onAppear { focused = true }
    }

    private func pick(_ list: [Item]) {
        guard list.indices.contains(selection) else { return }
        done(.init(entry: list[selection].entry, remember: remember))
    }

    private func row(_ e: Item, selected: Bool) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "key.fill").font(.system(size: 11)).foregroundStyle(.white)
                .frame(width: 24, height: 24)
                .background(Circle().fill((databaseColour ?? Color.accentColor).gradient))
            VStack(alignment: .leading, spacing: 1) {
                Text(e.label).font(.system(size: 13, weight: .medium)).lineLimit(1).truncationMode(.middle)
                Text(e.detail)
                    .font(.caption).foregroundStyle(selected ? .white.opacity(0.85) : .secondary).lineLimit(1)
            }
            Spacer()
        }
        .foregroundStyle(selected ? .white : .primary)
        .padding(.horizontal, 8).padding(.vertical, 5)
        .background(RoundedRectangle(cornerRadius: 7).fill(selected ? Color.accentColor : .clear))
        .contentShape(Rectangle())
    }
}
