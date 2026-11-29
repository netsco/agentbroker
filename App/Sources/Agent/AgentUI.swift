import AppKit
import LocalAuthentication
import OSLog
import SwiftUI
import PasswordSafeCore

// MARK: - Per-request authorisation

@MainActor
enum AgentAuthorization {
    struct Decision { var method: String; var grantMinutes: Int? }
    static var inProgress = false

    /// Shows the request, then requires Touch ID / Mac password (or the master password
    /// if LocalAuthentication is unavailable). Returns nil if denied.
    static func ask(request: AgentProtocol.Request, mode: AgentProtocol.Mode, peer: PeerInfo,
                    items: [(name: String, field: String, entry: Entry)], session: DatabaseSession) -> Decision? {
        // One approval at a time: a second request while a prompt is open is declined
        // (the client can retry), instead of stacking nested modal prompts.
        guard !inProgress else { return nil }
        inProgress = true
        // Hand focus back to whatever the user was in (Safari, Terminal…) once the
        // request is answered, so the app doesn't stay in front of it.
        let previous = NSWorkspace.shared.frontmostApplication
        defer {
            inProgress = false
            if let previous, previous != NSRunningApplication.current, !previous.isTerminated {
                NSApp.yieldActivation(to: previous)
                previous.activate()
            }
        }
        NSApp.activate(ignoringOtherApps: true)
        let host = HostedSheet()
        var result: (approved: Bool, grant: Int?) = (false, nil)
        let view = AgentRequestView(request: request, mode: mode, peer: peer,
                                    items: items.map { ($0.name, $0.field, $0.entry.group.isEmpty ? $0.entry.title : $0.entry.group + " › " + $0.entry.title) },
                                    grantsAllowed: AgentGrants.shared.allowed && mode == .inject,
                                    database: session.displayName + (session.url.map { " (\($0.lastPathComponent))" } ?? "")) { approved, grant in
            result = (approved, grant); NSApp.stopModal()
        }
        host.setView(view)
        host.window!.title = mode == .autofill ? L("AutoFill Request") : L("AI Agent Request")
        host.window!.level = .modalPanel
        host.window!.center()
        host.window!.makeKeyAndOrderFront(nil)
        // Time out unanswered requests after 2 minutes.
        let timer = Timer.scheduledTimer(withTimeInterval: 120, repeats: false) { _ in MainActor.assumeIsolated { NSApp.abortModal() } }
        RunLoop.main.add(timer, forMode: .modalPanel)
        NSApp.runModal(for: host.window!)
        timer.invalidate()
        host.window!.orderOut(nil)
        guard result.approved else { return nil }

        // Second factor: the user, not just a click (which another process could synthesise).
        let reason: String
        switch mode {
        case .reveal: reason = String(format: L("reveal a secret from \"%@\" to an AI agent"), items.first?.entry.title ?? "")
        case .autofill: reason = String(format: L("fill your login for %@"), items.first?.name ?? "")
        case .inject: reason = L("let an AI agent use secrets from Password Safe")
        }
        if let method = authenticate(reason: reason) { return Decision(method: method, grantMinutes: result.grant) }
        // Fallback: master password.
        var ok = false
        MasterPasswordPanel.presentModal(mode: .confirm(title: L("Confirm with your master password"))) { r in
            if case .ok(let p, _) = r { ok = session.verify(passphrase: p) }
        }
        return ok ? Decision(method: "master-password", grantMinutes: result.grant) : nil
    }

    /// Touch ID, Apple Watch or the Mac login password, via LocalAuthentication.
    static func authenticate(reason: String) -> String? {
        let ctx = LAContext()
        var err: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else { return nil }
        // The reply arrives on a LocalAuthentication thread. It must not hop to the main
        // queue: this often runs inside a main-queue block (agent/AutoFill requests), so a
        // queued block would never run and the app would hang. Poll a locked flag instead,
        // and keep dispatching AppKit events so the app stays responsive meanwhile.
        final class State: @unchecked Sendable {
            private let lock = NSLock(); private var _done = false; private var _ok = false
            func finish(_ ok: Bool) { lock.lock(); _ok = ok; _done = true; lock.unlock() }
            var result: (done: Bool, ok: Bool) { lock.lock(); defer { lock.unlock() }; return (_done, _ok) }
        }
        let st = State()
        ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, _ in st.finish(ok) }
        while !st.result.done {
            if let e = NSApp.nextEvent(matching: .any, until: Date().addingTimeInterval(0.05), inMode: .default, dequeue: true) {
                NSApp.sendEvent(e)
            }
        }
        guard st.result.ok else { return nil }
        return ctx.biometryType == .touchID ? "touch-id/password" : "device-password"
    }
}

struct AgentRequestView: View {
    let request: AgentProtocol.Request
    let mode: AgentProtocol.Mode
    let peer: PeerInfo
    let items: [(name: String, field: String, entry: String)]
    let grantsAllowed: Bool
    var database: String = ""
    let done: (Bool, Int?) -> Void
    @State private var grant = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                Image(systemName: mode == .reveal ? "eye.trianglebadge.exclamationmark" : (mode == .autofill ? "globe" : "key.horizontal.fill"))
                    .font(.system(size: 30)).foregroundStyle(mode == .reveal ? .orange : .accentColor)
                VStack(alignment: .leading, spacing: 2) {
                    Text(mode == .reveal ? L("An AI agent wants to SEE a secret")
                         : (mode == .autofill ? L("AutoFill wants to fill a login") : L("An AI agent wants to use secrets")))
                        .font(.headline)
                    // Only verified identity here: the request's own client label is attacker-controlled.
                    Text(peer.isBundledAgentHelper ? (request.client ?? "pwsafe-agent")
                         : peer.isBrowserHost ? String(format: L("Password Safe extension in %@"), peer.browserName ?? "")
                         : (peer.isOurAutoFillExtension ? L("Password Safe AutoFill")
                            : String(format: L("Unverified program: %@"), URL(fileURLWithPath: peer.executable).lastPathComponent)))
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            GroupBox {
                VStack(alignment: .leading, spacing: 6) {
                    row(L("Database"), database)
                    row(L("Requested by"), peer.summary)
                    row(L("Process"), "\(peer.executable) (pid \(peer.pid))")
                    if let r = request.reason, !r.isEmpty { row(L("Reason given"), "“\(r)”") }
                    ForEach(Array(items.enumerated()), id: \.offset) { _, it in
                        if mode == .autofill {
                            row(L("Website"), it.name)
                            row(L("Entry"), "\(it.field) of \(it.entry)")
                        } else {
                            row(mode == .inject ? "$\(it.name)" : L("Secret"), "\(it.field) of \(it.entry)")
                        }
                    }
                    if let c = request.command, !c.isEmpty {
                        row(L("Command"), c.map { $0.contains(" ") ? "'\($0)'" : $0 }.joined(separator: " "), mono: true)
                        row(L("In folder"), request.cwd ?? L("(not stated)"), mono: true)
                    }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
            Text(mode == .reveal
                 ? ((request.mode ?? .inject) == .inject
                    ? L("This request didn't come from Password Safe's own pwsafe-agent, so the secret can't be kept from the requester: approving gives it the value. Only allow this if you trust the request.")
                    : L("The value will be returned to the agent and may be stored in its conversation history. Only allow this if you trust the request."))
                 : (mode == .autofill
                    ? L("The username and password will be filled into the page or app that asked. Check the website is the one you expect.")
                    : L("The secrets go only into the command's environment; the agent sees its output with the values redacted. Check the command: it could send the secrets elsewhere.")))
                .font(.caption).foregroundStyle(mode == .reveal ? .orange : .secondary).fixedSize(horizontal: false, vertical: true)
            if grantsAllowed {
                Toggle(L("Allow this exact command again for 15 minutes without asking"), isOn: $grant).font(.callout)
            }
            HStack {
                Spacer()
                Button(L("Deny")) { done(false, nil) }.keyboardShortcut(.cancelAction)
                Button(mode == .reveal ? L("Reveal…") : (mode == .autofill ? L("Fill…") : L("Allow…"))) { done(true, grant ? 15 : nil) }
            }
        }
        .padding(20).frame(width: 520)
    }

    func row(_ k: String, _ v: String, mono: Bool = false) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(k).font(.caption).foregroundStyle(.secondary).frame(width: 100, alignment: .trailing)
            Text(v).font(mono ? .caption.monospaced() : .callout).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
        }
    }
}

// MARK: - Audit log (shared with AutoFill; see Shared/AuditLog.swift)

extension AuditRecord {
    init(event: String, peer: PeerInfo? = nil, req: AgentProtocol.Request? = nil, decision: String? = nil,
         method: String? = nil, entries: [String]? = nil, detail: String? = nil) {
        self.init(source: "agent", event: event)
        client = req?.client; process = peer?.summary; pid = peer?.pid
        op = req?.op.rawValue; mode = req?.mode?.rawValue
        refs = req?.refs?.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value.service):\($0.value.field)" }
        reason = req?.reason; command = req?.command
        self.decision = decision; self.method = method; self.entries = entries; self.detail = detail
    }
}

@MainActor
final class AgentAudit: ObservableObject {
    static let shared = AgentAudit()
    typealias Record = AuditRecord
    @Published private(set) var records: [AuditRecord] = []
    private var watcher: DispatchSourceFileSystemObject?

    static var fileURL: URL { AuditLog.fileURL }

    init() {
        AuditLog.migrateIfNeeded()
        reload()
        watch()
    }

    func reload() { records = AuditLog.readAll() }

    /// Picks up records the AutoFill extension appends while the app is running.
    private func watch() {
        let url = AuditLog.fileURL
        if !FileManager.default.fileExists(atPath: url.path) { AuditLog.append(.init(source: "agent", event: "log-created")) }
        let fd = open(url.path, O_EVTONLY)
        guard fd >= 0 else { return }
        let src = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd, eventMask: [.write, .extend, .delete, .rename], queue: .main)
        src.setEventHandler { @Sendable [weak self] in
            MainActor.assumeIsolated {
                self?.reload()
                if src.data.contains(.delete) || src.data.contains(.rename) { src.cancel(); self?.watch() }
            }
        }
        src.setCancelHandler { close(fd) }
        src.resume()
        watcher = src
    }

    func record(_ r: AuditRecord) {
        AuditLog.append(r)
        records.append(r)
    }

    func clear() {
        try? FileManager.default.removeItem(at: AuditLog.fileURL)
        records = []
        record(.init(event: "log-cleared"))
        watcher?.cancel(); watch()
    }
}

// MARK: - Manage › AI Agent Access… (settings, grants, activity)

@MainActor
enum AgentAccessWindow {
    private static var wc: NSWindowController?
    static func show() {
        if wc == nil {
            let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 820, height: 560), styleMask: [.titled, .closable, .resizable, .miniaturizable], backing: .buffered, defer: false)
            w.title = L("AI Agent Access"); w.isReleasedWhenClosed = false
            w.contentViewController = NSHostingController(rootView: AgentAccessView())
            w.setFrameAutosaveName("AgentAccess")
            wc = NSWindowController(window: w); w.center()
        }
        wc?.showWindow(nil)
    }
}

struct AgentAccessView: View {
    @ObservedObject var audit = AgentAudit.shared
    @ObservedObject var grants = AgentGrants.shared
    @State private var enabled = AgentBridge.shared.isEnabled
    @State private var grantsOn = AppPrefs.shared.boolDefault("AgentGrantsEnabled", false)
    @State private var filter = ""
    @State private var defaultDB = AgentBridge.defaultDatabasePath ?? ""
    var openDatabases: [(name: String, path: String)] {
        AppController.shared.windows.compactMap { wc in wc.session.url.map { (wc.session.displayName + " — " + $0.lastPathComponent, $0.path) } }
    }

    var shown: [AgentAudit.Record] {
        let r = audit.records.reversed()
        guard !filter.isEmpty else { return Array(r) }
        let q = filter.lowercased()
        return r.filter { [$0.event, $0.client, $0.process, $0.decision, $0.reason, $0.entries?.joined(separator: " ")].compactMap { $0 }.joined(separator: " ").lowercased().contains(q) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            GroupBox {
                VStack(alignment: .leading, spacing: 8) {
                    Toggle(L("Allow AI agents to request secrets (pwsafe-agent and MCP)"), isOn: $enabled)
                        .onChange(of: enabled) { AgentBridge.shared.setEnabled(enabled) }
                    Text(L("Every request must be approved here with Touch ID or your password. Only entries you mark with \"Allow AI Agent Access\" can be requested."))
                        .font(.caption).foregroundStyle(.secondary)
                    HStack {
                        Text(L("Default database for AI agents:"))
                        Picker("", selection: $defaultDB) {
                            Text(L("Ask agents to name one when several are open")).tag("")
                            ForEach(openDatabases, id: \.path) { d in Text(d.name).tag(d.path) }
                            if !defaultDB.isEmpty && !openDatabases.contains(where: { $0.path == defaultDB }) {
                                Text(URL(fileURLWithPath: defaultDB).lastPathComponent + " " + L("(not open)")).tag(defaultDB)
                            }
                        }
                        .labelsHidden()
                        .onChange(of: defaultDB) { AgentBridge.defaultDatabasePath = defaultDB.isEmpty ? nil : defaultDB }
                    }
                    Toggle(L("Offer a 15-minute grant for an exact repeated command (inject only, cleared on lock)"), isOn: $grantsOn)
                        .onChange(of: grantsOn) { AppPrefs.shared.set("AgentGrantsEnabled", grantsOn); if !grantsOn { AgentGrants.shared.revokeAll() } }
                    HStack {
                        Text(L("CLI:")).font(.caption).foregroundStyle(.secondary)
                        Text(AgentInstall.cliPath ?? "pwsafe-agent").font(.caption.monospaced()).textSelection(.enabled)
                        Spacer()
                        Button(L("Copy MCP config")) { AgentInstall.copyMCPConfig() }
                    }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
            if !grants.grants.isEmpty {
                GroupBox(L("Active grants")) {
                    ForEach(Array(grants.grants.keys), id: \.self) { k in
                        HStack {
                            Text("\(URL(fileURLWithPath: k.client).lastPathComponent): \(k.command.joined(separator: " "))").font(.caption.monospaced()).lineLimit(1)
                            Spacer()
                            Text(grants.grants[k].map { Fmt.date($0) } ?? "").font(.caption)
                            Button(L("Revoke")) { grants.revoke(k) }
                        }
                    }
                }
            }
            HStack {
                Text(L("Access Log (AI agents and AutoFill)")).font(.headline)
                Spacer()
                TextField(L("Filter"), text: $filter).frame(width: 200)
                Button(L("Export…")) { export() }
                Button(L("Clear Log…")) { if Alerts.confirm(L("Clear the agent activity log?"), destructive: true) { audit.clear() } }
            }
            Table(shown) {
                TableColumn(L("Time")) { r in Text(Fmt.date(r.time)).font(.caption) }.width(min: 110, ideal: 130)
                TableColumn(L("Source")) { r in
                    Label(r.sourceLabel, systemImage: r.source == "autofill" ? "globe" : (r.source == "browser" ? "puzzlepiece.extension" : "sparkles")).font(.caption)
                }.width(min: 70, ideal: 90)
                TableColumn(L("Event")) { r in Text(r.event + (r.mode.map { " (\($0))" } ?? "")).font(.caption) }.width(min: 80, ideal: 110)
                TableColumn(L("Decision")) { r in
                    Text(r.decision ?? "").font(.caption.weight(.semibold))
                        .foregroundStyle(r.decision == "approved" ? .green : (r.decision == "denied" ? .red : .secondary))
                }.width(min: 60, ideal: 80)
                TableColumn(L("Database")) { r in Text(r.database ?? "").font(.caption) }.width(min: 70, ideal: 100)
                TableColumn(L("Entries")) { r in Text((r.entries ?? r.refs ?? []).joined(separator: ", ")).font(.caption) }
                TableColumn(L("Requested by")) { r in Text(r.process ?? r.client ?? "").font(.caption).help(r.client ?? "") }
                TableColumn(L("Reason / command")) { r in
                    Text([r.reason.map { "“\($0)”" }, r.command?.joined(separator: " ")].compactMap { $0 }.joined(separator: "  "))
                        .font(.caption).help(r.command?.joined(separator: " ") ?? "")
                }
            }
        }
        .padding(16)
        .frame(minWidth: 700, minHeight: 420)
    }

    func export() {
        let p = NSSavePanel(); p.nameFieldStringValue = "password-safe-access-log.jsonl"
        if p.runModal() == .OK, let u = p.url { try? FileManager.default.copyItem(at: AgentAudit.fileURL, to: u) }
    }
}

@MainActor
enum AgentInstall {
    /// pwsafe-agent is bundled in the app (Contents/MacOS/pwsafe-agent) when built with Xcode.
    static var cliPath: String? {
        let p = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/pwsafe-agent").path
        return FileManager.default.isExecutableFile(atPath: p) ? p : nil
    }

    static func copyMCPConfig() {
        let path = cliPath ?? "pwsafe-agent"
        let cfg = """
        {
          "mcpServers": {
            "password-safe": { "command": "\(path)", "args": ["mcp"] }
          }
        }
        """
        NSPasteboard.general.clearContents(); NSPasteboard.general.setString(cfg, forType: .string)
        Alerts.info(L("MCP configuration copied"), info: L("Add it to your MCP client's configuration, e.g. for Claude Code run:\nclaude mcp add password-safe -- ") + path + " mcp")
    }
}

// MARK: - Entry menu: Allow AI Agent Access

extension MainWindowController {
    @objc func toggleAgentAccess(_ sender: Any?) {
        guard let e = selectedEntry else { return }
        let on = !AgentAccess.isAllowed(e.uuid, in: session)
        AgentAccess.set(e.uuid, allowed: on, in: session)
        if on && !AgentBridge.shared.isEnabled {
            if Alerts.confirm(L("AI agent access is turned off."), info: L("Turn it on now? Every request will still need your approval."), ok: L("Turn On")) {
                AgentBridge.shared.setEnabled(true)
            }
        }
        reload()
    }

    @objc func showAgentAccess(_ sender: Any?) { AgentAccessWindow.show() }
}
