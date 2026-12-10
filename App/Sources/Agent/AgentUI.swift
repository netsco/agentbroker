import AppKit
import LocalAuthentication
import OSLog
import SwiftUI
import AgentBrokerCore

// MARK: - Per-request authorisation

@MainActor
enum AgentAuthorization {
    struct Decision { var method: String; var grantMinutes: Int? }
    static var inProgress = false

    /// After you unlock a database or approve with Touch ID / a password, a physical click on
    /// Allow is enough for its requests for this long (not reveals).
    static let recentAuthWindow: TimeInterval = 10 * 60

    static func forgetRecentAuth() {
        for wc in AppController.shared.windows { wc.session.lastUserAuth = nil }
    }

    /// True if the event that pressed Allow was a real click or keypress in the prompt: an
    /// Accessibility "press" sends no event at all, and an event posted by a program carries
    /// that program's process id (hardware events carry 0).
    /// The event must also be *on Allow*: a mouse-up inside the Allow button, or Return / Enter
    /// (Allow is the default button). Each event counts once, so a press made through
    /// Accessibility right after a real click elsewhere can't borrow it.
    static func isPhysical(_ e: NSEvent?, on button: NSButton) -> Bool {
        guard let e, let window = button.window, e.window === window, ProcessInfo.processInfo.systemUptime - e.timestamp < 2,
              let cg = e.cgEvent, cg.getIntegerValueField(.eventSourceUnixProcessID) == 0,
              e.timestamp != lastPhysicalEvent else { return false }
        switch e.type {
        case .leftMouseUp:
            guard button.bounds.contains(button.convert(e.locationInWindow, from: nil)) else { return false }
        case .keyDown:
            guard [36, 76].contains(e.keyCode), !e.isARepeat else { return false }
        default:
            return false
        }
        lastPhysicalEvent = e.timestamp
        return true
    }
    private static var lastPhysicalEvent: TimeInterval = -1
    private static var lastAllowEvent = ""

    /// What the Allow button saw: whether a person pressed it.
    final class AllowTarget { var physical = false }

    /// You just proved you're present by unlocking a database for a fill (Touch ID, Mac
    /// password or master password): the next fill approval from that same source, within a
    /// minute, needs only the Allow click. Used once.
    static var justUnlocked: (source: String, until: Date)?
    /// Only Safari/app AutoFill qualifies for skipping the second factor: its extension is
    /// started by macOS and checked by signature. A browser's native-messaging channel can be
    /// redirected by another local program, so browser fills always ask again.
    static func mayReuseUnlock(_ peer: PeerInfo) -> Bool { peer.isOurAutoFillExtension }

    static func source(of peer: PeerInfo) -> String? {
        if peer.isBrowserHost { return "browser:" + (peer.browserName ?? "") }
        if peer.isOurAutoFillExtension { return "autofill" }
        return nil
    }

    /// Shows the request, then requires Touch ID / Mac password (or the master password
    /// if LocalAuthentication is unavailable). Returns nil if denied.
    static func ask(request: AgentProtocol.Request, mode: AgentProtocol.Mode, peer: PeerInfo,
                    items: [(name: String, field: String, entry: Entry)], session: DatabaseSession,
                    returnFocus: NSRunningApplication? = nil, allowGrant: Bool = true, afterUnlock: Bool = false,
                    warning: String? = nil) -> Decision? {
        // One approval at a time: a second request while a prompt is open is declined
        // (the client can retry), instead of stacking nested modal prompts.
        guard !inProgress else { return nil }
        inProgress = true
        // Hand focus back to whatever the user was in (Safari, Terminal…) once the
        // request is answered, so the app doesn't stay in front of it.
        let previous = returnFocus ?? NSWorkspace.shared.frontmostApplication
        defer {
            inProgress = false
            restoreFocus(previous)
        }
        NSApp.activate(ignoringOtherApps: true)
        let host = HostedSheet()
        var result: (approved: Bool, grant: Int?) = (false, nil)
        var physical = false
        var eventPID: Int64 = -1
        // Not for git: it receives the credential itself, so each sign-in asks.
        let recent = mode == .inject && request.op != .gitCredential && session.lastUserAuth.map { Date().timeIntervalSince($0) < recentAuthWindow } == true
        let target = AllowTarget()
        let view = AgentRequestView(request: request, mode: mode, peer: peer,
                                    items: items.map { ($0.name, $0.field, label($0.entry, in: session.db)) },
                                    grantsAllowed: allowGrant && AgentGrants.shared.allowed && mode == .inject && request.op != .gitCredential
                                        && !items.contains { $0.field.hasPrefix(AgentBridge.tokenItemPrefix) || $0.field.hasPrefix(AgentBridge.proxyItemPrefix) },
                                    database: session.displayName + (session.url.map { " (\($0.lastPathComponent))" } ?? ""),
                                    databaseColour: DatabaseColours.colour(for: session.url).color,
                                    secondFactor: !(afterUnlock && mode == .inject) && !recent, gitWarning: warning, allowTarget: target) { approved, grant in
            result = (approved, grant)
            physical = approved && target.physical
            eventPID = NSApp.currentEvent?.cgEvent?.getIntegerValueField(.eventSourceUnixProcessID) ?? -1
            lastAllowEvent = "type=\(NSApp.currentEvent?.type.rawValue ?? 0)"
            NSApp.stopModal()
        }
        host.setView(view)
        host.window!.title = mode == .autofill ? L("AutoFill Request") : L("AI Agent Request")
        host.window!.level = .modalPanel
        // Shown over whatever app you're in (the browser, the terminal), even if AgentBroker
        // isn't the active app: approval windows must never be hidden behind it.
        host.window!.hidesOnDeactivate = false
        host.window!.collectionBehavior.insert(.canJoinAllSpaces)
        host.window!.center()
        host.window!.makeKeyAndOrderFront(nil)
        host.window!.orderFrontRegardless()
        // Time out unanswered requests after 2 minutes.
        let timer = Timer.scheduledTimer(withTimeInterval: 120, repeats: false) { _ in MainActor.assumeIsolated { NSApp.abortModal() } }
        RunLoop.main.add(timer, forMode: .modalPanel)
        // The requester gave up (Cancel in Safari's panel, a closed connection): withdraw the prompt.
        let watch = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { _ in
            MainActor.assumeIsolated { if !peer.isWaiting() { NSApp.abortModal() } }
        }
        RunLoop.main.add(watch, forMode: .modalPanel)
        NSApp.runModal(for: host.window!)
        timer.invalidate()
        watch.invalidate()
        // Keep the panel up (and the app active) until authentication is over: with no window
        // left, the app can lose activation and the password dialog wouldn't get the keyboard.
        defer { host.window!.orderOut(nil) }
        guard result.approved else { return nil }
        host.window!.ignoresMouseEvents = true
        NSApp.activate(ignoringOtherApps: true)

        // Unlocked with Touch ID / a password for this very request moments ago: that was the user.
        if afterUnlock && mode == .inject { return Decision(method: "unlocked for this request", grantMinutes: result.grant) }
        // You proved you were here a few minutes ago, and a person (not a program) clicked Allow.
        if recent, physical, let t = session.lastUserAuth {
            return Decision(method: "physical click (authenticated \(Int(Date().timeIntervalSince(t) / 60)) min ago)", grantMinutes: result.grant)
        }
        if mode == .inject, !physical || !recent {
            Logger(subsystem: "app.agentbroker.agent", category: "approval").notice(
                "click check: recent=\(recent, privacy: .public) physical=\(physical, privacy: .public) pid=\(eventPID, privacy: .public) \(lastAllowEvent, privacy: .public)")
        }
        // Second factor: the user, not just a click (which another process could synthesise).
        let reason: String
        switch mode {
        case .reveal: reason = String(format: L("reveal a secret from \"%@\" to an AI agent"), items.first?.entry.title ?? "")
        case .autofill: reason = String(format: L("fill your login for %@"), items.first?.name ?? "")
        case .inject:
            reason = request.op == .gitCredential ? String(format: L("let git sign in to %@"), request.git?.host ?? "")
                : request.op == .sshSign ? String(format: L("let ssh use the key in \"%@\""), request.query ?? "")
                : L("let an AI agent use secrets from AgentBroker")
        }
        if mode == .autofill, mayReuseUnlock(peer), let j = justUnlocked, Date() < j.until, j.source == source(of: peer) {
            justUnlocked = nil
            return Decision(method: "unlocked for this fill", grantMinutes: nil)
        }
        if let method = authenticate(reason: reason) {
            session.lastUserAuth = Date()
            return Decision(method: method, grantMinutes: result.grant)
        }
        // Fallback: master password.
        var ok = false
        MasterPasswordPanel.presentModal(mode: .confirm(title: L("Confirm with your master password"))) { r in
            if case .ok(let p, _) = r { ok = session.verify(passphrase: p) }
        }
        if ok { session.lastUserAuth = Date() }
        return ok ? Decision(method: "master-password", grantMinutes: result.grant) : nil
    }

    /// "Group › Title", plus the entry whose credential is really used for an alias or shortcut.
    static func label(_ e: Entry, in db: PasswordDatabase) -> String {
        func path(_ x: Entry) -> String { x.group.isEmpty ? x.title : x.group.replacingOccurrences(of: ".", with: " › ") + " › " + x.title }
        switch e.kind {
        case .normal: return path(e)
        case .alias: return db.base(of: e).map { String(format: L("%@ (alias: password of %@)"), path(e), path($0)) } ?? path(e)
        case .shortcut: return db.base(of: e).map { String(format: L("%@ (shortcut to %@)"), path(e), path($0)) } ?? path(e)
        }
    }

    static func restoreFocus(_ app: NSRunningApplication?) {
        guard let app, app != NSRunningApplication.current, !app.isTerminated else { return }
        NSApp.yieldActivation(to: app)
        app.activate()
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
    var databaseColour: Color? = nil
    /// Touch ID / password follows Allow (not when the database was just unlocked for this).
    var secondFactor = true
    /// git requests: settings seen on git that could expose the credential.
    var gitWarning: String? = nil
    var allowTarget: AgentAuthorization.AllowTarget? = nil
    let done: (Bool, Int?) -> Void
    @State private var grant = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                Image(systemName: mode == .reveal ? "eye.trianglebadge.exclamationmark" : (mode == .autofill ? "globe" : "key.horizontal.fill"))
                    .font(.system(size: 30)).foregroundStyle(mode == .reveal ? .orange : .accentColor)
                VStack(alignment: .leading, spacing: 2) {
                    Text(request.op == .gitCredential ? String(format: L("git wants to sign in to %@"), request.git?.host ?? "")
                         : request.op == .sshSign ? String(format: L("ssh wants to use the key in \"%@\""), request.query ?? "")
                         : mode == .reveal ? L("An AI agent wants to SEE a secret")
                         : (mode == .autofill ? L("AutoFill wants to fill a login") : L("An AI agent wants to use secrets")))
                        .font(.headline)
                    // Only verified identity here: the request's own client label is attacker-controlled.
                    Text(peer.isBundledAgentHelper ? (request.client ?? "agentbroker-cli")
                         : peer.isBrowserHost ? String(format: L("AgentBroker extension in %@"), peer.browserName ?? "")
                         : (peer.isOurAutoFillExtension ? L("AgentBroker AutoFill")
                            : String(format: L("Unverified program: %@"), URL(fileURLWithPath: peer.executable).lastPathComponent)))
                        .font(.callout).foregroundStyle(.secondary)
                }
            }
            GroupBox {
                VStack(alignment: .leading, spacing: 6) {
                    if let c = databaseColour {
                        HStack(alignment: .firstTextBaseline) {
                            Text(L("Database")).font(.callout).foregroundStyle(.secondary).frame(width: 190, alignment: .trailing)
                            Circle().fill(c).frame(width: 9, height: 9)
                            Text(database).font(.callout)
                        }
                    } else { row(L("Database"), database) }
                    row(L("Requested by"), peer.summary)
                    row(L("Process"), "\(peer.executable) (pid \(peer.pid))")
                    if let r = request.reason, !r.isEmpty, request.op != .sshSign { row(L("Reason given"), "“\(r)”") }
                    ForEach(Array(items.enumerated()), id: \.offset) { _, it in
                        if mode == .autofill {
                            row(L("Website"), it.name)
                            row(L("Entry"), "\(it.field) of \(it.entry)")
                        } else {
                            if request.op == .sshSign {
                                row(L("Key"), it.entry)
                                row(L("To"), it.field)
                            } else if request.op == .gitCredential {
                                row(L("Sign in to"), request.git?.display ?? "", mono: true)
                                row(L("Credential"), "\(it.field) of \(it.entry)")
                            } else if it.field.hasPrefix(AgentBridge.proxyItemPrefix) {
                                // A local URL that forwards to the entry's API with its credential added.
                                row("$\(it.name)", String(format: L("local proxy to %@, using %@"), String(it.field.dropFirst(AgentBridge.proxyItemPrefix.count)), it.entry))
                            } else if it.field.hasPrefix(AgentBridge.tokenItemPrefix) {
                                // A short-lived token minted from a token-source entry.
                                row("$\(it.name)", String(format: L("new %@, made from %@"), String(it.field.dropFirst(AgentBridge.tokenItemPrefix.count)), it.entry))
                            } else {
                                row(mode == .inject ? "$\(it.name)" : L("Secret"), "\(it.field) of \(it.entry)")
                            }
                        }
                    }
                    if let c = request.command, !c.isEmpty {
                        row([.sshSign, .gitCredential].contains(request.op) ? L("Command (as reported)") : L("Command"), c.map { $0.contains(" ") ? "'\($0)'" : $0 }.joined(separator: " "), mono: true)
                        row(L("In folder"), request.cwd ?? L("(not stated)"), mono: true)
                    }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
            if let w = gitWarning {
                Label(w, systemImage: "exclamationmark.triangle.fill").font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
            Text(request.op == .sshSign
                 ? L("The key never leaves AgentBroker: it signs this one request. Where ssh is connecting comes from its command line and isn't checked.")
                 : request.op == .gitCredential
                 ? L("git gets the credential to sign in. AgentBroker can't stop a program that controls git from reading it (for example with tracing turned on), so allow this only for a git command you expect.")
                 : mode == .reveal
                 ? ((request.mode ?? .inject) == .inject
                    ? L("This request didn't come from AgentBroker's own agentbroker-cli, so the secret can't be kept from the requester: approving gives it the value. Only allow this if you trust the request.")
                    : L("The value will be returned to the agent and may be stored in its conversation history. Only allow this if you trust the request."))
                 : (mode == .autofill
                    ? L("The username and password will be filled into the page or app that asked. Check the website is the one you expect.")
                    : L("The secrets go only into the command's environment; the agent sees its output with the values redacted. Check the command: it could send the secrets elsewhere.")))
                .font(.callout).foregroundStyle(mode == .reveal ? .orange : .secondary).fixedSize(horizontal: false, vertical: true)
            if grantsAllowed {
                Toggle(request.op == .sshSign ? L("Allow logins with this key from this program for 15 minutes without asking")
                       : L("Allow this exact command again for 15 minutes without asking"), isOn: $grant).font(.callout)
            }
            HStack {
                Spacer()
                Button(L("Deny")) { done(false, nil) }.keyboardShortcut(.cancelAction)
                // A native button, so the click can be checked against the button's own bounds.
                AllowButton(title: mode == .reveal ? L("Reveal…") : (mode == .autofill ? L("Fill…") : (secondFactor ? L("Allow…") : L("Allow")))) { physical in
                    allowTarget?.physical = physical
                    done(true, grant ? 15 : nil)
                }.fixedSize()
            }
        }
        .padding(20).frame(width: 640)
    }

    func row(_ k: String, _ v: String, mono: Bool = false) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(k).font(.callout).foregroundStyle(.secondary).multilineTextAlignment(.trailing)
                .fixedSize(horizontal: false, vertical: true).frame(width: 190, alignment: .trailing)
            Text(v).font(mono ? .callout.monospaced() : .callout).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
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
        let secretRefs = req?.refs?.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value.service):\($0.value.field)" } ?? []
        let tokenRefs = req?.tokens?.sorted { $0.key < $1.key }.map { "\($0.key)=token from \($0.value.service)" } ?? []
        let proxyRefs = req?.proxies?.sorted { $0.key < $1.key }.map { "\($0.key)=proxy to \($0.value)" } ?? []
        let gitRefs = req?.git.map { ["git=\($0.display)"] } ?? []
        let all = secretRefs + tokenRefs + proxyRefs + gitRefs
        refs = all.isEmpty ? nil : all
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

    /// Every record is cleaned before it is written: the log never holds a secret, even when
    /// a command line had one expanded into it.
    func record(_ r: AuditRecord) {
        let r = Self.scrub(r)
        AuditLog.append(r)
        records.append(r)
    }

    /// Masks every secret of the open, unlocked databases (passwords, sensitive fields, note
    /// lines) and every live minted token in the record's free text.
    static func scrub(_ r: AuditRecord) -> AuditRecord {
        var r = r
        let mask = secretMask()
        func clean(_ t: String?) -> String? {
            guard let t, !mask.isEmpty else { return t }
            return AgentProtocol.redact(t, secrets: mask).replacingOccurrences(of: #"\[REDACTED:s\d+\]"#, with: "[REDACTED]", options: .regularExpression)
        }
        r.reason = clean(r.reason); r.detail = clean(r.detail); r.command = r.command?.compactMap(clean)
        r.refs = r.refs?.compactMap(clean); r.client = clean(r.client); r.process = clean(r.process)
        r.scrubbed = true
        return r
    }

    static func secretMask() -> [String: String] {
        var secrets = Set<String>()
        for s in AppController.shared.windows.map(\.session) where !s.isLocked {
            for e in s.db.entries {
                let p = s.db.resolvedPassword(e)
                if p.count >= 4 { secrets.insert(p) }
                for f in e.customFields where f.sensitive && f.value.count >= 4 { secrets.insert(f.value) }
                for line in e.notes.split(whereSeparator: \.isNewline) {
                    let t = line.trimmingCharacters(in: .whitespaces)
                    if t.count >= 8 { secrets.insert(t) }
                }
            }
        }
        secrets.formUnion(MintedTokens.shared.liveValues)
        return Dictionary(uniqueKeysWithValues: secrets.enumerated().map { ("s\($0.offset)", $0.element) })
    }

    func clear() {
        try? FileManager.default.removeItem(at: AuditLog.fileURL)
        records = []
        record(.init(event: "log-cleared"))
        watcher?.cancel(); watch()
    }
}

// MARK: - Manage › AI Agents… (access, activity, coding agents)

@MainActor
enum AgentAccessWindow {
    private static var wc: NSWindowController?
    static func show(tab: AgentAccessView.Tab = .access) {
        if wc == nil {
            let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 860, height: 580), styleMask: [.titled, .closable, .resizable, .miniaturizable], backing: .buffered, defer: false)
            w.title = L("AI Agents"); w.isReleasedWhenClosed = false
            w.contentViewController = NSHostingController(rootView: AgentAccessView())
            w.setFrameAutosaveName("AgentAccess")
            wc = NSWindowController(window: w); w.center()
        }
        AgentAccessView.selectedTab.value = tab
        wc?.showWindow(nil)
        NSApp.activate(ignoringOtherApps: true)
    }
}

/// Manage › AI Agents…: access settings, the access log, and Claude Code / MCP setup.
struct AgentAccessView: View {
    enum Tab: Hashable { case access, claude }
    @MainActor final class TabBox: ObservableObject { @Published var value: Tab = .access }
    @MainActor static let selectedTab = TabBox()
    @ObservedObject private var tab = AgentAccessView.selectedTab

    var body: some View {
        TabView(selection: $tab.value) {
            AgentSettingsTab().tabItem { Text(L("Access")) }.tag(Tab.access)
            AgentClientsTab().tabItem { Text(L("Coding Agents")) }.tag(Tab.claude)
        }
        .padding(16)
        .frame(minWidth: 720, minHeight: 460)
    }
}

private struct AgentSettingsTab: View {
    @ObservedObject var grants = AgentGrants.shared
    @State private var enabled = AgentBridge.shared.isEnabled
    @State private var grantsOn = AppPrefs.shared.boolDefault("AgentGrantsEnabled", false)
    @State private var activityOn = AgentBridge.activityReadable
    @State private var sshOn = AgentSSHAgent.enabled
    @State private var copied = ""
    @State private var defaultDB = AgentBridge.defaultDatabasePath ?? ""
    @State private var refresh = 0
    private func copyRow(_ label: String, _ command: String) -> some View {
        LabeledContent(label) {
            HStack {
                Text(command).font(.callout.monospaced()).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                Button(copied == command ? L("Copied") : L("Copy")) {
                    NSPasteboard.general.clearContents(); NSPasteboard.general.setString(command, forType: .string); copied = command
                }
            }
        }
    }

    var openDatabases: [(name: String, path: String)] {
        AppController.shared.windows.compactMap { wc in wc.session.url.map { (wc.session.displayName + " — " + $0.lastPathComponent, $0.path) } }
    }

    var body: some View {
        Form {
            Section {
                Toggle(L("Allow AI agents to request secrets (agentbroker-cli and MCP)"), isOn: $enabled)
                    .onChange(of: enabled) { AgentBridge.shared.setEnabled(enabled) }
                Text(L("Every request must be approved here with Touch ID or your password. Agents can use the entries below; for anything else they ask for, you choose the entry when the request comes in."))
                    .font(.callout).foregroundStyle(.secondary)
                Picker(L("Default database for AI agents"), selection: $defaultDB) {
                    Text(L("Ask agents to name one when several are open")).tag("")
                    ForEach(openDatabases, id: \.path) { d in Text(d.name).tag(d.path) }
                    if !defaultDB.isEmpty && !openDatabases.contains(where: { $0.path == defaultDB }) {
                        Text(URL(fileURLWithPath: defaultDB).lastPathComponent + " " + L("(not open)")).tag(defaultDB)
                    }
                }
                .onChange(of: defaultDB) { AgentBridge.defaultDatabasePath = defaultDB.isEmpty ? nil : defaultDB }
                Toggle(L("Offer a 15-minute grant for an exact repeated command (inject only, cleared on lock)"), isOn: $grantsOn)
                    .onChange(of: grantsOn) { AppPrefs.shared.set("AgentGrantsEnabled", grantsOn); if !grantsOn { AgentGrants.shared.revokeAll() } }
                HStack {
                    Toggle(L("Let agentbroker-cli read the access log (agentbroker-cli activity; no secret values)"), isOn: $activityOn)
                        .onChange(of: activityOn) { AppPrefs.shared.set("AgentActivityReadable", activityOn) }
                    Spacer()
                    Button(L("Show Access Log")) { AccessLogWindow.show(source: "agent") }
                }
            }
            Section {
                Toggle(L("SSH agent: let ssh and git use SSH keys kept in entries agents may use"), isOn: $sshOn)
                    .onChange(of: sshOn) { AgentSSHAgent.enabled = sshOn }
                    .disabled(!enabled)
                Text(L("Put the private key (OpenSSH format) in a custom field such as \"SSH Private Key\"; if it has a passphrase, make that the entry's password. Each signature is approved here; the key never leaves AgentBroker."))
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                copyRow(L("Shell"), "export SSH_AUTH_SOCK=\"$HOME" + AgentSSHAgent.socketPath.dropFirst(NSHomeDirectory().count) + "\"")
                copyRow(L("~/.ssh/config"), "IdentityAgent \"" + AgentSSHAgent.socketPath.replacingOccurrences(of: NSHomeDirectory(), with: "~") + "\"")
            } header: { Text(L("SSH agent")) }
            Section {
                Text(L("git asks AgentBroker for the login of the entry whose URL is the repository's host (https://github.com for GitHub). A GitHub App token source gives git a new 1-hour token instead. Each sign-in needs Touch ID."))
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                copyRow(L("One command"), "git -c credential.helper= -c credential.helper=" + ClaudeSkillInstaller.shellQuote("!" + ClaudeSkillInstaller.shellQuote(AgentInstall.cliPath ?? "agentbroker-cli") + " git-credential") + " push")
                copyRow(L("This repository"), "git config credential.helper '' && git config --add credential.helper " + ClaudeSkillInstaller.shellQuote("!" + ClaudeSkillInstaller.shellQuote(AgentInstall.cliPath ?? "agentbroker-cli") + " git-credential"))
            } header: { Text(L("git credential helper")) }
            Section {
                let rows = AppController.shared.windows.map(\.session).filter { !$0.isLocked }
                    .flatMap { s in AgentAccess.allowedEntries(in: s).map { (s, $0) } }
                if rows.isEmpty {
                    Text(L("None in the open, unlocked databases. Select an entry and choose Edit › Allow AI Agent Access."))
                        .font(.callout).foregroundStyle(.secondary)
                }
                ForEach(rows, id: \.1.uuid) { s, e in
                    HStack {
                        Image(systemName: "key").foregroundStyle(.secondary)
                        Text(e.group.isEmpty ? e.title : e.group + " › " + e.title)
                        Text(s.displayName).font(.callout).foregroundStyle(.secondary)
                        Spacer()
                        Button(L("Remove")) {
                            // Act only on a database that is still open and unlocked (locking
                            // changes how access is stored), and on an entry still allowed.
                            if AppController.shared.windows.contains(where: { $0.session === s }), !s.isLocked,
                               AgentAccess.isAllowed(e.uuid, in: s) {
                                AgentAccess.set(e.uuid, allowed: false, in: s)
                            }
                            refresh += 1
                        }
                    }
                }
            }
            header: {
                HStack {
                    Text(L("Entries agents may request"))
                    Spacer()
                    Menu(L("New Token Source")) {
                        ForEach(TokenProvider.allCases, id: \.self) { p in
                            Button(p.displayName + "…") { newTokenSource(p) }
                        }
                    }
                    .fixedSize()
                    .help(L("An entry whose credential is never handed out: agents get new short-lived tokens made from it, revoked when their command finishes."))
                    Button(L("New Proxy Entry…")) { newProxyEntry() }
                        .fixedSize()
                        .help(L("An HTTP API agents call through AgentBroker: it adds the credential to each request, within the methods and paths you allow."))
                }
            }
            .id(refresh)
            // Follow databases being locked, unlocked, opened and closed.
            .onReceive(Timer.publish(every: 2, on: .main, in: .common).autoconnect()) { _ in refresh += 1 }
            if !grants.grants.isEmpty {
                Section(L("Active grants")) {
                    ForEach(Array(grants.grants.keys), id: \.self) { k in
                        HStack {
                            Text("\(URL(fileURLWithPath: k.client).lastPathComponent): \(k.command.joined(separator: " "))").font(.callout.monospaced()).lineLimit(1)
                            Spacer()
                            Text(grants.grants[k].map { Fmt.date($0) } ?? "").font(.callout)
                            Button(L("Revoke")) { grants.revoke(k) }
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

    /// In the default database for agents if it's open, else the frontmost unlocked one.
    private func targetWindow() -> MainWindowController? {
        let wins = AppController.shared.windows.filter { !$0.session.isLocked && !$0.session.isReadOnly }
        let wc = wins.first { $0.session.url?.path == AgentBridge.defaultDatabasePath }
            ?? wins.first { $0.window?.isMainWindow == true } ?? wins.first
        if wc == nil { Alerts.error(L("Open and unlock a database first."), info: "") }
        wc?.window?.makeKeyAndOrderFront(nil)
        return wc
    }

    private func newTokenSource(_ p: TokenProvider) {
        targetWindow()?.addTokenSource(p)
        refresh += 1
    }

    private func newProxyEntry() {
        targetWindow()?.addProxyEntry()
        refresh += 1
    }
}


private struct AgentClientsTab: View {
    @State private var states: [ClaudeSkillInstaller.Client: ClaudeSkillInstaller.State] = [:]
    @State private var message: [ClaudeSkillInstaller.Client: String] = [:]
    @State private var copied = ""
    private var cli: String { AgentInstall.cliPath ?? "agentbroker-cli" }

    var body: some View {
        Form {
            Section {
                Text(L("The agentbroker skill teaches coding agents to get credentials from AgentBroker: injected into commands by default, passed as files through pipes instead of temporary files, short-lived tokens from token sources, local proxies to HTTP APIs, the SSH agent and git sign-ins, and revealed only as a last resort. It can also check the access log. You still approve every request."))
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                ForEach(ClaudeSkillInstaller.Client.allCases) { c in skillRow(c) }
            } header: { Text(L("Skill")) }
            Section(L("MCP server")) {
                Text(L("Tools: list_services, run_with_secrets (inject; files through pipes; short-lived tokens from token sources; local proxies to HTTP APIs), read_activity (the access log) and reveal_secret."))
                    .font(.callout).foregroundStyle(.secondary)
                commandRow("Claude Code", "claude mcp add agentbroker -- \(ClaudeSkillInstaller.shellQuote(cli)) mcp")
                commandRow("Codex", "codex mcp add agentbroker -- \(ClaudeSkillInstaller.shellQuote(cli)) mcp")
                LabeledContent(L("Other clients")) { Button(L("Copy MCP Config")) { AgentInstall.copyMCPConfig() } }
            }
            Section(L("Command line")) { commandRow("agentbroker-cli", cli) }
        }
        .formStyle(.grouped)
        .onAppear(perform: refresh)
    }

    private func refresh() {
        for c in ClaudeSkillInstaller.Client.allCases { states[c] = ClaudeSkillInstaller.state(c) }
    }

    @ViewBuilder private func skillRow(_ c: ClaudeSkillInstaller.Client) -> some View {
        let st = states[c] ?? .notInstalled
        LabeledContent {
            HStack(spacing: 8) {
                if let m = message[c], !m.isEmpty { Text(m).font(.callout).foregroundStyle(.secondary) }
                switch st {
                case .notInstalled: Button(L("Install")) { act(c) { try ClaudeSkillInstaller.install(c) } done: { L("Installed; new sessions pick it up.") } }
                case .outdated: Button(L("Update")) { act(c) { try ClaudeSkillInstaller.install(c) } done: { L("Updated.") } }
                case .upToDate: EmptyView()
                }
                if st != .notInstalled {
                    Button(L("Show in Finder")) { NSWorkspace.shared.activateFileViewerSelecting([ClaudeSkillInstaller.destination(c).appendingPathComponent("SKILL.md")]) }
                    Button(L("Remove")) { act(c) { try ClaudeSkillInstaller.remove(c) } done: { L("Removed.") } }
                }
            }
        } label: {
            VStack(alignment: .leading, spacing: 2) {
                Text(c.rawValue)
                Group {
                    switch st {
                    case .notInstalled: Text(L("Not installed"))
                    case .upToDate: Text(L("Installed and up to date")).foregroundStyle(.green)
                    case .outdated: Text(L("An older or edited version is installed")).foregroundStyle(.orange)
                    }
                }.font(.callout)
                Text(("~/" + c.folder + "/" + ClaudeSkillInstaller.skillName)).font(.callout.monospaced()).foregroundStyle(.secondary)
            }
        }
    }

    private func commandRow(_ label: String, _ command: String) -> some View {
        LabeledContent(label) {
            HStack {
                Text(command).font(.callout.monospaced()).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                Button(copied == command ? L("Copied") : L("Copy")) {
                    NSPasteboard.general.clearContents(); NSPasteboard.general.setString(command, forType: .string); copied = command
                }
            }
        }
    }

    private func act(_ c: ClaudeSkillInstaller.Client, _ f: () throws -> Void, done: () -> String) {
        do { try f(); message[c] = done() } catch { message[c] = error.localizedDescription }
        refresh()
    }
}

@MainActor
enum AgentInstall {
    /// agentbroker-cli is bundled in the app (Contents/MacOS/agentbroker-cli) when built with Xcode.
    static var cliPath: String? {
        let p = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/agentbroker-cli").path
        return FileManager.default.isExecutableFile(atPath: p) ? p : nil
    }

    static func copyMCPConfig() {
        let path = cliPath ?? "agentbroker-cli"
        // Real JSON (any path is escaped correctly).
        let cfg: [String: Any] = ["mcpServers": ["agentbroker": ["command": path, "args": ["mcp"]]]]
        let data = (try? JSONSerialization.data(withJSONObject: cfg, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])) ?? Data()
        NSPasteboard.general.clearContents(); NSPasteboard.general.setString(String(decoding: data, as: UTF8.self), forType: .string)
        Alerts.info(L("MCP configuration copied"), info: L("Add it to your MCP client's configuration, e.g. for Claude Code run:\nclaude mcp add agentbroker -- ") + ClaudeSkillInstaller.shellQuote(path) + " mcp")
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


/// Allow as an AppKit button: its action sees the event that pressed it, checked against the
/// button's own bounds. A press through Accessibility
/// sends no such event, so it reports false and Touch ID / the password is asked for.
struct AllowButton: NSViewRepresentable {
    let title: String
    let action: (_ physical: Bool) -> Void

    func makeNSView(context: Context) -> NSButton {
        let b = NSButton(title: title, target: context.coordinator, action: #selector(Coordinator.pressed(_:)))
        b.bezelStyle = .push
        // No Return shortcut: a prompt appearing while you type elsewhere mustn't take a Return as Allow.
        return b
    }
    func updateNSView(_ b: NSButton, context: Context) { b.title = title; context.coordinator.action = action }
    func makeCoordinator() -> Coordinator { Coordinator(action: action) }

    final class Coordinator: NSObject {
        var action: (Bool) -> Void
        init(action: @escaping (Bool) -> Void) { self.action = action }
        @objc func pressed(_ sender: NSButton) { action(AgentAuthorization.isPhysical(NSApp.currentEvent, on: sender)) }
    }
}
