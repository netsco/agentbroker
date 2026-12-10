import AppKit
import CryptoKit
import Security
import LocalAuthentication
import OSLog
import AgentBrokerCore

/// Serves agentbroker-cli / MCP clients over a user-only Unix socket. Every secret
/// request is authorised by the user in the app (Touch ID or Mac password),
/// unless a narrowly scoped grant (opt-in) exists. Everything is audit-logged.
@MainActor
final class AgentBridge {
    static let shared = AgentBridge()
    private var listenFD: Int32 = -1
    private var source: DispatchSourceRead?
    private let ioQueue = DispatchQueue(label: "pwsafe.agent.io", attributes: .concurrent)
    var pendingCreate: PendingCreate?
    var pendingMint: PendingMint?
    var promptQueue: [(AgentProtocol.Request, PeerInfo, @MainActor (AgentProtocol.Response) -> Void)] = []
    var promptBusy = false
    var promptRetryScheduled = false
    /// A login or one-time code just filled after approval: a code for the same entry may
    /// follow without a prompt, only for the same source (Safari AutoFill or the same
    /// browser), site and database unlock, within 2 minutes.
    var recentFills: [UUID: (time: Date, source: String, hosts: [String], generation: Int)] = [:]

    var isEnabled: Bool { AppPrefs.shared.boolDefault("AgentAccessEnabled", false) }

    /// The bridge also serves the AutoFill extension when AutoFill is set up.
    var autoFillEnabled: Bool { AutoFillManager.shared.isAvailable && AutoFillManager.shared.databasePath != nil }

    func startIfEnabled() {
        if isEnabled || autoFillEnabled || Self.browserExtensionEnabled { start() }
        AgentSSHAgent.shared.startIfEnabled()
    }

    func setEnabled(_ on: Bool) {
        AppPrefs.shared.set("AgentAccessEnabled", on)
        if on || autoFillEnabled || Self.browserExtensionEnabled { start() } else { stop() }
        AgentSSHAgent.shared.startIfEnabled()
    }

    /// Where the socket lives: the app-group container when signed (so the sandboxed
    /// AutoFill extension can reach it), with a symlink at the CLI's well-known path.
    static var bindURL: URL {
        AutoFillShared.container?.appendingPathComponent("agent.sock") ?? AgentProtocol.socketURL
    }

    // MARK: Socket

    func start() {
        guard listenFD < 0 else { return }
        let url = Self.bindURL
        let dir = url.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        chmod(dir.path, 0o700)
        unlink(url.path)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(url.path.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { p in for (i, b) in bytes.enumerated() where i < p.count - 1 { p[i] = b } }
        let old = umask(0o077)
        let rc = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        umask(old)
        guard rc == 0, listen(fd, 8) == 0 else { close(fd); NSLog("agent socket bind failed"); return }
        chmod(url.path, 0o600)
        if url != AgentProtocol.socketURL {
            let link = AgentProtocol.socketURL
            try? FileManager.default.createDirectory(at: link.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            unlink(link.path)
            symlink(url.path, link.path)
        }
        listenFD = fd
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: ioQueue)
        let bridge = AgentConnectionHandler(queue: ioQueue)
        src.setEventHandler { @Sendable in
            let c = accept(fd, nil, nil)
            if c >= 0 {
                // A client that gives up (cancelled, timed out) must not kill the app with
                // SIGPIPE when the answer is written.
                var on: Int32 = 1
                setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
            }
            if c >= 0 { bridge.handle(c) }
        }
        src.resume()
        source = src
        AgentAudit.shared.record(.init(event: "bridge-started"))
    }

    func stop() {
        source?.cancel(); source = nil
        if listenFD >= 0 { close(listenFD); listenFD = -1 }
        unlink(Self.bindURL.path)
        unlink(AgentProtocol.socketURL.path)
        AgentGrants.shared.revokeAll()
    }

    // MARK: Requests

    /// An unlocked session to serve from: the AutoFill/agent database if chosen, else the frontmost.
    /// The database a request is served from, never just "whatever window is in front":
    /// 1. the one the request names (database name or file name), if open;
    /// 2. else the default chosen in AI Agent Access;
    /// 3. else the only open database.
    /// With several open and no choice, the request is refused with an explanation.
    enum Target { case session(DatabaseSession), error(String) }

    func target(for req: AgentProtocol.Request) -> Target {
        let sessions = AppController.shared.windows.map(\.session)
        func matches(_ s: DatabaseSession, _ name: String) -> Bool {
            let n = name.lowercased()
            return s.displayName.lowercased() == n || s.url?.lastPathComponent.lowercased() == n
                || s.url?.deletingPathExtension().lastPathComponent.lowercased() == n || s.url?.path == name
        }
        if let wanted = req.database, !wanted.isEmpty {
            let m = sessions.filter { matches($0, wanted) }
            if m.count == 1 { return .session(m[0]) }
            return .error(m.isEmpty ? "No open database is called \"\(wanted)\"." : "Several open databases match \"\(wanted)\"; use the file name.")
        }
        if let path = AgentBridge.defaultDatabasePath {
            if let s = sessions.first(where: { $0.url?.path == path }) { return .session(s) }
            return .error("The database chosen for AI agents (\(URL(fileURLWithPath: path).lastPathComponent)) isn't open in AgentBroker.")
        }
        if sessions.count == 1 { return .session(sessions[0]) }
        if sessions.isEmpty {
            let known = AppController.knownClosed.map { DatabaseNames.name(for: $0.url) }
            guard !known.isEmpty else { return .error("No database is open in AgentBroker.") }
            return .error("No database is open in AgentBroker. Name one with --db (MCP: database) to have it unlocked: \(known.joined(separator: ", ")). Or ask the user to choose a default in Manage › AI Agents….")
        }
        return .error("Several databases are open. Name one with --db (MCP: database), or ask the user to choose a default in Manage › AI Agents….")
    }

    /// SHA-256 of an executable regular file up to 256 MB (memory-mapped); nil otherwise.
    static func programFingerprint(_ path: String) -> String? {
        guard path.hasPrefix("/"),
              let a = try? FileManager.default.attributesOfItem(atPath: path),
              (a[.type] as? FileAttributeType) == .typeRegular,
              let size = (a[.size] as? NSNumber)?.intValue, size <= 256 << 20,
              FileManager.default.isExecutableFile(atPath: path),
              let d = try? Data(contentsOf: URL(fileURLWithPath: path), options: .alwaysMapped) else { return nil }
        return SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined()
    }

    static var defaultDatabasePath: String? {
        get { let p = AppPrefs.shared.string("AgentDatabasePath"); return p.isEmpty ? nil : p }
        set { AppPrefs.shared.set("AgentDatabasePath", newValue ?? "") }
    }

    func handle(_ req: AgentProtocol.Request, peer: PeerInfo, unlocked: Set<String> = []) -> AgentProtocol.Response {
        if [.autofillList, .autofill, .autofillSearch, .autofillCreate, .autofillCode, .autofillSaveTOTP].contains(req.op) { return handleAutoFill(req, peer: peer) }
        if req.op == .activity { return handleActivity(req, peer: peer) }
        // Only the SSH agent's own queued signatures (an unguessable id) get anywhere here.
        if req.op == .sshSign { return AgentSSHAgent.shared.handleSign(req) }
        guard isEnabled else {
            return .init(status: .denied, message: "AI agent access is turned off in AgentBroker (Manage › AI Agents…).")
        }
        let s: DatabaseSession
        switch target(for: req) {
        case .session(let found): s = found
        case .error(let why):
            AgentAudit.shared.record(.init(event: "request", peer: peer, req: req, decision: "no-database", detail: why))
            return .init(status: .locked, message: why)
        }
        func logRecord(_ r: AuditRecord) { var r = r; r.database = s.displayName; AgentAudit.shared.record(r) }
        if s.isLocked {
            logRecord(.init(event: "request", peer: peer, req: req, decision: "locked"))
            return .init(status: .locked, message: "The database is locked. Ask the user to unlock AgentBroker.")
        }
        let allowed = AgentAccess.allowedEntries(in: s)
        switch req.op {
        case .hello:
            return .init(status: .ok, message: "AgentBroker agent bridge v\(AgentProtocol.version)")
        case .revokeTokens, .activity:
            return .init(status: .error, message: "unreachable")
        case .sshSign:
            return .init(status: .error, message: "unreachable")
        case .gitCredential:
            return handleGitCredential(req, peer: peer, session: s, allowed: allowed)
        case .autofillList, .autofill, .autofillSearch, .autofillCreate, .autofillCode, .autofillSaveTOTP:
            return .init(status: .error, message: "unreachable")
        case .list:
            // Entry names and usernames only go to our own verified agentbroker-cli (CLI or MCP).
            guard peer.isBundledAgentHelper else {
                logRecord(.init(event: "list", peer: peer, req: req, decision: "rejected", detail: "requester is not the bundled agentbroker-cli"))
                return .init(status: .denied, message: "Only AgentBroker's agentbroker-cli can list entries.")
            }
            logRecord(.init(event: "list", peer: peer, req: req, decision: "allowed"))
            return .init(status: .ok, services: allowed.map { e in
                let r = s.db.base(of: e).flatMap { b -> Entry? in if case .shortcut = e.kind { b } else { nil } } ?? e
                if let kinds = CredentialKinds.listedFields(r) {
                    var info = AgentProtocol.ServiceInfo(name: e.title, group: e.group, url: r.url, username: "", fields: kinds)
                    info.database = s.displayName
                    return info
                }
                var fields = ["password"]
                if !r.username.isEmpty { fields.append("username") }
                if TOTPSupport.parameters(for: e, in: s.db) != nil { fields.append("totp") }
                fields += r.customFields.map(\.name)
                var info = AgentProtocol.ServiceInfo(name: e.title, group: e.group, url: r.url, username: r.username, fields: fields)
                info.database = s.displayName
                return info
            })
        case .secrets:
            let refs = req.refs ?? [:], tokenSpecs = req.tokens ?? [:], proxySpecs = req.proxies ?? [:]
            guard !refs.isEmpty || !tokenSpecs.isEmpty || !proxySpecs.isEmpty, refs.count + tokenSpecs.count + proxySpecs.count <= 20 else {
                return .init(status: .error, message: "No secrets requested.")
            }
            let allNames = Array(refs.keys) + Array(tokenSpecs.keys) + Array(proxySpecs.keys)
            guard Set(allNames).count == allNames.count else { return .init(status: .error, message: "A variable is named twice.") }
            // AutoFill has its own, signature-checked operations; it can't be claimed here.
            guard req.mode != .autofill else {
                logRecord(.init(event: "request", peer: peer, req: req, decision: "rejected", detail: "autofill mode on a secrets request"))
                return .init(status: .denied, message: "Invalid mode.")
            }
            // "Inject" is only trustworthy when the requester is our own bundled agentbroker-cli
            // (verified by code identity); anything else gets the values, so it's a reveal.
            let mode: AgentProtocol.Mode = (req.mode ?? .inject) == .inject && peer.isBundledAgentHelper ? .inject : .reveal
            let generation = s.lockGeneration
            // Resolve each reference among the entries the user has opened to agents.
            var resolved: [(name: String, ref: AgentProtocol.SecretRef, entry: Entry)] = []
            // Entries the user chose in the picker for this request (value: also allow them from now on).
            var picked: [UUID: Bool] = [:]
            // After a choice, focus goes back to the requester's app once the request is answered.
            var returnFocus: NSRunningApplication?
            defer { AgentAuthorization.restoreFocus(returnFocus) }
            /// No single match: our own agentbroker-cli may let the user pick the entry instead.
            func pick(_ service: String, _ what: String, tokenSources: Bool) -> Entry? {
                guard peer.isBundledAgentHelper,
                      let choice = AgentEntryPicker.choose(service: service, what: what, tokenSources: tokenSources,
                                                           peer: peer, request: req, session: s),
                      !s.isLocked, s.lockGeneration == generation else { return nil }
                picked[choice.entry.uuid] = choice.remember || picked[choice.entry.uuid] == true
                if returnFocus == nil { returnFocus = choice.returnFocus }
                logRecord(.init(event: "request", peer: peer, req: req, decision: "entry-chosen", entries: [choice.entry.title],
                                detail: "chosen by the user for \"\(service)\""))
                return choice.entry
            }
            for (name, ref) in refs.sorted(by: { $0.key < $1.key }) {
                var c = AgentMatcher.candidates(ref.service, in: allowed)
                if c.count != 1, let e = pick(ref.service, "$\(name) (\(ref.field))", tokenSources: false) { c = [e] }
                guard c.count == 1 else {
                    let why = c.isEmpty ? "No entry available to agents matches \"\(ref.service)\"." : "\"\(ref.service)\" matches \(c.count) entries; use Group.Title."
                    logRecord(.init(event: "request", peer: peer, req: req, decision: "not-found", detail: why))
                    return .init(status: .notFound, message: why)
                }
                // Token sources, proxy entries and SSH keys are only used by AgentBroker, never
                // handed out. Aliases share the base's password, shortcuts all of it: check both.
                if let why = CredentialKinds.useOnly(c[0]) ?? s.db.base(of: c[0]).flatMap(CredentialKinds.useOnly) {
                    logRecord(.init(event: "request", peer: peer, req: req, decision: "rejected", entries: [c[0].title], detail: "use-only entry requested as a secret"))
                    return .init(status: .denied, message: "\"\(c[0].title)\" " + why)
                }
                resolved.append((name, ref, c[0]))
            }
            // Tokens: only for our own agentbroker-cli running a command (inject), never revealed.
            var tokens: [(name: String, entry: Entry, token: ResolvedToken, fingerprint: String)] = []
            if !tokenSpecs.isEmpty {
                guard mode == .inject else {
                    logRecord(.init(event: "request", peer: peer, req: req, decision: "rejected", detail: "token requested outside inject"))
                    return .init(status: .denied, message: "Tokens are only given to a command run by agentbroker-cli exec.")
                }
                for (name, spec) in tokenSpecs.sorted(by: { $0.key < $1.key }) {
                    var c = AgentMatcher.candidates(spec.service, in: allowed).filter { e in
                        TokenSource.isTokenSource(s.db.base(of: e).flatMap { b -> Entry? in if case .shortcut = e.kind { b } else { nil } } ?? e)
                    }
                    if c.count != 1, let e = pick(spec.service, "$\(name) (a token)", tokenSources: true) { c = [e] }
                    guard c.count == 1 else {
                        let why = c.isEmpty ? "No token source available to agents matches \"\(spec.service)\"." : "\"\(spec.service)\" matches \(c.count) token sources; use Group.Title."
                        logRecord(.init(event: "request", peer: peer, req: req, decision: "not-found", detail: why))
                        return .init(status: .notFound, message: why)
                    }
                    let src = s.db.base(of: c[0]).flatMap { b -> Entry? in if case .shortcut = c[0].kind { b } else { nil } } ?? c[0]
                    do {
                        let source = try TokenSource(entry: src, password: s.db.resolvedPassword(c[0]))
                        tokens.append((name, c[0], try source.resolve(spec), source.fingerprint))
                    } catch {
                        logRecord(.init(event: "request", peer: peer, req: req, decision: "invalid", entries: [c[0].title], detail: error.localizedDescription))
                        return .init(status: .error, message: error.localizedDescription)
                    }
                }
            }
            // Proxies: like tokens, only for our own agentbroker-cli running a command.
            var proxies: [(name: String, entry: Entry, config: ProxyConfig)] = []
            if !proxySpecs.isEmpty {
                guard mode == .inject else {
                    logRecord(.init(event: "request", peer: peer, req: req, decision: "rejected", detail: "proxy requested outside inject"))
                    return .init(status: .denied, message: "Proxies are only given to a command run by agentbroker-cli exec.")
                }
                for (name, service) in proxySpecs.sorted(by: { $0.key < $1.key }) {
                    let c = AgentMatcher.candidates(service, in: allowed).filter { e in
                        ProxyConfig.isProxy(s.db.base(of: e).flatMap { b -> Entry? in if case .shortcut = e.kind { b } else { nil } } ?? e)
                    }
                    guard c.count == 1 else {
                        let why = c.isEmpty ? "No proxy entry available to agents matches \"\(service)\" (it needs a Proxy URL field)." : "\"\(service)\" matches \(c.count) proxy entries; use Group.Title."
                        logRecord(.init(event: "request", peer: peer, req: req, decision: "not-found", detail: why))
                        return .init(status: .notFound, message: why)
                    }
                    let src = s.db.base(of: c[0]).flatMap { b -> Entry? in if case .shortcut = c[0].kind { b } else { nil } } ?? c[0]
                    do { proxies.append((name, c[0], try ProxyConfig(entry: src))) } catch {
                        logRecord(.init(event: "request", peer: peer, req: req, decision: "invalid", entries: [c[0].title], detail: error.localizedDescription))
                        return .init(status: .error, message: error.localizedDescription)
                    }
                }
            }
            // A grant covers exactly: requesting process chain, command, working directory,
            // and each variable name → entry/field.
            // …plus the program's file fingerprint and the PATH it runs with.
            // Grants are inject-only, so only verified inject requests need the fingerprint; it is
            // taken only for a regular file of sane size (never an arbitrary huge path).
            let programHash = mode == .inject ? (req.command?.first).flatMap(Self.programFingerprint) ?? "none" : "n/a"
            let grantKey = AgentGrants.Key(client: peer.chainPaths.joined(separator: " ← ") + " cwd=" + (req.cwd ?? "?")
                                            + " PATH=" + (req.env?["PATH"] ?? "?") + " prog=" + programHash,
                                           command: req.command ?? [],
                                           items: resolved.map { "\($0.name)=\($0.entry.uuid.uuidString):\($0.ref.field)" }.sorted())
            var how = "grant"
            // Minting always needs the user: grants never cover tokens, nor entries chosen in
            // the picker (the choice itself must be approved).
            if !(mode == .inject && tokens.isEmpty && proxies.isEmpty && picked.isEmpty && AgentGrants.shared.isGranted(grantKey)) {
                let items = resolved.map { ($0.name, $0.ref.field, $0.entry) }
                    + tokens.map { ($0.name, Self.tokenItemPrefix + $0.token.summary, $0.entry) }
                    + proxies.map { ($0.name, Self.proxyItemPrefix + $0.config.summary, $0.entry) }
                let focus = returnFocus
                returnFocus = nil   // ask() hands it back itself
                // Unlocked for this request just now: the approval needs only the Allow click.
                let afterUnlock = mode == .inject && peer.isBundledAgentHelper
                    && s.url.map { unlocked.contains($0.standardizedFileURL.path) } == true
                guard let decision = AgentAuthorization.ask(request: req, mode: mode, peer: peer, items: items, session: s,
                                                            returnFocus: focus, allowGrant: picked.isEmpty && proxies.isEmpty, afterUnlock: afterUnlock) else {
                    logRecord(.init(event: "request", peer: peer, req: req, decision: "denied", entries: resolved.map { $0.entry.title } + tokens.map { $0.entry.title } + proxies.map { $0.entry.title }))
                    return .init(status: .denied, message: "The user denied the request.")
                }
                how = decision.method
                // The database may have been locked while the prompt was open.
                guard !s.isLocked, s.lockGeneration == generation else {
                    logRecord(.init(event: "request", peer: peer, req: req, decision: "locked", detail: "locked during approval"))
                    return .init(status: .locked, message: "The database was locked.")
                }
                if let minutes = decision.grantMinutes, mode == .inject, tokens.isEmpty, proxies.isEmpty, picked.isEmpty { AgentGrants.shared.grant(grantKey, minutes: minutes) }
            }
            // Approved: entries chosen with "from now on" join the list agents may use.
            for (id, remember) in picked where remember && !AgentAccess.isAllowed(id, in: s) { AgentAccess.set(id, allowed: true, in: s) }
            guard !s.isLocked, s.lockGeneration == generation else { return .init(status: .locked, message: "The database was locked.") }
            var values: [String: String] = [:]
            for r0 in resolved {
                // Re-read the entry from the live database (never use values captured before the prompt).
                guard let fresh = s.entry(r0.entry.uuid) else { return .init(status: .notFound, message: "The entry no longer exists.") }
                // Re-check on the live entry: it (or an alias's base) may have become a token
                // source, or lost agent access, while the prompt was open.
                guard AutoFillShared.fillable(fresh, in: s.db), AgentAccess.isAllowed(fresh.uuid, in: s) || picked[fresh.uuid] != nil,
                      CredentialKinds.useOnly(fresh) == nil, s.db.base(of: fresh).flatMap(CredentialKinds.useOnly) == nil else {
                    logRecord(.init(event: "request", peer: peer, req: req, decision: "rejected", entries: [fresh.title], detail: "entry changed during approval"))
                    return .init(status: .denied, message: "\"\(fresh.title)\" changed while the request was open.")
                }
                let r = (name: r0.name, ref: r0.ref, entry: fresh)
                let src = s.db.base(of: r.entry).flatMap { b -> Entry? in if case .shortcut = r.entry.kind { b } else { nil } } ?? r.entry
                let value: String?
                if r.ref.field.lowercased() == "totp" {
                    value = try? TOTPSupport.parameters(for: r.entry, in: s.db)?.codeString(at: Date())
                } else {
                    value = AgentMatcher.value(r.ref.field, of: src, password: s.db.resolvedPassword(r.entry))
                }
                guard let v = value else {
                    logRecord(.init(event: "request", peer: peer, req: req, decision: "no-field", entries: [r.entry.title]))
                    return .init(status: .notFound, message: "\"\(r.entry.title)\" has no \(r.ref.field).")
                }
                values[r.name] = v
                s.noteAccess(r.entry.uuid)
            }
            logRecord(.init(event: "request", peer: peer, req: req, decision: "approved", method: how,
                            entries: resolved.map { $0.entry.title } + tokens.map { $0.entry.title } + proxies.map { $0.entry.title }))
            guard !tokens.isEmpty || !proxies.isEmpty else { return .init(status: .ok, values: values) }
            // Proxies, from the live entries: same configuration as approved, credential read now.
            var proxyJobs: [PendingMint.Proxy] = []
            for p in proxies {
                guard let fresh = s.entry(p.entry.uuid) else { return .init(status: .notFound, message: "The entry no longer exists.") }
                let src = s.db.base(of: fresh).flatMap { b -> Entry? in if case .shortcut = fresh.kind { b } else { nil } } ?? fresh
                guard AgentAccess.isAllowed(fresh.uuid, in: s), let cfg = try? ProxyConfig(entry: src), cfg == p.config else {
                    return .init(status: .denied, message: "\"\(fresh.title)\" changed while the request was open. Try again.")
                }
                let password = s.db.resolvedPassword(fresh)
                guard !password.isEmpty else { return .init(status: .notFound, message: "\"\(fresh.title)\" has no password for the proxy to send.") }
                let header = cfg.headerValue(username: src.username, password: password)
                let basic = Data("\(src.username):\(password)".utf8).base64EncodedString()
                proxyJobs.append(.init(name: p.name, entry: fresh.title, config: cfg, header: header,
                                       mask: [header, basic, password].sorted { $0.count > $1.count }))
                s.noteAccess(fresh.uuid)
            }
            // Mint after approval, from the live entries (never values captured before the prompt).
            var jobs: [PendingMint.Job] = []
            for t in tokens {
                guard let fresh = s.entry(t.entry.uuid) else { return .init(status: .notFound, message: "The entry no longer exists.") }
                let src = s.db.base(of: fresh).flatMap { b -> Entry? in if case .shortcut = fresh.kind { b } else { nil } } ?? fresh
                guard AgentAccess.isAllowed(fresh.uuid, in: s) || picked[fresh.uuid] != nil, TokenSource.isTokenSource(src) else {
                    return .init(status: .denied, message: "\"\(fresh.title)\" changed while the request was open.")
                }
                do {
                    let source = try TokenSource(entry: src, password: s.db.resolvedPassword(fresh))
                    // Bound to exactly what was approved: same configuration and credential.
                    guard source.fingerprint == t.fingerprint else {
                        return .init(status: .error, message: "\"\(fresh.title)\" changed while the request was open. Try again.")
                    }
                    jobs.append(.init(name: t.name, entry: fresh.title, source: source, token: t.token))
                } catch { return .init(status: .error, message: error.localizedDescription) }
                s.noteAccess(fresh.uuid)
            }
            let label = Self.tokenLabel(reason: req.reason, command: req.command, minutes: tokens.map(\.token.ttlMinutes).max() ?? 15)
            pendingMint = PendingMint(values: values, jobs: jobs, label: label, session: s, peer: peer, request: req, proxies: proxyJobs)
            return .init(status: .ok, message: Self.pendingMintMarker)
        }
    }
}

/// The requesting process and its ancestry (e.g. agentbroker-cli ← node ← Claude), shown to the user.
nonisolated struct PeerInfo: Sendable {
    let pid: pid_t
    let executable: String
    let chain: [String]
    /// Full executable paths of the process and its ancestors.
    let chainPaths: [String]
    /// Verified by code signature (audit token): our AutoFill extension, same team as this app.
    var isOurAutoFillExtension = false
    /// Whether the requester is still waiting for the answer (its connection is open).
    var isWaiting: @Sendable () -> Bool = { true }
    /// Verified by code identity (audit token cdhash == the bundled helper's): our agentbroker-cli.
    var isBundledAgentHelper = false
    /// Our agentbroker-browser-host (by cdhash), started by a validly signed browser.
    var isBrowserHost = false
    /// That browser, e.g. "Chrome" or "Edge".
    var browserName: String?

    /// Browsers allowed to start the native host: exact bundle identifier + signing team.
    /// (A team check alone would also admit the vendor's other programs, e.g. VS Code.)
    static let browsers: [(name: String, team: String, identifiers: [String])] = [
        ("Chrome", "EQHXZ8M8AV", ["com.google.Chrome", "com.google.Chrome.beta", "com.google.Chrome.dev", "com.google.Chrome.canary"]),
        ("Edge", "UBF8T346G9", ["com.microsoft.edgemac", "com.microsoft.edgemac.Beta", "com.microsoft.edgemac.Dev", "com.microsoft.edgemac.Canary"]),
        ("Brave", "KL8N8XSYF4", ["com.brave.Browser", "com.brave.Browser.beta", "com.brave.Browser.nightly"]),
        ("Firefox", "43AQ936H96", ["org.mozilla.firefox", "org.mozilla.firefoxdeveloperedition", "org.mozilla.nightly"]),
    ]

    /// The browser that started `pid`: its parent must be validly signed as one of `browsers`.
    static func verifiedBrowserParent(of pid: pid_t) -> String? {
        func parent(_ p: pid_t) -> pid_t? {
            var info = proc_bsdinfo()
            guard proc_pidinfo(p, PROC_PIDTBSDINFO, 0, &info, Int32(MemoryLayout<proc_bsdinfo>.size)) > 0 else { return nil }
            return pid_t(info.pbi_ppid)
        }
        // A parent of 1 means the original parent has gone (the child was re-parented).
        guard let ppid = parent(pid), ppid > 1 else { return nil }
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid: ppid] as CFDictionary, [], &code) == errSecSuccess,
              let code else { return nil }
        var found: String?
        outer: for b in browsers {
            for id in b.identifiers {
                var req: SecRequirement?
                let text = "identifier \"\(id)\" and anchor apple generic and certificate leaf[subject.OU] = \"\(b.team)\""
                guard SecRequirementCreateWithString(text as CFString, [], &req) == errSecSuccess, let req else { continue }
                if SecCodeCheckValidity(code, [], req) == errSecSuccess { found = b.name; break outer }
            }
        }
        // Still the same parent after the check (it didn't exit and get replaced meanwhile).
        guard found != nil, parent(pid) == ppid else { return nil }
        return found
    }

    /// True if the peer is exactly the agentbroker-cli binary shipped inside this app (same code
    /// directory hash), so its promise to inject rather than reveal can be trusted.
    static func verifyBundledAgent(_ token: audit_token_t) -> Bool { verifyBundledHelper(token, named: "agentbroker-cli") }

    /// True if the peer is exactly the named helper shipped in Contents/MacOS (same cdhash).
    static func verifyBundledHelper(_ token: audit_token_t, named name: String) -> Bool {
        let path = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/\(name)")
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(path as CFURL, [], &staticCode) == errSecSuccess, let staticCode,
              SecStaticCodeCheckValidity(staticCode, [], nil) == errSecSuccess else { return false }
        var sInfo: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &sInfo) == errSecSuccess,
              let want = (sInfo as? [String: Any])?[kSecCodeInfoUnique as String] as? Data else { return false }
        var tok = token
        let tokenData = Data(bytes: &tok, count: MemoryLayout<audit_token_t>.size)
        var guest: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: tokenData] as CFDictionary, [], &guest) == errSecSuccess,
              let guest, SecCodeCheckValidity(guest, [], nil) == errSecSuccess else { return false }
        var gStatic: SecStaticCode?
        guard SecCodeCopyStaticCode(guest, [], &gStatic) == errSecSuccess, let gStatic else { return false }
        var gInfo: CFDictionary?
        guard SecCodeCopySigningInformation(gStatic, SecCSFlags(rawValue: kSecCSSigningInformation), &gInfo) == errSecSuccess,
              let got = (gInfo as? [String: Any])?[kSecCodeInfoUnique as String] as? Data else { return false }
        return got == want
    }

    static let autoFillBundleID = "app.agentbroker.AgentBroker.AutoFill"

    /// True only if the peer is validly signed as our AutoFill extension by the same team as this app.
    static func verifyAutoFillExtension(_ token: audit_token_t) -> Bool {
        var selfCode: SecCode?
        guard SecCodeCopySelf([], &selfCode) == errSecSuccess, let selfCode else { return false }
        var staticSelf: SecStaticCode?
        guard SecCodeCopyStaticCode(selfCode, [], &staticSelf) == errSecSuccess, let staticSelf else { return false }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(staticSelf, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let team = (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String, !team.isEmpty else {
            return false // unsigned/ad-hoc build: no AutoFill peers accepted
        }
        var tok = token
        let tokenData = Data(bytes: &tok, count: MemoryLayout<audit_token_t>.size)
        var guest: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: tokenData] as CFDictionary, [], &guest) == errSecSuccess,
              let guest else { return false }
        let reqText = "identifier \"\(autoFillBundleID)\" and anchor apple generic and certificate leaf[subject.OU] = \"\(team)\""
        var req: SecRequirement?
        guard SecRequirementCreateWithString(reqText as CFString, [], &req) == errSecSuccess, let req else { return false }
        return SecCodeCheckValidity(guest, [], req) == errSecSuccess
    }

    init(pid: pid_t) {
        self.pid = pid
        func path(_ p: pid_t) -> String? {
            var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
            return proc_pidpath(p, &buf, UInt32(buf.count)) > 0 ? String(cString: buf) : nil
        }
        func parent(_ p: pid_t) -> pid_t? {
            var info = proc_bsdinfo()
            let n = proc_pidinfo(p, PROC_PIDTBSDINFO, 0, &info, Int32(MemoryLayout<proc_bsdinfo>.size))
            return n > 0 ? pid_t(info.pbi_ppid) : nil
        }
        executable = path(pid) ?? "pid \(pid)"
        var c: [String] = [], cp: [String] = [], p = pid
        for _ in 0..<6 {
            guard let ex = path(p) else { break }
            c.append(URL(fileURLWithPath: ex).lastPathComponent)
            cp.append(ex)
            guard let pp = parent(p), pp > 1 else { break }
            p = pp
        }
        chain = c
        chainPaths = cp
    }

    var summary: String { chain.joined(separator: " ← ") }
}

// MARK: - AutoFill through the same authorisation and log

struct PendingCreate {
    let site: String
    let siteLabel: String
    let username: String
    let session: DatabaseSession
    let request: AgentProtocol.Request
    let peer: PeerInfo
    var record: AuditRecord
}

extension AgentBridge {
    static let pendingCreateMarker = "pending-create"

    /// Handles a request and replies when done. Everything answers at once except
    /// "new login", which opens the Add Entry window and answers when it closes.
    func handle(_ req: AgentProtocol.Request, peer: PeerInfo, reply: @escaping @MainActor (AgentProtocol.Response) -> Void) {
        // Anything that may show a prompt or window goes through one first-in, first-out queue,
        // one at a time, and never while another dialog is open; everything else is answered
        // at once, even while a dialog is open.
        // A fill list or search from Safari or the browser extension while last session's
        // databases aren't open yet: it waits in the same queue while they're unlocked.
        let wantsOpen = [.autofillList, .autofillSearch].contains(req.op) && (peer.isOurAutoFillExtension || peer.isBrowserHost)
            && !AppController.knownClosed.isEmpty
        if wantsOpen || [.secrets, .gitCredential, .sshSign, .autofill, .autofillCode, .autofillCreate, .autofillSaveTOTP].contains(req.op) {
            promptQueue.append((req, peer, reply))
            pumpPrompts()
            return
        }
        serve(req, peer: peer, unlocked: [], reply: reply)
    }

    /// Starts the next queued prompt-producing request when none is running and no other
    /// dialog is open. The running one counts until it has replied (an Add Entry window or a
    /// token mint included), so nothing overtakes it.
    func pumpPrompts() {
        guard !promptBusy, !promptQueue.isEmpty else { return }
        guard NSApp.modalWindow == nil, !AgentAuthorization.inProgress else {
            // Another dialog (e.g. unlocking a database) is open: try again once it's gone.
            // (Main-queue blocks don't run during a modal, so this waits for it to close.)
            if !promptRetryScheduled {
                promptRetryScheduled = true
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
                    MainActor.assumeIsolated { AgentBridge.shared.promptRetryScheduled = false; AgentBridge.shared.pumpPrompts() }
                }
            }
            return
        }
        let (req, peer, reply) = promptQueue.removeFirst()
        guard peer.isWaiting() else {
            // The caller gave up (closed its connection): no prompt for nobody.
            reply(.init(status: .error, message: "The request was withdrawn."))
            SavedUnlock.onMainRunLoop { AgentBridge.shared.pumpPrompts() }
            return
        }
        promptBusy = true
        var replied = false
        openIfNeeded(req, peer: peer) { unlocked in AgentBridge.shared.serve(req, peer: peer, unlocked: unlocked) { resp in
            guard !replied else { return }
            replied = true
            reply(resp)
            AgentBridge.shared.promptBusy = false
            SavedUnlock.onMainRunLoop { AgentBridge.shared.pumpPrompts() }
        } }
    }

    /// Databases are opened when a request needs one that isn't open yet (with Touch ID if its
    /// password is remembered, else the unlock dialog), then the request carries on.
    func openIfNeeded(_ req: AgentProtocol.Request, peer: PeerInfo, then: @escaping @MainActor (_ unlocked: Set<String>) -> Void) {
        let closed = AppController.knownClosed
        guard !closed.isEmpty else { then([]); return }
        switch req.op {
        case .secrets, .gitCredential:
            // Only a request that could actually be served may open a database: our own
            // agent helper, with something requested, not claiming AutoFill.
            guard isEnabled, peer.isBundledAgentHelper, req.mode != .autofill,
                  !(req.refs ?? [:]).isEmpty || !(req.tokens ?? [:]).isEmpty || !(req.proxies ?? [:]).isEmpty || req.git != nil,
                  case .error = target(for: req) else { then([]); return }
            let pick: [(url: URL, readOnly: Bool)]
            if let want = req.database?.lowercased(), !want.isEmpty {
                // By file name or path, or by the database's own name as remembered from when
                // it was last open (it's inside the encrypted file).
                pick = closed.filter { [$0.url.lastPathComponent.lowercased(), $0.url.deletingPathExtension().lastPathComponent.lowercased(),
                                        $0.url.path.lowercased(), DatabaseNames.name(for: $0.url).lowercased()].contains(want) }
            } else if let path = Self.defaultDatabasePath {
                pick = closed.filter { $0.url.path == path }
            } else if AppController.shared.windows.isEmpty, closed.count == 1 {
                pick = closed
            } else { pick = [] }
            guard !pick.isEmpty else { then([]); return }
            func openPaths() -> Set<String> { Set(AppController.shared.windows.compactMap { $0.session.url?.standardizedFileURL.path }) }
            let before = openPaths()
            AppController.shared.ensureOpen(pick, quietly: true, requester: peer.summary) {
                // You just proved you're here to unlock these for this very request.
                then(openPaths().subtracting(before))
            }
        case .autofillList, .autofillSearch:
            guard (peer.isOurAutoFillExtension && autoFillEnabled) || (peer.isBrowserHost && Self.browserExtensionEnabled) else { then([]); return }
            let before = AppController.shared.windows.count
            let who = peer.isBrowserHost ? String(format: L("the %@ extension"), peer.browserName ?? L("browser")) : L("Safari AutoFill")
            AppController.shared.ensureOpen(closed, quietly: true, requester: who) {
                // Unlocked just now for this fill: its approval needn't ask for Touch ID again.
                if AppController.shared.windows.count > before, let src = AgentAuthorization.source(of: peer) {
                    AgentAuthorization.justUnlocked = (src, Date().addingTimeInterval(60))
                }
                then([])
            }
        default:
            then([])
        }
    }

    /// `unlocked`: databases unlocked on demand for this very request.
    private func serve(_ req: AgentProtocol.Request, peer: PeerInfo, unlocked: Set<String>, reply: @escaping @MainActor (AgentProtocol.Response) -> Void) {        if req.op == .revokeTokens {
            // Only our own agentbroker-cli, and only with the handle it was given.
            guard peer.isBundledAgentHelper, let h = req.handle else { reply(.init(status: .denied, message: "Not allowed.")); return }
            MintedTokens.shared.revoke(handle: h, why: "command finished") { reply(.init(status: .ok)) }
            return
        }
        let resp = handle(req, peer: peer, unlocked: unlocked)
        if resp.message == Self.pendingMintMarker, let m = pendingMint {
            pendingMint = nil
            runMint(m, reply: reply)
            return
        }
        guard resp.message == Self.pendingCreateMarker, let p = pendingCreate else { reply(resp); return }
        pendingCreate = nil
        runCreate(p, reply: reply)
    }

    /// "New login for <site>": opens the database's Add Entry window, filled in with the site,
    /// username and a generated password. Saving it adds the entry and fills the page.
    private func runCreate(_ p: PendingCreate, reply: @escaping @MainActor (AgentProtocol.Response) -> Void) {
        var rec = p.record
        let s = p.session
        guard !AgentAuthorization.inProgress,
              let wc = AppController.shared.windows.first(where: { $0.session === s }), let w = wc.window else {
            reply(.init(status: .denied, message: "AgentBroker is busy with another request.")); return
        }
        AgentAuthorization.inProgress = true
        let previous = NSWorkspace.shared.frontmostApplication
        let prefs = s.prefs
        var e = Entry(title: p.site.hasPrefix("www.") ? String(p.site.dropFirst(4)) : p.site)
        e.url = "https://" + p.site
        e.username = !p.username.isEmpty ? p.username : (prefs.bool("UseDefaultUser") ? prefs.string("DefaultUsername") : "")
        e.password = (try? PasswordGenerator.generate(prefs.defaultPolicy, databaseSymbols: prefs.string("DefaultSymbols"))) ?? ""
        if prefs.bool("SavePasswordHistory") { e.passwordHistory = PasswordHistory(enabled: true, maxEntries: prefs.int("NumPWHistoryDefault")) }
        NSApp.activate(ignoringOtherApps: true)
        w.makeKeyAndOrderFront(nil)
        EntryEditorPanel.present(on: w, session: s, entry: e, isNew: true) { saved in
            AgentAuthorization.inProgress = false
            if let previous, previous != NSRunningApplication.current, !previous.isTerminated {
                NSApp.yieldActivation(to: previous)
                previous.activate()
            }
            rec.database = s.displayName
            guard let saved, !s.isLocked else {
                rec.decision = "denied"; AgentAudit.shared.record(rec)
                reply(.init(status: .denied, message: "The user cancelled.")); return
            }
            s.perform(L("Add Entry"), touched: [saved.uuid]) { $0.update(saved) }
            wc.reveal(saved.uuid)
            rec.entries = [saved.group.isEmpty ? saved.title : saved.group + "." + saved.title]
            // An alias or shortcut would hand over an existing entry's password: that needs the
            // same approval as any fill.
            if saved.kind != .normal {
                let base = s.db.base(of: saved)
                let label = p.siteLabel + "  ⚠︎ " + String(format: L("uses the password of “%@”"), base?.title ?? "?")
                guard AgentAuthorization.ask(request: p.request, mode: .autofill, peer: p.peer,
                                             items: [(label, "username and password", saved)], session: s) != nil,
                      !s.isLocked, let fresh = s.entry(saved.uuid) else {
                    rec.decision = "created, not released"; rec.detail = "alias/shortcut: release not approved"
                    AgentAudit.shared.record(rec)
                    reply(.init(status: .denied, message: "The entry was saved, but its password wasn't released.")); return
                }
                rec.detail = "alias/shortcut: release approved"
                rec.decision = "created"
                AgentAudit.shared.record(rec)
                let src = s.db.base(of: fresh).flatMap { b -> Entry? in if case .shortcut = fresh.kind { b } else { nil } } ?? fresh
                reply(.init(status: .ok, values: ["username": src.username, "password": s.db.resolvedPassword(fresh)])); return
            }
            rec.decision = "created"
            AgentAudit.shared.record(rec)
            reply(.init(status: .ok, values: ["username": saved.username, "password": s.db.resolvedPassword(saved)]))
        }
    }

    /// Browser extension (Chrome/Edge) opt-in; off by default.
    static var browserExtensionEnabled: Bool {
        get { AppPrefs.shared.boolDefault("BrowserExtensionEnabled", false) }
        set { AppPrefs.shared.set("BrowserExtensionEnabled", newValue); AgentBridge.shared.startIfEnabled() }
    }

    /// Open, unlocked databases to serve AutoFill from: the AutoFill database first.
    private func autoFillSessions() -> [DatabaseSession] {
        let open = AppController.shared.windows.map(\.session).filter { !$0.isLocked }
        let preferred = AutoFillManager.shared.databasePath
        return open.filter { $0.url?.path == preferred } + open.filter { $0.url?.path != preferred }
    }

    private static func key(_ s: DatabaseSession) -> String { s.url?.path ?? s.displayName }

    /// AutoFill requests from the Safari credential provider extension or the Chrome/Edge
    /// extension's native host. Lists candidates without secrets (from every open, unlocked
    /// database), releases one entry's username + password only after the same per-request
    /// approval, and creates new logins only when the user confirms them.
    func handleAutoFill(_ req: AgentProtocol.Request, peer: PeerInfo) -> AgentProtocol.Response {
        let event: String = switch req.op {
        case .autofillList: "autofill-list"
        case .autofillSearch: "autofill-search"
        case .autofillCreate: "autofill-create"
        case .autofillCode: "autofill-code"
        case .autofillSaveTOTP: "autofill-save-2fa-key"
        default: "autofill"
        }
        var rec = AuditRecord(event: event, peer: peer, req: req)
        rec.source = peer.isBrowserHost ? "browser" : "autofill"
        rec.refs = req.hosts
        if peer.isBrowserHost { rec.client = "\(peer.browserName ?? "Browser") extension" }
        guard peer.isOurAutoFillExtension || peer.isBrowserHost else {
            rec.decision = "rejected"; rec.detail = "requester is not a signed AgentBroker AutoFill component"
            AgentAudit.shared.record(rec)
            return .init(status: .denied, message: "AutoFill requests are only accepted from AgentBroker's own AutoFill extensions.")
        }
        if peer.isBrowserHost && !Self.browserExtensionEnabled {
            rec.decision = "rejected"; rec.detail = "browser extension is turned off"
            AgentAudit.shared.record(rec)
            return .init(status: .denied, message: "The browser extension is turned off in AgentBroker (Manage › Browser Extension…).")
        }
        // Safari: only when AutoFill is set up (otherwise the extension unlocks its own copy).
        if peer.isOurAutoFillExtension && !autoFillEnabled { return .init(status: .locked, message: "not set up") }
        let sessions = autoFillSessions()
        guard !sessions.isEmpty else {
            return .init(status: .locked, message: "Open and unlock a database in AgentBroker.")
        }
        let hosts = req.hosts ?? []
        // Browser requests show the full origin (scheme and port too), and warn on plain http.
        var siteLabel = hosts.joined(separator: ", ")
        if peer.isBrowserHost {
            let origin = req.origin ?? siteLabel
            siteLabel = origin + " " + String(format: L("(as reported by %@)"), peer.browserName ?? "the browser")
            if origin.hasPrefix("http://") { siteLabel += "  ⚠︎ " + L("not a secure (https) page") }
        }

        func resolved(_ s: DatabaseSession, _ e: Entry) -> Entry {
            s.db.base(of: e).flatMap { b -> Entry? in if case .shortcut = e.kind { b } else { nil } } ?? e
        }
        func info(_ s: DatabaseSession, _ e: Entry) -> AgentProtocol.ServiceInfo {
            let r = resolved(s, e)
            var i = AgentProtocol.ServiceInfo(id: e.uuid.uuidString, name: e.title, group: e.group, url: r.url,
                                              username: r.username,
                                              fields: ["username", "password"] + (TOTPSupport.parameters(for: e, in: s.db) != nil ? ["totp"] : []))
            i.database = Self.key(s)
            i.databaseName = s.displayName
            i.databaseColour = DatabaseColours.colour(for: s.url).hex
            return i
        }

        switch req.op {
        case .autofillSearch:
            // The user typed a search: names, usernames and sites only (never secrets),
            // capped, and every search is logged.
            let q = (req.query ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard q.count >= 2 else { return .init(status: .ok, services: []) }
            var hits: [AgentProtocol.ServiceInfo] = []
            for s in sessions {
                hits += s.db.entries.filter { AutoFillShared.fillable($0, in: s.db) }.map { info(s, $0) }
                    .filter { [$0.name, $0.group, $0.username, $0.url].contains { $0.lowercased().contains(q) } }
                    .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            }
            hits = Array(hits.prefix(25))
            rec.decision = "listed"; rec.detail = "search “\(q)”: \(hits.count) entries"
            rec.database = sessions.map(\.displayName).joined(separator: ", ")
            AgentAudit.shared.record(rec)
            return .init(status: .ok, services: hits)

        case .autofillList:
            // Only entries matching the requesting site; never the whole database.
            var list: [AgentProtocol.ServiceInfo] = []
            for s in sessions { list += AutoFillShared.matches(s.db, serviceHosts: hosts).map { info(s, $0) } }
            rec.decision = "listed"; rec.detail = "\(list.count) matching entries"
            rec.database = sessions.map(\.displayName).joined(separator: ", ")
            AgentAudit.shared.record(rec)
            return .init(status: .ok, services: list)

        case .autofillCreate:
            guard let site = hosts.first, !site.isEmpty else { return .init(status: .error, message: "No website to create a login for.") }
            let writable = sessions.filter { !$0.isReadOnly }
            guard let target = writable.first else {
                rec.decision = "failed"; rec.detail = "no writable database open"; AgentAudit.shared.record(rec)
                return .init(status: .locked, message: "Open a database that isn't read-only in AgentBroker.")
            }
            // Answered asynchronously: the Add Entry window stays open while the user edits.
            pendingCreate = PendingCreate(site: site, siteLabel: siteLabel, username: req.username ?? "", session: target,
                                          request: req, peer: peer, record: rec)
            return .init(status: .ok, message: Self.pendingCreateMarker)

        case .autofillCode:
            // A one-time code. Straight after an approved login fill for the same entry (two
            // minutes), no second prompt; otherwise the same approval as a fill.
            guard let id = req.entryID.flatMap(UUID.init(uuidString:)) else { return .init(status: .notFound, message: "No such entry.") }
            let found = sessions.filter { s in s.entry(id) != nil && (req.database == nil || Self.key(s) == req.database) }
            guard let s = found.first, let e = s.entry(id), AutoFillShared.fillable(e, in: s.db),
                  let params = TOTPSupport.parameters(for: e, in: s.db) else {
                return .init(status: .notFound, message: "That entry has no one-time code.")
            }
            rec.database = s.displayName
            let title = e.group.isEmpty ? e.title : e.group + "." + e.title
            rec.entries = [title]
            let matchesSite = AutoFillShared.matches(s.db, serviceHosts: hosts).contains(where: { $0.uuid == e.uuid })
            if !matchesSite { rec.detail = "entry doesn't match the requesting site" }
            if let f = recentFills[e.uuid], Date().timeIntervalSince(f.time) < 120, matchesSite,
               f.source == AgentAuthorization.source(of: peer), f.generation == s.lockGeneration,
               // Safari's list sends the page's host, its QuickType bar the saved one: same site.
               f.hosts.contains(where: { a in hosts.contains { b in a == b || a.hasSuffix("." + b) || b.hasSuffix("." + a) } }) {
                rec.method = "within 2 minutes of an approved fill"
            } else {
                let generation = s.lockGeneration
                let site = siteLabel + (matchesSite ? "" : "  ⚠︎ " + String(format: L("this login is saved for %@"), AutoFillShared.host(resolved(s, e).url) ?? L("no website")))
                guard let decision = AgentAuthorization.ask(request: req, mode: .autofill, peer: peer,
                                                            items: [(site, "one-time code", e)], session: s) else {
                    rec.decision = "denied"; AgentAudit.shared.record(rec)
                    return .init(status: .denied, message: "The user denied the request.")
                }
                guard !s.isLocked, s.lockGeneration == generation else {
                    rec.decision = "locked"; AgentAudit.shared.record(rec)
                    return .init(status: .locked, message: "locked")
                }
                rec.method = decision.method
                // A retry (a code typed too late, a 2FA set-up page) within two minutes of this
                // approval, for the same site, needn't ask again; the window doesn't slide.
                if matchesSite, let src = AgentAuthorization.source(of: peer) {
                    recentFills[e.uuid] = (Date(), src, hosts, s.lockGeneration)
                }
            }
            guard let code = try? params.codeString(at: Date()) else { return .init(status: .error, message: "The one-time code key is invalid.") }
            rec.decision = "approved"; AgentAudit.shared.record(rec)
            return .init(status: .ok, values: ["code": code])

        case .autofillSaveTOTP:
            return saveTOTP(req, peer: peer, sessions: sessions, siteLabel: siteLabel, rec: rec)

        default:
            guard let id = req.entryID.flatMap(UUID.init(uuidString:)) else { return .init(status: .notFound, message: "No such entry.") }
            let candidates = sessions.filter { s in s.entry(id) != nil && (req.database == nil || Self.key(s) == req.database) }
            guard let s = candidates.first, let e = s.entry(id) else { return .init(status: .notFound, message: "No such entry.") }
            rec.database = s.displayName
            let title = e.group.isEmpty ? e.title : e.group + "." + e.title
            let generation = s.lockGeneration
            // A login saved for another site may be filled (found by searching), but the
            // approval says so plainly and the log records it.
            let matchesSite = AutoFillShared.matches(s.db, serviceHosts: hosts).contains(where: { $0.uuid == e.uuid })
            if !matchesSite { rec.detail = "entry doesn't match the requesting site" }
            let savedFor = AutoFillShared.host(resolved(s, e).url) ?? L("no website")
            let site = siteLabel + (matchesSite ? "" : "  ⚠︎ " + String(format: L("this login is saved for %@"), savedFor))
            guard let decision = AgentAuthorization.ask(request: req, mode: .autofill, peer: peer,
                                                        items: [(site, "username and password", e)], session: s) else {
                rec.decision = "denied"; rec.entries = [title]; AgentAudit.shared.record(rec)
                return .init(status: .denied, message: "The user denied the request.")
            }
            guard !s.isLocked, s.lockGeneration == generation, let e = s.entry(id) else {
                rec.decision = "locked"; rec.entries = [title]; AgentAudit.shared.record(rec)
                return .init(status: .locked, message: "locked")
            }
            guard AutoFillShared.fillable(e, in: s.db) else {
                rec.decision = "rejected"; rec.entries = [title]; rec.detail = "token source"; AgentAudit.shared.record(rec)
                return .init(status: .denied, message: "That entry is a token source and can't be filled.")
            }
            let r = resolved(s, e)
            s.noteAccess(e.uuid)
            if matchesSite, let src = AgentAuthorization.source(of: peer) {   // its one-time code may follow without a second prompt
                recentFills[e.uuid] = (Date(), src, hosts, s.lockGeneration)
            }
            rec.decision = "approved"; rec.method = decision.method; rec.entries = [title]
            AgentAudit.shared.record(rec)
            return .init(status: .ok, values: ["username": r.username, "password": s.db.resolvedPassword(e)])
        }
    }
}

extension AgentBridge {
    /// "Save two-factor key": a setup key from a site's 2FA page (the browser extension reads
    /// it from the page, Safari's panel from a copied QR code) saved to the login the user
    /// chose, after they confirm here. Replies with the first code, to finish the set-up.
    fileprivate func saveTOTP(_ req: AgentProtocol.Request, peer: PeerInfo, sessions: [DatabaseSession],
                              siteLabel: String, rec: AuditRecord) -> AgentProtocol.Response {
        var rec = rec
        guard let id = req.entryID.flatMap(UUID.init(uuidString:)) else { return .init(status: .notFound, message: "No such entry.") }
        let setup: TOTPSetup
        do { setup = try TOTPSetup.parse(req.setupKey ?? "") } catch {
            rec.decision = "rejected"; rec.detail = "not a setup key"; AgentAudit.shared.record(rec)
            return .init(status: .error, message: SetupKeyReader.explain(error))
        }
        let found = sessions.filter { s in s.entry(id) != nil && (req.database == nil || Self.key(s) == req.database) }
        guard let s = found.first, let picked = s.entry(id), AutoFillShared.fillable(picked, in: s.db) else {
            return .init(status: .notFound, message: "No such entry.")
        }
        // A shortcut's key is its base entry's.
        let target: Entry = { if case .shortcut = picked.kind, let b = s.db.base(of: picked) { return b }; return picked }()
        let title = target.group.isEmpty ? target.title : target.group + "." + target.title
        rec.database = s.displayName; rec.entries = [title]
        guard !s.isReadOnly else {
            rec.decision = "failed"; rec.detail = "database is read-only"; AgentAudit.shared.record(rec)
            return .init(status: .denied, message: "That database is open read-only in AgentBroker.")
        }
        let hosts = req.hosts ?? []
        let matchesSite = AutoFillShared.matches(s.db, serviceHosts: hosts).contains { $0.uuid == picked.uuid }
        guard !AgentAuthorization.inProgress else { return .init(status: .denied, message: "AgentBroker is busy with another request.") }

        // Confirm, over whatever app you're in.
        AgentAuthorization.inProgress = true
        let previous = NSWorkspace.shared.frontmostApplication
        defer { AgentAuthorization.inProgress = false; AgentAuthorization.restoreFocus(previous) }
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = String(format: L("Save the two-factor key to “%@”?"), target.title)
        var info = [String(format: L("%@ is setting up two-factor sign-in. AgentBroker will make this login’s one-time codes from now on."), siteLabel),
                    L("Login") + ": " + [title, target.username].filter { !$0.isEmpty }.joined(separator: " — ") + " (" + s.displayName + ")"]
        let fromKey = [setup.issuer, setup.account, setup.parameters.digits != 6 ? String(format: L("%d-digit codes"), setup.parameters.digits) : nil]
            .compactMap { $0 }.joined(separator: " · ")
        if !fromKey.isEmpty { info.append(L("From the setup key") + ": " + fromKey) }
        if !matchesSite { info.append("⚠︎ " + String(format: L("this login is saved for %@"), AutoFillShared.host(target.url) ?? L("no website"))) }
        if !target.twoFactorKey.isEmpty {
            info.append("⚠︎ " + L("This login already has a two-factor key. Saving replaces it: codes from the old key stop working here. Only do this if you’re setting up two-factor sign-in again."))
        }
        alert.informativeText = info.joined(separator: "\n\n")
        alert.addButton(withTitle: L("Save Key"))
        alert.addButton(withTitle: L("Cancel"))
        if !target.twoFactorKey.isEmpty {
            // Replacing a working key: Return mustn't do it.
            alert.buttons[0].hasDestructiveAction = true
            alert.buttons[0].keyEquivalent = ""
            alert.buttons[1].keyEquivalent = "\r"
        }
        alert.layout()
        alert.window.level = .modalPanel
        alert.window.hidesOnDeactivate = false
        alert.window.collectionBehavior.insert(.canJoinAllSpaces)
        alert.window.orderFrontRegardless()
        // Withdrawn if the requester gives up (Cancel in the panel).
        let watch = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { _ in
            MainActor.assumeIsolated { if !peer.isWaiting() { NSApp.abortModal() } }
        }
        RunLoop.main.add(watch, forMode: .modalPanel)
        let timeout = Timer.scheduledTimer(withTimeInterval: 120, repeats: false) { _ in MainActor.assumeIsolated { NSApp.abortModal() } }
        RunLoop.main.add(timeout, forMode: .modalPanel)
        let answer = alert.runModal()
        watch.invalidate(); timeout.invalidate()
        guard answer == .alertFirstButtonReturn else {
            rec.decision = "denied"; AgentAudit.shared.record(rec)
            return .init(status: .denied, message: "The user cancelled.")
        }
        guard !s.isLocked, var fresh = s.entry(target.uuid) else {
            rec.decision = "locked"; AgentAudit.shared.record(rec)
            return .init(status: .locked, message: "locked")
        }
        fresh.setTOTP(setup.parameters)
        s.perform(L("Set Authenticator Secret"), touched: [fresh.uuid]) { $0.update(fresh) }
        rec.decision = "saved"
        rec.detail = [matchesSite ? nil : "entry doesn't match the requesting site",
                      target.twoFactorKey.isEmpty ? nil : "replaced an existing key"].compactMap { $0 }.joined(separator: "; ").nilIfEmpty
        AgentAudit.shared.record(rec)
        // The code that finishes the set-up, and a retry within two minutes, without another prompt.
        if matchesSite, let src = AgentAuthorization.source(of: peer) {
            recentFills[picked.uuid] = (Date(), src, hosts, s.lockGeneration)
        }
        guard let code = try? setup.parameters.codeString(at: Date()) else { return .init(status: .ok) }
        return .init(status: .ok, values: ["code": code])
    }
}

// MARK: - Grants (opt-in, inject-only, exact client+command+items, short-lived)

@MainActor
final class AgentGrants: ObservableObject {
    static let shared = AgentGrants()
    struct Key: Hashable { let client: String; let command: [String]; let items: [String] }
    @Published private(set) var grants: [Key: Date] = [:]

    var allowed: Bool { AppPrefs.shared.boolDefault("AgentGrantsEnabled", false) }

    func isGranted(_ k: Key) -> Bool {
        guard allowed, let until = grants[k] else { return false }
        if until < Date() { grants[k] = nil; return false }
        return true
    }
    func grant(_ k: Key, minutes: Int) { grants[k] = Date().addingTimeInterval(TimeInterval(min(minutes, 15) * 60)) }
    func revoke(_ k: Key) { grants[k] = nil; AgentAudit.shared.record(.init(event: "grant-revoked")) }
    func revokeAll() { if !grants.isEmpty { grants = [:]; AgentAudit.shared.record(.init(event: "grants-cleared")) } }
    /// Drops every grant that covers the entry (its access was removed).
    func revoke(entry id: UUID) {
        let mark = "=" + id.uuidString + ":"
        let gone = grants.keys.filter { $0.items.contains { $0.contains(mark) } }
        guard !gone.isEmpty else { return }
        for k in gone { grants[k] = nil }
        AgentAudit.shared.record(.init(event: "grant-revoked"))
    }
}

// MARK: - Which entries agents may use (app-side list; the database file is unchanged)

@MainActor
enum AgentAccess {
    private static func key(_ s: DatabaseSession) -> String { "AgentAccess." + (s.db.fileUUID?.hex32 ?? s.url?.path ?? "") }

    static func allowedIDs(_ s: DatabaseSession) -> Set<UUID> {
        Set((UserDefaults.standard.stringArray(forKey: key(s)) ?? []).compactMap(UUID.init(uuidString:)))
    }
    static func allowedEntries(in s: DatabaseSession) -> [Entry] {
        let ids = allowedIDs(s)
        return s.db.entries.filter { ids.contains($0.uuid) }
    }
    static func isAllowed(_ id: UUID, in s: DatabaseSession) -> Bool { allowedIDs(s).contains(id) }
    static func set(_ id: UUID, allowed: Bool, in s: DatabaseSession) {
        var ids = allowedIDs(s)
        if allowed { ids.insert(id) } else { ids.remove(id); AgentGrants.shared.revoke(entry: id) }
        UserDefaults.standard.set(ids.map(\.uuidString).sorted(), forKey: key(s))
        AgentAudit.shared.record(.init(event: allowed ? "access-granted" : "access-removed", entries: [s.entry(id)?.title ?? id.uuidString]))
    }
}

private extension String { var nilIfEmpty: String? { isEmpty ? nil : self } }


/// Runs off the main thread: authenticates the peer, reads one request line,
/// hands it to the bridge on the main actor, writes the reply.
nonisolated final class AgentConnectionHandler: @unchecked Sendable {
    let queue: DispatchQueue
    init(queue: DispatchQueue) { self.queue = queue }

    func handle(_ c: Int32) {
        queue.async { @Sendable in self.serve(c) }
    }

    private static let slots = DispatchSemaphore(value: 8)   // at most 8 connections in flight

    private func serve(_ c: Int32) {
        // Bounded admission: refuse rather than queue unboundedly.
        guard Self.slots.wait(timeout: .now()) == .success else { close(c); return }
        defer { Self.slots.signal() }
        // A client must send its request promptly.
        var tv = timeval(tv_sec: 5, tv_usec: 0)
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        // Same user only.
        var uid: uid_t = 0, gid: gid_t = 0
        guard getpeereid(c, &uid, &gid) == 0, uid == getuid() else { close(c); return }
        var pid: pid_t = 0
        var len = socklen_t(MemoryLayout<pid_t>.size)
        getsockopt(c, SOL_LOCAL, LOCAL_PEERPID, &pid, &len)
        var token = audit_token_t()
        var tlen = socklen_t(MemoryLayout<audit_token_t>.size)
        let haveToken = getsockopt(c, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &tlen) == 0
        // The whole request must arrive within 5 seconds (a byte at a time doesn't extend it),
        // so slow clients can't hold the connection slots.
        let deadline = Date().addingTimeInterval(5)
        var buf = Data(), chunk = [UInt8](repeating: 0, count: 4096)
        while buf.count < 1_000_000 {
            let left = deadline.timeIntervalSinceNow
            guard left > 0 else { close(c); return }
            var step = timeval(tv_sec: Int(left), tv_usec: Int32((left - floor(left)) * 1_000_000))
            setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &step, socklen_t(MemoryLayout<timeval>.size))
            let n = read(c, &chunk, chunk.count)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { break }
            buf.append(contentsOf: chunk[0..<n])
            if chunk[0..<n].contains(0x0a) { break }
        }
        guard let nl = buf.firstIndex(of: 0x0a) else { close(c); return }
        buf = buf[..<nl]
        let req = try? JSONDecoder().decode(AgentProtocol.Request.self, from: buf)
        var peer = PeerInfo(pid: pid)
        // A request queued behind a prompt is dropped if its caller has given up meanwhile.
        let fd = c
        peer.isWaiting = {
            var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            guard poll(&p, 1, 0) > 0 else { return true }
            if p.revents & Int16(POLLHUP | POLLERR | POLLNVAL) != 0 { return false }
            var b: UInt8 = 0
            return recv(fd, &b, 1, MSG_PEEK | MSG_DONTWAIT) != 0
        }
        peer.isOurAutoFillExtension = haveToken && PeerInfo.verifyAutoFillExtension(token)
        peer.isBundledAgentHelper = haveToken && PeerInfo.verifyBundledAgent(token)
        if haveToken && PeerInfo.verifyBundledHelper(token, named: "agentbroker-browser-host"),
           let browser = PeerInfo.verifiedBrowserParent(of: pid) {
            peer.isBrowserHost = true; peer.browserName = browser
        }
        let sem = DispatchSemaphore(value: 0)
        final class Box: @unchecked Sendable { var data = Data() }
        let box = Box()
        // On the main run loop in modal modes too: a request that arrives while a dialog is open
        // (unlocking a database, an alert) is answered instead of waiting for it to close.
        SavedUnlock.onMainRunLoop {
            do {
                guard let req else {
                    box.data = (try? AgentProtocol.encode(AgentProtocol.Response(status: .error, message: "bad request"))) ?? Data()
                    sem.signal(); return
                }
                AgentBridge.shared.handle(req, peer: peer) { resp in
                    box.data = (try? AgentProtocol.encode(resp)) ?? Data()
                    sem.signal()
                }
            }
        }
        sem.wait()
        _ = box.data.withUnsafeBytes { write(c, $0.baseAddress, $0.count) }
        close(c)
    }
}
