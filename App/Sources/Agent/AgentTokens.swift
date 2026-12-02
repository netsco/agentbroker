import Foundation
import AgentBrokerCore

/// An approved request whose tokens are still to be minted.
struct PendingMint {
    struct Job { let name: String; let entry: String; let source: TokenSource; let token: ResolvedToken }
    /// A local proxy to open: its URL goes into `name`.
    struct Proxy { let name: String; let entry: String; let config: ProxyConfig; let header: String; let mask: [String] }
    let values: [String: String]
    let jobs: [Job]
    let label: String
    let session: DatabaseSession
    let peer: PeerInfo
    let request: AgentProtocol.Request
    var proxies: [Proxy] = []
    /// The process whose exit ends the tokens (default: the requester).
    var watchPID: pid_t? = nil
}

extension AgentBridge {
    static let pendingMintMarker = "pending-mint"
    /// Marks a prompt item as a token to mint (the rest is its summary).
    static let tokenItemPrefix = "token:"
    /// Marks a prompt item as a proxy (the rest is its summary).
    static let proxyItemPrefix = "proxy:"

    /// The token's name at the provider (its dashboard lists it): who made it, why, for what
    /// program, and until when, e.g. "AgentBroker AI agent · Update DNS for netsco.co.uk ·
    /// wrangler · until 30 Nov 09:53". Fits Linode's 100-character limit.
    static func tokenLabel(reason: String?, command: [String]?, minutes: Int, now: Date = Date()) -> String {
        let f = DateFormatter(); f.dateFormat = "d MMM HH:mm"
        let until = "until " + f.string(from: now.addingTimeInterval(TimeInterval(minutes * 60)))
        var prog = command?.first.map { URL(fileURLWithPath: $0).lastPathComponent } ?? ""
        // "sh -c …" says nothing: name what the shell runs instead.
        if ["sh", "bash", "zsh"].contains(prog), let script = command?.dropFirst(2).first {
            prog = script.split(whereSeparator: \.isWhitespace).first.map(String.init) ?? prog
        }
        let head = "AgentBroker AI agent", tail = [prog, until].filter { !$0.isEmpty }.joined(separator: " · ")
        let room = 100 - head.count - tail.count - 6
        var why = (reason ?? "").replacingOccurrences(of: "\n", with: " ").trimmingCharacters(in: .whitespaces)
        if why.count > room { why = String(why.prefix(max(room - 1, 0))) + "…" }
        return [head, why, tail].filter { !$0.isEmpty }.joined(separator: " · ")
    }

    /// Mints every token off the main thread, then replies. If any fails, the ones already
    /// made are revoked and nothing is handed out.
    func runMint(_ m: PendingMint, reply: @escaping @MainActor (AgentProtocol.Response) -> Void) {
        let generation = m.session.lockGeneration
        func stillOpen() -> Bool { !m.session.isLocked && m.session.lockGeneration == generation && m.session.document != nil }
        // Registered before the first mint, and each token as soon as it exists, so lock,
        // close, quit and the requester exiting all reach it even mid-batch.
        let handle = MintedTokens.shared.reserve(session: m.session, pid: m.watchPID ?? m.peer.pid)
        Task { @MainActor in
            var values = m.values
            var failure: String?
            // Proxies open first; they close with the handle like tokens are revoked.
            for p in m.proxies where stillOpen() {
                // Opened only while the handle is live (same main-actor turn as the check), so a
                // requester that has already exited can't leave a session nobody will close.
                guard MintedTokens.shared.isLive(handle) else { failure = "The request ended before the proxy opened."; break }
                do {
                    let url = try AgentProxyServer.shared.open(config: p.config, header: p.header, mask: p.mask, entry: p.entry,
                                                               database: m.session.displayName, handle: handle)
                    values[p.name] = url
                    var r = AuditRecord(event: "proxy-opened", peer: m.peer, req: m.request, decision: "approved", entries: [p.entry], detail: p.config.summary)
                    r.database = m.session.displayName
                    AgentAudit.shared.record(r)
                } catch { failure = "\(p.entry): \(error.localizedDescription)"; break }
            }
            for job in m.jobs where failure == nil {
                guard stillOpen() else { failure = "The database was locked or closed."; break }
                do {
                    let t = try await TokenMinter.mint(job.source, job.token, label: m.label)
                    var r = AuditRecord(event: "token-minted", peer: m.peer, req: m.request, decision: "approved", entries: [job.entry],
                                        detail: job.token.summary + (t.id.map { " · id \($0)" } ?? ""))
                    r.database = m.session.displayName
                    AgentAudit.shared.record(r)
                    guard MintedTokens.shared.append(handle, .init(entry: job.entry, summary: job.token.summary, token: t, session: m.session)) else {
                        // Revoked meanwhile (lock, close, requester gone): revoke this one too.
                        MintedTokens.shared.revokeNow(.init(entry: job.entry, summary: job.token.summary, token: t, session: m.session), why: "request ended while minting")
                        failure = "The request ended while the token was being made."; break
                    }
                    values[job.name] = t.value
                } catch {
                    failure = "\(job.entry): \(error.localizedDescription)"
                    break
                }
            }
            if failure == nil, !stillOpen() { failure = "The database was locked or closed." }
            if let failure {
                MintedTokens.shared.revoke(handle: handle, why: "not handed out")
                var r = AuditRecord(event: "token-failed", peer: m.peer, req: m.request, decision: "error", detail: failure)
                r.database = m.session.displayName
                AgentAudit.shared.record(r)
                reply(.init(status: .error, message: "Couldn't make the token: " + failure))
                return
            }
            var resp = AgentProtocol.Response(status: .ok, values: values)
            resp.handle = handle
            reply(resp)
        }
    }
}

/// Tokens handed out and not yet revoked or expired. Revoked when the command finishes
/// (agentbroker-cli sends the handle back), when the requesting process exits, when their
/// database locks or closes, and at quit. A token stays tracked until its revocation is
/// confirmed or it expires (failed revocations are retried), so quitting mid-way still
/// reaches it; the short expiry is the final backstop.
@MainActor
final class MintedTokens {
    static let shared = MintedTokens()
    struct Item { let entry: String; let summary: String; let token: MintedToken; weak var session: DatabaseSession? }
    private struct Group { var items: [Item]; weak var session: DatabaseSession? }
    private var groups: [String: Group] = [:]
    /// Being revoked, or revocation failed: retried until confirmed or expired.
    private var pending: [UUID: Item] = [:]
    private var sweep: Timer?
    private var exitWatchers: [String: DispatchSourceProcess] = [:]

    func reserve(session: DatabaseSession, pid: pid_t) -> String {
        var bytes = [UInt8](repeating: 0, count: 24)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        let h = bytes.map { String(format: "%02x", $0) }.joined()
        groups[h] = Group(items: [], session: session)
        // The requesting agentbroker-cli going away (finished, crashed or killed) revokes them too.
        if pid > 0 {
            let src = DispatchSource.makeProcessSource(identifier: pid, eventMask: .exit, queue: .main)
            src.setEventHandler { MainActor.assumeIsolated { MintedTokens.shared.revoke(handle: h, why: "requesting process ended") } }
            exitWatchers[h] = src
            src.resume()
            if kill(pid, 0) != 0 && errno == ESRCH { revoke(handle: h, why: "requesting process ended") }
        }
        if sweep == nil {
            sweep = Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { _ in MainActor.assumeIsolated { MintedTokens.shared.tick() } }
        }
        return h
    }

    func isLive(_ handle: String) -> Bool { groups[handle] != nil }

    /// False if the handle was already revoked (the caller must revoke the token itself).
    func append(_ handle: String, _ item: Item) -> Bool {
        guard groups[handle] != nil else { return false }
        groups[handle]!.items.append(item)
        return true
    }

    func revoke(handle: String, why: String, done: @escaping @MainActor () -> Void = {}) {
        exitWatchers.removeValue(forKey: handle)?.cancel()
        AgentProxyServer.shared.close(handle: handle, why: why)
        guard let g = groups.removeValue(forKey: handle) else { done(); return }
        revoke(g.items, why: why, done: done)
    }

    func revokeNow(_ item: Item, why: String) { revoke([item], why: why) }

    /// A token made outside a request (the setup sheet's Test) whose revocation failed: kept
    /// with the failed revocations, so it's retried every minute and at quit until it expires.
    func track(_ token: MintedToken, entry: String, summary: String) {
        guard token.revoke != nil, token.expires > Date() else { return }
        pending[UUID()] = Item(entry: entry, summary: summary, token: token, session: nil)
        if sweep == nil {
            sweep = Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { _ in MainActor.assumeIsolated { MintedTokens.shared.tick() } }
        }
    }

    /// Values of tokens that may still work (for masking them in log reads).
    var liveValues: [String] {
        (groups.values.flatMap(\.items) + pending.values).map(\.token.value).filter { $0.count >= 4 }
    }

    /// When a database locks or closes: its tokens go too.
    func revokeAll(for session: DatabaseSession) {
        for (h, g) in groups where g.session === session { revoke(handle: h, why: "database locked or closed") }
    }

    /// At quit: everything still tracked (including revocations in progress or failed), for
    /// up to a few seconds; expiry handles anything left.
    func revokeAllBlocking() {
        let all = (groups.values.flatMap(\.items) + pending.values).map(\.token).filter { $0.revoke != nil && $0.expires > Date() }
        for h in groups.keys { AgentProxyServer.shared.close(handle: h, why: "quit") }
        groups = [:]; pending = [:]
        exitWatchers.values.forEach { $0.cancel() }; exitWatchers = [:]
        guard !all.isEmpty else { return }
        let sem = DispatchSemaphore(value: 0)
        Task.detached {
            await withTaskGroup(of: Void.self) { g in for t in all { g.addTask { _ = await TokenMinter.revoke(t) } } }
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + 3)
    }

    private func revoke(_ list: [Item], why: String, done: @escaping @MainActor () -> Void = {}) {
        var keys: [UUID] = []
        for it in list { let k = UUID(); pending[k] = it; keys.append(k) }
        Task { @MainActor in
            for (k, it) in zip(keys, list) {
                let ok = it.token.revoke == nil ? false : await TokenMinter.revoke(it.token)
                // Confirmed, or nothing to call: done. Failed: stays pending for a retry.
                if ok || it.token.revoke == nil { pending[k] = nil }
                var r = AuditRecord(event: "token-revoked", decision: ok ? "revoked" : (it.token.revoke == nil ? "expires" : "revoke-failed"),
                                    entries: [it.entry], detail: "\(it.summary) · \(why)" + (it.token.id.map { " · id \($0)" } ?? ""))
                r.database = it.session?.displayName
                AgentAudit.shared.record(r)
            }
            done()
        }
    }

    private func tick() {
        let now = Date()
        for (h, g) in groups where !g.items.isEmpty && g.items.allSatisfy({ $0.token.expires <= now }) && !AgentProxyServer.shared.hasOpen(handle: h) {
            groups[h] = nil; exitWatchers.removeValue(forKey: h)?.cancel()
        }
        // Retry failed revocations until they succeed or the token expires.
        for (k, it) in pending {
            if it.token.expires <= now { pending[k] = nil; continue }
            Task { @MainActor in if await TokenMinter.revoke(it.token) { MintedTokens.shared.pending[k] = nil } }
        }
        if groups.isEmpty && pending.isEmpty { sweep?.invalidate(); sweep = nil }
    }
}

// MARK: - Reading the access log (agentbroker-cli activity)

extension AgentBridge {
    static var activityReadable: Bool { AppPrefs.shared.boolDefault("AgentActivityReadable", true) }

    /// The access log for our own agentbroker-cli, filtered. It never holds secret values; the
    /// read itself is logged.
    func handleActivity(_ req: AgentProtocol.Request, peer: PeerInfo) -> AgentProtocol.Response {
        guard peer.isBundledAgentHelper else { return .init(status: .denied, message: "Only AgentBroker's agentbroker-cli can read the access log.") }
        // The main switch covers this too: with AI-agent access off, nothing is served.
        guard isEnabled else { return .init(status: .denied, message: "AI agent access is turned off in AgentBroker (Manage › AI Agents…).") }
        guard Self.activityReadable else {
            return .init(status: .denied, message: "Reading the access log is turned off in AgentBroker (Manage › AI Agents… › Access).")
        }
        var filter = req.filter ?? AgentProtocol.ActivityFilter()
        let sessions = AppController.shared.windows.map(\.session)
        // --db takes a database name or file name; the log records the name.
        if let want = filter.database, !want.isEmpty,
           let s = sessions.first(where: { s in
               [s.displayName, s.url?.lastPathComponent, s.url?.deletingPathExtension().lastPathComponent, s.url?.path]
                   .compactMap { $0 }.contains { $0.caseInsensitiveCompare(want) == .orderedSame }
           }) {
            filter.database = s.displayName
        }
        // Records are cleaned of secrets when written (AgentAudit.record). Older records, from
        // before that, are cleaned now against the open databases, or lose their free text if
        // their database isn't open. Filtering runs on the cleaned records.
        let openNames = Set(sessions.filter { !$0.isLocked }.map(\.displayName))
        let all = AgentAudit.shared.records.map { r0 -> AgentProtocol.ActivityRecord in
            var r = r0
            if r.scrubbed != true {
                if (r.command != nil || r.reason != nil), !(r.database.map(openNames.contains) ?? false) {
                    r.command = nil; r.reason = nil
                    r.detail = "(command and reason hidden: recorded before secrets were masked in the log)"
                }
                r = AgentAudit.scrub(r)
            }
            var a = AgentProtocol.ActivityRecord(time: r.time, source: r.source ?? "agent", event: r.event)
            a.database = r.database; a.client = r.client; a.process = r.process; a.pid = r.pid; a.op = r.op; a.mode = r.mode
            a.refs = r.refs; a.entries = r.entries; a.decision = r.decision; a.method = r.method
            a.reason = r.reason; a.command = r.command; a.detail = r.detail
            return a
        }
        var out = filter.apply(all)
        // Keep the reply well under the client's 4 MB limit.
        var message: String?
        let enc = JSONEncoder()
        var size = 0, kept = 0
        for r in out {
            size += ((try? enc.encode(r))?.count ?? 0) + 1
            if size > 3_000_000 { break }
            kept += 1
        }
        if kept < out.count {
            message = "Showing the newest \(kept) of \(out.count) matching records; narrow the filter (--since, --limit) for the rest."
            out = Array(out.prefix(kept))
        }
        var rec = AuditRecord(event: "activity-read", peer: peer, req: req, decision: "allowed", detail: "\(out.count) records")
        rec.op = "activity"
        AgentAudit.shared.record(rec)
        var resp = AgentProtocol.Response(status: .ok, message: message)
        resp.records = out
        return resp
    }
}
