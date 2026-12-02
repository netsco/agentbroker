import AppKit
import Darwin
import AgentBrokerCore

// MARK: - git credential helper (agentbroker-cli git-credential get)

extension AgentBridge {
    /// git asks for a login to one host. Only an entry agents may use whose URL is exactly
    /// that host qualifies; a GitHub App token source mints a 1-hour token instead of handing
    /// over a stored credential. git receives the value, so every sign-in needs Touch ID and
    /// grants never cover it.
    func handleGitCredential(_ req: AgentProtocol.Request, peer: PeerInfo, session s: DatabaseSession, allowed: [Entry]) -> AgentProtocol.Response {
        func log(_ decision: String, _ entries: [String]? = nil, _ detail: String? = nil, method: String? = nil) {
            var r = AuditRecord(event: "git-credential", peer: peer, req: req, decision: decision, method: method, entries: entries, detail: detail)
            r.database = s.displayName
            AgentAudit.shared.record(r)
        }
        guard peer.isBundledAgentHelper, let q = req.git else {
            log("rejected", nil, "requester is not the bundled agentbroker-cli")
            return .init(status: .denied, message: "Only AgentBroker's agentbroker-cli can ask for git logins.")
        }
        let ancestry = GitAncestry(cli: peer.pid)
        // Only git's own HTTP transport signing in: a direct call, or "git credential fill",
        // would print the answer to whoever ran it.
        guard ancestry.remotePID != nil, ancestry.subcommand != "credential" else {
            let why = ancestry.subcommand == "credential" ? "git credential would print the credential" : "not run by git signing in over HTTP"
            log("rejected", nil, why)
            return .init(status: .denied, message: "AgentBroker only answers git when it signs in to a remote (\(why)).")
        }
        // A program merely named git / git-remote-https could ask and read the answer: both must be
        // an installed git (Command Line Tools, Xcode or Homebrew), and the transport must be
        // talking to the very host asked about.
        guard ancestry.trusted else {
            log("rejected", nil, "git isn't an installed git: \(ancestry.gitPath ?? "?") / \(ancestry.remotePath ?? "?")")
            return .init(status: .denied, message: "AgentBroker only answers an installed git (Command Line Tools, Xcode or Homebrew).")
        }
        guard ancestry.remoteURLMatches(q) else {
            log("rejected", nil, "git's transport is connected to a different URL than it asked about")
            return .init(status: .denied, message: "git asked about a different host than the remote it's connected to.")
        }
        func source(_ e: Entry) -> Entry { s.db.base(of: e).flatMap { b -> Entry? in if case .shortcut = e.kind { b } else { nil } } ?? e }
        func qualifies(_ e: Entry) -> Bool {
            // An alias shares its base's password: a use-only base never qualifies through one.
            if case .alias = e.kind, let b = s.db.base(of: e), CredentialKinds.useOnly(b) != nil { return false }
            let r = source(e)
            if ProxyConfig.isProxy(r) || CredentialKinds.holdsSSHKey(r) { return false }
            if let p = TokenSource.provider(of: r) { return p == .githubApp && q.proto == "https" && q.host == "github.com" }
            return true
        }
        var m = allowed.filter { qualifies($0) && GitCredential.entry(url: source($0).url, matches: q) }
        if let u = q.username {
            m = m.filter { TokenSource.isTokenSource(source($0)) ? u == "x-access-token" : source($0).username.caseInsensitiveCompare(u) == .orderedSame }
        }
        guard m.count == 1 else {
            let why = m.isEmpty ? "No entry available to agents has the URL \(q.proto)://\(q.host)." : "Several entries match \(q.host); put the username in the remote URL (https://USER@\(q.host)/…)."
            log("not-found", nil, why)
            return .init(status: .notFound, message: why)
        }
        // Refuse if git is set up to pass the login on (other credential helpers) or to let it
        // be read in transit; say exactly what to change.
        guard let cfg = ancestry.config(cwd: req.cwd) else {
            log("rejected", nil, "couldn't read git's settings")
            return .init(status: .denied, message: "AgentBroker couldn't read git's settings, so it won't answer.")
        }
        var env = ancestry.env
        if let r = ancestry.remotePID, let re = GitAncestry.arguments(r)?.env { env.merge(re) { a, _ in a } }
        let problems = GitCredential.setupProblems(config: cfg, env: env, query: q) { v in
            // Exactly this app's own helper; anything else (even one mentioning agentbroker-cli) counts as another helper.
            AgentInstall.cliPath.map { GitCredential.isOurHelper(v, cli: $0) } ?? false
        }
        guard problems.isEmpty else {
            log("rejected", m.map(\.title), problems.joined(separator: " "))
            return .init(status: .denied, message: "Not answered: " + problems.joined(separator: " "))
        }
        let e = m[0]
        let isToken = TokenSource.isTokenSource(source(e))
        var shown = req
        if !ancestry.args.isEmpty { shown.command = ancestry.args }
        let generation = s.lockGeneration
        guard let decision = AgentAuthorization.ask(request: shown, mode: .inject, peer: peer,
                                     items: [("git", isToken ? L("a new 1-hour GitHub token") : L("username and password"), e)],
                                     session: s, allowGrant: false) else {
            log("denied", [e.title])
            return .init(status: .denied, message: "The user denied the request.")
        }
        guard !s.isLocked, s.lockGeneration == generation, let fresh = s.entry(e.uuid), AgentAccess.isAllowed(fresh.uuid, in: s),
              qualifies(fresh), GitCredential.entry(url: source(fresh).url, matches: q) else {
            log("rejected", [e.title], "changed or locked during approval")
            return .init(status: .denied, message: "The entry changed, or the database was locked, while the request was open.")
        }
        s.noteAccess(fresh.uuid)
        let src = source(fresh)
        if isToken {
            do {
                let ts = try TokenSource(entry: src, password: s.db.resolvedPassword(fresh))
                // With credential.useHttpPath, git names the repository: the token covers only it.
                let repo = q.path.map { $0.hasSuffix(".git") ? String($0.dropLast(4)) : $0 }.flatMap { $0.split(separator: "/").count == 2 ? $0 : nil }
                let token = try ts.resolve(TokenSpec(service: fresh.title, resources: repo.map { [$0] }))
                log("approved", [fresh.title], "minting " + token.summary, method: decision.method)
                pendingMint = PendingMint(values: ["username": "x-access-token"],
                                          jobs: [.init(name: "password", entry: fresh.title, source: ts, token: token)],
                                          label: Self.tokenLabel(reason: "git sign-in to \(q.host)", command: ancestry.args, minutes: 60),
                                          session: s, peer: peer, request: req, watchPID: ancestry.remotePID ?? ancestry.parentPID)
                return .init(status: .ok, message: Self.pendingMintMarker)
            } catch {
                log("invalid", [fresh.title], error.localizedDescription)
                return .init(status: .error, message: error.localizedDescription)
            }
        }
        let password = s.db.resolvedPassword(fresh)
        guard !password.isEmpty, !src.username.isEmpty else {
            log("no-field", [fresh.title])
            return .init(status: .notFound, message: "\"\(fresh.title)\" needs a username and password for git.")
        }
        log("approved", [fresh.title], q.display, method: decision.method)
        return .init(status: .ok, values: ["username": src.username, "password": password])
    }
}

/// The git processes above agentbroker-cli: git-remote-https (which signs in and whose exit
/// ends a minted token) and git itself (its command line, shown to the user, and settings
/// that could expose the credential). What git says it will do is a claim, shown as such.
nonisolated struct GitAncestry {
    var parentPID: pid_t?
    var remotePID: pid_t?
    var args: [String] = []
    var env: [String: String] = [:]
    /// The git that started the sign-in, and its HTTP transport.
    var gitPath: String?
    var remotePath: String?
    var remoteArgs: [String] = []

    init(cli: pid_t) {
        var p = cli
        for depth in 0..<6 {
            guard let pp = Self.parent(p), pp > 1 else { break }
            if depth == 0 { parentPID = pp }
            let name = Self.path(pp).map { URL(fileURLWithPath: $0).lastPathComponent } ?? ""
            if remotePID == nil, name == "git-remote-https" || name == "git-remote-http" {
                remotePID = pp; remotePath = Self.path(pp); remoteArgs = Self.arguments(pp)?.args ?? []
            }
            if name == "git", let a = Self.arguments(pp) { args = a.args; env = a.env; gitPath = Self.path(pp); break }
            p = pp
        }
    }

    /// git's subcommand: the first argument after the global options.
    var subcommand: String? {
        var i = 1
        while i < args.count {
            let a = args[i]
            if ["-c", "-C", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"].contains(a) { i += 2; continue }
            if a.hasPrefix("-") { i += 1; continue }
            return a
        }
        return nil
    }

    /// git's credential and http settings as it sees them (files, then its -c options, then
    /// GIT_CONFIG_* from its environment), read with the same git in the same folder.
    func config(cwd: String?) -> [(key: String, value: String)]? {
        guard let git = gitPath else { return nil }
        var a: [String] = []
        if let cwd { a += ["-C", cwd] }
        // Only the global -c options (before the subcommand) apply to git's own config.
        var i = 1
        while i < args.count, args[i].hasPrefix("-") {
            // Every way to add configuration on the command line is replayed.
            if ["-c", "--config-env"].contains(args[i]), i + 1 < args.count { a += [args[i], args[i + 1]]; i += 2; continue }
            if args[i].hasPrefix("--config-env=") { a.append(args[i]); i += 1; continue }
            if ["-C", "--git-dir", "--work-tree", "--namespace", "--exec-path"].contains(args[i]) {
                if i + 1 < args.count { a += [args[i], args[i + 1]] }
                i += 2; continue
            }
            i += 1
        }
        a += ["config", "-z", "--get-regexp", #"^(credential|http)\."#]
        let p = Process()
        p.executableURL = URL(fileURLWithPath: git)
        p.arguments = a
        // git's own environment, whole: --config-env and GIT_CONFIG_* name other variables.
        p.environment = env
        let out = Pipe()
        p.standardOutput = out; p.standardError = FileHandle.nullDevice; p.standardInput = FileHandle.nullDevice
        do { try p.run() } catch { return nil }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        // Exit 1 means "nothing set": an empty list.
        guard p.terminationStatus == 0 || p.terminationStatus == 1 else { return nil }
        return data.split(separator: 0).map { rec in
            let t = String(decoding: rec, as: UTF8.self)
            guard let nl = t.firstIndex(of: "\n") else { return (t, "") }
            return (String(t[..<nl]), String(t[t.index(after: nl)...]))
        }
    }

    /// Installed locations of git: root-owned (Command Line Tools, Xcode) or Homebrew's. Homebrew's
    /// folders are writable by the user, so a program running as them could put a fake git
    /// there; it could equally alter the real one, which this check can't prevent either.
    static let trustedPatterns = [#"^/Library/Developer/CommandLineTools/"#, #"^/Applications/Xcode[^/]*\.app/"#,
                                  #"^/opt/homebrew/Cellar/git/[^/]+/"#, #"^/usr/local/Cellar/git/[^/]+/"#]

    /// git and its HTTP transport are both an installed git's own binaries.
    var trusted: Bool {
        func ok(_ p: String?) -> Bool {
            guard let p else { return false }
            let real = URL(fileURLWithPath: p).resolvingSymlinksInPath().path
            return Self.trustedPatterns.contains { real.range(of: $0, options: .regularExpression) != nil }
        }
        return ok(gitPath) && ok(remotePath)
    }

    /// git-remote-https is started as `git-remote-https REMOTE URL`: that URL must be the
    /// protocol and host git is asking about.
    func remoteURLMatches(_ q: GitCredential.Query) -> Bool {
        guard remoteArgs.count >= 3, let c = URLComponents(string: remoteArgs[2]), let h = c.host?.lowercased(),
              c.scheme?.lowercased() == q.proto else { return false }
        return h + (c.port.map { ":\($0)" } ?? "") == q.host
    }

    static func parent(_ p: pid_t) -> pid_t? {
        var info = proc_bsdinfo()
        return proc_pidinfo(p, PROC_PIDTBSDINFO, 0, &info, Int32(MemoryLayout<proc_bsdinfo>.size)) > 0 ? pid_t(info.pbi_ppid) : nil
    }

    static func path(_ p: pid_t) -> String? {
        var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        return proc_pidpath(p, &buf, UInt32(buf.count)) > 0 ? String(cString: buf) : nil
    }

    /// A same-user process's arguments and environment (KERN_PROCARGS2).
    static func arguments(_ pid: pid_t) -> (args: [String], env: [String: String])? {
        var argmax: Int32 = 0, sz = MemoryLayout<Int32>.size
        var mib0: [Int32] = [CTL_KERN, KERN_ARGMAX]
        guard sysctl(&mib0, 2, &argmax, &sz, nil, 0) == 0, argmax > 0 else { return nil }
        var buf = [UInt8](repeating: 0, count: Int(argmax))
        var size = buf.count
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        guard sysctl(&mib, 3, &buf, &size, nil, 0) == 0, size > 4 else { return nil }
        let argc = Int(buf[0]) | Int(buf[1]) << 8 | Int(buf[2]) << 16 | Int(buf[3]) << 24
        var i = 4
        while i < size, buf[i] != 0 { i += 1 }      // executable path
        while i < size, buf[i] == 0 { i += 1 }      // padding
        func next() -> String? {
            guard i < size else { return nil }
            let start = i
            while i < size, buf[i] != 0 { i += 1 }
            defer { i += 1 }
            return String(decoding: buf[start..<i], as: UTF8.self)
        }
        var args: [String] = []
        for _ in 0..<argc { guard let a = next() else { break }; args.append(a) }
        var env: [String: String] = [:]
        while let kv = next(), !kv.isEmpty {
            if let eq = kv.firstIndex(of: "=") { env[String(kv[..<eq])] = String(kv[kv.index(after: eq)...]) }
        }
        return (args, env)
    }
}
