// agentbroker-cli — lets AI agents use secrets from AgentBroker, with the user
// authorising every single request in the app.
//
//   agentbroker-cli list
//   agentbroker-cli exec [--reason TEXT] --env NAME=SERVICE[:FIELD] ... -- COMMAND [ARGS...]
//       Runs COMMAND with the secrets in its environment. The agent never sees them;
//       COMMAND's output is passed through with secret values redacted.
//   agentbroker-cli get [--reason TEXT] SERVICE[:FIELD]
//       Prints the value (needs a separate, explicit "reveal" approval in the app).
//   agentbroker-cli git-credential get
//       A git credential helper: git -c credential.helper='!agentbroker-cli git-credential' …
//   agentbroker-cli mcp
//       MCP server over stdio (tools: list_services, run_with_secrets, reveal_secret).

import Darwin
import Foundation
import AgentBrokerCore

func eprint(_ s: String) { FileHandle.standardError.write(Data((s + "\n").utf8)) }
signal(SIGPIPE, SIG_IGN)   // a command that never reads its file secret must not kill us

// MARK: - Socket client

enum Bridge {
    static func send(_ req: AgentProtocol.Request) -> AgentProtocol.Response {
        AgentClient.send(req, notRunning: "AgentBroker isn't running, or agent access is turned off (Manage › AI Agents…).")
    }
}

func clientName() -> String {
    // Name the parent process (the agent) for the authorisation prompt.
    var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
    let ppid = getppid()
    if proc_pidpath(ppid, &buf, UInt32(buf.count)) > 0 { return "agentbroker-cli (via \(URL(fileURLWithPath: String(cString: buf)).lastPathComponent))" }
    return "agentbroker-cli"
}

// MARK: - Running a command with injected secrets

struct RunResult { var status: Int32; var stdout: String; var stderr: String }

/// Resolves the program to an absolute path (PATH lookup as the shell would), so the user
/// approves — and a grant binds to — exactly what will run.
func resolveProgram(_ cmd: [String], cwd: String?) -> [String] {
    guard let first = cmd.first else { return cmd }
    let fm = FileManager.default
    if first.contains("/") {
        let base = URL(fileURLWithPath: cwd ?? fm.currentDirectoryPath, isDirectory: true)
        let u = URL(fileURLWithPath: first, relativeTo: base).standardizedFileURL.resolvingSymlinksInPath()
        return [u.path] + cmd.dropFirst()
    }
    for dir in (ProcessInfo.processInfo.environment["PATH"] ?? "/usr/bin:/bin").split(separator: ":") {
        let cand = URL(fileURLWithPath: String(dir)).appendingPathComponent(first).resolvingSymlinksInPath()
        if fm.isExecutableFile(atPath: cand.path) { return [cand.path] + cmd.dropFirst() }
    }
    return cmd
}

/// What's left in a pipe once the command has exited: up to EOF, but at most ~2 seconds, so a
/// background process that inherited the pipe can't hold agentbroker-cli open.
func drain(_ fd: Int32) -> Data {
    _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
    var out = Data(), buf = [UInt8](repeating: 0, count: 65536)
    let deadline = Date().addingTimeInterval(2)
    while Date() < deadline {
        let n = read(fd, &buf, buf.count)
        if n > 0 { out.append(contentsOf: buf[0..<n]); continue }
        if n == 0 { break }
        if errno == EINTR { continue }
        guard errno == EAGAIN else { break }
        var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        _ = poll(&p, 1, Int32(max(1, deadline.timeIntervalSinceNow * 1000)))
    }
    return out
}

/// Runs `cmd` with secrets: `env` values as environment variables, and `files` values each
/// through a pipe the child reads as `$NAME` = `/dev/fd/N` (never written to disk). Output is
/// redacted for every value and, for file secrets, every substantial line of them.
func runWithSecrets(_ cmd: [String], env secrets: [String: String], files: [String: String] = [:],
                    cwd: String?, capture: Bool, ownGroup: Bool = false, onExit: (() -> Void)? = nil) throws -> RunResult {
    var redact = secrets
    for (k, v) in files {
        redact[k] = v
        // Each line too, so printing part of a key or config is caught. Lines under 4
        // characters ("{", "}") are left alone, or ordinary output would be garbled; redaction
        // only matches exact text, so transformed output (base64, hashes) isn't covered.
        for (i, line) in v.split(whereSeparator: \.isNewline).enumerated() {
            let t = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if t.count >= 4 { redact["\(k)#\(i + 1)"] = t }
        }
    }
    var env = ProcessInfo.processInfo.environment
    for (k, v) in secrets { env[k] = v }

    // Pipes: stdout, stderr, and one per file secret (read end goes to fd 3, 4, …).
    func makePipe() throws -> (r: Int32, w: Int32) {
        var fds: [Int32] = [0, 0]
        guard pipe(&fds) == 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
        return (fds[0], fds[1])
    }
    // Every descriptor is tracked from the moment it exists, so a failure part-way through
    // closes the ones already made.
    var opened: [Int32] = []
    func tracked() throws -> (r: Int32, w: Int32) {
        do { let p = try makePipe(); opened += [p.r, p.w]; return p }
        catch { opened.forEach { close($0) }; throw error }
    }
    let out = try tracked(), err = try tracked()
    var filePipes: [(name: String, value: String, r: Int32, w: Int32, childFD: Int32)] = []
    for (i, (k, v)) in files.sorted(by: { $0.key < $1.key }).enumerated() {
        let p = try tracked()
        let fd = Int32(3 + i)
        filePipes.append((k, v, p.r, p.w, fd))
        env[k] = "/dev/fd/\(fd)"
    }

    var fa: posix_spawn_file_actions_t? = nil
    posix_spawn_file_actions_init(&fa)
    defer { posix_spawn_file_actions_destroy(&fa) }
    posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0)
    posix_spawn_file_actions_adddup2(&fa, out.w, 1)
    posix_spawn_file_actions_adddup2(&fa, err.w, 2)
    for p in filePipes { posix_spawn_file_actions_adddup2(&fa, p.r, p.childFD) }
    if let cwd { posix_spawn_file_actions_addchdir_np(&fa, cwd) }
    var attr: posix_spawnattr_t? = nil
    posix_spawnattr_init(&attr)
    defer { posix_spawnattr_destroy(&attr) }
    // Only the descriptors set up above reach the child.
    // Children get the default SIGPIPE (we ignore it ourselves).
    var sigs = sigset_t(); sigemptyset(&sigs); sigaddset(&sigs, SIGPIPE); sigaddset(&sigs, SIGINT); sigaddset(&sigs, SIGTERM); sigaddset(&sigs, SIGHUP)
    posix_spawnattr_setsigdefault(&attr, &sigs)
    // With minted tokens, the command runs in its own process group so signals can be passed
    // to everything it started (see forwardSignals).
    if ownGroup { posix_spawnattr_setpgroup(&attr, 0) }
    posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF | (ownGroup ? POSIX_SPAWN_SETPGROUP : 0)))

    let argv: [UnsafeMutablePointer<CChar>?] = cmd.map { strdup($0) } + [nil]
    let envp: [UnsafeMutablePointer<CChar>?] = env.map { strdup("\($0.key)=\($0.value)") } + [nil]
    defer { argv.forEach { free($0) }; envp.forEach { free($0) } }
    var pid: pid_t = 0
    let rc = posix_spawn(&pid, cmd[0], &fa, &attr, argv, envp)
    if rc == 0 { runningChild = ownGroup ? -pid : pid }
    close(out.w); close(err.w)
    for p in filePipes { close(p.r) }
    guard rc == 0 else {
        for p in filePipes { close(p.w) }
        close(out.r); close(err.r)
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(rc))
    }

    // Feed each file secret into its pipe, then close it (EOF). If the program never reads
    // it, the write fails harmlessly when the program exits.
    // Feeding stops when the command exits, even if something it started in the background
    // still holds the pipe open without reading it.
    final class Flag: @unchecked Sendable { private let l = NSLock(); private var v = false
        func set() { l.lock(); v = true; l.unlock() }; var isSet: Bool { l.lock(); defer { l.unlock() }; return v } }
    let childExited = Flag()
    let feeders = DispatchGroup()
    for p in filePipes {
        let data = Data(p.value.utf8), fd = p.w
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        DispatchQueue.global().async(group: feeders) {
            var off = 0
            while off < data.count && !childExited.isSet {
                let n = data.withUnsafeBytes { write(fd, $0.baseAddress! + off, data.count - off) }
                if n > 0 { off += n; continue }
                if n < 0 && errno == EINTR { continue }
                if n < 0 && errno == EAGAIN {
                    var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                    _ = poll(&pfd, 1, 100)
                    continue
                }
                break
            }
            close(fd)
        }
    }

    final class Buf: @unchecked Sendable { var data = Data() }
    final class Red: @unchecked Sendable { var r: StreamingRedactor; init(_ r: StreamingRedactor) { self.r = r } }
    let outB = Buf(), errB = Buf()
    let outR = Red(StreamingRedactor(secrets: redact)), errR = Red(StreamingRedactor(secrets: redact))
    let lock = NSLock()
    let outH = FileHandle(fileDescriptor: out.r, closeOnDealloc: true)
    let errH = FileHandle(fileDescriptor: err.r, closeOnDealloc: true)
    outH.readabilityHandler = { h in
        let d = h.availableData
        if capture { lock.lock(); outB.data.append(d); lock.unlock() }
        else if !d.isEmpty { lock.lock(); let t = outR.r.feed(String(decoding: d, as: UTF8.self)); lock.unlock(); FileHandle.standardOutput.write(Data(t.utf8)) }
    }
    errH.readabilityHandler = { h in
        let d = h.availableData
        if capture { lock.lock(); errB.data.append(d); lock.unlock() }
        else if !d.isEmpty { lock.lock(); let t = errR.r.feed(String(decoding: d, as: UTF8.self)); lock.unlock(); FileHandle.standardError.write(Data(t.utf8)) }
    }
    var status: Int32 = 0
    while waitpid(pid, &status, 0) < 0 && errno == EINTR {}
    runningChild = 0
    childExited.set()
    // The command has ended: release what it held (minted tokens) now, before waiting on
    // output that something it left running in the background may keep open.
    onExit?()
    feeders.wait()
    outH.readabilityHandler = nil
    errH.readabilityHandler = nil
    let outRest = drain(out.r), errRest = drain(err.r)
    lock.lock(); defer { lock.unlock() }
    var outData = outB.data, errData = errB.data
    if capture {
        outData.append(outRest); errData.append(errRest)
    } else {
        FileHandle.standardOutput.write(Data((outR.r.feed(String(decoding: outRest, as: UTF8.self)) + outR.r.finish()).utf8))
        FileHandle.standardError.write(Data((errR.r.feed(String(decoding: errRest, as: UTF8.self)) + errR.r.finish()).utf8))
    }
    // Exit status as a shell reports it: the code, or 128 + signal.
    let exitCode: Int32 = (status & 0x7f) == 0 ? (status >> 8) & 0xff : 128 + (status & 0x7f)
    return RunResult(status: exitCode,
                     stdout: AgentProtocol.redact(String(decoding: outData, as: UTF8.self), secrets: redact),
                     stderr: AgentProtocol.redact(String(decoding: errData, as: UTF8.self), secrets: redact))
}

/// `--db NAME` (CLI) / `database` (MCP): which open database to use.
nonisolated(unsafe) var selectedDatabase: String? = nil

func requestSecrets(_ refs: [String: AgentProtocol.SecretRef], tokens: [String: TokenSpec] = [:], proxies: [String: String] = [:],
                    mode: AgentProtocol.Mode, reason: String?, command: [String]?, client: String,
                    cwd: String? = FileManager.default.currentDirectoryPath, database: String? = selectedDatabase) -> AgentProtocol.Response {
    var req = AgentProtocol.Request(op: .secrets, mode: mode, refs: refs.isEmpty ? nil : refs, reason: reason, command: command, client: client,
                                    cwd: mode == .inject ? cwd : nil, database: database)
    if !tokens.isEmpty { req.tokens = tokens }
    if !proxies.isEmpty { req.proxies = proxies }
    if mode == .inject { req.env = ["PATH": ProcessInfo.processInfo.environment["PATH"] ?? ""] }
    return Bridge.send(req)
}

/// Minted tokens are revoked as soon as the command has finished.
func revokeTokens(_ handle: String?) {
    guard let handle else { return }
    var req = AgentProtocol.Request(op: .revokeTokens, client: "agentbroker-cli")
    req.handle = handle
    _ = Bridge.send(req)
}

/// The command being run (for forwarding signals): its pid, or minus its process group.
nonisolated(unsafe) var runningChild: pid_t = 0

/// While a command holding minted tokens runs, Ctrl-C / termination are passed on to the
/// command, and agentbroker-cli waits for it to end before revoking the tokens. (If agentbroker-cli
/// is killed outright, the app revokes them when it sees the process exit.)
func forwardSignals() {
    for s in [SIGINT, SIGTERM, SIGHUP] {
        signal(s) { sig in let c = runningChild; if c != 0 { kill(c, sig) } }
    }
}

// MARK: - Access log

/// One line per record: time, source, event, decision, database, entries, then details.
func formatActivity(_ records: [AgentProtocol.ActivityRecord]) -> String {
    let f = DateFormatter(); f.dateFormat = "yyyy-MM-dd HH:mm:ss"
    return records.map { r in
        var parts = [f.string(from: r.time), r.source, r.event, r.decision ?? "-", r.database ?? "-", (r.entries ?? []).joined(separator: ", ")]
        var more: [String] = []
        if let c = r.client { more.append("client: \(c)") }
        if let m = r.method { more.append("via: \(m)") }
        if let x = r.refs, !x.isEmpty { more.append("refs: " + x.joined(separator: " ")) }
        if let c = r.command, !c.isEmpty { more.append("command: " + c.joined(separator: " ")) }
        if let w = r.reason, !w.isEmpty { more.append("reason: \(w)") }
        if let d = r.detail, !d.isEmpty { more.append(d) }
        if let p = r.process { more.append("process: \(p)") }
        parts.append(more.joined(separator: " | "))
        return parts.joined(separator: "\t")
    }.joined(separator: "\n")
}

func readActivity(_ filter: AgentProtocol.ActivityFilter, client: String) -> AgentProtocol.Response {
    var req = AgentProtocol.Request(op: .activity, client: client)
    req.filter = filter
    return Bridge.send(req)
}

// MARK: - CLI

func isValidEnvName(_ s: String) -> Bool {
    guard let f = s.first, f == "_" || f.isLetter else { return false }
    return s.allSatisfy { $0 == "_" || ($0.isASCII && ($0.isLetter || $0.isNumber)) }
}

/// Splits approved values into environment variables and file (pipe) secrets.
func split(_ values: [String: String], files: Set<String>) -> (env: [String: String], files: [String: String]) {
    (values.filter { !files.contains($0.key) }, values.filter { files.contains($0.key) })
}

func usage() -> Never {
    eprint("""
    usage:
      agentbroker-cli [--db NAME] list
      agentbroker-cli [--db NAME] exec [--reason TEXT] [--env NAME=SERVICE[:FIELD]] ... [--file NAME=SERVICE[:FIELD]] ...
                   [--token NAME=SOURCE [--perm P]... [--resource R]... [--ttl MINUTES]] ... -- COMMAND [ARGS...]
          --env    puts the secret in $NAME
          --file   passes it through a pipe; $NAME is a path (/dev/fd/N) the command reads it from
          --token  puts a new short-lived token made from token source SOURCE in $NAME, revoked
                   when COMMAND finishes; --perm / --resource / --ttl narrow the token before it
          --proxy  puts a local URL in $NAME (e.g. http://127.0.0.1:PORT/…) that forwards to
                   SERVICE's API with its credential added; ends when COMMAND finishes
                   (as [--proxy NAME=SERVICE])
          Everything in one exec is approved together, in one prompt.
      agentbroker-cli get [--reason TEXT] SERVICE[:FIELD]
      agentbroker-cli activity [--source agent|autofill|browser] [--decision D] [--event E] [--entry TEXT]
                            [--db NAME] [--search TEXT] [--since 30m|2h|7d|ISO] [--until …] [--limit N] [--json]
          the access log, newest first (no secret values); options can repeat or take a,b,c
      agentbroker-cli [--db NAME] git-credential get
          git credential helper: git -c credential.helper='!agentbroker-cli git-credential' push
      agentbroker-cli mcp
    """)
    exit(64)
}

func cliMain() -> Never {
    var args = Array(CommandLine.arguments.dropFirst())
    // Global option: --db NAME (database name or file name of an open database)
    if let i = args.firstIndex(of: "--db"), i + 1 < args.count {
        selectedDatabase = args[i + 1]; args.removeSubrange(i...(i + 1))
    }
    guard let cmd = args.first else { usage() }
    args.removeFirst()
    switch cmd {
    case "list":
        let r = Bridge.send(.init(op: .list, client: clientName(), database: selectedDatabase))
        guard r.status == .ok else { eprint(r.message ?? r.status.rawValue); exit(1) }
        for s in r.services ?? [] {
            print([s.group.isEmpty ? s.name : s.group + "." + s.name, s.url, s.username, s.fields.joined(separator: ",")].joined(separator: "\t"))
        }
        exit(0)
    case "exec":
        var reason: String?, refs: [String: AgentProtocol.SecretRef] = [:], fileNames: Set<String> = []
        var tokens: [String: TokenSpec] = [:], lastToken: String?, proxies: [String: String] = [:]
        func list(_ s: String) -> [String] { s.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty } }
        var i = 0
        while i < args.count, args[i] != "--" {
            switch args[i] {
            case "--reason": i += 1; guard i < args.count else { usage() }; reason = args[i]
            case "--env", "--file":
                let isFile = args[i] == "--file"
                i += 1; guard i < args.count, let eq = args[i].firstIndex(of: "=") else { usage() }
                let name = String(args[i][..<eq])
                guard isValidEnvName(name), refs[name] == nil else { eprint("agentbroker-cli: bad or repeated name \(name)"); exit(64) }
                refs[name] = AgentProtocol.SecretRef(parsing: String(args[i][args[i].index(after: eq)...]))
                if isFile { fileNames.insert(name) }
            case "--token":
                i += 1; guard i < args.count, let eq = args[i].firstIndex(of: "=") else { usage() }
                let name = String(args[i][..<eq])
                guard isValidEnvName(name), refs[name] == nil, tokens[name] == nil else { eprint("agentbroker-cli: bad or repeated name \(name)"); exit(64) }
                tokens[name] = TokenSpec(service: String(args[i][args[i].index(after: eq)...]))
                lastToken = name
            case "--proxy":
                i += 1; guard i < args.count, let eq = args[i].firstIndex(of: "=") else { usage() }
                let name = String(args[i][..<eq])
                guard isValidEnvName(name), refs[name] == nil, tokens[name] == nil, proxies[name] == nil else { eprint("agentbroker-cli: bad or repeated name \(name)"); exit(64) }
                proxies[name] = String(args[i][args[i].index(after: eq)...])
            case "--perm", "--resource", "--ttl":
                let opt = args[i]
                i += 1; guard i < args.count, let t = lastToken else { eprint("agentbroker-cli: \(opt) goes after --token"); exit(64) }
                switch opt {
                case "--perm": tokens[t]!.permissions = (tokens[t]!.permissions ?? []) + list(args[i])
                case "--resource": tokens[t]!.resources = (tokens[t]!.resources ?? []) + list(args[i])
                default:
                    guard let m = Int(args[i]), m > 0 else { eprint("agentbroker-cli: --ttl takes minutes"); exit(64) }
                    tokens[t]!.ttlMinutes = m
                }
            default: usage()
            }
            i += 1
        }
        guard i < args.count, !(refs.isEmpty && tokens.isEmpty && proxies.isEmpty) else { usage() }
        let command = resolveProgram(Array(args[(i + 1)...]), cwd: nil)
        guard !command.isEmpty, command[0].hasPrefix("/") else { eprint("agentbroker-cli: program not found"); exit(127) }
        let r = requestSecrets(refs, tokens: tokens, proxies: proxies, mode: .inject, reason: reason, command: command, client: clientName())
        guard r.status == .ok, let values = r.values else { eprint("agentbroker-cli: \(r.message ?? r.status.rawValue)"); exit(77) }
        if r.handle != nil { forwardSignals() }
        let (envValues, fileValues) = split(values, files: fileNames)
        do {
            let res = try runWithSecrets(command, env: envValues, files: fileValues, cwd: nil, capture: false,
                                         ownGroup: r.handle != nil, onExit: { revokeTokens(r.handle) })
            exit(res.status)
        } catch { revokeTokens(r.handle); eprint("agentbroker-cli: \(error.localizedDescription)"); exit(126) }
    case "get":
        var reason: String?, ref: AgentProtocol.SecretRef?
        var i = 0
        while i < args.count {
            if args[i] == "--reason" { i += 1; guard i < args.count else { usage() }; reason = args[i] }
            else { ref = AgentProtocol.SecretRef(parsing: args[i]) }
            i += 1
        }
        guard let ref else { usage() }
        let r = requestSecrets(["value": ref], mode: .reveal, reason: reason, command: nil, client: clientName())
        guard r.status == .ok, let v = r.values?["value"] else { eprint("agentbroker-cli: \(r.message ?? r.status.rawValue)"); exit(77) }
        print(v)
        exit(0)
    case "activity":
        var f = AgentProtocol.ActivityFilter(), json = false
        if let db = selectedDatabase { f.database = db }
        func list(_ s: String) -> [String] { s.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty } }
        var i = 0
        while i < args.count {
            let opt = args[i]
            if opt == "--json" { json = true; i += 1; continue }
            i += 1; guard i < args.count else { usage() }
            let v = args[i]
            switch opt {
            case "--source": f.sources = (f.sources ?? []) + list(v)
            case "--decision": f.decisions = (f.decisions ?? []) + list(v)
            case "--event": f.events = (f.events ?? []) + list(v)
            case "--entry": f.entry = v
            case "--search": f.search = v
            case "--since", "--until":
                guard let d = AgentProtocol.ActivityFilter.time(v) else { eprint("agentbroker-cli: \(opt) takes 30m, 2h, 7d or an ISO time"); exit(64) }
                if opt == "--since" { f.since = d } else { f.until = d }
            case "--limit": guard let n = Int(v), n > 0 else { usage() }; f.limit = n
            default: usage()
            }
            i += 1
        }
        let r = readActivity(f, client: clientName())
        guard r.status == .ok else { eprint("agentbroker-cli: \(r.message ?? r.status.rawValue)"); exit(77) }
        let recs = r.records ?? []
        if let m = r.message { eprint("agentbroker-cli: \(m)") }
        if json {
            let enc = JSONEncoder(); enc.dateEncodingStrategy = .iso8601; enc.outputFormatting = [.prettyPrinted, .sortedKeys]
            print(String(decoding: (try? enc.encode(recs)) ?? Data(), as: UTF8.self))
        } else if !recs.isEmpty { print(formatActivity(recs)) }
        exit(0)
    case "git-credential":
        gitCredential(args)
    case "mcp":
        MCPServer().run()
    default:
        usage()
    }
}

// MARK: - git credential helper

/// git runs this with the action last (get, store or erase) and the request on stdin. Only
/// `get` is answered; anything that fails prints nothing, so git falls back to its other
/// helpers or asks as usual.
func gitCredential(_ args: [String]) -> Never {
    guard args.last == "get" else {
        // store / erase: AgentBroker never takes credentials from git.
        _ = FileHandle.standardInput.readDataToEndOfFile()
        exit(0)
    }
    let input = FileHandle.standardInput.readData(ofLength: 64 * 1024)
    guard let q = GitCredential.parse(String(decoding: input, as: UTF8.self)) else { exit(0) }
    var req = AgentProtocol.Request(op: .gitCredential, client: "agentbroker-cli git-credential", cwd: FileManager.default.currentDirectoryPath,
                                    database: selectedDatabase)
    req.git = q
    let r = Bridge.send(req)
    guard r.status == .ok, let u = r.values?["username"], let p = r.values?["password"],
          let out = GitCredential.format(username: u, password: p) else {
        if r.status != .notFound { eprint("AgentBroker: \(r.message ?? r.status.rawValue)") }
        exit(0)
    }
    FileHandle.standardOutput.write(Data(out.utf8))
    exit(0)
}

// MARK: - MCP server (stdio, JSON-RPC 2.0, newline-delimited)

final class MCPServer {
    var clientLabel = "MCP client"

    func run() -> Never {
        while let line = readLine(strippingNewline: true) {
            guard !line.isEmpty, let data = line.data(using: .utf8),
                  let msg = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { continue }
            handle(msg)
        }
        exit(0)
    }

    func reply(_ id: Any, result: Any) { emit(["jsonrpc": "2.0", "id": id, "result": result]) }
    func replyError(_ id: Any, code: Int, _ message: String) { emit(["jsonrpc": "2.0", "id": id, "error": ["code": code, "message": message]]) }
    func emit(_ obj: [String: Any]) {
        guard var d = try? JSONSerialization.data(withJSONObject: obj) else { return }
        d.append(0x0a); FileHandle.standardOutput.write(d)
    }

    nonisolated(unsafe) static let tools: [[String: Any]] = [
        ["name": "list_services",
         "description": "List the AgentBroker entries the user has made available to AI agents (names, URLs and usernames only; no secrets). fields shows what each offers: field names to inject, token:PROVIDER for token sources (use run_with_secrets tokens), proxy for HTTP APIs AgentBroker calls for you (use run_with_secrets proxies), ssh-key for keys used through AgentBroker's SSH agent (SSH_AUTH_SOCK=~/Library/Application Support/AgentBroker/ssh-agent.sock; never requested as secrets). If what you need isn't listed, request it anyway by a descriptive name or host: AgentBroker asks the user to choose the entry.",
         "inputSchema": ["type": "object", "properties": ["database": ["type": "string", "description": "Which open database (optional)."]] as [String: Any]]],
        ["name": "run_with_secrets",
         "description": "Run a command with secrets from AgentBroker injected as environment variables or, for programs that want files, through pipes (never written to disk). The user must approve each call in the AgentBroker app. Secret values are never returned to you: any occurrence in the command's output is replaced with [REDACTED:NAME]. Prefer this over reveal_secret.",
         "inputSchema": ["type": "object",
                         "properties": [
                            "command": ["type": "array", "items": ["type": "string"], "description": "Program and arguments, e.g. [\"gh\", \"api\", \"user\"]. Not run through a shell; use [\"sh\", \"-c\", \"...\"] if you need one, referencing secrets as $NAME."],
                            "env": ["type": "object", "additionalProperties": ["type": "string"],
                                    "description": "Environment variable name → \"service\" or \"service:field\". service is an entry title, Group.Title, or a host such as github.com; field is password (default), username, totp, url, email, notes or a custom field name."],
                            "files": ["type": "object", "additionalProperties": ["type": "string"],
                                      "description": "For programs that want a secret in a file (keys, .env, config): variable name → \"service[:field]\". The secret is passed through a pipe, never written to disk; $NAME holds the path to read it from (/dev/fd/N). Use instead of writing secrets to temporary files."],
                            "tokens": ["type": "object",
                                       "additionalProperties": ["type": "object",
                                                                "properties": ["source": ["type": "string"],
                                                                               "permissions": ["type": "array", "items": ["type": "string"]],
                                                                               "resources": ["type": "array", "items": ["type": "string"]],
                                                                               "ttl_minutes": ["type": "integer"]] as [String: Any],
                                                                "required": ["source"]] as [String: Any],
                                       "description": "Short-lived tokens made from token sources (list_services shows them with fields token:PROVIDER): variable name → {source, permissions, resources, ttl_minutes}. Each token is new, limited to what you ask for, and revoked when the command finishes; the stored credential is never used directly. Examples: {\"CLOUDFLARE_API_TOKEN\": {\"source\": \"Cloudflare\", \"permissions\": [\"DNS Write\"], \"resources\": [\"example.com\"], \"ttl_minutes\": 10}}, {\"GH_TOKEN\": {\"source\": \"GitHub App\", \"permissions\": [\"contents:read\"], \"resources\": [\"owner/repo\"]}}, {\"LINODE_CLI_TOKEN\": {\"source\": \"Linode\", \"permissions\": [\"linodes:read_only\"]}}. Ask for everything the command needs in one call: it is approved together."],
                            "proxies": ["type": "object", "additionalProperties": ["type": "string"],
                                        "description": "For HTTP APIs: variable name → service whose entry has a Proxy URL (list_services shows field proxy). $NAME becomes a local base URL such as http://127.0.0.1:PORT/abc…; call it like the real API without any auth header and AgentBroker adds the credential, within the entry's allowed methods and paths. Ends when the command finishes. Example: {\"GITHUB_API\": \"GitHub API\"} then curl \"$GITHUB_API/user\"."],
                            "reason": ["type": "string", "description": "Why you need these secrets; shown to the user."],
                            "cwd": ["type": "string", "description": "Working directory (optional)."],
                            "database": ["type": "string", "description": "Which open database to use (its name or file name). Optional when only one is open or the user chose a default."],
                         ] as [String: Any],
                         "required": ["command", "reason"]] as [String: Any]],
        ["name": "read_activity",
         "description": "Read AgentBroker's access log (newest first): AI-agent requests, token mints and revocations, and AutoFill/browser fills, with decisions. Never contains secret values. Use it to check what happened to a request, e.g. that a token was revoked.",
         "inputSchema": ["type": "object",
                         "properties": [
                            "sources": ["type": "array", "items": ["type": "string"], "description": "agent, autofill, browser"],
                            "decisions": ["type": "array", "items": ["type": "string"], "description": "e.g. approved, denied, revoked, revoke-failed, rejected"],
                            "events": ["type": "array", "items": ["type": "string"], "description": "e.g. request, token-minted, token-revoked, autofill; a trailing * matches a prefix (token-*)"],
                            "entry": ["type": "string", "description": "Text in an entry name"],
                            "database": ["type": "string"],
                            "search": ["type": "string", "description": "Text anywhere in the record"],
                            "since": ["type": "string", "description": "30m, 2h, 7d or an ISO 8601 time"],
                            "until": ["type": "string"],
                            "limit": ["type": "integer", "description": "Default 50, at most 1000"],
                         ] as [String: Any]] as [String: Any]],
        ["name": "reveal_secret",
         "description": "Return a secret's value to you. Requires a separate, explicit approval by the user and should be avoided: use run_with_secrets instead whenever the secret only needs to be passed to a program.",
         "inputSchema": ["type": "object",
                         "properties": ["service": ["type": "string"], "field": ["type": "string"], "reason": ["type": "string"], "database": ["type": "string"]] as [String: Any],
                         "required": ["service", "reason"]] as [String: Any]],
    ]

    func handle(_ msg: [String: Any]) {
        let method = msg["method"] as? String ?? ""
        guard let id = msg["id"] else { return } // notification
        let params = msg["params"] as? [String: Any] ?? [:]
        switch method {
        case "initialize":
            if let ci = params["clientInfo"] as? [String: Any], let n = ci["name"] as? String { clientLabel = n }
            reply(id, result: ["protocolVersion": (params["protocolVersion"] as? String) ?? "2025-06-18",
                               "capabilities": ["tools": [:] as [String: Any]],
                               "serverInfo": ["name": "agentbroker", "version": "1.0"],
                               "instructions": "Use run_with_secrets to give programs credentials from the user's AgentBroker without seeing them: env and files for secrets, tokens for short-lived tokens from token sources, proxies for HTTP APIs AgentBroker authenticates for you. For SSH and git over SSH, use AgentBroker's SSH agent (SSH_AUTH_SOCK=~/Library/Application Support/AgentBroker/ssh-agent.sock). Every call needs the user's approval in the app."])
        case "ping": reply(id, result: [:] as [String: Any])
        case "tools/list": reply(id, result: ["tools": MCPServer.tools])
        case "tools/call":
            let name = params["name"] as? String ?? ""
            let a = params["arguments"] as? [String: Any] ?? [:]
            reply(id, result: call(name, a))
        default: replyError(id, code: -32601, "Method not found: \(method)")
        }
    }

    func text(_ s: String, error: Bool = false) -> [String: Any] {
        ["content": [["type": "text", "text": s]], "isError": error]
    }

    func call(_ name: String, _ a: [String: Any]) -> [String: Any] {
        let client = "agentbroker-cli mcp (\(clientLabel))"
        switch name {
        case "list_services":
            let r = Bridge.send(.init(op: .list, client: client, database: a["database"] as? String))
            guard r.status == .ok else { return text(r.message ?? r.status.rawValue, error: true) }
            let lines = (r.services ?? []).map { (s: AgentProtocol.ServiceInfo) -> String in
                let name: String = s.group.isEmpty ? s.name : s.group + "." + s.name
                var line = "- " + name
                if let db = s.database { line += "  [" + db + "]" }
                if !s.url.isEmpty { line += "  url: " + s.url }
                if !s.username.isEmpty { line += "  user: " + s.username }
                line += "  fields: " + s.fields.joined(separator: ", ")
                return line
            }
            return text(lines.isEmpty ? "No entries are available to agents yet. Request what you need by a descriptive name (e.g. github.com or the service name): AgentBroker will ask the user to choose the matching entry." : lines.joined(separator: "\n"))
        case "run_with_secrets":
            let env = a["env"] as? [String: String] ?? [:], files = a["files"] as? [String: String] ?? [:]
            var tokens: [String: TokenSpec] = [:]
            if a["tokens"] != nil && !(a["tokens"] is [String: Any]) { return text("tokens must be an object", error: true) }
            for (k, v) in a["tokens"] as? [String: Any] ?? [:] {
                // Every narrowing argument must parse: a malformed one must never fall back to
                // the broader default.
                guard let o = v as? [String: Any], let src = o["source"] as? String else { return text("tokens.\(k) needs a source", error: true) }
                if let bad = o.keys.first(where: { !["source", "permissions", "resources", "ttl_minutes"].contains($0) }) {
                    return text("tokens.\(k): unknown property \(bad)", error: true)
                }
                func strings(_ key: String) -> [String]?? {
                    guard let x = o[key] else { return .some(nil) }
                    return (x as? [String]).map { .some($0) } ?? nil
                }
                guard let perms = strings("permissions") else { return text("tokens.\(k).permissions must be an array of strings", error: true) }
                guard let res = strings("resources") else { return text("tokens.\(k).resources must be an array of strings", error: true) }
                var ttl: Int?
                if let t = o["ttl_minutes"] {
                    guard let n = t as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(), n.doubleValue == Double(n.intValue), n.intValue > 0 else {
                        return text("tokens.\(k).ttl_minutes must be a positive whole number", error: true)
                    }
                    ttl = n.intValue
                }
                tokens[k] = TokenSpec(service: src, permissions: perms, resources: res, ttlMinutes: ttl)
            }
            if a["proxies"] != nil && !(a["proxies"] is [String: String]) { return text("proxies must be an object of strings", error: true) }
            let proxies = a["proxies"] as? [String: String] ?? [:]
            guard let rawCommand = a["command"] as? [String], !rawCommand.isEmpty, !(env.isEmpty && files.isEmpty && tokens.isEmpty && proxies.isEmpty) else {
                return text("command (array) and env, files, tokens or proxies (object) are required", error: true)
            }
            let names = Array(env.keys) + Array(files.keys) + Array(tokens.keys) + Array(proxies.keys)
            guard Set(names).count == names.count, names.allSatisfy(isValidEnvName) else {
                return text("env, files and tokens need distinct, valid variable names", error: true)
            }
            let command = resolveProgram(rawCommand, cwd: a["cwd"] as? String)
            guard command[0].hasPrefix("/") else { return text("Program not found: \(rawCommand[0])", error: true) }
            let refs = env.merging(files) { a, _ in a }.mapValues(AgentProtocol.SecretRef.init(parsing:))
            let cwd = (a["cwd"] as? String) ?? FileManager.default.currentDirectoryPath
            let r = requestSecrets(refs, tokens: tokens, proxies: proxies, mode: .inject, reason: a["reason"] as? String, command: command, client: client, cwd: cwd,
                                   database: a["database"] as? String)
            guard r.status == .ok, let values = r.values else { return text("Not authorised: \(r.message ?? r.status.rawValue)", error: true) }
            defer { revokeTokens(r.handle) }
            do {
                let (envValues, fileValues) = split(values, files: Set(files.keys))
                let res = try runWithSecrets(command, env: envValues, files: fileValues, cwd: cwd, capture: true,
                                             onExit: { revokeTokens(r.handle) })
                var out = "exit status: \(res.status)\n"
                if !res.stdout.isEmpty { out += "stdout:\n\(res.stdout.prefix(100_000))\n" }
                if !res.stderr.isEmpty { out += "stderr:\n\(res.stderr.prefix(20_000))\n" }
                return text(out, error: res.status != 0)
            } catch { return text("Couldn't run command: \(error.localizedDescription)", error: true) }
        case "read_activity":
            var f = AgentProtocol.ActivityFilter()
            func strings(_ k: String) -> [String]? { (a[k] as? [String]) ?? (a[k] as? String).map { [$0] } }
            f.sources = strings("sources"); f.decisions = strings("decisions"); f.events = strings("events")
            f.entry = a["entry"] as? String; f.database = a["database"] as? String; f.search = a["search"] as? String
            for k in ["since", "until"] {
                guard let v = a[k] else { continue }
                guard let s = v as? String, let d = AgentProtocol.ActivityFilter.time(s) else { return text("\(k) takes 30m, 2h, 7d or an ISO time", error: true) }
                if k == "since" { f.since = d } else { f.until = d }
            }
            if let l = a["limit"] { guard let n = l as? Int, n > 0 else { return text("limit must be a positive whole number", error: true) }; f.limit = n }
            let r = readActivity(f, client: client)
            guard r.status == .ok else { return text(r.message ?? r.status.rawValue, error: true) }
            let recs = r.records ?? []
            return text((r.message.map { $0 + "\n" } ?? "") + (recs.isEmpty ? "No matching records." : formatActivity(recs)))
        case "reveal_secret":
            guard let service = a["service"] as? String else { return text("service is required", error: true) }
            let ref = AgentProtocol.SecretRef(service: service, field: (a["field"] as? String) ?? "password")
            let r = requestSecrets(["value": ref], mode: .reveal, reason: a["reason"] as? String, command: nil, client: client,
                                   database: a["database"] as? String)
            guard r.status == .ok, let v = r.values?["value"] else { return text("Not authorised: \(r.message ?? r.status.rawValue)", error: true) }
            return text(v)
        default:
            return text("Unknown tool \(name)", error: true)
        }
    }
}

cliMain()
