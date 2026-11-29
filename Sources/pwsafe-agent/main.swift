// pwsafe-agent — lets AI agents use secrets from Password Safe, with the user
// authorising every single request in the app.
//
//   pwsafe-agent list
//   pwsafe-agent exec [--reason TEXT] --env NAME=SERVICE[:FIELD] ... -- COMMAND [ARGS...]
//       Runs COMMAND with the secrets in its environment. The agent never sees them;
//       COMMAND's output is passed through with secret values redacted.
//   pwsafe-agent get [--reason TEXT] SERVICE[:FIELD]
//       Prints the value (needs a separate, explicit "reveal" approval in the app).
//   pwsafe-agent mcp
//       MCP server over stdio (tools: list_services, run_with_secrets, reveal_secret).

import Darwin
import Foundation
import PasswordSafeCore

func eprint(_ s: String) { FileHandle.standardError.write(Data((s + "\n").utf8)) }

// MARK: - Socket client

enum Bridge {
    static func send(_ req: AgentProtocol.Request) -> AgentProtocol.Response {
        let path = AgentProtocol.socketURL.path
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return .init(status: .error, message: "socket() failed") }
        defer { close(fd) }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { return .init(status: .error, message: "socket path too long") }
        withUnsafeMutableBytes(of: &addr.sun_path) { p in for (i, b) in bytes.enumerated() { p[i] = b } }
        let ok = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        guard ok == 0 else {
            return .init(status: .error, message: "Password Safe isn't running, or agent access is turned off (Manage › AI Agent Access…).")
        }
        guard let data = try? AgentProtocol.encode(req) else { return .init(status: .error, message: "encode failed") }
        _ = data.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
        // Read one line (the app may wait on the user for a while).
        var buf = Data(), chunk = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = read(fd, &chunk, chunk.count)
            if n <= 0 { break }
            buf.append(contentsOf: chunk[0..<n])
            if chunk[0..<n].contains(0x0a) { break }
        }
        if let nl = buf.firstIndex(of: 0x0a) { buf = buf[..<nl] }
        return (try? JSONDecoder().decode(AgentProtocol.Response.self, from: buf)) ?? .init(status: .error, message: "no response from Password Safe")
    }
}

func clientName() -> String {
    // Name the parent process (the agent) for the authorisation prompt.
    var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
    let ppid = getppid()
    if proc_pidpath(ppid, &buf, UInt32(buf.count)) > 0 { return "pwsafe-agent (via \(URL(fileURLWithPath: String(cString: buf)).lastPathComponent))" }
    return "pwsafe-agent"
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

func runWithSecrets(_ cmd: [String], env secrets: [String: String], cwd: String?, capture: Bool) throws -> RunResult {
    let p = Process()
    // Run the resolved program directly (not via /usr/bin/env, which would re-search PATH).
    p.executableURL = URL(fileURLWithPath: cmd[0])
    p.arguments = Array(cmd.dropFirst())
    var env = ProcessInfo.processInfo.environment
    for (k, v) in secrets { env[k] = v }
    p.environment = env
    if let cwd { p.currentDirectoryURL = URL(fileURLWithPath: cwd) }
    let outPipe = Pipe(), errPipe = Pipe()
    p.standardOutput = outPipe; p.standardError = errPipe
    p.standardInput = FileHandle.nullDevice
    final class Buf: @unchecked Sendable { var data = Data() }
    final class Red: @unchecked Sendable { var r: StreamingRedactor; init(_ r: StreamingRedactor) { self.r = r } }
    let outB = Buf(), errB = Buf()
    let outR = Red(StreamingRedactor(secrets: secrets)), errR = Red(StreamingRedactor(secrets: secrets))
    let lock = NSLock()
    outPipe.fileHandleForReading.readabilityHandler = { h in
        let d = h.availableData
        if capture { lock.lock(); outB.data.append(d); lock.unlock() }
        else if !d.isEmpty { lock.lock(); let t = outR.r.feed(String(decoding: d, as: UTF8.self)); lock.unlock(); FileHandle.standardOutput.write(Data(t.utf8)) }
    }
    errPipe.fileHandleForReading.readabilityHandler = { h in
        let d = h.availableData
        if capture { lock.lock(); errB.data.append(d); lock.unlock() }
        else if !d.isEmpty { lock.lock(); let t = errR.r.feed(String(decoding: d, as: UTF8.self)); lock.unlock(); FileHandle.standardError.write(Data(t.utf8)) }
    }
    try p.run()
    p.waitUntilExit()
    outPipe.fileHandleForReading.readabilityHandler = nil
    errPipe.fileHandleForReading.readabilityHandler = nil
    var out = outB.data, err = errB.data
    let outRest = outPipe.fileHandleForReading.readDataToEndOfFile()
    let errRest = errPipe.fileHandleForReading.readDataToEndOfFile()
    if capture {
        out.append(outRest); err.append(errRest)
    } else {
        FileHandle.standardOutput.write(Data((outR.r.feed(String(decoding: outRest, as: UTF8.self)) + outR.r.finish()).utf8))
        FileHandle.standardError.write(Data((errR.r.feed(String(decoding: errRest, as: UTF8.self)) + errR.r.finish()).utf8))
    }
    return RunResult(status: p.terminationStatus,
                     stdout: AgentProtocol.redact(String(decoding: out, as: UTF8.self), secrets: secrets),
                     stderr: AgentProtocol.redact(String(decoding: err, as: UTF8.self), secrets: secrets))
}

/// `--db NAME` (CLI) / `database` (MCP): which open database to use.
nonisolated(unsafe) var selectedDatabase: String? = nil

func requestSecrets(_ refs: [String: AgentProtocol.SecretRef], mode: AgentProtocol.Mode, reason: String?, command: [String]?, client: String,
                    cwd: String? = FileManager.default.currentDirectoryPath, database: String? = selectedDatabase) -> AgentProtocol.Response {
    var req = AgentProtocol.Request(op: .secrets, mode: mode, refs: refs, reason: reason, command: command, client: client,
                                    cwd: mode == .inject ? cwd : nil, database: database)
    if mode == .inject { req.env = ["PATH": ProcessInfo.processInfo.environment["PATH"] ?? ""] }
    return Bridge.send(req)
}

// MARK: - CLI

func usage() -> Never {
    eprint("""
    usage:
      pwsafe-agent [--db NAME] list
      pwsafe-agent [--db NAME] exec [--reason TEXT] --env NAME=SERVICE[:FIELD] ... -- COMMAND [ARGS...]
      pwsafe-agent get [--reason TEXT] SERVICE[:FIELD]
      pwsafe-agent mcp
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
        var reason: String?, refs: [String: AgentProtocol.SecretRef] = [:]
        var i = 0
        while i < args.count, args[i] != "--" {
            switch args[i] {
            case "--reason": i += 1; guard i < args.count else { usage() }; reason = args[i]
            case "--env":
                i += 1; guard i < args.count, let eq = args[i].firstIndex(of: "=") else { usage() }
                refs[String(args[i][..<eq])] = AgentProtocol.SecretRef(parsing: String(args[i][args[i].index(after: eq)...]))
            default: usage()
            }
            i += 1
        }
        guard i < args.count, !refs.isEmpty else { usage() }
        let command = resolveProgram(Array(args[(i + 1)...]), cwd: nil)
        guard !command.isEmpty, command[0].hasPrefix("/") else { eprint("pwsafe-agent: program not found"); exit(127) }
        let r = requestSecrets(refs, mode: .inject, reason: reason, command: command, client: clientName())
        guard r.status == .ok, let values = r.values else { eprint("pwsafe-agent: \(r.message ?? r.status.rawValue)"); exit(77) }
        do { let res = try runWithSecrets(command, env: values, cwd: nil, capture: false); exit(res.status) }
        catch { eprint("pwsafe-agent: \(error.localizedDescription)"); exit(126) }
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
        guard r.status == .ok, let v = r.values?["value"] else { eprint("pwsafe-agent: \(r.message ?? r.status.rawValue)"); exit(77) }
        print(v)
        exit(0)
    case "mcp":
        MCPServer().run()
    default:
        usage()
    }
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
         "description": "List the Password Safe entries the user has made available to AI agents (names, URLs and usernames only; no secrets).",
         "inputSchema": ["type": "object", "properties": ["database": ["type": "string", "description": "Which open database (optional)."]] as [String: Any]]],
        ["name": "run_with_secrets",
         "description": "Run a command with secrets from Password Safe injected as environment variables. The user must approve each call in the Password Safe app. Secret values are never returned to you: any occurrence in the command's output is replaced with [REDACTED:NAME]. Prefer this over reveal_secret.",
         "inputSchema": ["type": "object",
                         "properties": [
                            "command": ["type": "array", "items": ["type": "string"], "description": "Program and arguments, e.g. [\"gh\", \"api\", \"user\"]. Not run through a shell; use [\"sh\", \"-c\", \"...\"] if you need one, referencing secrets as $NAME."],
                            "env": ["type": "object", "additionalProperties": ["type": "string"],
                                    "description": "Environment variable name → \"service\" or \"service:field\". service is an entry title, Group.Title, or a host such as github.com; field is password (default), username, totp, url, email, notes or a custom field name."],
                            "reason": ["type": "string", "description": "Why you need these secrets; shown to the user."],
                            "cwd": ["type": "string", "description": "Working directory (optional)."],
                            "database": ["type": "string", "description": "Which open database to use (its name or file name). Optional when only one is open or the user chose a default."],
                         ] as [String: Any],
                         "required": ["command", "env", "reason"]] as [String: Any]],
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
                               "serverInfo": ["name": "password-safe", "version": "1.0"],
                               "instructions": "Use run_with_secrets to give programs credentials from the user's Password Safe without seeing them. Every call needs the user's approval in the app."])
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
        let client = "pwsafe-agent mcp (\(clientLabel))"
        switch name {
        case "list_services":
            let r = Bridge.send(.init(op: .list, client: client, database: a["database"] as? String))
            guard r.status == .ok else { return text(r.message ?? r.status.rawValue, error: true) }
            let lines = (r.services ?? []).map { s in
                "- \(s.group.isEmpty ? s.name : s.group + "." + s.name)" + (s.database.map { "  [\($0)]" } ?? "") + (s.url.isEmpty ? "" : "  url: \(s.url)") + (s.username.isEmpty ? "" : "  user: \(s.username)") + "  fields: \(s.fields.joined(separator: ", "))"
            }
            return text(lines.isEmpty ? "No entries are available to agents. Ask the user to allow agent access for the entries you need (in Password Safe: select the entry › Allow AI Agent Access)." : lines.joined(separator: "\n"))
        case "run_with_secrets":
            guard let rawCommand = a["command"] as? [String], !rawCommand.isEmpty, let env = a["env"] as? [String: String], !env.isEmpty else {
                return text("command (array) and env (object) are required", error: true)
            }
            let command = resolveProgram(rawCommand, cwd: a["cwd"] as? String)
            guard command[0].hasPrefix("/") else { return text("Program not found: \(rawCommand[0])", error: true) }
            let refs = env.mapValues(AgentProtocol.SecretRef.init(parsing:))
            let cwd = (a["cwd"] as? String) ?? FileManager.default.currentDirectoryPath
            let r = requestSecrets(refs, mode: .inject, reason: a["reason"] as? String, command: command, client: client, cwd: cwd,
                                   database: a["database"] as? String)
            guard r.status == .ok, let values = r.values else { return text("Not authorised: \(r.message ?? r.status.rawValue)", error: true) }
            do {
                let res = try runWithSecrets(command, env: values, cwd: cwd, capture: true)
                var out = "exit status: \(res.status)\n"
                if !res.stdout.isEmpty { out += "stdout:\n\(res.stdout.prefix(100_000))\n" }
                if !res.stderr.isEmpty { out += "stderr:\n\(res.stderr.prefix(20_000))\n" }
                return text(out, error: res.status != 0)
            } catch { return text("Couldn't run command: \(error.localizedDescription)", error: true) }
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
