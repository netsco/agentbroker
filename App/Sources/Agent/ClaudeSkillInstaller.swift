import AppKit

/// The password-safe skill (AI Agents window › Coding Agents): copies the bundled skill (how to use pwsafe-agent:
/// inject by default, files through pipes, reveal as a last resort) into ~/.claude/skills or ~/.codex/skills,
/// pointing at this copy of the app.
@MainActor
enum ClaudeSkillInstaller {
    static let skillName = "password-safe"

    /// Coding agents that read SKILL.md skills from a folder in the home directory.
    enum Client: String, CaseIterable, Identifiable {
        case claude = "Claude Code", codex = "Codex"
        var id: String { rawValue }
        var folder: String { self == .claude ? ".claude/skills" : ".codex/skills" }
    }
    static func destination(_ c: Client) -> URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("\(c.folder)/\(skillName)", isDirectory: true)
    }
    private static let defaultAgentPath = "/Applications/Password Safe.app/Contents/MacOS/pwsafe-agent"

    /// The bundled SKILL.md with the agent path set to this app's copy.
    static func skillText() -> String? {
        guard let url = Bundle.main.url(forResource: "SKILL", withExtension: "md", subdirectory: "password-safe") ??
                        Bundle.main.url(forResource: "SKILL", withExtension: "md"),
              let text = try? String(contentsOf: url, encoding: .utf8) else { return nil }
        let agent = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/pwsafe-agent").path
        // The template shows the path double-quoted for a shell; substitute a single-quoted
        // one so an unusual app name ($, `, quotes) can't turn into shell syntax.
        return text.replacingOccurrences(of: "\"" + defaultAgentPath + "\"", with: shellQuote(agent))
    }

    /// POSIX single-quoting: safe for any path in a shell command.
    nonisolated static func shellQuote(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    static func installedText(_ c: Client) -> String? {
        try? String(contentsOf: destination(c).appendingPathComponent("SKILL.md"), encoding: .utf8)
    }

    enum State { case notInstalled, upToDate, outdated }
    static func state(_ c: Client) -> State {
        guard let installed = installedText(c) else { return .notInstalled }
        return installed == skillText() ? .upToDate : .outdated
    }

    static func install(_ c: Client) throws {
        guard let text = skillText() else {
            throw NSError(domain: "PasswordSafe", code: 1, userInfo: [NSLocalizedDescriptionKey: L("The skill is missing from the app.")])
        }
        try install(text, to: destination(c))
    }

    /// Removes only SKILL.md (and the folder if that leaves it empty); anything else the user
    /// put there stays. A symlinked skill folder is unlinked, never followed.
    static func remove(_ c: Client) throws {
        let fm = FileManager.default
        let dir = destination(c)
        if (try? fm.destinationOfSymbolicLink(atPath: dir.path)) != nil { try fm.removeItem(at: dir); return }
        let file = dir.appendingPathComponent("SKILL.md")
        if fm.fileExists(atPath: file.path) { try fm.removeItem(at: file) }
        if (try? fm.contentsOfDirectory(atPath: dir.path))?.isEmpty == true { try fm.removeItem(at: dir) }
    }

    /// Writes SKILL.md only. An edited copy is kept as SKILL.md.bak; a symlinked skill folder
    /// (e.g. into a repo) is replaced by a real folder rather than written through.
    private static func install(_ text: String, to destination: URL) throws {
        let fm = FileManager.default
        if (try? fm.destinationOfSymbolicLink(atPath: destination.path)) != nil { try fm.removeItem(at: destination) }
        try fm.createDirectory(at: destination, withIntermediateDirectories: true)
        let file = destination.appendingPathComponent("SKILL.md")
        if (try? fm.destinationOfSymbolicLink(atPath: file.path)) != nil { try fm.removeItem(at: file) }
        if let old = try? String(contentsOf: file, encoding: .utf8), old != text, !old.isEmpty {
            let bak = destination.appendingPathComponent("SKILL.md.bak")
            try? fm.removeItem(at: bak)
            try fm.copyItem(at: file, to: bak)
        }
        try Data(text.utf8).write(to: file, options: .atomic)
    }
}

extension AppController {
    @objc func showAIAgents(_ sender: Any?) { AgentAccessWindow.show() }
}
