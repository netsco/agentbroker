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
        return text.replacingOccurrences(of: defaultAgentPath, with: agent)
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

    static func remove(_ c: Client) throws { try FileManager.default.removeItem(at: destination(c)) }

    private static func install(_ text: String, to destination: URL) throws {
        let fm = FileManager.default
        // Replace a symlink or old copy with a real folder.
        if (try? destination.checkResourceIsReachable()) == true || (try? fm.destinationOfSymbolicLink(atPath: destination.path)) != nil {
            try fm.removeItem(at: destination)
        }
        try fm.createDirectory(at: destination, withIntermediateDirectories: true)
        try Data(text.utf8).write(to: destination.appendingPathComponent("SKILL.md"), options: .atomic)
    }
}

extension AppController {
    @objc func showAIAgents(_ sender: Any?) { AgentAccessWindow.show() }
}
