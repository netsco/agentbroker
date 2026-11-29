import AppKit

/// Manage › Install Claude Code Skill…: copies the bundled skill (how to use pwsafe-agent:
/// inject by default, files through pipes, reveal as a last resort) into ~/.claude/skills,
/// pointing at this copy of the app.
@MainActor
enum ClaudeSkillInstaller {
    static let skillName = "password-safe"
    static var destination: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".claude/skills/\(skillName)", isDirectory: true)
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

    static var installedText: String? {
        try? String(contentsOf: destination.appendingPathComponent("SKILL.md"), encoding: .utf8)
    }

    static func show() {
        guard let text = skillText() else {
            Alerts.error(L("The Claude Code skill is missing from the app."), info: ""); return
        }
        let installed = installedText
        let a = NSAlert()
        a.messageText = L("Claude Code Skill")
        a.informativeText = (installed == nil
            ? L("Installs the “password-safe” skill for Claude Code. It teaches Claude to get credentials from Password Safe through pwsafe-agent: injected into commands by default, passed as files through pipes rather than temporary files, and revealed only as a last resort. You still approve every request here.")
            : (installed == text ? L("The skill is installed and up to date.") : L("An older or edited version of the skill is installed.")))
            + "\n\n" + String(format: L("Location: %@"), (destination.path as NSString).abbreviatingWithTildeInPath)
            + (AgentBridge.shared.isEnabled ? "" : "\n\n" + L("AI agent access is currently off: turn it on in Manage › AI Agent Access… and allow the entries agents may use."))
        if installed == nil {
            a.addButton(withTitle: L("Install")); a.addButton(withTitle: L("Cancel"))
        } else {
            a.addButton(withTitle: installed == text ? L("Show in Finder") : L("Update"))
            a.addButton(withTitle: L("Remove"))
            a.addButton(withTitle: L("Cancel"))
        }
        let r = a.runModal()
        do {
            switch (installed == nil, installed == text, r) {
            case (true, _, .alertFirstButtonReturn), (false, false, .alertFirstButtonReturn):
                try install(text)
                NSWorkspace.shared.activateFileViewerSelecting([destination.appendingPathComponent("SKILL.md")])
                Alerts.info(L("Skill installed."), info: L("Claude Code picks it up in new sessions. Ask it to use a credential from Password Safe."))
            case (false, true, .alertFirstButtonReturn):
                NSWorkspace.shared.activateFileViewerSelecting([destination.appendingPathComponent("SKILL.md")])
            case (false, _, .alertSecondButtonReturn):
                try FileManager.default.removeItem(at: destination)
            default: break
            }
        } catch {
            Alerts.error(L("Couldn't change the skill"), info: error.localizedDescription)
        }
    }

    private static func install(_ text: String) throws {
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
    @objc func showClaudeSkill(_ sender: Any?) { ClaudeSkillInstaller.show() }
}
