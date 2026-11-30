import AppKit
import CryptoKit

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

    // MARK: Offering updates

    /// After launch, once no dialog is open (the unlock dialog comes first): if an installed
    /// copy differs from the one in this version of the app, offer to update it. "Don't ask
    /// again" lasts until the next version of the skill.
    static func offerUpdatesWhenIdle() {
        func check(_ waited: Int) {
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                MainActor.assumeIsolated {
                    guard NSApp.modalWindow == nil, !NSApp.windows.contains(where: { $0.attachedSheet != nil }),
                          !AgentAuthorization.inProgress else {
                        if waited < 600 { check(waited + 3) }   // try for ten minutes
                        return
                    }
                    offerUpdates()
                }
            }
        }
        check(0)
    }

    private static var versionKey: String? {
        skillText().map { SHA256.hash(data: Data($0.utf8)).prefix(8).map { String(format: "%02x", $0) }.joined() }
    }

    static func offerUpdates() {
        let outdated = Client.allCases.filter { state($0) == .outdated }
        guard !outdated.isEmpty, let version = versionKey,
              UserDefaults.standard.string(forKey: "SkillUpdateDeclined") != version else { return }
        let names = outdated.map(\.rawValue).joined(separator: L(" and "))
        let a = NSAlert()
        a.messageText = String(format: L("Update the Password Safe skill for %@?"), names)
        a.informativeText = L("This version of Password Safe has a newer skill (how coding agents request secrets, tokens and the access log). Changes you made to the installed copy are kept as SKILL.md.bak.")
        a.addButton(withTitle: L("Update"))
        a.addButton(withTitle: L("Not Now"))
        a.showsSuppressionButton = true
        a.suppressionButton?.title = L("Don't ask again for this version")
        NSApp.activate(ignoringOtherApps: true)
        let update = a.runModal() == .alertFirstButtonReturn
        if !update, a.suppressionButton?.state == .on { UserDefaults.standard.set(version, forKey: "SkillUpdateDeclined") }
        guard update else { return }
        var failed: [String] = []
        for c in outdated { do { try install(c) } catch { failed.append("\(c.rawValue): \(error.localizedDescription)") } }
        if !failed.isEmpty { Alerts.error(L("Couldn't update the skill"), info: failed.joined(separator: "\n")) }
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
