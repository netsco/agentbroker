// Entries whose credential is only ever *used* by AgentBroker on the agent's behalf, never
// handed out: token sources (tokens are minted from them), HTTP proxy entries (AgentBroker
// adds the credential to each request) and SSH keys (AgentBroker signs). Requests for their
// values as secrets are refused.

import Foundation

public enum CredentialKinds {
    public static let sshKeyMarker = "-----BEGIN OPENSSH PRIVATE KEY-----"

    /// The entry keeps an OpenSSH private key in one of its fields (or notes).
    public static func holdsSSHKey(_ e: Entry) -> Bool {
        e.customFields.contains { $0.value.contains(sshKeyMarker) } || e.notes.contains(sshKeyMarker)
    }

    /// Why the entry's values can't be requested as secrets, or nil if they can.
    public static func useOnly(_ e: Entry) -> String? {
        if TokenSource.isTokenSource(e) { return "is a token source: ask for a token from it (agentbroker-cli exec --token), not its stored credential." }
        if ProxyConfig.isProxy(e) { return "is used through AgentBroker's HTTP proxy (agentbroker-cli exec --proxy), never handed out." }
        if holdsSSHKey(e) { return "holds an SSH key: use AgentBroker's SSH agent (SSH_AUTH_SOCK), which signs without handing the key out." }
        return nil
    }

    /// For list_services: what the entry offers instead of its fields, if it's use-only.
    public static func listedFields(_ e: Entry) -> [String]? {
        if let p = TokenSource.provider(of: e) { return ["token:" + p.rawValue] }
        if ProxyConfig.isProxy(e) { return ["proxy"] }
        if holdsSSHKey(e) { return ["ssh-key"] }
        return nil
    }
}
