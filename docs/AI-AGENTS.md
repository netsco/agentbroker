# AI agent access

AI agents (Claude Code, other MCP clients, scripts) can ask Password Safe for
secrets. **You authorise every request in the app**, with Touch ID or your Mac
password (the master password if neither is available).

## Turning it on
1. Manage › **AI Agent Access…** → "Allow AI agents to request secrets".
2. Select each entry an agent may use → Edit › **Allow AI Agent Access**
   (shown with ✦ in the details pane). Nothing else can be requested.

## Using it
The CLI is bundled at `Password Safe.app/Contents/MacOS/pwsafe-agent`.

    pwsafe-agent list
    pwsafe-agent exec --reason "deploy" --env GITHUB_TOKEN=github.com -- gh release create v1.2
    pwsafe-agent get --reason "…" "Work.API:password"     # reveal: separate, explicit approval

MCP (Claude Code): `claude mcp add password-safe -- "/Applications/Password Safe.app/Contents/MacOS/pwsafe-agent" mcp`
Tools: `list_services`, `run_with_secrets` (inject; output is redacted), `reveal_secret` (discouraged).

## Several databases open
Requests are served from: the database the request names (`pwsafe-agent --db NAME …`,
or the `database` argument of the MCP tools; NAME = database name or file name), else the
**default database for AI agents** chosen in Manage › AI Agent Access…, else the only open
database. With several open and neither given, the request is refused with an explanation —
it never silently uses whichever window is in front. Every prompt and log record shows the
database.

References are `service[:field]`: service = entry title, `Group.Title`, or a host
(`github.com`, also matching subdomains); field = password (default), username,
totp, url, email, notes, `field=<custom field name>`.

## Security model
- **Inject by default**: secrets go into the child process's environment; the agent
  sees the output with every secret value replaced by `[REDACTED:NAME]`.
  The prompt shows the exact command because a command can still send a secret
  elsewhere: read it before approving.
- **Reveal** returns the value to the agent (it enters the AI's context); it has its
  own, more explicit prompt.
- **Per-request authorisation**, then Touch ID / password, so a synthesised click
  isn't enough. Unanswered requests are denied after 2 minutes.
- Optional **15-minute grants** (off by default): inject only, exact same client
  executable + command + entries/fields; cleared on lock, sleep and quit;
  listed with Revoke in the AI Agent Access window.
- The socket (`~/Library/Application Support/Password Safe/agent.sock`) is 0600 in a
  0700 directory; the peer's uid must match yours; its pid and executable path and
  ancestry (e.g. `pwsafe-agent ← node ← claude`) are shown in the prompt.
- Nothing is served while the database is locked.

## Access log
Shared by AI-agent requests, Safari/app AutoFill and the Chrome/Edge/Brave extension (Source column), separate from
everything else, never containing secret values:
- `access-audit.jsonl` in the app-group container (signed builds) or
  `~/Library/Application Support/Password Safe/agent-audit.jsonl` (0600), viewable,
  filterable and exportable in the AI Agent Access window;
- mirrored to the unified log: `log stream --predicate 'subsystem == "org.pwsafe.mac.agent"'`.
Each record: time, client, process chain and pid, mode, requested refs, matched
entries, reason, command, decision (approved/denied/locked/not-found) and how it was
authorised.

## AutoFill uses the same flow
The AutoFill extension sends `autofillList` (candidate entries for the site, no secrets)
and then `autofill` (one entry) requests over the same bridge; each fill gets the same
approval prompt ("AutoFill wants to fill a login": website, entry, Touch ID/password) and
the same log record (source `autofill`). It doesn't need the entry to be on the AI-agent
allow list (it uses the database chosen in Manage › AutoFill…), and works even when AI-agent
access is off. In signed builds the socket lives in the app-group container
(`~/Library/Group Containers/<TEAM>.org.pwsafe.mac/agent.sock`) with a symlink at the
Application Support path the CLI uses.
