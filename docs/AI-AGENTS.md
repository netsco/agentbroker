# AI agent access

AI agents (Claude Code, other MCP clients, scripts) can ask AgentBroker for
secrets. **You authorise every request in the app**, with Touch ID or your Mac
password (the master password if neither is available).

## Turning it on
1. Manage › **AI Agents…** → "Allow AI agents to request secrets".
2. Select each entry an agent may use → Edit › **Allow AI Agent Access**
   (shown with ✦ in the details pane). Nothing else can be requested without you.

If a request from the bundled agentbroker-cli names something that matches no allowed entry
(or several), AgentBroker shows a search so you can **choose the entry** it means, or cancel.
The request then goes through the normal approval. With *Let agents use this entry from now
on* ticked (off by default), the entry is added to the allowed list once you approve.

## Using it
The CLI is bundled at `AgentBroker.app/Contents/MacOS/agentbroker-cli`.

    agentbroker-cli list
    agentbroker-cli exec --reason "deploy" --env GITHUB_TOKEN=github.com -- gh release create v1.2
    agentbroker-cli get --reason "…" "Work.API:password"     # reveal: separate, explicit approval

MCP (Claude Code): `claude mcp add agentbroker -- "/Applications/AgentBroker.app/Contents/MacOS/agentbroker-cli" mcp`
Tools: `list_services`, `run_with_secrets` (inject; output is redacted), `reveal_secret` (discouraged).

## Databases that aren't open yet
With *Start hidden in the menu bar* or *Reopen all databases* (Options › System), AgentBroker
remembers the databases from last session. A request that names one that isn't open (`--db`,
or the default database for agents) unlocks it first, in the background: one Touch ID / Mac
password prompt if its password is remembered, otherwise the unlock dialog, which says which
program asked. Only a request that could be served can trigger this (from the bundled
agentbroker-cli, with something requested). A closed database can be named by its file name or
by its database name (remembered from when it was last open). Once it's unlocked for that
request, the approval prompt for it needs only the Allow click: you've just proved you're
there. Reveal requests (`get`) still ask for Touch ID again. A request whose caller gives up
while waiting behind another prompt is dropped.

## Several databases open
Requests are served from: the database the request names (`agentbroker-cli --db NAME …`,
or the `database` argument of the MCP tools; NAME = database name or file name), else the
**default database for AI agents** chosen in Manage › AI Agents…, else the only open
database. With several open and neither given, the request is refused with an explanation —
it never silently uses whichever window is in front. Every prompt and log record shows the
database.

References are `service[:field]`: service = entry title, `Group.Title`, or a host
(`github.com`, also matching subdomains); field = password (default), username,
totp, url, email, notes, `field=<custom field name>`.

## Token sources: short-lived tokens instead of stored credentials
A token-source entry holds a credential that can create tokens. Agents never get it; each
approved request gets a **new token** limited to what it asked for, which is **revoked when
its command finishes** (also when the database locks and at quit; its expiry is the backstop).

Create one from Manage › AI Agents… › **New Token Source**. The setup sheet asks only for what
the provider needs (for Cloudflare: user or account-owned token, then the Account ID only for
the latter; zones as name and Zone ID), checks it before saving, and **Test** makes a
one-minute token with every allowed permission and revokes it (if revoking fails, AgentBroker
keeps retrying until the token expires, and again at quit). The entry is saved with the fields
below and allowed for agents. **Edit** on a token source opens the same sheet, which keeps the
entry's username, notes and other fields; **Edit All Fields…** there opens the ordinary editor.
Configuration is in custom fields, so the file still opens in Password Safe on Windows:

| Field | Meaning |
|---|---|
| Token Source | `cloudflare`, `linode`, `github-app` or `oauth2` |
| Allowed Permissions | what a request may ask for (comma separated); a request can only narrow it |
| Default Permissions | used when a request names none (else Allowed Permissions) |
| Allowed Resources | zones / repositories a request may name; Cloudflare zones as `example.com=ZONE_ID` |
| Max Lifetime | minutes (default 60; requests default to 15) |
| Account ID | Cloudflare: account-owned tokens and account-wide resources |
| App ID, Installation ID or Owner, Private Key | GitHub App (tokens last one hour) |
| Token URL, Client ID, Revoke URL | OAuth 2 client credentials (`https` only) |

The credential is the entry's password (GitHub App: the Private Key field).

| Provider | Stored credential | Minted token |
|---|---|---|
| Cloudflare | API token from the "Create additional tokens" template (or Account API Tokens Edit with Account ID) | API token with chosen permissions, zones and expiry; deleted afterwards |
| Linode | personal access token with Account read/write | personal access token with chosen scopes and expiry; deleted afterwards |
| GitHub App | the app's private key | installation token for chosen repositories and permissions (1 hour); revoked afterwards |
| OAuth 2 | client ID and secret | access token for chosen scopes; revoked if a Revoke URL is set |

Hetzner Cloud has no API for creating tokens; keep its token as an ordinary entry and inject it.

    agentbroker-cli exec --reason "update DNS" \
      --token CLOUDFLARE_API_TOKEN=Cloudflare --perm "DNS Write" --resource example.com --ttl 10 \
      --env HCLOUD_TOKEN=Hetzner -- ./deploy.sh

Everything in one `exec` (or one `run_with_secrets` call: its `tokens` argument) is approved
in **one prompt**, which lists each secret and each token's provider, permissions, resources
and lifetime. Rules:
- A token source can't be requested as a secret (`get`, `--env`): only tokens from it.
- Tokens are only for commands run by the bundled agentbroker-cli (inject), never revealed.
- Grants never cover a request with tokens: each one needs your approval.
- The log records each mint and revocation with the provider's token id, never the value.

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
  listed with Revoke in Manage › AI Agents… › Access.
- The socket (`~/Library/Application Support/AgentBroker/agent.sock`) is 0600 in a
  0700 directory; the peer's uid must match yours; its pid and executable path and
  ancestry (e.g. `agentbroker-cli ← node ← claude`) are shown in the prompt.
- Nothing is served while the database is locked.

## Access log
Shared by AI-agent requests, Safari/app AutoFill and the Chrome/Edge/Brave extension (Source column), separate from
everything else, never containing secret values:
- before a record is written, every secret of the open databases (passwords, sensitive
  fields, note lines) and every live minted token is masked in it, so a command line that
  had a secret expanded into it is logged as `[REDACTED]`;
- `access-audit.jsonl` in the app-group container (signed builds) or
  `~/Library/Application Support/AgentBroker/agent-audit.jsonl` (0600), viewable,
  filterable, exportable and clearable in Manage › **Access Log…** (its own window, since it
  covers AutoFill and the browser extension too; AI Agents, Browser Extension and AutoFill
  each have a Show Access Log button);
- mirrored to the unified log: `log stream --predicate 'subsystem == "app.agentbroker.agent"'`.
Each record: time, client, process chain and pid, mode, requested refs, matched
entries, reason, command, decision (approved/denied/locked/not-found) and how it was
authorised.

## Reading the log from agentbroker-cli
`agentbroker-cli activity` (MCP: `read_activity`) returns the log newest first, so an agent can
check what happened, e.g. that its token was revoked. Only the bundled agentbroker-cli can read
it, each read is itself logged, and it can be turned off in Manage › AI Agents… › Access.

    agentbroker-cli activity --since 1h --event 'token-*'
    agentbroker-cli activity --source autofill --decision denied --limit 20
    agentbroker-cli activity --entry Cloudflare --search "id 1a2b" --json

Filters (all optional, combined): `--source agent|autofill|browser`, `--decision`, `--event`
(a trailing `*` matches a prefix), `--entry`, `--db`, `--search` (any field), `--since` /
`--until` (`30m`, `2h`, `7d` or ISO 8601), `--limit` (default 50, at most 1000), `--json`.

## AutoFill uses the same flow
The AutoFill extension sends `autofillList` (candidate entries for the site, no secrets)
and then `autofill` (one entry) requests over the same bridge; each fill gets the same
approval prompt ("AutoFill wants to fill a login": website, entry, Touch ID/password) and
the same log record (source `autofill`). It doesn't need the entry to be on the AI-agent
allow list (it uses the database chosen in Manage › AutoFill…), and works even when AI-agent
access is off. In signed builds the socket lives in the app-group container
(`~/Library/Group Containers/<TEAM>.app.agentbroker/agent.sock`) with a symlink at the
Application Support path the CLI uses.
