---
name: agentbroker
description: Credentials from the user's AgentBroker app. Use when a command or task needs a password, API key, token or other secret, or when the user mentions AgentBroker or agentbroker-cli.
---

# AgentBroker secrets

The user keeps secrets in the AgentBroker macOS app. You request them through
`agentbroker-cli`; the user approves **every** request in the app, and every request is
logged. Your default is **inject**: the secret goes into one command's environment and
you only ever see `[REDACTED:NAME]` in its output.

CLI: `"/Applications/AgentBroker.app/Contents/MacOS/agentbroker-cli"` (call it `agentbroker-cli`
below). If MCP tools `list_services` / `run_with_secrets` / `reveal_secret` / `read_activity`
are available, they are the same operations (`run_with_secrets` takes `env`, `files`, `tokens`
and `proxies`). SSH and git sign-ins don't need either: see below.

## Steps

1. **Find the reference.** Run `agentbroker-cli list`. Each line is `Group.Title  URL  username
   fields`. A reference is `service[:field]`: service = title, `Group.Title` or a host
   (`github.com`); field = `password` (default), `username`, `totp`, `url`, `email`,
   `notes` or `field=<custom name>`. Done when you have the exact reference. If what you
   need isn't listed, request it anyway by a descriptive name or host: AgentBroker lets the
   user choose the entry. Entries listed as `token:…`, `proxy` or `ssh-key` are never handed
   out as secrets; use them as described below.
2. **Inject it into the command that needs it.**

       agentbroker-cli exec --reason "<plain reason the user will read>" \
         --env TOKEN=github.com -- gh api user

   Reference the variable inside the command, e.g. `-- sh -c 'curl -H "Authorization: Bearer $TOKEN" …'`
   (single quotes, so the inner shell expands it). Write the reason as one honest sentence
   naming the task. Done when the command has run and you have its redacted output.

   **When a program wants the secret as a file** (a key, `.env`, config, `.netrc`), use
   `--file NAME=ref` instead of writing a temporary file: the secret arrives through a pipe
   and `$NAME` is the path to read it from (`/dev/fd/N`), so it never touches the disk.

       agentbroker-cli exec --reason "<why>" --file KEY=Work.GCP:notes -- \
         sh -c 'gcloud auth activate-service-account --key-file "$KEY"'

   A pipe can be read once, from the start; a program that must re-read or seek the file
   needs the user's guidance instead.

   **When `list` shows a token source** (fields `token:cloudflare`, `token:linode`,
   `token:github-app`, `token:oauth2`), ask for a new short-lived token instead of a secret.
   Ask for only the permissions, resources and minutes the command needs: the user sees them
   in the prompt, and the token is revoked when the command finishes.

       agentbroker-cli exec --reason "<why>" \
         --token CLOUDFLARE_API_TOKEN=Cloudflare --perm "DNS Write" --resource example.com --ttl 10 \
         -- wrangler deploy

   Permissions are Cloudflare permission names, Linode scopes (`linodes:read_only`) or GitHub
   `name:level` (`contents:read`, resources as `owner/repo`). The CLIs read
   `CLOUDFLARE_API_TOKEN`, `LINODE_CLI_TOKEN` and `GH_TOKEN`.

   **When `list` shows `proxy`**, the entry is an HTTP API that AgentBroker calls for you:
   `--proxy NAME=SERVICE` puts a local base URL in `$NAME`. Call it like the real API, without
   any auth header; AgentBroker adds the credential, within the entry's allowed methods and
   paths (403 otherwise). The URL stops working when the command finishes.

       agentbroker-cli exec --reason "<why>" --proxy API="GitHub API" -- sh -c 'curl -s "$API/user"'

   **When `list` shows `ssh-key`**, don't ask for the key: AgentBroker is an SSH agent. Run
   ssh, git over SSH or `ssh-keygen -Y sign` with
   `SSH_AUTH_SOCK="$HOME/Library/Application Support/AgentBroker/ssh-agent.sock"`; the user
   approves each signature. Never ask for the key with `--file` or `get`: it's refused.

   **git: prefer SSH remotes** (`git@github.com:owner/repo.git`) with the `SSH_AUTH_SOCK` above;
   the key never leaves AgentBroker. **Over HTTPS only**, let git ask AgentBroker for the login
   (no token pasted anywhere); the empty `credential.helper=` must come first, or AgentBroker
   refuses because other helpers would keep a copy:

       AB="/Applications/AgentBroker.app/Contents/MacOS/agentbroker-cli"
       git -c credential.helper= -c "credential.helper=!\"$AB\" git-credential" push

   It finds the entry whose URL is exactly the remote's host and the user approves each
   sign-in (always with Touch ID or their password). It refuses if git would also hand the
   login to another credential helper, has certificate checks off, or traces without
   redaction, and it never answers `git credential fill`. Don't try to work round a refusal:
   tell the user what it said.

   **Ask for everything a command needs in one exec** (several `--env`, `--file`, `--token`
   and `--proxy`): it is approved in one prompt instead of one prompt each.
3. **Reveal only as a last resort.** `agentbroker-cli get --reason "…" service[:field]` puts the
   value in your context; it needs a separate, stronger approval. Use it only when the user
   asks to see the value or no command can consume it, and say why in the reason.

## Checking what happened

`agentbroker-cli activity --since 10m` shows the access log (decisions, token mints and
revocations; never values). Filters: `--event 'token-*'`, `--decision`, `--entry`, `--search`,
`--source`, `--limit`, `--json`. Use it to confirm a token was revoked or to see why a request
was refused, rather than asking the user.

## When a request fails

- **Denied:** the user said no. Stop and ask how they want to proceed (a reworded request
  is still the request they declined).
- **Isn't running / access turned off / locked:** ask the user to open AgentBroker, unlock
  the database, and turn on Manage › AI Agents….
- **Several databases open:** add `--db NAME` (database or file name) before the subcommand.

## Handling values

Treat any secret that reaches you as the user's: use it for the stated task only, and keep
it out of files, commits, logs and your replies.
