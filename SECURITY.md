# Security policy

AgentBroker holds passwords and hands credentials to other programs, so security reports
are taken seriously and handled privately.

## Reporting a vulnerability

**Please don't open a public issue.** Use GitHub's private reporting instead:
[Report a vulnerability](https://github.com/netsco/agentbroker/security/advisories/new)
(Security tab › Report a vulnerability).

Include what you found, the version, steps to reproduce, and the impact as you see it.
You'll get an acknowledgement within a week. Fixes are released as soon as practical, and
you'll be credited in the advisory unless you'd rather not be.

## Supported versions

Only the latest release gets security fixes. Updates are signed with the same Developer ID
and notarised by Apple; the built-in updater refuses anything else.

## Scope

In scope, for example:
- reading secrets without the user's approval (the agent bridge, AutoFill, the browser
  extension and native host, `agentbroker-cli`, the MCP server);
- getting a token broader or longer-lived than approved, or one that outlives revocation;
- a token source's stored credential reaching an agent;
- secrets reaching the access log, other logs, the clipboard history or disk unencrypted;
- weaknesses in reading or writing `.psafe3` files.

Out of scope: attacks that need the database unlocked *and* the user's Mac account already
compromised (an attacker with your login can watch you type), and issues in Password Safe
itself (report those to the [Password Safe project](https://github.com/pwsafe/pwsafe)).

## How it's designed

See [docs/AI-AGENTS.md](docs/AI-AGENTS.md) for the agent security model, and the README's
Security model section for the database side.
