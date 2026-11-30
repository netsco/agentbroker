# Screenshots

Taken from a demo database, in light and dark mode (GitHub shows the one matching your theme). Windows are normally excluded from screen
capture; these were taken with the `--allow-screen-capture` launch option.

## Opening a database

| | |
|---|---|
| <picture><source media="(prefers-color-scheme: dark)" srcset="screenshots/dark/00-start.png"><img src="screenshots/light/00-start.png" alt="Start window"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="screenshots/dark/01-unlock.png"><img src="screenshots/light/01-unlock.png" alt="Unlock"></picture> |
| **Start window**: open or create a database, recent databases on the right. | **Unlock**: master password, read-only, and per-database *Remember in Keychain* (Touch ID or your Mac password). |

## Main window

<picture><source media="(prefers-color-scheme: dark)" srcset="screenshots/dark/02-main.png"><img src="screenshots/light/02-main.png" alt="Main window"></picture>
Nested groups, entry icons by kind (TOTP, website, expired), and the details pane with copy
buttons. The password, one-time code and notes are hidden until revealed, each with its own
eye button.

<picture><source media="(prefers-color-scheme: dark)" srcset="screenshots/dark/03-details-revealed.png"><img src="screenshots/light/03-details-revealed.png" alt="Details revealed"></picture>
Revealed, with the live one-time code and its countdown. With notes revealed, each line gets
its own copy button on hover.

## Editing entries

| | |
|---|---|
| <picture><source media="(prefers-color-scheme: dark)" srcset="screenshots/dark/04-editor-basic.png"><img src="screenshots/light/04-editor-basic.png" alt="Basic"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="screenshots/dark/05-editor-additional.png"><img src="screenshots/light/05-editor-additional.png" alt="Additional"></picture> |
| **Basic**: group, title, username, password with strength meter and generator, URL, email, notes and custom fields. | **Additional**: AutoType, run command, double-click actions, keyboard shortcut, authenticator secret, password history. |
| <picture><source media="(prefers-color-scheme: dark)" srcset="screenshots/dark/06-editor-dates.png"><img src="screenshots/light/06-editor-dates.png" alt="Dates and Times"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="screenshots/dark/07-editor-policy.png"><img src="screenshots/light/07-editor-policy.png" alt="Password Policy"></picture> |
| **Dates and Times**: expiry (date, days or recurring) and statistics. | **Password Policy**: the database default, a named policy, or the entry's own. |

<picture><source media="(prefers-color-scheme: dark)" srcset="screenshots/dark/18-generator.png"><img src="screenshots/light/18-generator.png" alt="Password generator"></picture>
Manage › Generate Password…, with upstream's rules (minimum counts, symbol set, easy-to-read,
pronounceable, hex).

## Options

| | | |
|---|---|---|
| <picture><source media="(prefers-color-scheme: dark)" srcset="screenshots/dark/08-options-display.png"><img src="screenshots/light/08-options-display.png" alt="Display"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="screenshots/dark/09-options-security.png"><img src="screenshots/light/09-options-security.png" alt="Security"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="screenshots/dark/10-options-shortcuts.png"><img src="screenshots/light/10-options-shortcuts.png" alt="Shortcuts"></picture> |
| **Display** | **Security**: clipboard, screen capture, locking, unlock difficulty. | **Shortcuts**: application hotkey, Quick Find hotkey, menu and entry shortcuts. |

## Quick Find

<picture><source media="(prefers-color-scheme: dark)" srcset="screenshots/dark/11-quick-find.png"><img src="screenshots/light/11-quick-find.png" alt="Quick Find"></picture>
⌃⌥Space from any app: search every unlocked database; ↩ copies the password, ⇧↩ the username,
⌥↩ the one-time code, ⌘O opens the URL, ⌘↩ shows the entry.

## Browser extension

<picture><source media="(prefers-color-scheme: dark)" srcset="screenshots/dark/17-browser-extension.png"><img src="screenshots/light/17-browser-extension.png" alt="Browser Extension"></picture>
Manage › Browser Extension…: turn it on and install it in Chrome, Edge, Brave or Firefox,
step by step.

## AI agents

<picture><source media="(prefers-color-scheme: dark)" srcset="screenshots/dark/12-ai-agents-access.png"><img src="screenshots/light/12-ai-agents-access.png" alt="AI Agents – Access"></picture>
Manage › AI Agents… › Access: the main switch, default database, optional grants, reading the
log, and the entries agents may request, including token sources.

<picture><source media="(prefers-color-scheme: dark)" srcset="screenshots/dark/13-token-source-editor.png"><img src="screenshots/light/13-token-source-editor.png" alt="Token source"></picture>
New Token Source › Cloudflare opens Add Entry filled in; the limits are custom fields.

<picture><source media="(prefers-color-scheme: dark)" srcset="screenshots/dark/19-token-source-details.png"><img src="screenshots/light/19-token-source-details.png" alt="Token source details"></picture>
A token source in the details pane: its credential is never handed out, only short-lived
tokens made from it.

<picture><source media="(prefers-color-scheme: dark)" srcset="screenshots/dark/15-agent-request.png"><img src="screenshots/light/15-agent-request.png" alt="Approval prompt"></picture>
One prompt for everything a command needs: a secret and a new Cloudflare token (permission,
zones, lifetime), with the command and folder. Allow needs Touch ID or your password.

<picture><source media="(prefers-color-scheme: dark)" srcset="screenshots/dark/14-ai-agents-coding.png"><img src="screenshots/light/14-ai-agents-coding.png" alt="Coding Agents"></picture>
AI Agents › Coding Agents: install the skill for Claude Code or Codex, and the MCP commands.

## Access Log

<picture><source media="(prefers-color-scheme: dark)" srcset="screenshots/dark/16-access-log.png"><img src="screenshots/light/16-access-log.png" alt="Access Log"></picture>
Manage › Access Log…: every fill and agent request, approved or not, filterable by source and
text. Secret values are never recorded.

Not shown: Safari's AutoFill panel and the browser extension's in-page panel (they need a
browser session).
