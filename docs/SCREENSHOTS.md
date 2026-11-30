# Screenshots

Taken from a demo database (macOS, dark mode). Windows are normally excluded from screen
capture; these were taken with the `--allow-screen-capture` launch option.

## Opening a database

| | |
|---|---|
| ![Start window](screenshots/00-start.png) | ![Unlock](screenshots/01-unlock.png) |
| **Start window**: open or create a database, recent databases on the right. | **Unlock**: master password, read-only, and per-database *Remember in Keychain* (Touch ID or your Mac password). |

## Main window

![Main window](screenshots/02-main.png)
Nested groups, entry icons by kind (TOTP, website, expired), and the details pane with copy
buttons. The password, one-time code and notes are hidden until revealed, each with its own
eye button.

![Details revealed](screenshots/03-details-revealed.png)
Revealed, with the live one-time code and its countdown. With notes revealed, each line gets
its own copy button on hover.

## Editing entries

| | |
|---|---|
| ![Basic](screenshots/04-editor-basic.png) | ![Additional](screenshots/05-editor-additional.png) |
| **Basic**: group, title, username, password with strength meter and generator, URL, email, notes and custom fields. | **Additional**: AutoType, run command, double-click actions, keyboard shortcut, authenticator secret, password history. |
| ![Dates and Times](screenshots/06-editor-dates.png) | ![Password Policy](screenshots/07-editor-policy.png) |
| **Dates and Times**: expiry (date, days or recurring) and statistics. | **Password Policy**: the database default, a named policy, or the entry's own. |

![Password generator](screenshots/18-generator.png)
Manage › Generate Password…, with upstream's rules (minimum counts, symbol set, easy-to-read,
pronounceable, hex).

## Options

| | | |
|---|---|---|
| ![Display](screenshots/08-options-display.png) | ![Security](screenshots/09-options-security.png) | ![Shortcuts](screenshots/10-options-shortcuts.png) |
| **Display** | **Security**: clipboard, screen capture, locking, unlock difficulty. | **Shortcuts**: application hotkey, Quick Find hotkey, menu and entry shortcuts. |

## Quick Find

![Quick Find](screenshots/11-quick-find.png)
⌃⌥Space from any app: search every unlocked database; ↩ copies the password, ⇧↩ the username,
⌥↩ the one-time code, ⌘O opens the URL, ⌘↩ shows the entry.

## Browser extension

![Browser Extension](screenshots/17-browser-extension.png)
Manage › Browser Extension…: turn it on and install it in Chrome, Edge, Brave or Firefox,
step by step.

## AI agents

![AI Agents – Access](screenshots/12-ai-agents-access.png)
Manage › AI Agents… › Access: the main switch, default database, optional grants, reading the
log, and the entries agents may request, including token sources.

![Token source](screenshots/13-token-source-editor.png)
New Token Source › Cloudflare opens Add Entry filled in; the limits are custom fields.

![Token source details](screenshots/19-token-source-details.png)
A token source in the details pane: its credential is never handed out, only short-lived
tokens made from it.

![Approval prompt](screenshots/15-agent-request.png)
One prompt for everything a command needs: a secret and a new Cloudflare token (permission,
zones, lifetime), with the command and folder. Allow needs Touch ID or your password.

![Coding Agents](screenshots/14-ai-agents-coding.png)
AI Agents › Coding Agents: install the skill for Claude Code or Codex, and the MCP commands.

## Access Log

![Access Log](screenshots/16-access-log.png)
Manage › Access Log…: every fill and agent request, approved or not, filterable by source and
text. Secret values are never recorded.

Not shown: Safari's AutoFill panel and the browser extension's in-page panel (they need a
browser session).
