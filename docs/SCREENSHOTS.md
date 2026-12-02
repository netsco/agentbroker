# Screenshots

Taken from a demo database, in light and dark mode. Windows are normally excluded from
screen capture; these were taken with the `--allow-screen-capture` launch option.
Retake them with `tools/screenshots.sh` (see the script for the demo databases it needs).

## AI agents

### Approval prompt

One prompt for everything a command needs: a secret and a new Cloudflare token (permission, zones, lifetime), with the command and folder. Shortly after you unlock the database a click on Allow is enough; otherwise Allow… asks for Touch ID or your password.

| Light | Dark |
|---|---|
| ![Approval prompt, light](screenshots/light/15-agent-request.png) | ![Approval prompt, dark](screenshots/dark/15-agent-request.png) |

### AI Agents › Access

The main switch, default database, optional grants, reading the log, the SSH agent and git credential helper, and the entries agents may request, including token sources.

| Light | Dark |
|---|---|
| ![AI Agents › Access, light](screenshots/light/12-ai-agents-access.png) | ![AI Agents › Access, dark](screenshots/dark/12-ai-agents-access.png) |

### New proxy entry

Manage › New Proxy Entry…: an HTTP API agents call through AgentBroker — its address, how the credential is sent, and the methods and paths agents may use, with Test.

| Light | Dark |
|---|---|
| ![New proxy entry, light](screenshots/light/21-proxy-entry.png) | ![New proxy entry, dark](screenshots/dark/21-proxy-entry.png) |

### New token source

A Cloudflare token source in the guided sheet that New Token Source and Edit open: the parent token's requirements, then the limits agents must stay within.

| Light | Dark |
|---|---|
| ![New token source, light](screenshots/light/13-token-source-editor.png) | ![New token source, dark](screenshots/dark/13-token-source-editor.png) |

### Token source details

Its credential is never handed out, only short-lived tokens made from it.

| Light | Dark |
|---|---|
| ![Token source details, light](screenshots/light/19-token-source-details.png) | ![Token source details, dark](screenshots/dark/19-token-source-details.png) |

### AI Agents › Coding Agents

Install the skill for Claude Code or Codex, and the MCP commands.

| Light | Dark |
|---|---|
| ![AI Agents › Coding Agents, light](screenshots/light/14-ai-agents-coding.png) | ![AI Agents › Coding Agents, dark](screenshots/dark/14-ai-agents-coding.png) |

### Access Log

Every fill and agent request, approved or not, filterable by source and text. Secret values are never recorded.

| Light | Dark |
|---|---|
| ![Access Log, light](screenshots/light/16-access-log.png) | ![Access Log, dark](screenshots/dark/16-access-log.png) |

## Opening a database

### Start window

Open or create a database; recent databases on the right.

| Light | Dark |
|---|---|
| ![Start window, light](screenshots/light/00-start.png) | ![Start window, dark](screenshots/dark/00-start.png) |

### Unlock

The database's name and colour, read-only, and per-database Remember in Keychain (Touch ID or your Mac password).

| Light | Dark |
|---|---|
| ![Unlock, light](screenshots/light/01-unlock.png) | ![Unlock, dark](screenshots/dark/01-unlock.png) |

## Main window

### Main window

The database's colour as an avatar before the title and a tint on the list; nested groups, entry icons by kind, and the details pane. The password, one-time code and notes are hidden until revealed, each with its own eye button.

| Light | Dark |
|---|---|
| ![Main window, light](screenshots/light/02-main.png) | ![Main window, dark](screenshots/dark/02-main.png) |

### Details revealed

The live one-time code and its countdown; with notes revealed, each line gets its own copy button on hover.

| Light | Dark |
|---|---|
| ![Details revealed, light](screenshots/light/03-details-revealed.png) | ![Details revealed, dark](screenshots/dark/03-details-revealed.png) |

## Editing entries

### Basic

Group, title, username, password with strength meter and generator, URL, email, notes and custom fields.

| Light | Dark |
|---|---|
| ![Basic, light](screenshots/light/04-editor-basic.png) | ![Basic, dark](screenshots/dark/04-editor-basic.png) |

### Additional

AutoType, run command, double-click actions, keyboard shortcut, authenticator secret, password history.

| Light | Dark |
|---|---|
| ![Additional, light](screenshots/light/05-editor-additional.png) | ![Additional, dark](screenshots/dark/05-editor-additional.png) |

### Dates and Times

Expiry (date, days or recurring) and statistics.

| Light | Dark |
|---|---|
| ![Dates and Times, light](screenshots/light/06-editor-dates.png) | ![Dates and Times, dark](screenshots/dark/06-editor-dates.png) |

### Password Policy

The database default, a named policy, or the entry's own.

| Light | Dark |
|---|---|
| ![Password Policy, light](screenshots/light/07-editor-policy.png) | ![Password Policy, dark](screenshots/dark/07-editor-policy.png) |

### Password generator

Manage › Generate Password…: minimum counts, symbol set, easy-to-read, pronounceable, hex.

| Light | Dark |
|---|---|
| ![Password generator, light](screenshots/light/18-generator.png) | ![Password generator, dark](screenshots/dark/18-generator.png) |

## Options

### Display

| Light | Dark |
|---|---|
| ![Display, light](screenshots/light/08-options-display.png) | ![Display, dark](screenshots/dark/08-options-display.png) |

### Security

Clipboard, screen capture, locking, unlock difficulty.

| Light | Dark |
|---|---|
| ![Security, light](screenshots/light/09-options-security.png) | ![Security, dark](screenshots/dark/09-options-security.png) |

### Shortcuts

Application hotkey, Quick Find hotkey, menu and entry shortcuts.

| Light | Dark |
|---|---|
| ![Shortcuts, light](screenshots/light/10-options-shortcuts.png) | ![Shortcuts, dark](screenshots/dark/10-options-shortcuts.png) |

### System

Menu bar, start hidden, reopen all databases, recent databases and updates.

| Light | Dark |
|---|---|
| ![System, light](screenshots/light/20-options-system.png) | ![System, dark](screenshots/dark/20-options-system.png) |

## Quick Find and the browser

### Quick Find

⌃⌥Space from any app, with a chip per database to filter the search and results coloured by database: ↩ copies the password, ⇧↩ the username, ⌥↩ the one-time code, ⌘O opens the URL, ⌘↩ shows the entry.

| Light | Dark |
|---|---|
| ![Quick Find, light](screenshots/light/11-quick-find.png) | ![Quick Find, dark](screenshots/dark/11-quick-find.png) |

### Browser Extension

Turn it on and install it in Chrome, Edge, Brave or Firefox, step by step.

| Light | Dark |
|---|---|
| ![Browser Extension, light](screenshots/light/17-browser-extension.png) | ![Browser Extension, dark](screenshots/dark/17-browser-extension.png) |

Not shown: Safari's AutoFill panel and the browser extension's in-page panel (they need a
browser session).
