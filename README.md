# Password Safe for macOS

A native macOS version of [Password Safe](https://pwsafe.org), written in Swift with an
AppKit/SwiftUI interface. It reads and writes standard Password Safe V3 (`.psafe3`)
databases, so the same file works with Password Safe on Windows and Linux, and with
pwsafe-compatible apps on other platforms. It aims for feature parity with the
Windows version: the same screens, settings and behaviour, in native Mac controls.

> **Status:** under active development. The file-format core is verified against the
> upstream C++ implementation (see [Verification](#verification)). The app is usable,
> but some Windows features are still in progress. See [docs/PARITY.md](docs/PARITY.md)
> for the item-by-item checklist.

![Password Safe main window](docs/screenshots/02-main.png)

More screenshots, one per window: [docs/SCREENSHOTS.md](docs/SCREENSHOTS.md).

---

## Contents

- [Features](#features)
- [Compatibility](#compatibility)
- [Data safety: saving and backups](#data-safety-saving-and-backups)
- [Security model](#security-model)
- [Browser AutoFill](#browser-autofill)
- [AI agent access](#ai-agent-access)
- [Requirements](#requirements)
- [Building](#building)
- [Signing (AutoFill, Touch ID)](#signing-autofill-touch-id)
- [Testing](#testing)
- [Verification](#verification)
- [Project layout](#project-layout)
- [Localisation and help](#localisation-and-help)
- [Differences from the Windows version](#differences-from-the-windows-version)
- [Licence and credits](#licence-and-credits)

---

## Features

**Databases**
- Create, open, lock/unlock and close Password Safe V3 databases. Several can be open at once, one window each.
- Read-only mode, with a switch between read-only and read/write.
- Master password setup and change, with upstream's weak-password warning and a Caps Lock warning.
- Unlock difficulty: key-stretching iterations, as on Windows.
- Properties: format, counts, who saved last and where, file UUID, editable name and description.
- Validate: repairs duplicate UUIDs, broken aliases, bad history and so on, with a report.

**Entries**
- Full Add/Edit dialog with the Windows tabs:
  - **Basic:** group, title, username, password and confirm, generator, strength meter, URL, email, notes, custom fields.
  - **Additional:** autotype, run command, per-entry double-click actions, TOTP secret, password history.
  - **Dates and Times:** expiry on a date, after N days or recurring.
  - **Password Policy.**
  - **Attachment.**
- Groups: nested by dots (`Work.Servers`), empty groups, rename, duplicate, delete, and drag-and-drop to move or copy.
- Aliases (`[[uuid]]`) and shortcuts (`[~uuid~]`), with go to / edit base entry.
- Protected (read-only) entries, password history and expiry warnings.
- Two-factor (TOTP) codes with a live countdown.
- Password subset display, e.g. "characters 1, 3 and the last".

**Main window**
- Nested tree or flat list, with sortable and selectable columns.
- A details pane with copy, reveal and open buttons and a live TOTP code.
- A find bar or toolbar search, with advanced field selection and a find report.
- Filters: rule-based, stored in the database, compatible with upstream's XML.
- Subviews: unsaved changes, entries with expiry dates, last find results.
- Highlighting of changes, expired entries and protected entries.
- Undo/redo for every change.
- Toolbar (customisable), status bar and a menu bar extra (the Windows system tray equivalent) with recent entries.

**Using entries**
- Copy username, password, notes, URL, email, run command, TOTP code or custom fields.
  The clipboard is marked *concealed/transient* so clipboard managers skip it, and cleared on lock, minimise or quit (per Options).
- Browse to URL, including the `[alt]` alternate-browser prefix; browse plus AutoType; send email.
- **AutoType** with all upstream codes (`\u \p \t \n \2 \d \w \v{field}` …). Needs Accessibility permission.
- **Run Command** with upstream's `$variables` (`$u $p $url $n[i] $a(…)` …).

**Import, export, compare**
- Export: V3 database (whole, filtered, group or entry), plain text (TSV) and XML (upstream schema).
- Import: plain text/CSV, XML and KeePass V1 TXT/CSV.
- Compare, Merge and Synchronize with another database, with results, per-row actions and reports.

**Password generator and policies**
- Default policy and named policies, stored in the database, with a policy manager.
- Upstream generator rules: minimum counts per character class, symbol sets, easy-vision, pronounceable (gpw trigrams) and hex.

**Options**
- All seven Windows tabs: Backups, Display, Misc, Password History, Security, Shortcuts and System.
- Database-level settings are stored in the database file exactly as Windows stores them, so a database behaves the same everywhere.

**Mac-only additions**
- [Browser AutoFill](#browser-autofill) through the system credential provider.
- [AI agent access](#ai-agent-access) with per-request authorisation.
- **Token sources** (Cloudflare, Linode, GitHub App, OAuth 2): agents get short-lived, narrowed tokens instead of stored credentials.
- An **Access Log** window (Manage › Access Log…) for every fill and agent request, with no secret values.
- The details pane hides the password, one-time code and notes separately, with a copy button per notes line.
- **Quick Find** (⌃⌥Space from any app, changeable in Options › Shortcuts): search every unlocked database and copy the password (↩), username (⇧↩) or one-time code (⌥↩), open the URL (⌘O) or show the entry (⌘↩).
- Per-database **Remember in Keychain**: unlock with Touch ID (or your Mac password).
- A Safety Archive of automatic backups ([below](#data-safety-saving-and-backups)).
- Locking on screen lock, sleep and system-wide idle time.
- Windows can be excluded from screen capture (on by default, as upstream).

---

## Compatibility

- **File format:** Password Safe V3 (`docs/formatV3.txt` upstream), format version 0x0311. Every field, including ones this app doesn't understand, is preserved byte for byte when you save. That covers attachments, passkeys, credit-card fields, filters, unknown and future field types, and database preferences. This is tested by round-tripping files through the upstream C++ core.
- **Preferences:** database-stored preferences (`HDR_NDPREFS`) use upstream's encoding and preference numbering. Application preferences use upstream's names, stored in macOS user defaults.
- **Lock files:** `foo.psafe3` is locked with `foo.plk`, holding `user@host:pid`, as upstream does. A lock from a dead process on the same Mac is cleared automatically.
- **Backups:** upstream's `.ibak` naming (`name_001.ibak`, `name_YYYYMMDD_HHMMSS.ibak`).
- **YubiKey:** HMAC-SHA1 challenge-response (slot 2), byte-compatible with upstream (cross-checked); the hardware path is implemented but hasn't yet been tested on a real key.
- **V4** (experimental upstream format, `.psafe4`): opened **read-only**, with *File › Convert to V3…* (writes a verified V3 copy, attachments kept, V4 file untouched). Export To › V4 (experimental) is available for parity. Reading and writing are cross-checked against upstream. **V1/V2:** export (and read), cross-checked.

---

## Data safety: saving and backups

A save never modifies your database in place:

1. Check that the file on disk is still the one that was loaded. If another program changed it, you're asked before anything is overwritten.
2. Encrypt the database in memory, then **decrypt that buffer again and compare every field** with what was meant to be written.
3. Write a temporary file in the same folder and flush it to the physical disk with `F_FULLFSYNC`.
4. **Read the temporary file back from disk** and verify it decrypts to the same content.
5. Back up the current file (see below), also with `F_FULLFSYNC`.
6. Swap the new file into place with an atomic `rename(2)`, then sync the folder.

If anything fails, the original file is left untouched. A crash at any point leaves either the old file or the new, fully verified one.

There are two independent layers of backups:

- **Intermediate backups (`.ibak`)**, configured in Options › Backups as on Windows: on or off, name prefix, suffix (none, timestamp, or incremented with a maximum count) and folder.
- **Safety Archive**, which is always on and unaffected by those settings. A copy of the database is kept before each save in `~/Library/Application Support/Password Safe/Safety Archive/`, deduplicated by content. Pruning keeps the last 10 saves, the newest copy of each of the last 60 days, and the oldest copy ever made, so frequent saves can never push older generations out.

**Manage › Restore from Backup…** lists both kinds. Restoring backs up the current file first. If a database fails its integrity check when you open it, you're offered its backups straight away.

---

## Security model

- **Cryptography:** as the V3 format specifies.
  - Key stretching: SHA-256 iterated at least 262,144 times.
  - Data encryption: Twofish-256 in CBC mode.
  - Integrity: HMAC-SHA-256 over all field data. Tampering or truncation is detected.
  - Random numbers: `SecRandomCopyBytes`.
  - SHA-256 and HMAC come from CommonCrypto/CryptoKit. Twofish is implemented in Swift and checked against the upstream test vectors.
- **In memory:** decrypted data is dropped on lock and buffers holding keys are zeroed where Swift allows. As with most managed-memory languages this is best effort: Swift may copy strings.
- **Locking:** manual (⇧⌘L), on idle timeout (system-wide idle, per database setting), on screen lock or sleep, and on minimise (optional).
- **Screen capture:** windows and dialogs that show secrets are excluded from screen sharing and screenshots by default. For development, launch with `--allow-screen-capture`.
- **Clipboard:** copied secrets carry the `org.nspasteboard.ConcealedType` and `TransientType` markers. The clipboard is cleared on lock or quit, but only if it still holds what we put there. Copying a password asks for confirmation by default, as on Windows.

---

## Browser AutoFill

Two ways to fill logins in a browser; both go through the same per-fill approval in the
app and the same **access log** (Manage › **Access Log…**).

### Safari and apps: AutoFill extension

Password Safe provides a macOS **AutoFill credential provider extension**, used by Safari
and native apps. (Chrome and Edge on the Mac use their own password managers, so use the
browser extension below for them.)

1. Manage › **AutoFill…** → *Use for AutoFill*. Optionally tick *Unlock AutoFill with Touch ID*
   (without Touch ID: your Mac login password or Apple Watch).
2. Password Safe asks macOS to enable it; if it can't, turn on Password Safe in System
   Settings › General › **AutoFill & Passwords**.

How it works:
- Logins for the site come from **every open, unlocked database** (the AutoFill database first).
  Pick one in Safari's list and **approve that single fill** in the app.
- *Password Safe…* in Safari's list opens a panel to **search all entries** (names and
  usernames only; filling a login saved for another site shows a warning) or create a
  **new login** for the site with a generated password.
- The app publishes only usernames and websites to macOS, never passwords. It keeps an
  **encrypted** copy of the AutoFill database for the extension: if the app isn't running,
  the extension unlocks that copy itself (master password, or Touch ID / login password if
  enabled) and logs the fill.
- **One-time codes** (macOS 15+): Safari offers the entry's TOTP code in a verification-code
  field. Within 2 minutes of an approved login fill for the same site it fills without asking
  again; otherwise it gets its own approval.

### Chrome, Edge, Brave and Firefox: browser extension

Manage › **Browser Extension…** turns it on and walks through installing it in each
browser, with buttons to copy the extensions-page address and the folder path:

- **Chrome, Edge, Brave:** Extensions page → **Developer mode** → **Load unpacked** → the
  "Browser Extension" folder. The extension ID is `emfggpamhdjhopcbmjgpcfgmlgglakao`.
- **Firefox:** `about:debugging` → This Firefox → **Load Temporary Add-on…** → `manifest.json`
  in the "Browser Extension (Firefox)" folder. Temporary add-ons are removed when Firefox
  quits; to keep it, use Developer Edition/Nightly with `xpinstall.signatures.required` off,
  or have it signed by Mozilla.

Click into a login field and use the Password Safe button in it, or the toolbar button
(search all entries, *New login for this site…*). In a verification-code field the button
fills the entry's TOTP code, with the same rules as Safari. Security:
- Off until you turn it on; Manage › Browser Extension… turns it off again.
- The app accepts requests only from its own `pwsafe-browser-host` (checked by code hash)
  **started by a signed Chrome, Edge, Brave or Firefox** (checked by code signature), and the
  host only answers the Password Safe extension IDs.
- The site comes from the browser's record of the tab, not from the page, and the approval
  shows it as reported by the browser. Filled values go only to the frame that asked,
  which re-checks its origin first.
- The extension never sees a password you haven't approved, and has no fallback that
  unlocks anything itself.

AutoFill needs the app signed with an Apple Developer team; see [Signing](#signing-autofill-touch-id).

---

## AI agent access

AI agents, such as Claude Code or any MCP client or script, can ask for secrets, and **you approve every request in the app** with Touch ID or your Mac password. Full details are in [docs/AI-AGENTS.md](docs/AI-AGENTS.md).

```sh
# Bundled CLI
"Password Safe.app/Contents/MacOS/pwsafe-agent" list
pwsafe-agent exec --reason "publish release" --env GITHUB_TOKEN=github.com -- gh release create v1.2
pwsafe-agent get --reason "…" "Work.API:password"      # reveal: separate, more explicit approval

# MCP server for Claude Code
claude mcp add password-safe -- "/Applications/Password Safe.app/Contents/MacOS/pwsafe-agent" mcp
```

- It's off by default. Turn it on in Manage › **AI Agents…**, then allow each entry individually (Edit › *Allow AI Agent Access*).
- With several databases open, requests go to the one named with `--db` / the MCP `database` argument, or to the default you choose in AI Agent Access; never just the frontmost window. The prompt and the log show which database.
- **Inject by default:** secrets go into the command's environment, and any occurrence in its output is replaced with `[REDACTED:NAME]`. The prompt shows the exact command, the reason given, and the requesting process chain (e.g. `pwsafe-agent ← node ← claude`).
- **Reveal**, which returns the value to the agent, has its own explicit prompt.
- **Token sources** (Cloudflare, Linode, GitHub App, OAuth 2): the stored credential is never handed out. The agent gets a new token limited to the permissions, resources and minutes it asked for, within limits set on the entry, and the token is revoked when its command finishes. Create one from Manage › AI Agents… › **New Token Source**.
- Everything one command needs (secrets, files and tokens) is approved together in one prompt.
- `pwsafe-agent activity` (MCP `read_activity`) reads the access log with filters (source, decision, event, entry, text, time), so an agent can check what happened; it can be turned off in AI Agent Access.
- Optional 15-minute grants are off by default. They apply only to inject mode and only to the exact same client and command, and are cleared on lock, sleep and quit.
- **One access log** for AI-agent requests *and* AutoFill and browser-extension fills, approved or denied. Secret values are never recorded: before a record is written, every secret of the open databases and every live token is masked in it. It's kept as `access-audit.jsonl` in the shared app-group container in signed builds, or as `~/Library/Application Support/Password Safe/agent-audit.jsonl` otherwise. It's viewable, filterable by source and text, exportable and clearable in Manage › **Access Log…**, and also in Console with `log stream --predicate 'subsystem == "org.pwsafe.mac.agent"'`.


**Skill for Claude Code and Codex:** `integrations/claude-code/password-safe/SKILL.md` teaches a
coding agent to find secrets with `pwsafe-agent list`, inject them by default, pass files
through pipes (`--file`) and reveal only as a last resort. It ships inside the app: install it
from Manage › AI Agents… › Coding Agents (into `~/.claude/skills` and/or `~/.codex/skills`),
which also has the `claude mcp add` / `codex mcp add` commands. After an app update, Password
Safe offers to update an installed copy that's out of date.

---

## Requirements

- macOS 14 Sonoma or later (Apple silicon or Intel).
- To build:
  - Xcode 16 or later (developed with Xcode 27), with Swift 6;
  - [XcodeGen](https://github.com/yonaskolb/XcodeGen) (`brew install xcodegen`).
- To run the C++ cross-check tests: `brew install googletest nlohmann-json`.

---

## Building

```sh
git clone <this repo> password-safe
cd password-safe

# Upstream source (reference, translations, help, C++ oracle)
git clone --depth 1 https://github.com/pwsafe/pwsafe.git upstream/pwsafe

# Core library and tests
swift build
swift test

# App
cd App
xcodegen generate
xcodebuild -project PasswordSafe.xcodeproj -scheme PasswordSafe -configuration Release \
           -derivedDataPath build CODE_SIGN_IDENTITY=- build
open "build/Build/Products/Release/Password Safe.app"
```

Or open `App/PasswordSafe.xcodeproj` in Xcode and run the **PasswordSafe** scheme. The Xcode project is generated, so edit `App/project.yml`, not the `.xcodeproj`.

Command-line options, as on Windows: `"Password Safe" [-r] [-c] [--allow-screen-capture] [database.psafe3]`, where `-r` means read-only and `-c` means start without opening a database.

---

## Signing (AutoFill, Touch ID)

An ad-hoc-signed build (`CODE_SIGN_IDENTITY=-`) runs fine but can't use AutoFill or Touch ID unlock. Those need a paid Apple Developer Program team:

1. Xcode › Settings › Accounts: add your Apple ID, then **Manage Certificates… › + › Apple Development**. If you're prompted about an updated agreement, accept it first at developer.apple.com/account.
2. Find your Team ID with `security find-identity -v -p codesigning`; it's the 10 characters in brackets.
3. Run `tools/set-team.sh <TEAMID>`. This sets the team, switches to the signed entitlements (app group, keychain group, AutoFill provider) and regenerates the project.
4. Build with `xcodebuild … -allowProvisioningUpdates build`, or from Xcode.

---

## Testing

```sh
swift test                              # core: unit tests + ports of the upstream gtest suites
python3 Tests/Interop/crosscheck.py     # Swift ⇄ upstream C++ cross-checks (needs Oracle built)
make -C Oracle && make -C Oracle test   # build the upstream C++ core and run its own test suite
```

- **Core tests** (Swift Testing, `Tests/PasswordSafeCoreTests`) include ports of the upstream gtest suites:
  - Twofish, SHA-1/256 and HMAC vectors;
  - Base32 and TOTP;
  - FileV3, ItemData and AliasShortcut;
  - AuxParse (AutoType), ImportText, ImportXml and HashIters;
  - Commands (merge and policies) and Validate.

  New tests cover the safe store (atomic save, backups, safety archive, lock files, restore), preferences, filters, compare/merge and the AI-agent protocol.
- **Oracle** (`Oracle/`) builds the upstream C++ core without wxWidgets and provides `pwsoracle`, a small JSON-speaking CLI used as a reference implementation. Its README describes the build and the JSON format.

### Verification

`Tests/Interop/crosscheck.py` checks, against the upstream C++ core:

- files written by C++ read identically in Swift, and the reverse;
- the same input produces the same content whichever side writes it;
- Swift opening and re-saving a C++ file loses nothing but the save metadata;
- a raw-field round trip: a Swift-written file with attachments, passkeys, custom fields, unknown field types, named policies, preferences and recent entries survives upstream's read and write byte for byte;
- both sides reject a wrong passphrase and single-byte tampering;
- TOTP codes agree;
- import/export agree with upstream.

The upstream C++ suite builds and passes on macOS without wxWidgets: 247 of 247 tests.

---

## Project layout

```
Package.swift                 SwiftPM: PasswordSafeCore library, pwsafe-swift and pwsafe-agent CLIs
Sources/PasswordSafeCore/
  Crypto/                     Twofish, key stretching, TOTP/Base32, password generator (+ gpw trigrams)
  Format/                     V3 reader/writer at raw-field level (lossless)
  Model/                      Entry, PasswordDatabase, history, policies, custom fields, preferences
  Storage/                    Safe saving, backups, safety archive, upstream-compatible lock files
  Editor/ Filters/ Compare/ Validate/ ImportExport/ AutoType/ Agent/
Sources/pwsafe-swift/         Test/interop CLI (dump, create, resave, rawdump)
Sources/pwsafe-agent/         AI-agent CLI and MCP server
Tests/PasswordSafeCoreTests/  Swift Testing suites (+ upstream test vectors)
Tests/Interop/crosscheck.py   Swift ⇄ upstream C++ cross-checks
App/                          macOS app (XcodeGen: project.yml)
  Sources/App                 App delegate, menus, open/new flows, lock triggers
  Sources/Session             DatabaseSession: undo, dirty state, save, lock
  Sources/MainWindow          Tree/list, details pane, toolbar, find bar, status bar, actions
  Sources/Features            Entry editor, Options, backups, import/export, compare, filters, autotype…
  Sources/Agent               AI-agent bridge, authorisation prompt, audit log
  AutoFill/ Shared/           Credential provider extension and shared code
  Resources/                  Localizable.xcstrings, help/, entitlements
Oracle/                       Upstream C++ core built without wx + pwsoracle reference CLI
tools/                        set-team.sh, make-icon.swift (renders the app icon), po2xcstrings.py, import_help.py, winshot.swift
docs/                         PARITY.md (Windows parity checklist), AI-AGENTS.md
upstream/pwsafe/              Upstream source (not committed; clone it as above)
```

---

## Localisation and help

- UI strings use upstream's English wording as keys, so upstream's translations apply directly.
  `tools/po2xcstrings.py` converts the upstream Windows and wxWidgets `.po` files into `App/Resources/Localizable.xcstrings`, covering 19 languages. Re-run it after adding UI strings.
- Upstream's Windows Korean file is misaligned (many entries translate a different string), so Korean uses the wxWidgets translation only.
- Strings that exist only in this app are in English until translated.
- `tools/import_help.py` bundles upstream's HTML help: English, German, Spanish, French, Russian, Slovak and Chinese. Help › Password Safe Help opens it in your language where available.
- To pick a language, set it per app in System Settings › General › Language & Region › Applications.

---

## Differences from the Windows version

macOS conventions win where they clash:

- **Keyboard shortcuts:** ⌘C, ⌘A, ⌘Q and ⌘N keep their system meanings.
  - Copy Password is ⇧⌘C, though ⌘C in the entry list also copies the password.
  - Add Entry is ⇧⌘N and New Database is ⌘N.
  - Shortcuts can be changed in Options › Shortcuts.
- **Settings and menu bar:** Options is the standard Settings window (⌘,). The system tray becomes a menu bar extra.
- **Windows-only features with no macOS equivalent are omitted:**
  - registry options;
  - the language DLL switcher (macOS per-app language is used instead);
  - the virtual keyboard (macOS has its own Keyboard Viewer);
  - tall/wide dialog variants;
  - minidumps;
  - the `\z` AutoType mode;
  - `%ENV%` expansion.
- **AutoType** uses Accessibility permission and synthesised keystrokes.

The full list, with status, is in [docs/PARITY.md](docs/PARITY.md).

---

## Licence and credits

This project is a derivative of **Password Safe**, © 2003–2026 Rony Shapiro and contributors (https://pwsafe.org, https://github.com/pwsafe/pwsafe). It is distributed under the **Artistic License 2.0**; see [LICENSE](LICENSE).

- The database format, preference tables, the generator's character sets and trigram data, translations and help come from upstream Password Safe.
- Password Safe was originally designed by Bruce Schneier.
- The pronounceable-password trigram data comes from gpw by Tom Van Vleck, Morrie Gasser and Dan Edwards.

This is an independent macOS implementation and isn't an official release of the Password Safe project.
