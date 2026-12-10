# Windows feature parity checklist

Source: upstream Windows MFC UI (`src/ui/Windows`: `res/PasswordSafe2.rc2` menus and accelerators, `PasswordSafe.rc` dialogs, `Options*.cpp`, `AddEdit_*.cpp`) and `help/default/html`.

> **Status (2026-11-29):** everything below is implemented except the items listed under
> "Not yet". Most screens build and pass core tests; UI click-through testing so far covers
> the main window, unlock/lock, entry editor, Options, AI agent access. Items still `[ ]`
> below are implemented but awaiting UI verification unless listed here.
>
> **Not yet:** nothing from the Windows list; remaining caveat: YubiKey hardware untested. (V4 is read-only by design,
> so V4 attachment edge cases in merge/compare/filters can't damage a database.)
> **Done since:** YubiKey (verified against upstream in software; real-key hardware path untested),
> per-entry keyboard shortcut recording + activation, database ID badge, Find "restrict to subset",
> empty groups under filters.

Status: `[x]` done · `[~]` partial · `[ ]` not yet · `[-]` Windows-only, not applicable (reason given).
macOS mapping: Ctrl → ⌘. Where Windows conventions clash with macOS ones (⌘C, ⌘Q, ⌘A), the macOS convention wins and the Windows action moves to the nearest free shortcut.

## File menu
- [ ] New… (master password setup)
- [ ] Open… (master password entry: read-only, show password, New…)
- [ ] Close
- [ ] Lock (⇧⌘L): wipe data, prompt to unlock
- [ ] Recent databases (MRU submenu / inline option), Clear recent list
- [ ] Save / Save As…
- [ ] Export To: V3 copy, Plain text (TSV), XML, Filtered entries to DB. V1/V2/V4 export [ ]
- [ ] Import From: Plain text, XML, KeePass V1 TXT/CSV
- [ ] Merge…
- [ ] Compare…
- [ ] Synchronize…
- [ ] Change mode R-O ⇄ R/W
- [ ] Properties (stats, last saved by/on/with, UUID, editable name/description)
- [ ] Exit

## Edit menu
- [ ] Add Entry, Edit/View Entry
- [ ] Delete (with "don't ask again"), Delete group
- [ ] Rename (in place)
- [ ] Find / Find next / Find previous
- [ ] Duplicate Entry, Add Group, Duplicate Group
- [ ] Undo / Redo (multi-level)
- [ ] Clear Clipboard
- [ ] Copy Username / Password / Notes / URL / Email / Run Command
- [ ] Display subset of password
- [ ] Copy / Display Auth Code (TOTP, countdown)
- [ ] Browse to URL, Browse + AutoType, Browse with alternate browser ("[alt]" prefix)
- [ ] Send Email
- [ ] Run Command ($variables)
- [ ] Perform AutoType (needs Accessibility permission)
- [ ] Create Shortcut, Go to / Edit Base, Go to Aliases
- [ ] View / Export Attachment
- [ ] Export Entry / Group To: Text, XML, DB
- [ ] Protect / Unprotect entry, Protect all in group
- [ ] Compare two entries

## View menu
- [ ] Flattened list vs nested tree, sortable columns
- [ ] Toolbar show/hide, customise (NSToolbar)
- [-] Classic/New toolbar styles: Windows-only
- [ ] Dragbar: drag field values into other apps
- [ ] Expand all / Collapse all
- [ ] Subviews: unsaved changes only, entries with expiry, last find results
- [ ] Filters: new/edit, apply toggle, manage
- [ ] Fonts: tree/list, add/edit, password, notes
- [ ] Reports: compare, find, import, export, merge, synchronise, validate (save / copy)
- [ ] Refresh
- [ ] Column chooser, reset columns

## Manage menu
- [ ] Change Master Password
- [ ] Make Backup / Restore from Backup
- [ ] Options… (⌘, Settings)
- [ ] Password Policies (named policies manager)
- [ ] Generate Password
- [ ] YubiKey configuration (challenge-response)
- [-] Change Language: replaced by macOS per-app language (System Settings), using the upstream translations

## Help menu
- [ ] Help (upstream HTML help)
- [ ] Visit website
- [ ] About

## Context menus
- [ ] Entry popup (all copy actions, copy custom field, browse/email/run/autotype, edit, rename, duplicate, delete, shortcut, base/aliases, attachment, protect, compare, export)
- [ ] Group popup (add entry/group, rename, delete, duplicate, protect all, export)
- [ ] Empty-area popup
- [ ] Drag and drop: move/copy entries and groups; option-drag copies; create shortcut
- [ ] Compare results popups
- [ ] Policy list: list entries using policy

## Find bar
- [ ] Incremental find, next/previous, match count, wraps
- [ ] Case toggle, clear, close
- [ ] Advanced: restrict to subset, choose fields
- [ ] Report of last find

## Main window / status bar
- [ ] Tree shows optional [username] / {password}; notes as tooltips; groups first
- [ ] Status bar: modified marker, R-O/R-W toggle, entry count (filtered/total), filter indicator
- [ ] Highlight unsaved changes; protected in italics; expired passwords
- [ ] Expiring passwords dialog on open
- [ ] Set default username prompt
- [ ] Copy password confirmation (option)
- [-] Virtual keyboard: macOS has the Keyboard Viewer
- [ ] Caps Lock warning in password fields

## Add/Edit entry
Basic: [ ] group, title, user, password + confirm, show, generate, strength meter, URL + go, email + send, alias info, notes (word wrap), custom fields (mask as password)
Additional: [ ] autotype, run command, per-entry DCA / shift-DCA, keyboard shortcut, TOTP secret, password history (keep N, clear, copy all, list)
Dates and times: [ ] expiry on date / in N days (recurring) / never; created, accessed, password changed, modified, size, UUID
Password policy: [ ] named or custom; length; lower/upper/digits/symbols with minimums; symbol set; easy-vision; pronounceable; hex
Attachment: [ ] import/remove/export, preview, media type, dates
Shortcut entries: [ ] edit shortcut dialog

## Options (Settings window, same tabs)
Backups: [ ] save immediately after any change; intermediate backups before save; prefix (DB name / other); suffix (none / timestamp / incremented with max N); directory (same as DB / other)
Display: [ ] always on top; show username / password in tree; show password / notes in Add/Edit; notes as tooltips; word-wrap notes; grid lines; groups first; highlight changes; System / Light / Dark; warn N days before expiry; initial tree view; window transparency
Misc: [ ] confirm deletion; record last access; Esc closes; DCA / shift-DCA; minimise after autotype; default autotype string and delay; default username; alternate browser + params; alternate notes editor + params
Password history: [ ] save N by default; default expiry days; bulk apply to existing entries; include protected entries
Security: [ ] clear clipboard on minimise / exit; exclude from clipboard history (concealed pasteboard type); confirm copy; browse copies password; exclude from screen capture; lock on minimise; lock on screen lock; lock after N idle minutes; unlock difficulty (iterations)
Shortcuts: [ ] global hotkey; menu shortcut editing; entry shortcuts list
System: [ ] menu bar extra (tray) on/off; recent entries N; MRU N; MRU on File menu; start at login; open read-only by default
[-] Windows registry options; multiple instances (macOS is single-app, multi-window)

## Menu bar extra (system tray equivalent)
- [ ] Icon states: none / locked / unlocked; tooltip with DB name
- [ ] Unlock, lock, close, open another, clear clipboard, about, quit
- [ ] Recent entries submenu with per-entry actions
- [ ] Database ID badge

## AutoType (Accessibility permission)
- [ ] \u \p \q \g \i \l \m \2 \o \oNNN \b \t \s \n \e \\ \dNNN \wNNN \WNNN \v{Name}
- [-] \z: Windows-specific legacy mechanism

## Run Command
- [ ] $appdir $dbdir $fulldb $dbname $dbextn $g $G $t $u $p $e $url $n[i] $a(...) ${var} \$
- [-] %ENV%: replaced by $ENV-style environment expansion

## Command line
- [ ] `pwsafe [db]`, `-r` read-only, `-v` validate, `-e/-d` file encrypt/decrypt, `-c` closed, `-s` silent, `-u/-h/-g`
- [-] `--setup`, `--testdump`, `--do-tall/wide`: Windows-only

## File formats
- [x] V3 read/write (Swift core; upstream test vectors; Tests/Interop/crosscheck.py against the upstream C++ core: both directions, lossless resave, raw-field round trip, tamper, TOTP)
- [x] V4 (experimental upstream): opens read-only with Convert to V3; export to V4; cross-checked against upstream
- [x] V1/V2 export (+ read), cross-checked
- [ ] Plain text, XML (pwsafe.xsd), KeePass V1 import
- [~] Backups: upstream .ibak modes + always-on tiered safety archive; atomic verified save (tests pending)

## Compare / Merge / Synchronise
- [ ] Wizard, subset criteria, field selection, results with per-row actions, report

## Filters
- [ ] Rule table, criteria dialogs per type, all fields, history/policy/attachment sub-filters, manage (import/export XML), stored in DB header

## Password policies
- [ ] Default plus named policies (DB header), manager, list users, generator

## YubiKey
- [ ] HMAC-SHA1 challenge-response in every master password dialog; configuration

## Validate
- [ ] Validate on open (duplicate UUIDs etc.) with report
- [~] Aliases / shortcuts (core)
- [x] Unknown fields preserved (verified byte-for-byte through upstream)
- [ ] Recent entries list (header RUE)

## AutoFill (macOS-only addition)
- [x] Credential provider extension for Safari / apps (search, new login, multiple databases)
- [x] Chrome / Edge / Brave extension via native messaging (same approval and access log)
- [x] One-time codes (TOTP) in Safari (macOS 15+) and the browser extension
- [x] Two-factor set-up: save a site's setup key to its login (the browser extension reads the QR code on the page; the entry editor pastes a copied one), confirmed in the app
- [x] Quick Find: global-hotkey search panel across unlocked databases

## AI agent access (macOS-only addition) — see docs/AI-AGENTS.md
- [x] agentbroker-cli CLI (list / exec inject / get reveal), bundled in the app
- [x] MCP server (list_services, run_with_secrets, reveal_secret)
- [x] Per-request authorisation prompt + Touch ID/password; optional scoped 15-min grants (off by default)
- [x] Per-entry allow list; separate audit log (JSONL + unified log) with viewer/export
- [~] Approve path needs a human (Touch ID) — verified: list, prompt, deny, audit, MCP handshake
- [x] Access log shared with AutoFill (fills, cancels, failed unlocks, enable/disable)
- [x] Token sources: short-lived tokens minted per command (Cloudflare, Linode, GitHub App, OAuth 2), revoked afterwards
- [x] Access Log window (Manage › Access Log…); `agentbroker-cli activity` / MCP `read_activity` with filters
- [x] Records are masked for secrets before they are written
- [x] Start hidden in the menu bar; reopen all databases; databases opened on demand (Quick Find, AutoFill, browser extension, agents), one Touch ID prompt for several
- [x] Database colours (avatar, list tint, Quick Find, menu bar, unlock/approval windows, extensions); names shown while locked
- [x] Quick Find database filters
- [x] Updates from GitHub releases (manual check; optional daily check / auto-install), signature and notarisation verified
