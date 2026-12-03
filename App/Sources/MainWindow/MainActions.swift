import AppKit
import AgentBrokerCore

/// Menu/toolbar actions for the main window (Windows Edit/View/Manage menus).
extension MainWindowController: NSMenuItemValidation, NSMenuDelegate, NSToolbarItemValidation {

    // MARK: Validation

    func validateMenuItem(_ item: NSMenuItem) -> Bool {
        let s = session
        let rw = !s.isReadOnly && !s.isLocked
        let e = selectedEntry
        let one = e != nil
        let resolved = e.map(resolvedForUse)
        switch item.action {
        case #selector(addEntry(_:)), #selector(addGroup(_:)): return rw
        case #selector(editEntry(_:)):
            item.title = (s.isReadOnly || (e?.isProtected ?? false)) ? L("View Entry…") : L("Edit Entry…")
            return one && !s.isLocked
        case #selector(deleteSelection(_:)): return rw && !selectedNodes.isEmpty && !selectedNodes.contains { n in n.uuid.flatMap(s.entry)?.isProtected ?? false }
        case #selector(renameSelection(_:)): return rw && selectedNodes.count == 1
        case #selector(duplicateEntry(_:)): return rw && one
        case #selector(duplicateGroup(_:)): return rw && selectedGroup != nil
        case #selector(copyPassword(_:)), #selector(displayPasswordSubset(_:)): return one && !s.isLocked
        case #selector(copyUsername(_:)): return !(resolved?.username.isEmpty ?? true)
        case #selector(copyNotes(_:)): return !(resolved?.notes.isEmpty ?? true)
        case #selector(copyURL(_:)), #selector(browseToURL(_:)), #selector(browseToURLAndAutotype(_:)): return !(resolved?.url.isEmpty ?? true)
        case #selector(copyEmail(_:)), #selector(sendEmail(_:)): return !(resolved?.email.isEmpty ?? true)
        case #selector(copyRunCommand(_:)), #selector(runCommand(_:)): return !(resolved?.runCommand.isEmpty ?? true)
        case #selector(copyAuthCode(_:)), #selector(displayAuthCode(_:)): return resolved?.totp != nil
        case #selector(performAutotype(_:)): return one
        case #selector(createShortcut(_:)): return rw && one && { if case .normal = e!.kind { true } else { false } }()
        case #selector(gotoBaseEntry(_:)), #selector(editBaseEntry(_:)): return e.flatMap(s.db.base(of:)) != nil
        case #selector(toggleProtect(_:)):
            item.title = (e?.isProtected ?? false) ? L("Unprotect Entry") : L("Protect Entry")
            return rw && one
        case #selector(protectGroup(_:)), #selector(unprotectGroup(_:)): return rw && selectedGroup != nil
        case #selector(viewAttachment(_:)), #selector(exportAttachment(_:)): return e?.hasAttachment ?? false
        case #selector(toggleTreeList(_:)):
            item.state = options.flat ? .on : .off
            item.title = L("Flattened List")
            return !s.isLocked
        case #selector(showNestedTree(_:)): item.state = options.flat ? .off : .on; return !s.isLocked
        case #selector(showAllEntries(_:)): item.state = subview == .all ? .on : .off; return !s.isLocked
        case #selector(showUnsavedChanges(_:)): item.state = subview == .unsavedChanges ? .on : .off; return !s.isLocked
        case #selector(showEntriesWithExpiry(_:)): item.state = subview == .withExpiry ? .on : .off; return !s.isLocked
        case #selector(showFindResults(_:)): item.state = subview == .findResults ? .on : .off; return !s.isLocked && !findMatches.isEmpty
        case #selector(expandAll(_:)), #selector(collapseAll(_:)): return !options.flat && !s.isLocked
        case #selector(saveDocument(_:)): return rw && s.isDirty
        case #selector(lockDatabase(_:)): item.title = s.isLocked ? L("Unlock") : L("Lock"); return true
        case #selector(changeMode(_:)):
            item.title = s.isReadOnly ? L("Change to Read/Write mode") : L("Change to Read-Only mode"); return !s.isLocked
        case #selector(changeMasterPassword(_:)), #selector(mergeDatabase(_:)), #selector(synchronizeDatabase(_:)), #selector(importText(_:)),
             #selector(importXML(_:)), #selector(importKeePass(_:)), #selector(restoreFromBackup(_:)): return rw
        case #selector(toggleColumn(_:)):
            let id = item.representedObject as? String ?? ""
            item.state = Columns.visible.contains(id) ? .on : .off
            return options.flat && id != "title"
        case #selector(toggleAgentAccess(_:)):
            item.state = e.map { AgentAccess.isAllowed($0.uuid, in: s) } ?? false ? .on : .off
            return one && !s.isLocked
        case #selector(showAgentAccess(_:)): return true
        case #selector(showYubiKeyConfig(_:)): return rw
        case #selector(convertToV3(_:)): return s.db.format == .v4 && !s.isLocked
        case #selector(toggleDetailPane(_:)): item.state = (detailPane?.isHidden ?? true) ? .off : .on; return true
        case #selector(undo(_:)): return s.undoManager.canUndo && rw
        case #selector(redo(_:)): return s.undoManager.canRedo && rw
        default: return !s.isLocked || item.action == #selector(closeDatabase(_:))
        }
    }

    /// Toolbar buttons use the same rules as their menu items.
    func validateToolbarItem(_ item: NSToolbarItem) -> Bool {
        guard let a = item.action else { return false }
        if a == #selector(AppController.newDocument(_:)) || a == #selector(AppController.openDocument(_:))
            || a == #selector(AppController.generatePassword(_:)) || a == #selector(AppController.showOptionsNoDB(_:))
            || a == #selector(AppController.showHelp(_:)) { return true }
        return validateMenuItem(NSMenuItem(title: item.label, action: a, keyEquivalent: ""))
    }

    @objc func undo(_ sender: Any?) { session.undoManager.undo() }
    @objc func redo(_ sender: Any?) { session.undoManager.redo() }

    /// The entry whose data an action uses: shortcuts use their base entry entirely.
    func resolvedForUse(_ e: Entry) -> Entry {
        if case .shortcut = e.kind, let b = session.db.base(of: e) { return b }
        return e
    }

    // MARK: Context menu (Windows IDR_POPEDITMENU / IDR_POPEDITGROUP / IDR_POPTREE)

    func menuNeedsUpdate(_ menu: NSMenu) {
        guard menu === outline.menu else { return }
        menu.removeAllItems()
        let clickedRow = outline.clickedRow
        if clickedRow >= 0, !outline.selectedRowIndexes.contains(clickedRow) {
            outline.selectRowIndexes(IndexSet(integer: clickedRow), byExtendingSelection: false)
        }
        func add(_ t: String, _ s: Selector, _ key: String = "", _ mods: NSEvent.ModifierFlags = [.command]) {
            let mi = NSMenuItem(title: L(t), action: s, keyEquivalent: key); mi.keyEquivalentModifierMask = mods; mi.target = self; menu.addItem(mi)
        }
        if clickedRow < 0 {
            add("Add Entry…", #selector(addEntry(_:))); add("Add Group", #selector(addGroup(_:)))
            return
        }
        if selectedGroup != nil {
            add("Add Entry…", #selector(addEntry(_:))); add("Add Group", #selector(addGroup(_:)))
            menu.addItem(.separator())
            add("Rename Group", #selector(renameSelection(_:))); add("Delete Group", #selector(deleteSelection(_:)))
            add("Duplicate Group", #selector(duplicateGroup(_:)))
            menu.addItem(.separator())
            add("Protect All Entries", #selector(protectGroup(_:))); add("Unprotect All Entries", #selector(unprotectGroup(_:)))
            menu.addItem(.separator())
            add("Export Group to Plain Text…", #selector(exportSelectionText(_:)))
            add("Export Group to XML…", #selector(exportSelectionXML(_:)))
            add("Export Group to Password Safe Database…", #selector(exportSelectionDB(_:)))
            return
        }
        add("Copy Username", #selector(copyUsername(_:))); add("Copy Password", #selector(copyPassword(_:)))
        add("Copy Notes", #selector(copyNotes(_:))); add("Copy URL", #selector(copyURL(_:))); add("Copy Email", #selector(copyEmail(_:)))
        add("Copy Run Command", #selector(copyRunCommand(_:))); add("Copy Authentication Code", #selector(copyAuthCode(_:)))
        if let e = selectedEntry.map(resolvedForUse), !e.customFields.isEmpty {
            let sub = NSMenu()
            for (i, f) in e.customFields.enumerated() {
                let mi = NSMenuItem(title: f.name, action: #selector(copyCustomField(_:)), keyEquivalent: ""); mi.tag = i; mi.target = self; sub.addItem(mi)
            }
            let mi = NSMenuItem(title: L("Copy Custom Field Value"), action: nil, keyEquivalent: ""); mi.submenu = sub; menu.addItem(mi)
        }
        menu.addItem(.separator())
        add("Browse to URL", #selector(browseToURL(_:))); add("Browse to URL + AutoType", #selector(browseToURLAndAutotype(_:)))
        add("Send Email", #selector(sendEmail(_:))); add("Run Command", #selector(runCommand(_:))); add("Perform AutoType", #selector(performAutotype(_:)))
        menu.addItem(.separator())
        add("Edit Entry…", #selector(editEntry(_:))); add("Rename Entry", #selector(renameSelection(_:)))
        add("Duplicate Entry", #selector(duplicateEntry(_:))); add("Delete Entry", #selector(deleteSelection(_:)))
        add("Create Shortcut", #selector(createShortcut(_:)))
        add("Go to Base entry", #selector(gotoBaseEntry(_:))); add("Edit Base entry", #selector(editBaseEntry(_:)))
        if let e = selectedEntry {
            let deps = session.db.dependents(of: e.uuid)
            if !deps.isEmpty {
                let sub = NSMenu()
                for d in deps { let mi = NSMenuItem(title: d.title, action: #selector(gotoDependent(_:)), keyEquivalent: ""); mi.representedObject = d.uuid; mi.target = self; sub.addItem(mi) }
                let mi = NSMenuItem(title: L("Go to Aliases"), action: nil, keyEquivalent: ""); mi.submenu = sub; menu.addItem(mi)
            }
        }
        add("View Attachment", #selector(viewAttachment(_:))); add("Export Attachment…", #selector(exportAttachment(_:)))
        add("Protect Entry", #selector(toggleProtect(_:)))
        add("Allow AI Agent Access", #selector(toggleAgentAccess(_:)))
        add("Compare Entries…", #selector(compareEntries(_:)))
        menu.addItem(.separator())
        add("Export Entry to Plain Text…", #selector(exportSelectionText(_:)))
        add("Export Entry to XML…", #selector(exportSelectionXML(_:)))
        add("Export Entry to Password Safe Database…", #selector(exportSelectionDB(_:)))
    }

    // MARK: Double-click (DoubleClickAction / ShiftDoubleClickAction)

    @objc func doubleClicked(_ sender: Any?) {
        guard outline.clickedRow >= 0, let n = outline.item(atRow: outline.clickedRow) as? TreeNode else { return }
        if n.isGroup {
            outline.isItemExpanded(n) ? outline.collapseItem(n) : outline.expandItem(n); return
        }
        guard let e = n.uuid.flatMap(session.entry) else { return }
        let shift = NSEvent.modifierFlags.contains(.shift)
        let field = shift ? FieldType.shiftDCA : FieldType.dca
        var action = AppPrefs.shared.int(shift ? "ShiftDoubleClickAction" : "DoubleClickAction")
        if let d = e.raw(field), d.count >= 2 { let v = Int(d[d.startIndex]) | Int(d[d.startIndex + 1]) << 8; if v != 0xff && v <= 9 { action = v } }
        performDCA(action)
    }

    func performDCA(_ a: Int) {
        switch a {
        case 0: copyPassword(nil)
        case 1: editEntry(nil)
        case 2: performAutotype(nil)
        case 3: browseToURL(nil)
        case 4: copyNotes(nil)
        case 5: copyUsername(nil)
        case 6: copyPassword(nil); window?.miniaturize(nil)
        case 7: browseToURLAndAutotype(nil)
        case 8: runCommand(nil)
        case 9: sendEmail(nil)
        default: editEntry(nil)
        }
    }

    // MARK: Add / edit / delete

    @objc func addEntry(_ sender: Any?) {
        guard let w = window else { return }
        var e = Entry(title: "")
        e.group = contextGroup
        let p = session.prefs
        if p.bool("UseDefaultUser") { e.username = p.string("DefaultUsername") }
        if p.bool("SavePasswordHistory") { e.passwordHistory = PasswordHistory(enabled: true, maxEntries: p.int("NumPWHistoryDefault")) }
        EntryEditorPanel.present(on: w, session: session, entry: e, isNew: true) { [weak self] saved in
            guard let self, let saved else { return }
            self.session.perform(L("Add Entry"), touched: [saved.uuid]) { $0.update(saved) }
            self.reveal(saved.uuid)
            self.maybeAskDefaultUsername(saved)
        }
    }

    func maybeAskDefaultUsername(_ e: Entry) {
        // Windows QuerySetDef: offer to make the first username the default.
        guard AppPrefs.shared.bool("QuerySetDef"), !e.username.isEmpty, !session.prefs.bool("UseDefaultUser") else { return }
        let a = NSAlert()
        a.messageText = String(format: L("Set \"%@\" as the default username?"), e.username)
        a.addButton(withTitle: L("Yes")); a.addButton(withTitle: L("No"))
        a.showsSuppressionButton = true; a.suppressionButton?.title = L("Don't ask me again")
        let yes = a.runModal() == .alertFirstButtonReturn
        if a.suppressionButton?.state == .on { AppPrefs.shared.set("QuerySetDef", false) }
        if yes { var p = session.prefs; p.set("UseDefaultUser", true); p.set("DefaultUsername", e.username); session.setPreferences(p) }
    }

    @objc func editEntry(_ sender: Any?) {
        guard let w = window, let e = selectedEntry else { return }
        if case .shortcut = e.kind, session.db.base(of: e) != nil {
            ShortcutEditorPanel.present(on: w, session: session, entry: e) { [weak self] saved in
                guard let self, let saved else { return }
                self.session.perform(L("Edit Shortcut"), touched: [saved.uuid]) { $0.update(saved) }
            }
            return
        }
        let readOnly = session.isReadOnly || e.isProtected
        // Token sources open in their guided sheet, which can hand over to the full editor.
        // Proxy entries likewise.
        if !readOnly, ProxyConfig.isProxy(e), editProxyEntry(e, allFields: { [weak self] in
            guard let self, let now = self.session.db.entries.first(where: { $0.uuid == e.uuid }) else { return }
            self.editEntryInFull(now)
        }) {
            session.noteAccess(e.uuid)
            return
        }
        if !readOnly, TokenSource.isTokenSource(e), editTokenSource(e, allFields: { [weak self] in
            guard let self, let now = self.session.db.entries.first(where: { $0.uuid == e.uuid }) else { return }
            self.editEntryInFull(now)
        }) {
            session.noteAccess(e.uuid)
            return
        }
        editEntryInFull(e)
    }

    /// The ordinary entry editor, whatever the entry is.
    func editEntryInFull(_ e: Entry) {
        guard let w = window else { return }
        let readOnly = session.isReadOnly || e.isProtected
        EntryEditorPanel.present(on: w, session: session, entry: e, isNew: false, readOnly: readOnly) { [weak self] saved in
            guard let self, let saved, saved != e else { return }
            self.session.perform(L("Edit Entry"), touched: [saved.uuid]) { $0.update(saved) }
        }
        session.noteAccess(e.uuid)
    }

    @objc func deleteSelection(_ sender: Any?) {
        let nodes = selectedNodes
        guard !nodes.isEmpty else { return }
        var uuids = Set<UUID>()
        var groups = [String]()
        for n in nodes {
            switch n.kind {
            case .entry(let u): uuids.insert(u)
            case .group(let g):
                groups.append(g)
                for e in session.db.entries where e.group == g || e.group.hasPrefix(g + ".") { uuids.insert(e.uuid) }
            }
        }
        if uuids.contains(where: { session.entry($0)?.isProtected ?? false }) {
            Alerts.info(L("This entry is protected and can't be deleted."), info: L("Unprotect it first (Edit › Unprotect Entry)."))
            return
        }
        let deps = uuids.flatMap { session.db.dependents(of: $0).map(\.uuid) }.filter { !uuids.contains($0) }
        var msg = uuids.count == 1 && groups.isEmpty ? L("Delete this entry?") : String(format: L("Delete %d entries?"), uuids.count)
        if !groups.isEmpty { msg = String(format: L("Delete the group and the %d entries in it?"), uuids.count) }
        let info = deps.isEmpty ? "" : String(format: L("%d aliases or shortcuts depend on these entries; aliases will keep the current password, shortcuts will be deleted."), deps.count)
        if AppPrefs.shared.bool("deletequestion") == false || !groups.isEmpty || !deps.isEmpty {
            guard Alerts.confirm(msg, info: info, ok: L("Delete"), destructive: true, suppressionKey: groups.isEmpty && deps.isEmpty ? "deletequestion" : nil) else { return }
        }
        session.perform(L("Delete")) { d in
            // Aliases of deleted bases become normal entries with the base's password; shortcuts go.
            for depID in deps {
                guard var dep = d.entry(depID), let base = d.base(of: dep) else { continue }
                if case .alias = dep.kind { dep.password = base.password; d.update(dep) } else { d.remove(depID) }
            }
            for u in uuids { d.remove(u) }
            var eg = d.emptyGroups.filter { g in !groups.contains { g == $0 || g.hasPrefix($0 + ".") } }
            // Keep the parent of a deleted group visible if it would otherwise vanish.
            for g in groups {
                let parent = Entry.joinGroup(Array(Entry.splitGroup(g).dropLast()))
                if !parent.isEmpty && !d.allGroups.contains(parent) { eg.append(parent) }
            }
            d.emptyGroups = eg
        }
    }

    @objc func renameSelection(_ sender: Any?) {
        let row = outline.selectedRow
        guard row >= 0 else { return }
        outline.editColumn(0, row: row, with: nil, select: true)
    }

    func renameGroup(_ old: String, to newLeaf: String) {
        let parts = Entry.splitGroup(old)
        let newPath = Entry.joinGroup(Array(parts.dropLast()) + [newLeaf])
        session.perform(L("Rename Group")) { d in
            for var e in d.entries where e.group == old || e.group.hasPrefix(old + ".") {
                e.group = newPath + e.group.dropFirst(old.count); e.modified = Date(); d.update(e)
            }
            d.emptyGroups = d.emptyGroups.map { $0 == old || $0.hasPrefix(old + ".") ? newPath + $0.dropFirst(old.count) : $0 }
        }
        expandGroup(newPath)
    }

    @objc func duplicateEntry(_ sender: Any?) {
        guard let e = selectedEntry else { return }
        var c = e
        c.uuid = UUID()
        c.title = uniqueTitle(e.title, group: e.group, user: e.username)
        let now = Date()
        c.created = now; c.modified = now
        session.perform(L("Duplicate Entry"), touched: [c.uuid]) { $0.update(c) }
        reveal(c.uuid)
    }

    func uniqueTitle(_ t: String, group: String, user: String) -> String {
        var n = 1, cand = t
        while session.db.entries.contains(where: { $0.title == cand && $0.group == group && $0.username == user }) {
            cand = "\(t) Copy" + (n > 1 ? " \(n)" : ""); n += 1
        }
        return cand
    }

    @objc func duplicateGroup(_ sender: Any?) {
        guard let g = selectedGroup else { return }
        var copy = g + " Copy"; var n = 2
        while session.db.allGroups.contains(copy) { copy = g + " Copy \(n)"; n += 1 }
        let target = copy
        session.perform(L("Duplicate Group")) { d in
            var idMap = [UUID: UUID]()
            let src = d.entries.filter { $0.group == g || $0.group.hasPrefix(g + ".") }
            for e in src { idMap[e.uuid] = UUID() }
            for var e in src {
                e.uuid = idMap[e.uuid]!
                e.group = target + e.group.dropFirst(g.count)
                switch e.kind { // keep dependents inside the copy pointing at the copied bases
                case .alias(let b): if let nb = idMap[b] { e.makeAlias(of: nb) }
                case .shortcut(let b): if let nb = idMap[b] { e.makeShortcut(of: nb) }
                case .normal: break
                }
                d.entries.append(e)
            }
            d.emptyGroups = d.emptyGroups + d.emptyGroups.filter { $0 == g || $0.hasPrefix(g + ".") }.map { target + $0.dropFirst(g.count) }
            if src.isEmpty { d.emptyGroups.append(target) }
        }
    }

    @objc func addGroup(_ sender: Any?) {
        let parent = contextGroup
        var name = L("New Group"); var n = 2
        func full(_ x: String) -> String { parent.isEmpty ? x : parent + "." + x }
        while session.db.allGroups.contains(full(name)) { name = L("New Group") + " \(n)"; n += 1 }
        let path = full(name)
        session.perform(L("Add Group")) { $0.emptyGroups = $0.emptyGroups + [path] }
        reload()
        if !parent.isEmpty { expandGroup(parent) }
        for r in 0..<outline.numberOfRows where (outline.item(atRow: r) as? TreeNode)?.groupPath == path {
            outline.selectRowIndexes(IndexSet(integer: r), byExtendingSelection: false)
            outline.editColumn(0, row: r, with: nil, select: true)
        }
    }

    func moveOrCopy(items: [String], to dest: String, copy: Bool) {
        session.perform(copy ? L("Copy") : L("Move")) { d in
            for it in items {
                if it.hasPrefix("G:") {
                    let g = String(it.dropFirst(2))
                    let leaf = Entry.splitGroup(g).last ?? g
                    let newPath = dest.isEmpty ? leaf : dest + "." + leaf
                    guard newPath != g, !(newPath.hasPrefix(g + ".")) else { continue } // no moving into itself
                    for var e in d.entries where e.group == g || e.group.hasPrefix(g + ".") {
                        if copy { e.uuid = UUID() }
                        e.group = newPath + e.group.dropFirst(g.count)
                        if copy { d.entries.append(e) } else { d.update(e) }
                    }
                    let moved = d.emptyGroups.filter { $0 == g || $0.hasPrefix(g + ".") }.map { newPath + $0.dropFirst(g.count) }
                    if !copy { d.emptyGroups = d.emptyGroups.filter { !($0 == g || $0.hasPrefix(g + ".")) } }
                    d.emptyGroups = d.emptyGroups + moved
                } else if let u = UUID(uuidString: it), var e = d.entry(u) {
                    if copy { e.uuid = UUID(); e.title = e.title + " Copy"; e.group = dest; d.entries.append(e) }
                    else { e.group = dest; e.modified = Date(); d.update(e) }
                }
            }
        }
        if !dest.isEmpty { expandGroup(dest) }
    }

    // MARK: Clipboard

    /// Windows CClearQuestionDlg ("Confirm copy of password to clipboard", on by default).
    static func confirmPasswordCopy() -> Bool {
        guard !AppPrefs.shared.bool("dontaskquestion") else { return true }
        NSApp.activate(ignoringOtherApps: true)
        let a = NSAlert()
        a.messageText = L("The password will be copied to the clipboard.")
        a.informativeText = L("Remember that other programs can read the clipboard. It is cleared when you lock or close the database, minimise (if set in Options) or quit.")
        a.addButton(withTitle: L("OK")); a.addButton(withTitle: L("Cancel"))
        a.showsSuppressionButton = true; a.suppressionButton?.title = L("Don't remind me again")
        let ok = a.runModal() == .alertFirstButtonReturn
        if a.suppressionButton?.state == .on { AppPrefs.shared.set("dontaskquestion", true) }
        return ok
    }

    func copyField(_ value: String, sensitive: Bool, action: String, isPassword: Bool = false) {
        guard !value.isEmpty else { NSSound.beep(); return }
        if isPassword, !Self.confirmPasswordCopy() { return }
        Clipboard.shared.copy(value, sensitive: sensitive, action: action, excludeFromHistory: session.prefs.bool("ExcludeFromClipboardHistory"))
        if let u = selectedEntry?.uuid { session.noteAccess(u) }
    }

    @objc func copyPassword(_ sender: Any?) {
        guard let e = selectedEntry else { return }
        copyField(session.db.resolvedPassword(e), sensitive: true, action: L("Password copied"), isPassword: true)
    }
    @objc func copyUsername(_ sender: Any?) { if let e = selectedEntry.map(resolvedForUse) { copyField(e.username, sensitive: false, action: L("Username copied")) } }
    @objc func copyNotes(_ sender: Any?) { if let e = selectedEntry.map(resolvedForUse) { copyField(e.notes, sensitive: false, action: L("Notes copied")) } }
    @objc func copyURL(_ sender: Any?) { if let e = selectedEntry.map(resolvedForUse) { copyField(URLSupport.stripAlt(e.url), sensitive: false, action: L("URL copied")) } }
    @objc func copyEmail(_ sender: Any?) { if let e = selectedEntry.map(resolvedForUse) { copyField(e.email, sensitive: false, action: L("Email copied")) } }
    @objc func copyRunCommand(_ sender: Any?) { if let e = selectedEntry.map(resolvedForUse) { copyField(e.runCommand, sensitive: false, action: L("Run command copied")) } }
    @objc func copyCustomField(_ sender: NSMenuItem) {
        guard let e = selectedEntry.map(resolvedForUse), sender.tag < e.customFields.count else { return }
        let f = e.customFields[sender.tag]
        copyField(f.value, sensitive: f.sensitive, action: String(format: L("%@ copied"), f.name))
    }
    @objc func copyAuthCode(_ sender: Any?) {
        guard let e = selectedEntry, let t = TOTPSupport.parameters(for: e, in: session.db) else { return }
        do { copyField(try t.codeString(at: Date()), sensitive: true, action: L("Authentication code copied")) }
        catch { Alerts.error(L("The two-factor key for this entry is invalid.")) }
    }
    @objc func clearClipboard(_ sender: Any?) { Clipboard.shared.clear() }

    @objc func displayAuthCode(_ sender: Any?) {
        guard let w = window, let e = selectedEntry, let t = TOTPSupport.parameters(for: e, in: session.db) else { return }
        AuthCodePanel.present(on: w, title: e.title, params: t) { [weak self] code in
            self?.copyField(code, sensitive: true, action: L("Authentication code copied"))
        }
    }

    @objc func displayPasswordSubset(_ sender: Any?) {
        guard let w = window, let e = selectedEntry else { return }
        PasswordSubsetPanel.present(on: w, password: session.db.resolvedPassword(e))
    }

    // MARK: Browse / email / run / autotype

    @objc func browseToURL(_ sender: Any?) {
        guard let e = selectedEntry.map(resolvedForUse) else { return }
        URLSupport.open(e.url, alternate: NSEvent.modifierFlags.contains(.option))
        if session.prefs.bool("CopyPasswordWhenBrowseToURL") { copyPassword(nil) }
        session.noteAccess(e.uuid)
    }
    @objc func browseToURLAndAutotype(_ sender: Any?) {
        guard let e = selectedEntry else { return }
        URLSupport.open(resolvedForUse(e).url, alternate: false)
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) { [weak self] in self?.autotype(e) }
    }
    @objc func sendEmail(_ sender: Any?) {
        guard let e = selectedEntry.map(resolvedForUse), let u = URL(string: "mailto:" + (e.email.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? e.email)) else { return }
        NSWorkspace.shared.open(u)
    }
    @objc func runCommand(_ sender: Any?) {
        guard let e = selectedEntry else { return }
        RunCommand.run(entry: e, session: session, window: window, autotype: { [weak self] in self?.autotype(e) })
    }
    @objc func performAutotype(_ sender: Any?) { if let e = selectedEntry { autotype(e) } }

    func autotype(_ e: Entry) {
        AutoType.perform(entry: e, session: session, mainWindow: window)
        session.noteAccess(e.uuid)
    }

    // MARK: Aliases / shortcuts

    @objc func createShortcut(_ sender: Any?) {
        guard let base = selectedEntry else { return }
        var s = Entry(title: String(format: L("Shortcut to %@"), base.title))
        s.group = base.group
        s.makeShortcut(of: base.uuid)
        session.perform(L("Create Shortcut"), touched: [s.uuid]) { $0.update(s) }
        reveal(s.uuid)
    }
    @objc func gotoBaseEntry(_ sender: Any?) { if let e = selectedEntry, let b = session.db.base(of: e) { reveal(b.uuid) } }
    @objc func editBaseEntry(_ sender: Any?) { if let e = selectedEntry, let b = session.db.base(of: e) { reveal(b.uuid); editEntry(nil) } }
    @objc func gotoDependent(_ sender: NSMenuItem) { if let u = sender.representedObject as? UUID { reveal(u) } }

    // MARK: Protect

    @objc func toggleProtect(_ sender: Any?) {
        guard var e = selectedEntry else { return }
        e.isProtected.toggle()
        let u = e.uuid
        session.perform(e.isProtected ? L("Protect Entry") : L("Unprotect Entry"), touched: [u]) { $0.update(e) }
    }
    @objc func protectGroup(_ sender: Any?) { setGroupProtection(true) }
    @objc func unprotectGroup(_ sender: Any?) { setGroupProtection(false) }
    func setGroupProtection(_ on: Bool) {
        guard let g = selectedGroup else { return }
        session.perform(on ? L("Protect All Entries") : L("Unprotect All Entries")) { d in
            for var e in d.entries where e.group == g || e.group.hasPrefix(g + ".") { e.isProtected = on; d.update(e) }
        }
    }

    // MARK: View

    @objc func toggleTreeList(_ sender: Any?) {
        AppPrefs.shared.set("lastview", options.flat ? "tree" : "list")
    }
    @objc func showNestedTree(_ sender: Any?) { AppPrefs.shared.set("lastview", "tree") }
    @objc func expandAll(_ sender: Any?) { outline.expandItem(nil, expandChildren: true); _ = currentExpandedGroups() }
    @objc func collapseAll(_ sender: Any?) { outline.collapseItem(nil, collapseChildren: true); expandedGroups = [] }
    @objc func showAllEntries(_ sender: Any?) { subview = .all; reload() }
    @objc func showUnsavedChanges(_ sender: Any?) { subview = subview == .unsavedChanges ? .all : .unsavedChanges; reload() }
    @objc func showEntriesWithExpiry(_ sender: Any?) { subview = subview == .withExpiry ? .all : .withExpiry; reload() }
    @objc func showFindResults(_ sender: Any?) { subview = subview == .findResults ? .all : .findResults; reload() }
    @objc func refreshView(_ sender: Any?) { reload() }
    @objc func toggleColumn(_ sender: NSMenuItem) {
        guard let id = sender.representedObject as? String else { return }
        var v = Columns.visible
        if v.contains(id) { v.remove(id) } else { v.insert(id) }
        Columns.visible = v
    }
    @objc func resetColumns(_ sender: Any?) { Columns.visible = Columns.defaultVisible }

    @objc func performFindPanelAction(_ sender: Any?) {
        let tag = (sender as? NSMenuItem)?.tag ?? 1
        switch NSFindPanelAction(rawValue: UInt(tag)) {
        case .next: findBar.next()
        case .previous: findBar.prev()
        default: findBar.show()
        }
    }
    @objc func showFindBar(_ sender: Any?) { findBar.show() }

    // MARK: File / Manage

    @objc func saveDocument(_ sender: Any?) { _ = session.save() }

    /// V4 → V3: writes a verified V3 copy (attachments kept), then opens it.
    @objc func convertToV3(_ sender: Any?) {
        guard let w = window, let doc = session.document else { return }
        let p = NSSavePanel()
        p.allowedContentTypes = [.passwordSafeDB]
        p.nameFieldStringValue = (session.url?.deletingPathExtension().lastPathComponent ?? "pwsafe") + ".psafe3"
        p.message = L("Save a V3 copy of this database (same master password). The V4 file is not changed.")
        p.beginSheetModal(for: w) { [weak self] r in
            guard let self, r == .OK, let dest = p.url else { return }
            do {
                try doc.writeCopy(self.session.db.converted(to: .v3), to: dest)
                RecentDatabases.shared.add(dest)
                self.window?.performClose(nil)
                AppController.shared.open(url: dest, readOnly: false)
            } catch {
                Alerts.error(L("Conversion failed"), info: error.localizedDescription + "\n\n" + L("The V4 database was not changed."))
            }
        }
    }

    @objc func saveDocumentAs(_ sender: Any?) {
        if session.db.format == .v4 { convertToV3(sender); return }
        guard let w = window else { return }
        let p = NSSavePanel()
        let v4 = session.db.format == .v4
        p.allowedContentTypes = [v4 ? .passwordSafeDB4 : .passwordSafeDB]
        p.nameFieldStringValue = session.url?.lastPathComponent ?? (v4 ? "pwsafe.psafe4" : "pwsafe.psafe3")
        p.beginSheetModal(for: w) { [weak self] r in
            guard r == .OK, let u = p.url else { return }
            _ = self?.session.saveAs(u); self?.reload()
        }
    }

    @objc func closeDatabase(_ sender: Any?) { closeNow() }

    /// Closes the database, including one opened in the background (its window isn't on
    /// screen, so performClose would do nothing). Unsaved changes are asked about first.
    func closeNow() {
        guard let w = window else { return }
        while let sheet = w.attachedSheet { w.endSheet(sheet); sheet.orderOut(nil) }
        if w.isVisible { w.performClose(nil); return }
        if session.isDirty || session.hasLockedUnsavedChanges || session.hasLockedDrafts { w.makeKeyAndOrderFront(nil) }
        guard confirmClose() else { return }
        w.close()
    }

    @objc func lockDatabase(_ sender: Any?) {
        if session.isLocked { unlockPrompt() } else { session.lock() }
    }

    @objc func changeMode(_ sender: Any?) {
        guard let w = window, !session.isLocked else { return }
        if session.db.format == .v4 {
            if Alerts.confirm(L("V4 databases can only be opened read-only."), info: L("Convert it to a V3 database to edit it?"), ok: L("Convert to V3…")) {
                convertToV3(sender)
            }
            return
        }
        let toRO = !session.isReadOnly
        if toRO {
            guard confirmClose() else { return }
        }
        MasterPasswordPanel.present(on: w, mode: .confirm(title: toRO ? L("Change to Read-Only mode") : L("Change to Read/Write mode"), url: session.url)) { [weak self] r in
            guard let self, case .ok(let pass, _) = r else { return }
            guard self.session.verify(passphrase: pass) else { Alerts.error(L("Incorrect master password")); return }
            do { try self.session.reopen(readOnly: toRO, passphrase: pass); if !toRO { self.reopenDrafts() } }
            catch { Alerts.error(error.localizedDescription) }
        }
    }

    @objc func changeMasterPassword(_ sender: Any?) {
        guard let w = window else { return }
        MasterPasswordPanel.present(on: w, mode: .change) { [weak self] r in
            guard let self, case .changed(let old, let new, let newIsYubi) = r else { return }
            guard self.session.verify(passphrase: old) else { Alerts.error(L("The old master password is not correct")); return }
            // Upstream: moving to a plain password forgets the stored YubiKey secret.
            let clearYubi = !newIsYubi && self.session.db.yubiSecretKey != nil
            if self.session.changeMasterPassword(from: old, to: new, clearYubiSecret: clearYubi) {
                if let u = self.session.url { SavedUnlock.passwordChanged(u, to: new, yubiKey: newIsYubi) }
                Alerts.info(L("The master password has been changed."))
            }
        }
    }

    @objc func showProperties(_ sender: Any?) { if let w = window { PropertiesPanel.present(on: w, session: session) } }

    @objc func makeBackup(_ sender: Any?) {
        guard let w = window, let u = session.url else { return }
        if session.isDirty && !session.isReadOnly { guard session.save() else { return } }
        let p = NSSavePanel()
        p.nameFieldStringValue = u.deletingPathExtension().lastPathComponent + "_" + DatabaseDocument.timestampString() + ".bak"
        p.beginSheetModal(for: w) { r in
            guard r == .OK, let dest = p.url else { return }
            do {
                try DatabaseDocument.copyDurably(from: u, to: dest)
                ManualBackups.add(dest, for: u)   // so Restore from Backup lists it
            } catch { Alerts.error(L("Backup failed"), info: error.localizedDescription) }
        }
    }

    @objc func restoreFromBackup(_ sender: Any?) { if let w = window { BackupsPanel.present(on: w, owner: self) } }

    @objc func showPasswordPolicies(_ sender: Any?) { if let w = window { PolicyManagerPanel.present(on: w, session: session) } }

    @objc func showOptions(_ sender: Any?) { OptionsWindow.show(session: session) }

    // MARK: Import / export / compare (implemented in their own files)

    @objc func exportText(_ sender: Any?) { ImportExport.exportText(session: session, window: window, only: nil) }
    @objc func exportXML(_ sender: Any?) { ImportExport.exportXML(session: session, window: window, only: nil) }
    @objc func exportV3(_ sender: Any?) { ImportExport.exportDB(session: session, window: window, only: nil) }
    @objc func exportFilteredDB(_ sender: Any?) {
        let p = visiblePredicate()
        ImportExport.exportDB(session: session, window: window, only: p.map { pr in Set(session.db.entries.filter(pr).map(\.uuid)) })
    }
    func selectionUUIDSet() -> Set<UUID> {
        if let g = selectedGroup { return Set(session.db.entries.filter { $0.group == g || $0.group.hasPrefix(g + ".") }.map(\.uuid)) }
        return Set(selectedUUIDs())
    }
    @objc func exportSelectionText(_ sender: Any?) { ImportExport.exportText(session: session, window: window, only: selectionUUIDSet()) }
    @objc func exportSelectionXML(_ sender: Any?) { ImportExport.exportXML(session: session, window: window, only: selectionUUIDSet()) }
    @objc func exportSelectionDB(_ sender: Any?) { ImportExport.exportDB(session: session, window: window, only: selectionUUIDSet()) }
    @objc func importText(_ sender: Any?) { ImportExport.importText(session: session, window: window) }
    @objc func importXML(_ sender: Any?) { ImportExport.importXML(session: session, window: window) }
    @objc func importKeePass(_ sender: Any?) { ImportExport.importKeePass(session: session, window: window) }
    @objc func mergeDatabase(_ sender: Any?) { CompareMerge.merge(owner: self) }
    @objc func compareDatabase(_ sender: Any?) { CompareMerge.compare(owner: self) }
    @objc func synchronizeDatabase(_ sender: Any?) { CompareMerge.synchronize(owner: self) }
    @objc func compareEntries(_ sender: Any?) { CompareMerge.compareEntries(owner: self) }
    @objc func viewAttachment(_ sender: Any?) { if let e = selectedEntry, let w = window { AttachmentSupport.view(e, on: w) } }
    @objc func exportAttachment(_ sender: Any?) { if let e = selectedEntry, let w = window { AttachmentSupport.export(e, on: w) } }
    @objc func manageFilters(_ sender: Any?) { if let w = window { FiltersPanel.present(on: w, owner: self) } }
    @objc func toggleFilter(_ sender: Any?) { ActiveFilter.shared.toggle(); reload() }
    @objc func validateDatabase(_ sender: Any?) { ValidateSupport.run(owner: self) }
}

extension MainWindowController {
    /// After unlocking (or switching to read/write): reopens the entry editors that were open
    /// when the database locked, one at a time, with their unsaved edits.
    func reopenDrafts(tries: Int = 20) {
        guard let w = window, !session.isLocked else { return }
        // The unlock dialog (or the previous editor) may still be ending its sheet.
        if w.attachedSheet != nil {
            if tries > 0 { DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) { self.reopenDrafts(tries: tries - 1) } }
            return
        }
        if session.restoredDraftCount == 0 {
            if session.hasUnrecoveredDrafts { askToRecoverDrafts() }
            return
        }
        // Read-only (someone else has it open): keep them until you switch to read/write.
        if session.isReadOnly {
            Alerts.info(L("Your unsaved entry edits are kept"),
                        info: L("They reopen when you use Change to Read/Write mode. Locking or quitting keeps them too, encrypted."))
            return
        }
        // Peek, not take: if it locks during a warning below, the draft is still the session's
        // and is kept encrypted with the rest.
        guard let d = session.peekRestoredDraft else { return }
        let generation = session.lockGeneration
        var isNew = d.isNew
        let name = d.entry.title.isEmpty ? L("New entry") : "“\(d.entry.title)”"
        if !d.isNew {
            if let now = session.db.entry(d.entry.uuid) {
                if now.modified != d.baseline.modified {
                    Alerts.info(String(format: L("%@ was changed in another app while AgentBroker was locked."), name),
                                info: L("Your unsaved changes are shown again. OK saves them over the other app's changes; Cancel keeps the other app's version."))
                }
            } else {
                Alerts.info(String(format: L("%@ was deleted in another app while AgentBroker was locked."), name),
                            info: L("Your unsaved changes are shown again. OK adds the entry back; Cancel leaves it deleted."))
                isNew = true
            }
        }
        guard !session.isLocked, session.lockGeneration == generation, w.attachedSheet == nil,
              session.nextRestoredDraft() != nil else { return }
        // The editor takes it over from here (its lock hook keeps it again if it locks).
        EntryEditorPanel.present(on: w, session: session, entry: d.entry, isNew: isNew, restoring: d) { [weak self] saved in
            guard let self else { return }
            if let saved {
                self.session.perform(isNew ? L("Add Entry") : L("Edit Entry"), touched: [saved.uuid]) { $0.update(saved) }
                self.reveal(saved.uuid)
            }
            DispatchQueue.main.async { self.reopenDrafts() }
        }
    }

    /// Kept edits encrypted with a master password that has since changed (in another app,
    /// while the lock was released): ask for the previous one, or discard them.
    private func askToRecoverDrafts() {
        guard let w = window else { return }
        // If it locks while this is up, do nothing: the encrypted edits stay as they are.
        let generation = session.lockGeneration
        let stillOpen = { [weak self] in self.map { !$0.session.isLocked && $0.session.lockGeneration == generation } ?? false }
        let a = NSAlert()
        a.messageText = L("Your unsaved entry edits need the previous master password")
        a.informativeText = L("The master password was changed in another app while this database was locked. Your edits were kept encrypted with the previous one.")
        a.addButton(withTitle: L("Enter Previous Password…")); a.addButton(withTitle: L("Later")); a.addButton(withTitle: L("Discard Edits"))
        a.buttons[2].hasDestructiveAction = true
        let choice = a.runModal()
        guard stillOpen() else { return }
        switch choice {
        case .alertFirstButtonReturn:
            MasterPasswordPanel.present(on: w, mode: .confirm(title: L("Previous master password"))) { [weak self] r in
                guard let self, case .ok(let pass, _) = r, stillOpen() else { return }
                if self.session.recoverDrafts(passphrase: pass) { self.reopenDrafts() }
                else { Alerts.error(L("Incorrect master password")) }
            }
        case .alertThirdButtonReturn: session.discardDrafts()
        default: break
        }
    }
}
