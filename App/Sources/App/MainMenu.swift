import AppKit
import AgentBrokerCore

/// Menu bar mirroring the Windows menus (PasswordSafe2.rc2), with macOS
/// conventions where they clash: ⌘C/⌘A/⌘Q keep their system meanings, so
/// Copy Password is ⇧⌘C, Add Entry is ⌘N-adjacent (⇧⌘N), New Database is ⌘N.
@MainActor
enum MainMenu {
    static func build() -> NSMenu {
        let main = NSMenu()
        main.addItem(sub(appMenu()))
        main.addItem(sub(fileMenu()))
        main.addItem(sub(editMenu()))
        main.addItem(sub(viewMenu()))
        main.addItem(sub(manageMenu()))
        let win = NSMenu(title: L("Window"))
        win.addItem(item("Minimize", #selector(NSWindow.performMiniaturize(_:)), "m"))
        win.addItem(item("Zoom", #selector(NSWindow.performZoom(_:))))
        win.addItem(.separator())
        win.addItem(item("Bring All to Front", #selector(NSApplication.arrangeInFront(_:))))
        main.addItem(sub(win)); NSApp.windowsMenu = win
        main.addItem(sub(helpMenu()))
        MenuShortcuts.apply(to: main)
        return main
    }

    static func sub(_ m: NSMenu) -> NSMenuItem { let i = NSMenuItem(title: m.title, action: nil, keyEquivalent: ""); i.submenu = m; return i }

    static func item(_ t: String, _ a: Selector?, _ key: String = "", _ mods: NSEvent.ModifierFlags = [.command], target: AnyObject? = nil, tag: Int = 0) -> NSMenuItem {
        let i = NSMenuItem(title: L(t), action: a, keyEquivalent: key)
        i.keyEquivalentModifierMask = mods
        i.target = target
        i.tag = tag
        return i
    }

    static var app: AppController { AppController.shared }

    static func appMenu() -> NSMenu {
        let m = NSMenu(title: "AgentBroker")
        m.addItem(item("About AgentBroker", #selector(AppController.showAbout(_:)), target: app))
        m.addItem(item("Check for Updates…", #selector(AppController.checkForUpdates(_:)), target: app))
        m.addItem(.separator())
        m.addItem(item("Options…", #selector(AppController.showOptionsNoDB(_:)), ",", target: app))
        m.addItem(.separator())
        let services = NSMenu(title: L("Services")); NSApp.servicesMenu = services
        let si = NSMenuItem(title: L("Services"), action: nil, keyEquivalent: ""); si.submenu = services; m.addItem(si)
        m.addItem(.separator())
        m.addItem(item("Hide AgentBroker", #selector(NSApplication.hide(_:)), "h"))
        m.addItem(item("Hide Others", #selector(NSApplication.hideOtherApplications(_:)), "h", [.command, .option]))
        m.addItem(item("Show All", #selector(NSApplication.unhideAllApplications(_:))))
        m.addItem(.separator())
        m.addItem(item("Quit AgentBroker", #selector(NSApplication.terminate(_:)), "q"))
        return m
    }

    static func fileMenu() -> NSMenu {
        let m = NSMenu(title: L("File"))
        m.addItem(item("New…", #selector(AppController.newDocument(_:)), "n", target: app))
        m.addItem(item("Open…", #selector(AppController.openDocument(_:)), "o", target: app))
        let recent = NSMenu(title: L("Open Recent")); recent.delegate = RecentMenuDelegate.shared
        let ri = NSMenuItem(title: L("Open Recent"), action: nil, keyEquivalent: ""); ri.submenu = recent; m.addItem(ri)
        ri.tag = RecentMenuDelegate.submenuTag
        m.delegate = RecentMenuDelegate.shared   // MRUOnFileMenu: list recent databases inline
        m.addItem(item("Close", #selector(MainWindowController.closeDatabase(_:)), "w"))
        m.addItem(item("Lock", #selector(MainWindowController.lockDatabase(_:)), "l", [.command, .shift]))
        m.addItem(.separator())
        m.addItem(item("Save", #selector(MainWindowController.saveDocument(_:)), "s"))
        m.addItem(item("Save As…", #selector(MainWindowController.saveDocumentAs(_:)), "s", [.command, .shift]))
        m.addItem(item("Convert to V3…", #selector(MainWindowController.convertToV3(_:))))
        m.addItem(.separator())
        let ex = NSMenu(title: L("Export To"))
        ex.addItem(item("Password Safe V3 Database…", #selector(MainWindowController.exportV3(_:))))
        ex.addItem(item("Password Safe V4 (experimental)…", #selector(MainWindowController.exportV4(_:))))
        ex.addItem(item("V1.x…", #selector(MainWindowController.exportV1(_:))))
        ex.addItem(item("V2…", #selector(MainWindowController.exportV2(_:))))
        ex.delegate = ExportMenuDelegate.shared
        ex.addItem(item("Plain Text (tab separated)…", #selector(MainWindowController.exportText(_:))))
        ex.addItem(item("XML Format…", #selector(MainWindowController.exportXML(_:))))
        ex.addItem(item("Filtered entries to AgentBroker…", #selector(MainWindowController.exportFilteredDB(_:))))
        m.addItem(sub(ex))
        let im = NSMenu(title: L("Import From"))
        im.addItem(item("Plain Text…", #selector(MainWindowController.importText(_:))))
        im.addItem(item("XML Format…", #selector(MainWindowController.importXML(_:))))
        im.addItem(item("KeePass V1 TXT or CSV…", #selector(MainWindowController.importKeePass(_:))))
        m.addItem(sub(im))
        m.addItem(.separator())
        m.addItem(item("Merge…", #selector(MainWindowController.mergeDatabase(_:)), "m", [.command, .option]))
        m.addItem(item("Compare…", #selector(MainWindowController.compareDatabase(_:)), "k", [.command, .option]))
        m.addItem(item("Synchronize…", #selector(MainWindowController.synchronizeDatabase(_:)), "y", [.command, .option]))
        m.addItem(.separator())
        m.addItem(item("Change to Read-Only mode", #selector(MainWindowController.changeMode(_:))))
        m.addItem(item("Properties", #selector(MainWindowController.showProperties(_:)), "i"))
        m.addItem(item("Set Database ID…", #selector(MainWindowController.setDatabaseID(_:))))
        return m
    }

    static func editMenu() -> NSMenu {
        let m = NSMenu(title: L("Edit"))
        m.addItem(item("Undo", #selector(MainWindowController.undo(_:)), "z"))
        m.addItem(item("Redo", #selector(MainWindowController.redo(_:)), "z", [.command, .shift]))
        m.addItem(.separator())
        // Standard text-editing items so ⌘X/⌘C/⌘V/⌘A work in text fields.
        m.addItem(item("Cut", #selector(NSText.cut(_:)), "x"))
        m.addItem(item("Copy", #selector(NSText.copy(_:)), "c"))
        m.addItem(item("Paste", #selector(NSText.paste(_:)), "v"))
        m.addItem(item("Select All", #selector(NSText.selectAll(_:)), "a"))
        m.addItem(.separator())
        m.addItem(item("Add Entry…", #selector(MainWindowController.addEntry(_:)), "n", [.command, .shift]))
        m.addItem(item("Edit Entry…", #selector(MainWindowController.editEntry(_:)), "\r"))
        m.addItem(item("Add Group", #selector(MainWindowController.addGroup(_:)), "g", [.command, .option]))
        m.addItem(item("Rename", #selector(MainWindowController.renameSelection(_:)), "r", [.command, .option]))
        m.addItem(item("Duplicate Entry", #selector(MainWindowController.duplicateEntry(_:)), "d"))
        m.addItem(item("Duplicate Group", #selector(MainWindowController.duplicateGroup(_:))))
        m.addItem(item("Delete", #selector(MainWindowController.deleteSelection(_:)), "\u{8}"))
        m.addItem(.separator())
        let find = NSMenu(title: L("Find"))
        find.addItem(item("Find…", #selector(MainWindowController.performFindPanelAction(_:)), "f", tag: Int(NSFindPanelAction.showFindPanel.rawValue)))
        find.addItem(item("Find Next", #selector(MainWindowController.performFindPanelAction(_:)), "g", tag: Int(NSFindPanelAction.next.rawValue)))
        find.addItem(item("Find Previous", #selector(MainWindowController.performFindPanelAction(_:)), "g", [.command, .shift], tag: Int(NSFindPanelAction.previous.rawValue)))
        m.addItem(sub(find))
        m.addItem(.separator())
        m.addItem(item("Copy Password to Clipboard", #selector(MainWindowController.copyPassword(_:)), "c", [.command, .shift]))
        m.addItem(item("Copy Username to Clipboard", #selector(MainWindowController.copyUsername(_:)), "u"))
        m.addItem(item("Copy Notes to Clipboard", #selector(MainWindowController.copyNotes(_:)), "c", [.command, .option]))
        m.addItem(item("Copy URL to Clipboard", #selector(MainWindowController.copyURL(_:)), "l", [.command, .option]))
        m.addItem(item("Copy Email to Clipboard", #selector(MainWindowController.copyEmail(_:))))
        m.addItem(item("Copy Run Command to Clipboard", #selector(MainWindowController.copyRunCommand(_:)), "r", [.command, .option, .shift]))
        m.addItem(item("Copy Authentication Code to Clipboard", #selector(MainWindowController.copyAuthCode(_:)), "2", [.command, .option]))
        m.addItem(item("Display Authentication Code…", #selector(MainWindowController.displayAuthCode(_:)), "2", [.command, .option, .shift]))
        m.addItem(item("Display subset of Password…", #selector(MainWindowController.displayPasswordSubset(_:)), "b"))
        m.addItem(item("Clear Clipboard", #selector(MainWindowController.clearClipboard(_:)), "\u{8}", [.command, .option]))
        m.addItem(.separator())
        m.addItem(item("Browse to URL", #selector(MainWindowController.browseToURL(_:)), "l"))
        m.addItem(item("Browse to URL + AutoType", #selector(MainWindowController.browseToURLAndAutotype(_:)), "l", [.command, .shift, .option]))
        m.addItem(item("Send Email", #selector(MainWindowController.sendEmail(_:)), "e"))
        m.addItem(item("Run Command", #selector(MainWindowController.runCommand(_:)), "r"))
        m.addItem(item("Perform AutoType", #selector(MainWindowController.performAutotype(_:)), "t"))
        m.addItem(.separator())
        m.addItem(item("Create Shortcut", #selector(MainWindowController.createShortcut(_:))))
        m.addItem(item("Go to Base entry", #selector(MainWindowController.gotoBaseEntry(_:))))
        m.addItem(item("Edit Base entry", #selector(MainWindowController.editBaseEntry(_:))))
        m.addItem(item("View Attachment", #selector(MainWindowController.viewAttachment(_:))))
        m.addItem(item("Protect Entry", #selector(MainWindowController.toggleProtect(_:))))
        m.addItem(item("Allow AI Agent Access", #selector(MainWindowController.toggleAgentAccess(_:))))
        m.addItem(item("Compare Entries…", #selector(MainWindowController.compareEntries(_:))))
        return m
    }

    static func viewMenu() -> NSMenu {
        let m = NSMenu(title: L("View"))
        m.addItem(item("Nested Tree", #selector(MainWindowController.showNestedTree(_:))))
        m.addItem(item("Flattened List", #selector(MainWindowController.toggleTreeList(_:))))
        m.addItem(.separator())
        m.addItem(item("Show Details Pane", #selector(MainWindowController.toggleDetailPane(_:)), "d", [.command, .option]))
        m.addItem(item("Show Toolbar", #selector(NSWindow.toggleToolbarShown(_:)), "t", [.command, .option]))
        m.addItem(item("Customize Toolbar…", #selector(NSWindow.runToolbarCustomizationPalette(_:))))
        m.addItem(.separator())
        m.addItem(item("Expand All", #selector(MainWindowController.expandAll(_:)), "+", [.command, .option]))
        m.addItem(item("Collapse All", #selector(MainWindowController.collapseAll(_:)), "-", [.command, .option]))
        m.addItem(.separator())
        let subv = NSMenu(title: L("Subviews"))
        subv.addItem(item("All Entries", #selector(MainWindowController.showAllEntries(_:))))
        subv.addItem(item("Unsaved Changes", #selector(MainWindowController.showUnsavedChanges(_:))))
        subv.addItem(item("Entries with expiry dates", #selector(MainWindowController.showEntriesWithExpiry(_:))))
        subv.addItem(item("Last Find results", #selector(MainWindowController.showFindResults(_:)), "k"))
        m.addItem(sub(subv))
        let fl = NSMenu(title: L("Filters"))
        fl.addItem(item("Apply current filter", #selector(MainWindowController.toggleFilter(_:))))
        fl.addItem(item("Manage Filters…", #selector(MainWindowController.manageFilters(_:))))
        m.addItem(sub(fl))
        m.addItem(.separator())
        let rep = NSMenu(title: L("Reports"))
        for (t, k) in [("Compare", "compare"), ("Find", "find"), ("Import Text", "importtext"), ("Import XML", "importxml"),
                       ("Import KeePass", "importkeepass"), ("Export Text", "exporttext"), ("Export XML", "exportxml"),
                       ("Merge", "merge"), ("Synchronize", "synchronize"), ("Validate", "validate")] {
            let i = item(t, #selector(ReportMenu.showReport(_:)), target: ReportMenu.shared); i.representedObject = k; rep.addItem(i)
        }
        m.addItem(sub(rep))
        m.addItem(item("Refresh", #selector(MainWindowController.refreshView(_:)), "r", [.command, .shift]))
        m.addItem(.separator())
        m.addItem(item("Enter Full Screen", #selector(NSWindow.toggleFullScreen(_:)), "f", [.command, .control]))
        return m
    }

    static func manageMenu() -> NSMenu {
        let m = NSMenu(title: L("Manage"))
        m.addItem(item("Change Master Password…", #selector(MainWindowController.changeMasterPassword(_:))))
        m.addItem(.separator())
        m.addItem(item("Make Backup…", #selector(MainWindowController.makeBackup(_:))))
        m.addItem(item("Restore from Backup…", #selector(MainWindowController.restoreFromBackup(_:))))
        m.addItem(item("Validate Database", #selector(MainWindowController.validateDatabase(_:))))
        m.addItem(.separator())
        m.addItem(item("Password Policies…", #selector(MainWindowController.showPasswordPolicies(_:))))
        m.addItem(item("AutoFill…", #selector(MainWindowController.configureAutoFill(_:))))
        m.addItem(item("Browser Extension…", #selector(AppController.showBrowserExtension(_:)), target: AppController.shared))
        m.addItem(item("AI Agents…", #selector(AppController.showAIAgents(_:)), target: AppController.shared))
        m.addItem(item("Access Log…", #selector(AppController.showAccessLog(_:)), target: AppController.shared))
        m.addItem(item("Quick Find…", #selector(AppController.showQuickFind(_:)), target: AppController.shared))
        m.addItem(item("Generate Password…", #selector(AppController.generatePassword(_:)), "p", [.command, .option], target: app))
        m.addItem(item("Yubikey…", #selector(MainWindowController.showYubiKeyConfig(_:))))
        m.addItem(.separator())
        m.addItem(item("Options…", #selector(AppController.showOptionsNoDB(_:)), "m", [.command, .option], target: app))
        return m
    }

    static func helpMenu() -> NSMenu {
        let m = NSMenu(title: L("Help"))
        m.addItem(item("AgentBroker Help", #selector(AppController.showHelp(_:)), "?", target: app))
        m.addItem(item("Visit the Password Safe Project Website", #selector(AppController.visitWebsite(_:)), target: app))
        NSApp.helpMenu = m
        return m
    }
}

@MainActor
final class RecentMenuDelegate: NSObject, NSMenuDelegate {
    static let shared = RecentMenuDelegate()
    static let submenuTag = 7101, inlineTag = 7102

    /// The folder a database is in, under its name: databases often share a name, and the
    /// folder says which one it is.
    static func showFolder(of u: URL, on i: NSMenuItem) {
        let folder = (u.deletingLastPathComponent().path as NSString).abbreviatingWithTildeInPath
        if #available(macOS 14.4, *) { i.subtitle = folder } else { i.title += " — " + u.deletingLastPathComponent().lastPathComponent }
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        if let sub = menu.items.first(where: { $0.tag == Self.submenuTag }) {
            // The File menu: Windows "Recent Databases on File Menu rather than as a sub-menu".
            for i in menu.items where i.tag == Self.inlineTag { menu.removeItem(i) }
            let inline = AppPrefs.shared.bool("MRUOnFileMenu") && !RecentDatabases.shared.urls.isEmpty
            sub.isHidden = inline
            guard inline else { return }
            var idx = menu.index(of: sub) + 1
            for (n, u) in RecentDatabases.shared.urls.enumerated() {
                let i = NSMenuItem(title: "\(n + 1) \(u.lastPathComponent)", action: #selector(AppController.openRecent(_:)), keyEquivalent: "")
                i.target = AppController.shared; i.representedObject = u; i.toolTip = u.path; i.tag = Self.inlineTag
                Self.showFolder(of: u, on: i)
                menu.insertItem(i, at: idx); idx += 1
            }
            let sep = NSMenuItem.separator(); sep.tag = Self.inlineTag
            menu.insertItem(sep, at: idx)
            return
        }
        menu.removeAllItems()
        for u in RecentDatabases.shared.urls {
            let i = NSMenuItem(title: u.lastPathComponent, action: #selector(AppController.openRecent(_:)), keyEquivalent: "")
            i.target = AppController.shared; i.representedObject = u; i.toolTip = u.path
            i.image = NSWorkspace.shared.icon(forFile: u.path); i.image?.size = NSSize(width: 16, height: 16)
            Self.showFolder(of: u, on: i)
            menu.addItem(i)
        }
        if !menu.items.isEmpty { menu.addItem(.separator()) }
        menu.addItem(MainMenu.item("Clear Recently Opened List", #selector(AppController.clearRecent(_:)), target: AppController.shared))
    }
}

/// Export To shows the V4 item only for a V3 database, as upstream offers
/// "v4 format (EXPERIMENTAL)" or "v3 format" depending on the open file.
@MainActor final class ExportMenuDelegate: NSObject, NSMenuDelegate {
    static let shared = ExportMenuDelegate()
    func menuNeedsUpdate(_ menu: NSMenu) {
        let mwc = (NSApp.keyWindow?.windowController ?? NSApp.mainWindow?.windowController) as? MainWindowController
        let isV4 = mwc.map { !$0.session.isLocked && $0.session.db.format == .v4 } ?? false
        menu.items.first { $0.action == #selector(MainWindowController.exportV4(_:)) }?.isHidden = isV4
    }
}
