import AppKit

/// Main toolbar with the Windows toolbar's buttons; customisable (Manage › Customize Main Toolbar).
@MainActor
final class MainToolbar: NSObject, NSToolbarDelegate {
    struct Item { let id: String; let label: String; let symbol: String; let action: Selector }
    static let items: [Item] = [
        .init(id: "new", label: "New", symbol: "doc.badge.plus", action: #selector(AppController.newDocument(_:))),
        .init(id: "open", label: "Open", symbol: "folder", action: #selector(AppController.openDocument(_:))),
        .init(id: "close", label: "Close", symbol: "xmark.square", action: #selector(MainWindowController.closeDatabase(_:))),
        .init(id: "lock", label: "Lock", symbol: "lock", action: #selector(MainWindowController.lockDatabase(_:))),
        .init(id: "save", label: "Save", symbol: "square.and.arrow.down", action: #selector(MainWindowController.saveDocument(_:))),
        .init(id: "copyPassword", label: "Copy Password", symbol: "key", action: #selector(MainWindowController.copyPassword(_:))),
        .init(id: "copyUser", label: "Copy Username", symbol: "person", action: #selector(MainWindowController.copyUsername(_:))),
        .init(id: "copyNotes", label: "Copy Notes", symbol: "note.text", action: #selector(MainWindowController.copyNotes(_:))),
        .init(id: "copyTOTP", label: "Copy Auth Code", symbol: "clock.badge.checkmark", action: #selector(MainWindowController.copyAuthCode(_:))),
        .init(id: "clearClipboard", label: "Clear Clipboard", symbol: "clipboard", action: #selector(MainWindowController.clearClipboard(_:))),
        .init(id: "autotype", label: "AutoType", symbol: "keyboard", action: #selector(MainWindowController.performAutotype(_:))),
        .init(id: "browse", label: "Browse to URL", symbol: "safari", action: #selector(MainWindowController.browseToURL(_:))),
        .init(id: "email", label: "Send Email", symbol: "envelope", action: #selector(MainWindowController.sendEmail(_:))),
        .init(id: "run", label: "Run Command", symbol: "terminal", action: #selector(MainWindowController.runCommand(_:))),
        .init(id: "add", label: "Add Entry", symbol: "plus", action: #selector(MainWindowController.addEntry(_:))),
        .init(id: "edit", label: "Edit Entry", symbol: "pencil", action: #selector(MainWindowController.editEntry(_:))),
        .init(id: "delete", label: "Delete", symbol: "trash", action: #selector(MainWindowController.deleteSelection(_:))),
        .init(id: "addGroup", label: "Add Group", symbol: "folder.badge.plus", action: #selector(MainWindowController.addGroup(_:))),
        .init(id: "expand", label: "Expand All", symbol: "plus.square.on.square", action: #selector(MainWindowController.expandAll(_:))),
        .init(id: "collapse", label: "Collapse All", symbol: "minus.square", action: #selector(MainWindowController.collapseAll(_:))),
        .init(id: "find", label: "Find", symbol: "magnifyingglass", action: #selector(MainWindowController.showFindBar(_:))),
        .init(id: "generate", label: "Generate Password", symbol: "wand.and.stars", action: #selector(AppController.generatePassword(_:))),
        .init(id: "options", label: "Options", symbol: "gearshape", action: #selector(AppController.showOptionsNoDB(_:))),
        .init(id: "undo", label: "Undo", symbol: "arrow.uturn.backward", action: #selector(MainWindowController.undo(_:))),
        .init(id: "redo", label: "Redo", symbol: "arrow.uturn.forward", action: #selector(MainWindowController.redo(_:))),
        .init(id: "help", label: "Help", symbol: "questionmark.circle", action: #selector(AppController.showHelp(_:))),
    ]
    static let defaultIDs = ["add", "addGroup", "edit", "delete", .flexibleSpace, "copyUser", "copyPassword", "copyTOTP",
                             "browse", "autotype", .flexibleSpace, "lock", "search"]

    weak var owner: MainWindowController?
    static var delegates: [ObjectIdentifier: MainToolbar] = [:]

    static func make(owner: MainWindowController) -> NSToolbar {
        let t = NSToolbar(identifier: "PasswordSafeMain.v2")
        let d = MainToolbar(); d.owner = owner
        delegates[ObjectIdentifier(owner)] = d
        t.delegate = d
        t.allowsUserCustomization = true
        t.autosavesConfiguration = true
        t.displayMode = .iconOnly
        return t
    }

    func toolbarDefaultItemIdentifiers(_ t: NSToolbar) -> [NSToolbarItem.Identifier] { Self.defaultIDs.map { .init($0) } }
    func toolbarAllowedItemIdentifiers(_ t: NSToolbar) -> [NSToolbarItem.Identifier] {
        Self.items.map { .init($0.id) } + [.flexibleSpace, .space, .init("search")]
    }

    func toolbar(_ t: NSToolbar, itemForItemIdentifier id: NSToolbarItem.Identifier, willBeInsertedIntoToolbar flag: Bool) -> NSToolbarItem? {
        if id.rawValue == "search" {
            // Toolbar search drives the same Find logic as the Windows find bar.
            let item = NSSearchToolbarItem(itemIdentifier: id)
            item.searchField.placeholderString = L("Find")
            item.searchField.delegate = owner?.findBar
            item.searchField.target = owner?.findBar
            item.searchField.action = #selector(FindBar.toolbarSearch(_:))
            item.searchField.sendsSearchStringImmediately = true
            item.label = L("Find")
            owner?.findBar.toolbarField = item.searchField
            return item
        }
        guard let def = Self.items.first(where: { $0.id == id.rawValue }) else { return nil }
        let item = NSToolbarItem(itemIdentifier: id)
        item.label = L(def.label)
        item.paletteLabel = L(def.label)
        item.toolTip = L(def.label)
        item.image = NSImage(systemSymbolName: def.symbol, accessibilityDescription: def.label)
        item.action = def.action
        item.isBordered = true
        return item
    }
}

private extension String {
    static let flexibleSpace = NSToolbarItem.Identifier.flexibleSpace.rawValue
    static let space = NSToolbarItem.Identifier.space.rawValue
}
