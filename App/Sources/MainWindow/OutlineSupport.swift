import AppKit
import AgentBrokerCore

/// List columns (Windows list view / column picker).
enum Columns {
    struct Def { let id: String; let title: String; let width: CGFloat; let sort: SortKey? }
    static let all: [Def] = [
        .init(id: "title", title: "Title", width: 220, sort: .title),
        .init(id: "user", title: "User Name", width: 140, sort: .user),
        .init(id: "notes", title: "Notes", width: 160, sort: .notes),
        .init(id: "password", title: "Password", width: 120, sort: .password),
        .init(id: "url", title: "URL", width: 160, sort: .url),
        .init(id: "email", title: "Email", width: 140, sort: .email),
        .init(id: "group", title: "Group", width: 120, sort: .group),
        .init(id: "created", title: "Created Time", width: 130, sort: .created),
        .init(id: "pmtime", title: "Password Modified", width: 130, sort: .passwordModified),
        .init(id: "atime", title: "Last Access Time", width: 130, sort: .accessed),
        .init(id: "xtime", title: "Password Expiry Date", width: 130, sort: .expires),
        .init(id: "rmtime", title: "Last Modification Time", width: 130, sort: .modified),
    ]
    static let defaultVisible: Set<String> = ["title", "user", "notes"]

    static func install(on o: NSOutlineView) {
        for d in all where d.id == "title" {
            let c = NSTableColumn(identifier: .init(d.id))
            c.title = L(d.title)
            c.width = d.width
            c.minWidth = 40
            if let s = d.sort { c.sortDescriptorPrototype = NSSortDescriptor(key: s.rawValue, ascending: true) }
            o.addTableColumn(c)
        }
        o.outlineTableColumn = o.tableColumns.first
        let header = NSMenu()
        for d in all {
            let mi = NSMenuItem(title: L(d.title), action: #selector(MainWindowController.toggleColumn(_:)), keyEquivalent: "")
            mi.representedObject = d.id
            header.addItem(mi)
        }
        header.addItem(.separator())
        header.addItem(withTitle: L("Reset Columns"), action: #selector(MainWindowController.resetColumns(_:)), keyEquivalent: "")
        o.headerView?.menu = header
        headerMenu = header
    }

    @MainActor static var headerMenu: NSMenu?

    static var visible: Set<String> {
        get {
            let s = AppPrefs.shared.string("ListColumns")
            return s.isEmpty ? defaultVisible : Set(s.split(separator: ",").map(String.init))
        }
        set { AppPrefs.shared.set("ListColumns", newValue.sorted().joined(separator: ",")) }
    }

    /// Tree mode is a single column like the Windows tree; list mode shows the chosen columns.
    /// Non-title columns are removed (not just hidden) in tree mode so the title fills the width.
    @MainActor static func applyMode(on o: NSOutlineView, flat: Bool) {
        let vis = visible
        for c in o.tableColumns where c.identifier.rawValue != "title" { o.removeTableColumn(c) }
        if flat {
            for d in all where d.id != "title" && vis.contains(d.id) {
                let c = NSTableColumn(identifier: .init(d.id))
                c.title = L(d.title); c.width = d.width; c.minWidth = 40
                if let sk = d.sort { c.sortDescriptorPrototype = NSSortDescriptor(key: sk.rawValue, ascending: true) }
                o.addTableColumn(c)
            }
            o.tableColumns.first?.width = all[0].width
            o.columnAutoresizingStyle = .uniformColumnAutoresizingStyle
        } else {
            o.columnAutoresizingStyle = .lastColumnOnlyAutoresizingStyle
        }
        o.headerView = flat ? (o.headerView ?? NSTableHeaderView()) : nil
        o.headerView?.menu = headerMenu
        o.indentationPerLevel = flat ? 0 : 16
        o.sizeLastColumnToFit()
        o.enclosingScrollView?.hasHorizontalScroller = flat
    }
}

enum TreeDrag {
    static let type = NSPasteboard.PasteboardType("app.agentbroker.tree-items")
}

extension MainWindowController: NSOutlineViewDataSource, NSOutlineViewDelegate {
    func outlineView(_ o: NSOutlineView, numberOfChildrenOfItem item: Any?) -> Int {
        (item as? TreeNode)?.children.count ?? roots.count
    }
    func outlineView(_ o: NSOutlineView, child index: Int, ofItem item: Any?) -> Any {
        (item as? TreeNode)?.children[index] ?? roots[index]
    }
    func outlineView(_ o: NSOutlineView, isItemExpandable item: Any) -> Bool { (item as? TreeNode)?.isGroup ?? false }

    func outlineView(_ o: NSOutlineView, viewFor tableColumn: NSTableColumn?, item: Any) -> NSView? {
        guard let node = item as? TreeNode, let col = tableColumn?.identifier.rawValue else { return nil }
        if col == "title" && !options.flat { return treeCell(o, node) }
        let id = NSUserInterfaceItemIdentifier("cell-" + col)
        let cell = (o.makeView(withIdentifier: id, owner: self) as? NSTableCellView) ?? makeCell(id, withImage: col == "title")
        let tf = cell.textField!
        tf.isEditable = false
        tf.textColor = .labelColor
        tf.font = Fonts.tree
        if node.isGroup {
            if col == "title" {
                tf.stringValue = node.name
                cell.imageView?.image = NSImage(systemSymbolName: node.children.isEmpty ? "folder" : "folder.fill", accessibilityDescription: nil)
                tf.isEditable = !session.isReadOnly
            } else { tf.stringValue = "" }
            return cell
        }
        guard let u = node.uuid, let e = session.entry(u) else { tf.stringValue = ""; return cell }
        let resolved = session.db.base(of: e).flatMap { b -> Entry? in if case .shortcut = e.kind { b } else { nil } } ?? e
        switch col {
        case "title":
            var s = e.title
            if !options.flat || !Columns.visible.contains("user") {
                if options.showUsername && !resolved.username.isEmpty { s += " [\(resolved.username)]" }
            }
            if options.showPassword { s += " {\(session.db.resolvedPassword(e))}" }
            tf.stringValue = s
            cell.imageView?.image = EntryIcons.icon(for: e, in: session.db)
            tf.isEditable = !session.isReadOnly && !e.isProtected
        case "user": tf.stringValue = resolved.username
        case "notes": tf.stringValue = resolved.notes.replacingOccurrences(of: "\r\n", with: " ").replacingOccurrences(of: "\n", with: " ")
        case "password": tf.stringValue = session.db.resolvedPassword(e)
        case "url": tf.stringValue = resolved.url
        case "email": tf.stringValue = resolved.email
        case "group": tf.stringValue = e.group
        case "created": tf.stringValue = Fmt.date(e.created)
        case "pmtime": tf.stringValue = Fmt.date(e.passwordModified)
        case "atime": tf.stringValue = Fmt.date(e.lastAccessed)
        case "xtime": tf.stringValue = Fmt.date(e.expires)
        case "rmtime": tf.stringValue = Fmt.date(e.modified)
        default: tf.stringValue = ""
        }
        // Highlighting, as Windows: protected in italics, expired in red, changes in colour.
        if e.isProtected { tf.font = NSFontManager.shared.convert(Fonts.tree, toHaveTrait: .italicFontMask) }
        if let x = e.expires, x < Date() { tf.textColor = .systemRed }
        else if AppPrefs.shared.bool("HighlightChanges") && session.changedSinceSave.contains(u) { tf.textColor = .systemBlue }
        if AppPrefs.shared.bool("ShowNotesAsToolTipsInViews") && !resolved.notes.isEmpty { cell.toolTip = resolved.notes } else { cell.toolTip = nil }
        return cell
    }

    /// Tree mode: icon, title and a secondary line (username / {password}), like a Mac source list.
    private func treeCell(_ o: NSOutlineView, _ node: TreeNode) -> NSView {
        let cell = (o.makeView(withIdentifier: TreeCell.id, owner: self) as? TreeCell) ?? TreeCell(owner: self)
        if node.isGroup {
            let count = countEntries(node)
            cell.configure(title: node.name, subtitle: nil, badge: count > 0 ? "\(count)" : nil,
                           symbol: "folder", tint: .controlAccentColor, italic: false, color: .labelColor, editable: !session.isReadOnly, plain: true)
            cell.toolTip = nil
            return cell
        }
        guard let u = node.uuid, let e = session.entry(u) else { return cell }
        let r = resolvedForUse(e)
        var sub: [String] = []
        if options.showUsername && !r.username.isEmpty { sub.append(r.username) }
        if options.showPassword { sub.append("{\(session.db.resolvedPassword(e))}") }
        var color = NSColor.labelColor
        if let x = e.expires, x < Date() { color = .systemRed }
        else if AppPrefs.shared.bool("HighlightChanges") && session.changedSinceSave.contains(u) { color = .systemBlue }
        let (sym, tint) = EntryIcons.symbol(for: e, in: session.db)
        cell.configure(title: e.title, subtitle: sub.isEmpty ? nil : sub.joined(separator: "  "), badge: nil,
                       symbol: sym, tint: tint, italic: e.isProtected, color: color, editable: !session.isReadOnly && !e.isProtected)
        cell.toolTip = AppPrefs.shared.bool("ShowNotesAsToolTipsInViews") && !r.notes.isEmpty ? r.notes : nil
        return cell
    }

    private func countEntries(_ n: TreeNode) -> Int { n.children.reduce(0) { $0 + ($1.isGroup ? countEntries($1) : 1) } }

    private func makeCell(_ id: NSUserInterfaceItemIdentifier, withImage: Bool) -> NSTableCellView {
        let cell = NSTableCellView()
        cell.identifier = id
        let tf = NSTextField(labelWithString: "")
        tf.lineBreakMode = .byTruncatingTail
        tf.translatesAutoresizingMaskIntoConstraints = false
        tf.delegate = self
        tf.target = self
        tf.action = #selector(cellEdited(_:))
        cell.addSubview(tf)
        cell.textField = tf
        if withImage {
            let iv = NSImageView()
            iv.translatesAutoresizingMaskIntoConstraints = false
            cell.addSubview(iv)
            cell.imageView = iv
            NSLayoutConstraint.activate([
                iv.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 2),
                iv.centerYAnchor.constraint(equalTo: cell.centerYAnchor),
                iv.widthAnchor.constraint(equalToConstant: 16), iv.heightAnchor.constraint(equalToConstant: 16),
                tf.leadingAnchor.constraint(equalTo: iv.trailingAnchor, constant: 5),
            ])
        } else {
            tf.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 2).isActive = true
        }
        NSLayoutConstraint.activate([tf.trailingAnchor.constraint(equalTo: cell.trailingAnchor, constant: -2),
                                     tf.centerYAnchor.constraint(equalTo: cell.centerYAnchor)])
        return cell
    }

    func outlineViewSelectionDidChange(_ notification: Notification) { updateStatus(); updateDetail() }

    func outlineView(_ o: NSOutlineView, sortDescriptorsDidChange oldDescriptors: [NSSortDescriptor]) {
        guard let sd = o.sortDescriptors.first, let k = sd.key.flatMap(SortKey.init) else { return }
        options.sortKey = k; options.ascending = sd.ascending
        AppPrefs.shared.set("ListSortAscending", sd.ascending)
        reload()
    }

    func outlineViewItemDidExpand(_ n: Notification) { _ = currentExpandedGroups() }
    func outlineViewItemDidCollapse(_ n: Notification) {
        if let node = n.userInfo?["NSObject"] as? TreeNode, let g = node.groupPath { expandedGroups.remove(g) }
    }

    // MARK: Drag and drop (move/copy entries and groups; drag out copies the password)

    func outlineView(_ o: NSOutlineView, pasteboardWriterForItem item: Any) -> NSPasteboardWriting? {
        guard let n = item as? TreeNode else { return nil }
        let pi = NSPasteboardItem()
        switch n.kind {
        case .entry(let u):
            pi.setString(u.uuidString, forType: TreeDrag.type)
            if let e = session.entry(u) { pi.setString(e.title, forType: .string) }
        case .group(let g):
            pi.setString("G:" + g, forType: TreeDrag.type)
            pi.setString(n.name, forType: .string)
        }
        return pi
    }

    func outlineView(_ o: NSOutlineView, validateDrop info: NSDraggingInfo, proposedItem item: Any?, proposedChildIndex index: Int) -> NSDragOperation {
        guard !session.isReadOnly, info.draggingSource as? NSOutlineView === outline else { return [] }
        // Retarget onto the group (or the entry's group).
        var target = item as? TreeNode
        if let t = target, !t.isGroup { target = t.parent }
        o.setDropItem(target, dropChildIndex: NSOutlineViewDropOnItemIndex)
        return NSEvent.modifierFlags.contains(.option) ? .copy : .move
    }

    func outlineView(_ o: NSOutlineView, acceptDrop info: NSDraggingInfo, item: Any?, childIndex index: Int) -> Bool {
        let dest = (item as? TreeNode)?.groupPath ?? ""
        let items = info.draggingPasteboard.pasteboardItems?.compactMap { $0.string(forType: TreeDrag.type) } ?? []
        let copy = NSEvent.modifierFlags.contains(.option)
        moveOrCopy(items: items, to: dest, copy: copy)
        return true
    }
}

extension MainWindowController: NSTextFieldDelegate {
    /// In-place rename (F2 / click on selected row).
    @objc func cellEdited(_ sender: NSTextField) {
        let row = outline.row(for: sender)
        guard row >= 0, let n = outline.item(atRow: row) as? TreeNode else { return }
        let newName = sender.stringValue
        switch n.kind {
        case .entry(let u):
            guard var e = session.entry(u), !newName.isEmpty, newName != e.title else { reload(); return }
            e.title = newName; e.modified = Date()
            session.perform(L("Rename Entry"), touched: [u]) { $0.update(e) }
        case .group(let g):
            guard !newName.isEmpty, newName != n.name, !newName.contains(".") || true else { reload(); return }
            renameGroup(g, to: newName)
        }
    }
}

enum Fonts {
    @MainActor static var tree: NSFont { font(named: "treefont", size: "TreeFontPtSz", fallback: .systemFont(ofSize: NSFont.systemFontSize)) }
    @MainActor static var password: NSFont { font(named: "PasswordFont", size: "PasswordFontPtSz", fallback: .monospacedSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)) }
    @MainActor static var notes: NSFont { font(named: "NotesFont", size: "NotesFontPtSz", fallback: .systemFont(ofSize: NSFont.systemFontSize)) }
    @MainActor static func font(named key: String, size: String, fallback: NSFont) -> NSFont {
        let name = AppPrefs.shared.string(key), pt = AppPrefs.shared.int(size)
        if !name.isEmpty, let f = NSFont(name: name, size: pt > 0 ? CGFloat(pt) : fallback.pointSize) { return f }
        return fallback
    }
}

enum Fmt {
    static let df: DateFormatter = { let f = DateFormatter(); f.dateStyle = .medium; f.timeStyle = .short; return f }()
    static func date(_ d: Date?) -> String { d.map { df.string(from: $0) } ?? "" }
}

enum EntryIcons {
    static func symbol(for e: Entry, in db: PasswordDatabase) -> (String, NSColor) {
        switch e.kind {
        case .alias where db.base(of: e) != nil: return ("arrowshape.turn.up.right.fill", .systemPurple)
        case .shortcut where db.base(of: e) != nil: return ("link", .systemTeal)
        default:
            if let x = e.expires, x < Date() { return ("exclamationmark.triangle.fill", .systemRed) }
            if e.totp != nil { return ("key.viewfinder", .systemGreen) }
            if !e.url.isEmpty { return ("globe", .systemOrange) }
            return ("key.fill", .systemGray)
        }
    }

    static func icon(for e: Entry, in db: PasswordDatabase) -> NSImage? {
        let name: String
        switch e.kind {
        case .alias where db.base(of: e) != nil: name = "arrowshape.turn.up.right"
        case .shortcut where db.base(of: e) != nil: name = "link"
        default:
            if let x = e.expires, x < Date() { name = "exclamationmark.triangle" }
            else if !db.dependents(of: e.uuid).isEmpty { name = "key.horizontal.fill" }
            else { name = "key.horizontal" }
        }
        return NSImage(systemSymbolName: name, accessibilityDescription: nil)
    }
}


/// Two-line tree row with a tinted rounded icon and an optional count badge.
final class TreeCell: NSTableCellView {
    static let id = NSUserInterfaceItemIdentifier("tree-cell")
    private let icon = NSImageView()
    private let iconBG = NSView()
    private let title = NSTextField(labelWithString: "")
    private let subtitle = NSTextField(labelWithString: "")
    private let badge = NSTextField(labelWithString: "")
    private let badgeBG = NSView()

    init(owner: MainWindowController) {
        super.init(frame: .zero)
        identifier = TreeCell.id
        iconBG.wantsLayer = true
        iconBG.layer?.cornerRadius = 6
        icon.symbolConfiguration = .init(pointSize: 12, weight: .semibold)
        icon.contentTintColor = .white
        title.lineBreakMode = .byTruncatingTail
        title.delegate = owner; title.target = owner; title.action = #selector(MainWindowController.cellEdited(_:))
        subtitle.lineBreakMode = .byTruncatingTail
        subtitle.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        subtitle.textColor = .secondaryLabelColor
        badge.font = .monospacedDigitSystemFont(ofSize: NSFont.smallSystemFontSize - 1, weight: .medium)
        badge.textColor = .secondaryLabelColor
        textField = title
        badgeBG.wantsLayer = true
        badgeBG.layer?.cornerRadius = 7
        badge.translatesAutoresizingMaskIntoConstraints = false
        badgeBG.addSubview(badge)
        NSLayoutConstraint.activate([
            badge.leadingAnchor.constraint(equalTo: badgeBG.leadingAnchor, constant: 6),
            badge.trailingAnchor.constraint(equalTo: badgeBG.trailingAnchor, constant: -6),
            badge.topAnchor.constraint(equalTo: badgeBG.topAnchor, constant: 1),
            badge.bottomAnchor.constraint(equalTo: badgeBG.bottomAnchor, constant: -1),
        ])
        for v in [iconBG, icon, title, subtitle, badgeBG] as [NSView] { v.translatesAutoresizingMaskIntoConstraints = false; addSubview(v) }
        badge.setContentHuggingPriority(.required, for: .horizontal)
        badge.setContentCompressionResistancePriority(.required, for: .horizontal)
        badgeBG.setContentCompressionResistancePriority(.required, for: .horizontal)
        title.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        subtitle.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        // The name's width is its text width (set in configure), so the pill follows it;
        // when the row is too narrow, the required trailing limit wins and the name truncates.
        titleWidth = title.widthAnchor.constraint(equalToConstant: 10)
        titleWidth.priority = .defaultHigh
        twoLine = [title.bottomAnchor.constraint(equalTo: centerYAnchor, constant: 1),
                   subtitle.topAnchor.constraint(equalTo: centerYAnchor, constant: 0)]
        oneLine = [title.centerYAnchor.constraint(equalTo: centerYAnchor)]
        NSLayoutConstraint.activate([
            iconBG.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 2),
            iconBG.centerYAnchor.constraint(equalTo: centerYAnchor),
            iconBG.widthAnchor.constraint(equalToConstant: 24), iconBG.heightAnchor.constraint(equalToConstant: 24),
            icon.centerXAnchor.constraint(equalTo: iconBG.centerXAnchor), icon.centerYAnchor.constraint(equalTo: iconBG.centerYAnchor),
            title.leadingAnchor.constraint(equalTo: iconBG.trailingAnchor, constant: 8),
            titleWidth,
            badgeBG.leadingAnchor.constraint(equalTo: title.trailingAnchor, constant: 6),
            badgeBG.centerYAnchor.constraint(equalTo: title.centerYAnchor),
            badgeBG.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor, constant: -6),
            title.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor, constant: -6),
            subtitle.leadingAnchor.constraint(equalTo: title.leadingAnchor),
            subtitle.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor, constant: -6),
        ] + oneLine)
    }
    private var titleWidth: NSLayoutConstraint!
    private var twoLine: [NSLayoutConstraint] = []
    private var normalTitleColor: NSColor = .labelColor
    private var oneLine: [NSLayoutConstraint] = []

    required init?(coder: NSCoder) { fatalError() }

    func configure(title t: String, subtitle s: String?, badge b: String?, symbol: String, tint: NSColor,
                   italic: Bool, color: NSColor, editable: Bool, plain: Bool = false) {
        // Groups: a plain tinted folder glyph; entries: a white glyph on a tinted rounded square.
        iconBG.isHidden = plain
        icon.symbolConfiguration = .init(pointSize: plain ? 15 : 12, weight: plain ? .regular : .semibold)
        icon.contentTintColor = plain ? tint : .white
        title.font = plain ? NSFont.systemFont(ofSize: Fonts.tree.pointSize, weight: .medium) : Fonts.tree
        title.stringValue = t
        if italic { title.font = NSFontManager.shared.convert(Fonts.tree, toHaveTrait: .italicFontMask) }
        title.textColor = color
        normalTitleColor = color
        title.isEditable = editable
        subtitle.stringValue = s ?? ""
        subtitle.isHidden = s == nil
        NSLayoutConstraint.deactivate(s == nil ? twoLine : oneLine)
        NSLayoutConstraint.activate(s == nil ? oneLine : twoLine)
        badge.stringValue = b ?? ""
        badge.isHidden = b == nil
        title.sizeToFit()
        titleWidth.constant = ceil(title.attributedStringValue.size().width) + 6
        badgeBG.isHidden = b == nil
        badgeBG.layer?.backgroundColor = NSColor.quaternaryLabelColor.cgColor
        icon.image = NSImage(systemSymbolName: symbol, accessibilityDescription: nil)
        if !plain { iconBG.layer?.backgroundColor = tint.cgColor }
    }

    override var backgroundStyle: NSView.BackgroundStyle {
        didSet {
            let sel = backgroundStyle == .emphasized
            // Coloured titles (expired / changed) become white on the blue selection for contrast.
            title.textColor = sel ? .alternateSelectedControlTextColor : normalTitleColor
            subtitle.textColor = sel ? .alternateSelectedControlTextColor.withAlphaComponent(0.8) : .secondaryLabelColor
            badge.textColor = sel ? .alternateSelectedControlTextColor : .secondaryLabelColor
            badgeBG.layer?.backgroundColor = (sel ? NSColor.white.withAlphaComponent(0.25) : NSColor.quaternaryLabelColor).cgColor
        }
    }
}
