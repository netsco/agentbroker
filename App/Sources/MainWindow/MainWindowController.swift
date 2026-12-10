import AppKit
import Combine
import SwiftUI
import AgentBrokerCore

/// Main window: tree/list of entries (NSOutlineView), toolbar, find bar and
/// status bar, mirroring the Windows main window. One window per database.
@MainActor
final class MainWindowController: NSWindowController, NSWindowDelegate {
    let session: DatabaseSession
    let outline = NSOutlineView()
    private let scroll = NSScrollView()
    /// A light wash of the database's colour behind the entry list (DatabaseColours).
    func listTint(_ c: NSColor?) {
        if originalListBackground == nil { originalListBackground = outline.backgroundColor }
        outline.backgroundColor = c.map { originalListBackground!.blended(withFraction: 0.05, of: $0.withAlphaComponent(1)) ?? $0 }
            ?? originalListBackground!
    }
    private var originalListBackground: NSColor?
    let findBar = FindBar()
    let statusBar = StatusBar()
    let split = NSSplitView()
    let detail = DetailModel()
    var detailPane: NSView?
    var entryShortcutMonitor: Any?
    var toolbarApplied = false
    var v4Banner: NSView?
    var splitTopPlain: NSLayoutConstraint?
    var splitTopBanner: NSLayoutConstraint?

    /// V4 databases are read-only here; show the convert banner.
    func updateV4Banner() {
        let show = session.db.format == .v4 && !session.isLocked
        v4Banner?.isHidden = !show
        splitTopPlain?.isActive = !show
        splitTopBanner?.isActive = show
    }
    private var lockedView: NSHostingView<LockedView>?
    var roots: [TreeNode] = []
    var options = TreeOptions()
    /// Active find (Find bar) and filter/subview predicate.
    var findMatches: [UUID] = []
    var findIndex = 0
    var subview: Subview = .all
    var cancellables = Set<AnyCancellable>()
    lazy var emptyModel = EmptyListModel()
    lazy var emptyState: NSView = {
        let v = NSHostingView(rootView: EmptyListView(model: emptyModel, add: { [weak self] in self?.addEntry(nil) }))
        v.sizingOptions = []
        v.translatesAutoresizingMaskIntoConstraints = false
        // In the pane, over the scroll view (NSScrollView lays out its own subviews).
        (scroll.superview ?? scroll).addSubview(v, positioned: .above, relativeTo: scroll)
        NSLayoutConstraint.activate([v.centerXAnchor.constraint(equalTo: scroll.centerXAnchor), v.centerYAnchor.constraint(equalTo: scroll.centerYAnchor),
                                     v.widthAnchor.constraint(equalToConstant: 260), v.heightAnchor.constraint(equalToConstant: 160)])
        return v
    }()
    var expandedGroups = Set<String>()

    enum Subview: Equatable { case all, unsavedChanges, withExpiry, findResults }

    init(session: DatabaseSession) {
        self.session = session
        let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1040, height: 720),
                         styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView], backing: .buffered, defer: false)
        // Small enough for a narrow side-by-side layout; extra toolbar buttons go into the » menu.
        w.minSize = NSSize(width: 460, height: 360)
        w.titlebarSeparatorStyle = .line
        w.setFrameAutosaveName("AgentBrokerMain")
        w.tabbingMode = .disallowed
        super.init(window: w)
        w.delegate = self
        buildContent()
        w.toolbar = MainToolbar.make(owner: self)
        w.toolbarStyle = .unified
        loadViewOptions()
        session.changed.receive(on: RunLoop.main).sink { [weak self] in self?.reload() }.store(in: &cancellables)
        NotificationCenter.default.publisher(for: .appPrefsChanged).sink { [weak self] _ in
            self?.loadViewOptions(); self?.reload(); self?.applyWindowPrefs()
        }.store(in: &cancellables)
        NotificationCenter.default.publisher(for: .clipboardChanged).sink { [weak self] _ in self?.updateStatus() }.store(in: &cancellables)
        applyWindowPrefs()
        reload()
        expandInitially()
        installEntryShortcutMonitor()
        if !w.setFrameUsingName("AgentBrokerMain") { w.center() }
        NotificationCenter.default.publisher(for: NSView.frameDidChangeNotification, object: scroll).sink { [weak self] _ in self?.fitTreeColumn() }.store(in: &cancellables)
        scroll.postsFrameChangedNotifications = true
    }

    required init?(coder: NSCoder) { fatalError() }

    // MARK: Layout

    private func buildContent() {
        let content = NSView()
        outline.headerView = NSTableHeaderView()
        outline.usesAlternatingRowBackgroundColors = false
        outline.allowsMultipleSelection = true
        outline.autosaveExpandedItems = false
        outline.style = .inset
        outline.rowSizeStyle = .custom
        outline.rowHeight = 36
        outline.intercellSpacing = NSSize(width: 6, height: 2)
        outline.floatsGroupRows = false
        outline.dataSource = self
        outline.delegate = self
        outline.target = self
        outline.doubleAction = #selector(doubleClicked(_:))
        outline.menu = NSMenu()
        outline.menu?.delegate = self
        outline.registerForDraggedTypes([TreeDrag.type, .fileURL])
        outline.setDraggingSourceOperationMask([.move, .copy, .link], forLocal: true)
        outline.setDraggingSourceOperationMask(.copy, forLocal: false)
        outline.columnAutoresizingStyle = .lastColumnOnlyAutoresizingStyle
        Columns.install(on: outline)

        scroll.documentView = outline
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = false
        scroll.autohidesScrollers = true
        scroll.borderType = .noBorder
        scroll.drawsBackground = false

        findBar.isHidden = true
        findBar.owner = self
        statusBar.owner = self
        detail.owner = self

        // Left: entries (+ find bar). Right: detail pane. Bottom: status bar.
        // A vertical stack: when the find bar is hidden it takes no space (the list fills it).
        let left = NSStackView(views: [scroll, findBar])
        left.orientation = .vertical
        left.spacing = 0
        left.alignment = .leading
        left.distribution = .fill
        left.detachesHiddenViews = true
        left.setHuggingPriority(.defaultLow, for: .vertical)
        scroll.setContentHuggingPriority(.defaultLow, for: .vertical)
        findBar.setContentHuggingPriority(.required, for: .vertical)
        NSLayoutConstraint.activate([
            scroll.widthAnchor.constraint(equalTo: left.widthAnchor),
            findBar.widthAnchor.constraint(equalTo: left.widthAnchor),
            left.widthAnchor.constraint(greaterThanOrEqualToConstant: 200),
        ])
        let detailHost = NSHostingView(rootView: EntryDetailView(model: detail))
        detailHost.sizingOptions = []
        detailHost.widthAnchor.constraint(greaterThanOrEqualToConstant: 240).isActive = true
        detailPane = detailHost

        split.isVertical = true
        split.dividerStyle = .thin
        split.addArrangedSubview(left)
        split.addArrangedSubview(detailHost)
        // Window resizing goes to the list first; both stay below the divider-drag priority
        // (490), otherwise the divider can't be dragged.
        split.setHoldingPriority(.init(250), forSubviewAt: 0)
        split.setHoldingPriority(.init(260), forSubviewAt: 1)
        split.autosaveName = "AgentBrokerSplit"
        detailHost.isHidden = !AppPrefs.shared.boolDefault("ShowDetailPane", true)

        let bannerView = NSHostingView(rootView: V4Banner { [weak self] in self?.convertToV3(nil) })
        bannerView.sizingOptions = [.intrinsicContentSize]
        v4Banner = bannerView
        for v in [bannerView, split, statusBar] as [NSView] { v.translatesAutoresizingMaskIntoConstraints = false; content.addSubview(v) }
        splitTopPlain = split.topAnchor.constraint(equalTo: content.topAnchor)
        splitTopBanner = split.topAnchor.constraint(equalTo: bannerView.bottomAnchor)
        NSLayoutConstraint.activate([
            bannerView.topAnchor.constraint(equalTo: content.safeAreaLayoutGuide.topAnchor),
            bannerView.leadingAnchor.constraint(equalTo: content.leadingAnchor),
            bannerView.trailingAnchor.constraint(equalTo: content.trailingAnchor),
            splitTopPlain!,
            split.leadingAnchor.constraint(equalTo: content.leadingAnchor),
            split.trailingAnchor.constraint(equalTo: content.trailingAnchor),
            statusBar.topAnchor.constraint(equalTo: split.bottomAnchor),
            statusBar.leadingAnchor.constraint(equalTo: content.leadingAnchor),
            statusBar.trailingAnchor.constraint(equalTo: content.trailingAnchor),
            statusBar.bottomAnchor.constraint(equalTo: content.bottomAnchor),
        ])
        window?.contentView = content
    }

    @objc func toggleDetailPane(_ sender: Any?) {
        guard let d = detailPane else { return }
        d.isHidden.toggle()
        AppPrefs.shared.set("ShowDetailPane", !d.isHidden)
    }

    /// Pushes the current selection into the detail pane.
    func updateDetail() {
        if session.isLocked { detail.entry = nil; detail.groupName = nil; return }
        if let e = selectedEntry { detail.entry = e; detail.groupName = nil; return }
        detail.entry = nil
        if let g = selectedGroup {
            detail.groupName = Entry.splitGroup(g).last ?? g
            detail.groupCount = session.db.entries.filter { $0.group == g || $0.group.hasPrefix(g + ".") }.count
        } else { detail.groupName = nil }
    }

    func loadViewOptions() {
        let ap = AppPrefs.shared
        options.flat = ap.string("lastview") == "list"
        // Display › "Put Groups first in Tree View" (Options writes ExplorerTypeTree and TreeSort together).
        options.groupsFirst = ap.string("TreeSort") != "alpha"
        options.ascending = ap.bool("ListSortAscending")
        options.showUsername = session.prefs.bool("ShowUsernameInTree")
        options.showPassword = session.prefs.bool("ShowPasswordInTree")
        outline.gridStyleMask = ap.bool("ListViewGridLines") ? [.solidHorizontalGridLineMask, .solidVerticalGridLineMask] : []
        Columns.applyMode(on: outline, flat: options.flat)
    }

    func applyWindowPrefs() {
        guard let w = window else { return }
        let ap = AppPrefs.shared
        w.level = ap.bool("AlwaysOnTop") ? .floating : .normal
        // Exclude from screen capture (database preference, upstream default on)
        w.sharingType = session.prefs.bool("ExcludeFromScreenCapture") && !LaunchOptions.allowScreenCapture ? .none : .readOnly
        let transparency = ap.bool("EnableWindowTransparency") ? ap.int("WindowTransparency") : 0
        w.alphaValue = CGFloat(100 - transparency) / 100
        if !toolbarApplied { w.toolbar?.isVisible = ap.bool("ShowToolbar"); toolbarApplied = true }
        AppController.applyAppearance()
    }

    // MARK: Reload

    func visiblePredicate() -> ((Entry) -> Bool)? {
        let filter = ActiveFilter.shared.predicate(for: session)
        let sub: ((Entry) -> Bool)?
        switch subview {
        case .all: sub = nil
        case .unsavedChanges: let s = session.changedSinceSave; sub = { s.contains($0.uuid) }
        case .withExpiry: sub = { $0.expires != nil }
        case .findResults: let s = Set(findMatches); sub = { s.contains($0.uuid) }
        }
        switch (filter, sub) {
        case (nil, nil): return nil
        case (let f?, nil): return f
        case (nil, let s?): return s
        case (let f?, let s?): return { f($0) && s($0) }
        }
    }

    func reload() {
        if !session.isLocked, let u = session.url { DatabaseNames.remember(session.displayName, for: u) }
        window?.title = session.displayName
        window?.subtitle = session.isLocked ? L("Locked")
            : [session.isReadOnly ? L("Read-only") : nil,
               String(format: L("%d entries"), session.db.entries.count),
               session.isDirty ? L("Edited") : nil].compactMap { $0 }.joined(separator: " — ")
        window?.representedURL = session.url
        updateColourAccessory()
        window?.isDocumentEdited = session.isDirty
        if session.isLocked { showLocked(); updateStatus(); return }
        hideLocked()
        // Database display prefs can change through undo; keep them current.
        options.showUsername = session.prefs.bool("ShowUsernameInTree")
        options.showPassword = session.prefs.bool("ShowPasswordInTree")
        let selected = selectedUUIDs()
        let expanded = currentExpandedGroups()
        // Empty groups survive a filter only if the filter passes them and no subview is active.
        let emptyOK = subview == .all ? ActiveFilter.shared.emptyGroupPredicate(for: session) : nil
        roots = TreeBuilder.build(session.db, options: options, visible: visiblePredicate(), emptyGroupVisible: emptyOK)
        outline.reloadData()
        restoreExpanded(expanded.isEmpty ? expandedGroups : expanded, filtering: visiblePredicate() != nil)
        select(uuids: selected)
        updateV4Banner()
        fitTreeColumn()
        updateStatus()
        updateDetail()
        emptyModel.filtered = visiblePredicate() != nil
        emptyState.isHidden = !roots.isEmpty
    }

    func currentExpandedGroups() -> Set<String> {
        var s = Set<String>()
        for r in 0..<outline.numberOfRows {
            if let n = outline.item(atRow: r) as? TreeNode, let g = n.groupPath, outline.isItemExpanded(n) { s.insert(g) }
        }
        if !s.isEmpty { expandedGroups = s }
        return s
    }

    func restoreExpanded(_ groups: Set<String>, filtering: Bool) {
        func walk(_ nodes: [TreeNode]) {
            for n in nodes where n.isGroup {
                if filtering || groups.contains(n.groupPath!) { outline.expandItem(n) }
                walk(n.children)
            }
        }
        walk(roots)
    }

    func expandInitially() {
        // TreeDisplayStatusAtOpen: 0 collapsed, 1 expanded, 2 as per last save
        switch session.prefs.int("TreeDisplayStatusAtOpen") {
        case 1: outline.expandItem(nil, expandChildren: true)
        case 2: TreeDisplayStatus.apply(session.db, to: self)
        default: break
        }
        _ = currentExpandedGroups()
    }

    func select(uuids: [UUID]) {
        let set = Set(uuids)
        var rows = IndexSet()
        for r in 0..<outline.numberOfRows {
            if let u = (outline.item(atRow: r) as? TreeNode)?.uuid, set.contains(u) { rows.insert(r) }
        }
        outline.selectRowIndexes(rows, byExtendingSelection: false)
        if let f = rows.first { outline.scrollRowToVisible(f) }
    }

    func reveal(_ uuid: UUID, focusList: Bool = true) {
        if !(0..<outline.numberOfRows).contains(where: { (outline.item(atRow: $0) as? TreeNode)?.uuid == uuid }) { reload() }
        if subview != .all || !(visiblePredicate().map { p in session.entry(uuid).map(p) ?? false } ?? true) {
            subview = .all; ActiveFilter.shared.clear(for: session); reload()
        }
        guard let e = session.entry(uuid) else { return }
        var path = [String]()
        for part in e.groupPath { path.append(part); expandGroup(Entry.joinGroup(path)) }
        select(uuids: [uuid])
        if focusList { window?.makeFirstResponder(outline) }
    }

    func expandGroup(_ path: String) {
        for r in 0..<outline.numberOfRows {
            if let n = outline.item(atRow: r) as? TreeNode, n.groupPath == path { outline.expandItem(n); return }
        }
    }

    // MARK: Selection

    var selectedNodes: [TreeNode] {
        let rows = outline.clickedRow >= 0 && !outline.selectedRowIndexes.contains(outline.clickedRow)
            ? IndexSet(integer: outline.clickedRow) : outline.selectedRowIndexes
        return rows.compactMap { outline.item(atRow: $0) as? TreeNode }
    }
    func selectedUUIDs() -> [UUID] { selectedNodes.compactMap(\.uuid) }
    var selectedEntry: Entry? { selectedNodes.count == 1 ? selectedNodes[0].uuid.flatMap(session.entry) : nil }
    var selectedGroup: String? {
        guard selectedNodes.count == 1 else { return nil }
        return selectedNodes[0].groupPath
    }
    /// Group to add new items in: the selected group, or the selected entry's group.
    var contextGroup: String {
        if let g = selectedGroup { return g }
        return selectedEntry?.group ?? ""
    }

    // MARK: Locked state

    func showLocked() {
        findBar.toolbarField?.stringValue = ""
        findBar.field.stringValue = ""
        // Close any open sheet (editors, auth code, subset…) so no data stays on screen.
        while let sheet = window?.attachedSheet { window?.endSheet(sheet); sheet.orderOut(nil) }
        updateDetail()
        split.isHidden = true
        if !findBar.isHidden { findBar.isHidden = true }
        if lockedView == nil, let content = window?.contentView {
            let v = NSHostingView(rootView: LockedView(name: session.displayName) { [weak self] in self?.unlockPrompt() })
            v.sizingOptions = []
            v.translatesAutoresizingMaskIntoConstraints = false
            content.addSubview(v)
            NSLayoutConstraint.activate([v.leadingAnchor.constraint(equalTo: content.leadingAnchor),
                                         v.trailingAnchor.constraint(equalTo: content.trailingAnchor),
                                         v.topAnchor.constraint(equalTo: split.topAnchor),
                                         v.bottomAnchor.constraint(equalTo: split.bottomAnchor)])
            lockedView = v
        }
    }

    func hideLocked() {
        lockedView?.removeFromSuperview(); lockedView = nil
        split.isHidden = false
    }

    func unlockPrompt() {
        guard let w = window, session.isLocked else { return }
        MasterPasswordPanel.present(on: w, mode: .unlock(name: session.displayName, url: session.url)) { [weak self] result in
            guard let self, case .ok(let pass, _) = result else { return }
            self.finishUnlock(pass)
        }
    }

    /// The unlock dialog on its own, without bringing this window forward (Quick Find).
    /// A wrong password asks again; `then` runs once it's unlocked or cancelled.
    func unlockStandalone(requester: String? = nil, then: @escaping @MainActor () -> Void) {
        guard session.isLocked else { then(); return }
        MasterPasswordPanel.presentModal(mode: .unlock(name: session.displayName, url: session.url), requester: requester) { [weak self] result in
            guard let self, case .ok(let pass, _) = result else { then(); return }
            if (self.finishUnlock(pass) as? PWSError) == .wrongPassphrase { self.unlockStandalone(requester: requester, then: then) } else { then() }
        }
    }

    /// Unlocks with `pass`; returns the error (already shown), if any.
    @discardableResult private func finishUnlock(_ pass: String) -> Error? {
        do {
            try session.unlock(passphrase: pass)
            if let u = session.url { SavedUnlock.opened(u, passphrase: pass) }
            expandInitially()
            if session.openedLocked { session.openedLocked = false; ExpiryWarning.checkOnOpen(session: session) }
            reopenDrafts()
            return nil
        } catch {
            if case PWSError.wrongPassphrase = error, let u = session.url { _ = SavedUnlock.failed(u) }
            Alerts.error(error.localizedDescription)
            return error
        }
    }

    // MARK: Status

    func updateStatus() { statusBar.update() }

    // MARK: NSWindowDelegate

    func windowShouldClose(_ sender: NSWindow) -> Bool { confirmClose() }

    func windowWillClose(_ notification: Notification) {
        if let m = entryShortcutMonitor { NSEvent.removeMonitor(m); entryShortcutMonitor = nil }
        TreeDisplayStatus.store(from: self)
        session.close()
        AppController.shared.windowClosed(self)
    }

    func windowDidMiniaturize(_ notification: Notification) {
        if AppPrefs.shared.bool("ClearClipboardOnMinimize") { Clipboard.shared.clearIfOurs() }
        if AppPrefs.shared.bool("DatabaseClear") { session.lock() } // "Lock on minimise"
    }

    func windowDidResize(_ notification: Notification) { fitTreeColumn() }

    /// In tree mode the single column always spans the visible width.
    func fitTreeColumn() {
        guard !options.flat, let c = outline.tableColumns.first, let w = outline.enclosingScrollView?.contentView.bounds.width, w > 50 else { return }
        c.resizingMask = .autoresizingMask
        c.width = w - outline.intercellSpacing.width - 2
    }

    func windowWillReturnUndoManager(_ window: NSWindow) -> UndoManager? { session.undoManager }

    /// Asks to save unsaved changes. Returns false to cancel.
    func confirmClose() -> Bool {
        if session.hasLockedUnsavedChanges || session.hasLockedDrafts {
            let a = NSAlert()
            a.messageText = session.hasLockedUnsavedChanges
                ? String(format: L("%@ is locked with changes that couldn't be saved."), session.displayName)
                : String(format: L("%@ is locked with an entry you were still editing."), session.displayName)
            a.informativeText = session.hasLockedUnsavedChanges
                ? L("Unlock it to save them, or discard them. They're kept encrypted until then.")
                : L("Unlock it to finish the entry, or discard your edits. They're kept encrypted until then.")
            a.addButton(withTitle: L("Unlock…")); a.addButton(withTitle: L("Cancel")); a.addButton(withTitle: L("Discard Changes"))
            a.buttons[2].hasDestructiveAction = true
            switch a.runModal() {
            case .alertFirstButtonReturn: window?.makeKeyAndOrderFront(nil); unlockPrompt(); return false
            case .alertThirdButtonReturn: return true
            default: return false
            }
        }
        if !session.isLocked, session.hasPendingDrafts {
            let a = NSAlert()
            a.messageText = String(format: L("%@ has entry edits you haven't finished."), session.displayName)
            a.informativeText = L("They were kept when the database locked. Close anyway and discard them?")
            a.addButton(withTitle: L("Cancel")); a.addButton(withTitle: L("Discard Edits"))
            a.buttons[1].hasDestructiveAction = true
            guard a.runModal() == .alertSecondButtonReturn else { return false }
            session.discardDrafts()
        }
        guard session.isDirty, !session.isLocked, !session.isReadOnly else { return true }
        let a = NSAlert()
        a.messageText = String(format: L("Do you want to save changes to the password database: %@?"), session.displayName)
        a.addButton(withTitle: L("Save"))
        a.addButton(withTitle: L("Cancel"))
        a.addButton(withTitle: L("Don't Save"))
        switch a.runModal() {
        case .alertFirstButtonReturn: return session.save()
        case .alertThirdButtonReturn: return true
        default: return false
        }
    }
}

// MARK: - Locked placeholder

struct LockedView: View {
    let name: String
    let unlock: () -> Void
    var body: some View {
        VStack(spacing: 16) {
            ZStack {
                Circle().fill(Color.accentColor.opacity(0.12)).frame(width: 96, height: 96)
                Image(systemName: "lock.fill").font(.system(size: 40, weight: .medium)).foregroundStyle(Color.accentColor)
            }
            VStack(spacing: 4) {
                Text(name).font(.title2.weight(.semibold))
                Text(L("Locked")).foregroundStyle(.secondary)
            }
            Button(action: unlock) { Label(L("Unlock…"), systemImage: "lock.open").padding(.horizontal, 8) }
                .keyboardShortcut(.defaultAction).controlSize(.large).buttonStyle(.borderedProminent)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(.background)
    }
}

struct V4Banner: View {
    let convert: () -> Void
    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 1) {
                Text(L("Password Safe V4 database (experimental format) — opened read-only")).font(.callout.weight(.semibold))
                Text(L("To edit it, convert it to a standard V3 database. Attachments are kept; the V4 file is left unchanged."))
                    .font(.callout).foregroundStyle(.secondary)
            }
            Spacer()
            Button(L("Convert to V3…"), action: convert).controlSize(.regular)
        }
        .padding(.horizontal, 14).padding(.vertical, 8)
        .background(Color.orange.opacity(0.12))
        .overlay(alignment: .bottom) { Divider() }
    }
}

final class EmptyListModel: ObservableObject { @Published var filtered = false }

struct EmptyListView: View {
    @ObservedObject var model: EmptyListModel
    let add: () -> Void
    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: model.filtered ? "line.3.horizontal.decrease.circle" : "tray")
                .font(.system(size: 36, weight: .light)).foregroundStyle(.tertiary)
            Text(model.filtered ? L("No matching entries") : L("No entries")).font(.headline).foregroundStyle(.secondary)
            if !model.filtered { Button(L("Add Entry…"), action: add) }
        }
    }
}

/// Launch arguments (upstream command-line options).
enum LaunchOptions {
    static var allowScreenCapture: Bool { CommandLine.arguments.contains("--allow-screen-capture") }
    static var readOnly: Bool { CommandLine.arguments.contains("-r") }
    static var startClosed: Bool { CommandLine.arguments.contains("-c") }
    static var databaseArgument: URL? {
        let args = CommandLine.arguments.dropFirst().filter { !$0.hasPrefix("-") }
        return args.last.map { URL(fileURLWithPath: $0) }
    }
}
