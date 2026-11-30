import AppKit
import PasswordSafeCore

/// Windows-style Find toolbar: incremental search, next/previous, case toggle,
/// advanced options, match count, report.
@MainActor
final class FindBar: NSView, NSSearchFieldDelegate {
    weak var owner: MainWindowController?
    let field = NSSearchField()
    private let caseButton = NSButton()
    private let countLabel = NSTextField(labelWithString: "")
    var caseSensitive = false
    var advanced = FindOptions()
    /// The toolbar search field mirrors this bar's field.
    weak var toolbarField: NSSearchField?

    @objc func toolbarSearch(_ sender: NSSearchField) {
        field.stringValue = sender.stringValue
        if !sender.stringValue.isEmpty && owner?.subview != .findResults {
            owner?.subview = .findResults
        } else if sender.stringValue.isEmpty && owner?.subview == .findResults {
            owner?.subview = .all
        }
        searchChanged()
        owner?.reload()
    }

    override init(frame: NSRect) {
        super.init(frame: frame)
        field.placeholderString = L("Find")
        field.delegate = self
        field.target = self
        field.action = #selector(searchChanged)
        field.sendsSearchStringImmediately = false
        field.sendsWholeSearchString = false
        caseButton.setButtonType(.pushOnPushOff)
        caseButton.bezelStyle = .texturedRounded
        caseButton.title = "Aa"
        caseButton.toolTip = L("Case sensitive")
        caseButton.target = self; caseButton.action = #selector(toggleCase)
        func btn(_ sym: String, _ tip: String, _ sel: Selector) -> NSButton {
            let b = NSButton(image: NSImage(systemSymbolName: sym, accessibilityDescription: tip)!, target: self, action: sel)
            b.bezelStyle = .texturedRounded; b.toolTip = L(tip); return b
        }
        countLabel.textColor = .secondaryLabelColor
        countLabel.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        let stack = NSStackView(views: [
            btn("xmark", "Close", #selector(close)), field,
            btn("chevron.up", "Find Previous", #selector(prev)), btn("chevron.down", "Find Next", #selector(next)),
            caseButton, btn("slider.horizontal.3", "Advanced Find Options", #selector(showAdvanced)),
            btn("doc.text", "Create report of previous Find", #selector(report)),
            btn("eraser", "Clear", #selector(clear)), countLabel,
        ])
        stack.spacing = 6
        stack.edgeInsets = NSEdgeInsets(top: 4, left: 8, bottom: 4, right: 8)
        // The bar sits under the list (even while hidden), so it must never set the list's
        // minimum width: the less important buttons drop out first when it's narrow.
        let views = stack.arrangedSubviews
        for (i, p) in [(8, 100), (7, 150), (6, 200), (5, 250), (4, 300)] as [(Int, Float)] where i < views.count {
            stack.setVisibilityPriority(NSStackView.VisibilityPriority(rawValue: p), for: views[i])
        }
        stack.setClippingResistancePriority(.defaultLow, for: .horizontal)
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)
        NSLayoutConstraint.activate([stack.leadingAnchor.constraint(equalTo: leadingAnchor), stack.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor),
                                     stack.topAnchor.constraint(equalTo: topAnchor), stack.bottomAnchor.constraint(equalTo: bottomAnchor),
                                     field.widthAnchor.constraint(greaterThanOrEqualToConstant: 100)])
        let roomy = field.widthAnchor.constraint(greaterThanOrEqualToConstant: 220); roomy.priority = .init(240); roomy.isActive = true
        let sep = NSBox(); sep.boxType = .separator; sep.translatesAutoresizingMaskIntoConstraints = false; addSubview(sep)
        NSLayoutConstraint.activate([sep.topAnchor.constraint(equalTo: topAnchor), sep.leadingAnchor.constraint(equalTo: leadingAnchor), sep.trailingAnchor.constraint(equalTo: trailingAnchor)])
    }
    required init?(coder: NSCoder) { fatalError() }

    func show() {
        // Prefer the toolbar search field when it's visible (macOS style); the bar has the advanced controls.
        if let tf = toolbarField, tf.window?.toolbar?.isVisible ?? false, !NSEvent.modifierFlags.contains(.option) {
            tf.window?.makeFirstResponder(tf); return
        }
        isHidden = false
        window?.makeFirstResponder(field)
        AppPrefs.shared.set("FindToolBarActive", true)
    }

    @objc func close() {
        isHidden = true
        AppPrefs.shared.set("FindToolBarActive", false)
        if owner?.subview == .findResults { owner?.subview = .all; owner?.reload() }
        window?.makeFirstResponder(owner?.outline)
    }

    @objc func toggleCase() { caseSensitive = caseButton.state == .on; searchChanged() }
    @objc func clear() { field.stringValue = ""; searchChanged() }

    @objc func searchChanged() {
        guard let o = owner else { return }
        let text = field.stringValue
        o.findMatches = text.isEmpty ? [] : Finder.find(text, in: o.session.db, caseSensitive: caseSensitive, options: advanced)
        o.findIndex = -1
        countLabel.stringValue = text.isEmpty ? "" : String(format: L("%d matches"), o.findMatches.count)
        if !o.findMatches.isEmpty { next() }
    }

    func controlTextDidChange(_ obj: Notification) {
        if let f = obj.object as? NSSearchField, f === toolbarField { toolbarSearch(f) } else { searchChanged() }
    }

    func control(_ control: NSControl, textView: NSTextView, doCommandBy sel: Selector) -> Bool {
        if sel == #selector(insertNewline(_:)) {
            if NSEvent.modifierFlags.contains(.shift) { prev() } else { next() }
            return true
        }
        if sel == #selector(cancelOperation(_:)) { close(); return true }
        return false
    }

    @objc func next() { step(1) }
    @objc func prev() { step(-1) }

    private func step(_ d: Int) {
        guard let o = owner else { return }
        if o.findMatches.isEmpty && !field.stringValue.isEmpty { searchChanged(); return }
        guard !o.findMatches.isEmpty else { NSSound.beep(); return }
        o.findIndex = (o.findIndex + d + o.findMatches.count) % o.findMatches.count // wraps, like Windows
        // Keep typing focus where it is (toolbar search or find bar).
        o.reveal(o.findMatches[o.findIndex], focusList: false)
        countLabel.stringValue = String(format: L("%d of %d"), o.findIndex + 1, o.findMatches.count)
    }

    @objc func showAdvanced() {
        guard let o = owner, let w = o.window else { return }
        FindOptionsPanel.present(on: w, options: advanced) { [weak self] opts in
            self?.advanced = opts; self?.searchChanged()
        }
    }

    @objc func report() {
        guard let o = owner else { return }
        var lines = [String(format: L("Find report for \"%@\""), field.stringValue), ""]
        for u in o.findMatches { if let e = o.session.entry(u) { lines.append("\(e.group.isEmpty ? "" : e.group + " » ")\(e.title) [\(e.username)]") } }
        ReportWindow.show(title: L("Find"), text: lines.joined(separator: "\n"))
    }
}

/// Which fields Find searches (Windows "Advanced Find Options").
struct FindOptions: Equatable {
    var fields: Set<UInt8> = [FieldType.group, FieldType.title, FieldType.user, FieldType.notes, FieldType.url,
                              FieldType.email, FieldType.autotype, FieldType.runCommand, FieldType.customText]
    var includePassword = false
    /// "Restrict to a subset of entries" (upstream Advanced Find).
    var subset: EntrySubset? = nil
}

enum Finder {
    static func find(_ text: String, in db: PasswordDatabase, caseSensitive: Bool, options: FindOptions) -> [UUID] {
        let opts: String.CompareOptions = caseSensitive ? [] : [.caseInsensitive, .diacriticInsensitive]
        return db.entries.filter { e in
            if let sub = options.subset, !sub.matches(e) { return false }
            for f in options.fields {
                let v = f == FieldType.customText ? e.customFields.map { $0.name + " " + $0.value }.joined(separator: " ") : e.text(f)
                if v.range(of: text, options: opts) != nil { return true }
            }
            if options.includePassword, e.password.range(of: text, options: opts) != nil { return true }
            return false
        }
        .sorted { ($0.group, $0.title) < ($1.group, $1.title) }
        .map(\.uuid)
    }
}

/// Bottom status bar (Windows: last action, modified, R-O/R/W, entry count, filter).
@MainActor
final class StatusBar: NSView {
    weak var owner: MainWindowController?
    private let action = NSTextField(labelWithString: "")
    private let mode = NSButton()
    private let modified = NSTextField(labelWithString: "")
    private let count = NSTextField(labelWithString: "")
    private let filter = NSButton()

    override init(frame: NSRect) {
        super.init(frame: frame)
        for l in [action, modified, count] { l.font = .systemFont(ofSize: NSFont.smallSystemFontSize); l.textColor = .secondaryLabelColor }
        mode.bezelStyle = .inline; mode.controlSize = .small; mode.target = self; mode.action = #selector(toggleMode)
        mode.toolTip = L("Click to change between read-only and read/write")
        filter.bezelStyle = .inline; filter.controlSize = .small; filter.target = self; filter.action = #selector(clearFilter)
        filter.title = L("Filter active"); filter.toolTip = L("Click to clear the filter")
        let stack = NSStackView(views: [action, NSView(), filter, modified, mode, count])
        stack.setHuggingPriority(.defaultLow, for: .horizontal)
        stack.edgeInsets = NSEdgeInsets(top: 3, left: 10, bottom: 4, right: 10)
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)
        NSLayoutConstraint.activate([stack.leadingAnchor.constraint(equalTo: leadingAnchor), stack.trailingAnchor.constraint(equalTo: trailingAnchor),
                                     stack.topAnchor.constraint(equalTo: topAnchor), stack.bottomAnchor.constraint(equalTo: bottomAnchor)])
        let sep = NSBox(); sep.boxType = .separator; sep.translatesAutoresizingMaskIntoConstraints = false; addSubview(sep)
        NSLayoutConstraint.activate([sep.topAnchor.constraint(equalTo: topAnchor), sep.leadingAnchor.constraint(equalTo: leadingAnchor), sep.trailingAnchor.constraint(equalTo: trailingAnchor)])
    }
    required init?(coder: NSCoder) { fatalError() }

    func update() {
        guard let o = owner else { return }
        let s = o.session
        action.stringValue = Clipboard.shared.lastAction
        mode.title = s.isReadOnly ? "R-O" : "R/W"
        modified.stringValue = s.isDirty ? "*" : ""
        let total = s.db.entries.count
        let shown = o.visiblePredicate().map { p in s.db.entries.filter(p).count } ?? total
        count.stringValue = s.isLocked ? L("Locked") : (shown == total ? String(format: L("Entries: %d"), total) : String(format: L("Entries: %d/%d"), shown, total))
        filter.isHidden = !(ActiveFilter.shared.isActive(for: o.session) || o.subview != .all)
    }

    @objc func toggleMode() { owner?.changeMode(nil) }
    @objc func clearFilter() { if let o = owner { ActiveFilter.shared.clear(for: o.session) }; owner?.subview = .all; owner?.reload() }
}

/// Saves/restores the tree's expanded groups in HDR_DISPSTAT ("as per last save").
@MainActor
enum TreeDisplayStatus {
    static func store(from wc: MainWindowController) {
        // Never piggy-back on unsaved changes the user may have chosen to discard.
        guard !wc.session.isLocked, !wc.session.isReadOnly, !wc.session.isDirty,
              wc.session.prefs.int("TreeDisplayStatusAtOpen") == 2 else { return }
        let groups = wc.session.db.allGroups
        let exp = wc.currentExpandedGroups()
        let s = String(groups.map { exp.contains($0) ? "1" : "0" })
        let cur = wc.session.db.headerRaw(HeaderFieldType.treeDisplayStatus).map { String(decoding: $0, as: UTF8.self) }
        if cur != s {
            wc.session.touchSilently { $0.setHeaderRaw(HeaderFieldType.treeDisplayStatus, Data(s.utf8)) }
            _ = wc.session.save()
        }
    }

    static func apply(_ db: PasswordDatabase, to wc: MainWindowController) {
        guard let d = db.headerRaw(HeaderFieldType.treeDisplayStatus) else { return }
        let flags = Array(String(decoding: d, as: UTF8.self))
        for (i, g) in db.allGroups.enumerated() where i < flags.count && flags[i] == "1" { wc.expandGroup(g) }
    }
}
