import Foundation
import PasswordSafeCore

/// Outline item: a group (by full dotted path) or an entry (by UUID).
/// Reference type so NSOutlineView can track identity across reloads.
nonisolated final class TreeNode: NSObject, @unchecked Sendable {
    enum Kind: Hashable { case group(String), entry(UUID) }
    let kind: Kind
    var name: String
    var children: [TreeNode] = []
    weak var parent: TreeNode?

    init(kind: Kind, name: String) { self.kind = kind; self.name = name }

    var isGroup: Bool { if case .group = kind { true } else { false } }
    var uuid: UUID? { if case .entry(let u) = kind { u } else { nil } }
    var groupPath: String? { if case .group(let g) = kind { g } else { nil } }

    override var hash: Int { kind.hashValue }
    override func isEqual(_ object: Any?) -> Bool { (object as? TreeNode)?.kind == kind }
}

nonisolated enum SortKey: String { case title, user, group, url, email, notes, created, modified, passwordModified, accessed, expires, password }

nonisolated struct TreeOptions {
    var flat = false
    var groupsFirst = true
    var sortKey: SortKey = .title
    var ascending = true
    var showUsername = true
    var showPassword = false
}

nonisolated enum TreeBuilder {
    /// Builds the root's children. `visible` filters entries (find/filter/subviews);
    /// empty groups are only shown when no filter is active.
    /// `emptyGroupVisible` decides which empty groups show while filtering (nil = hide all).
    static func build(_ db: PasswordDatabase, options: TreeOptions, visible: ((Entry) -> Bool)?,
                      emptyGroupVisible: ((String) -> Bool)? = nil) -> [TreeNode] {
        let entries = db.entries.filter { visible?($0) ?? true }
        func eff(_ e: Entry) -> Entry {
            if case .shortcut = e.kind, let b = db.base(of: e) { return b }
            return e
        }
        func sorter(_ a0: Entry, _ b0: Entry) -> Bool {
            let a = eff(a0), b = eff(b0)
            let r: ComparisonResult
            switch options.sortKey {
            case .title: r = a0.title.localizedStandardCompare(b0.title)
            case .user: r = a.username.localizedStandardCompare(b.username)
            case .group: r = a0.group.localizedStandardCompare(b0.group)
            case .url: r = a.url.localizedStandardCompare(b.url)
            case .email: r = a.email.localizedStandardCompare(b.email)
            case .notes: r = a.notes.localizedStandardCompare(b.notes)
            case .password: r = a.password.compare(b.password)
            case .created: r = (a.created ?? .distantPast).compare(b.created ?? .distantPast)
            case .modified: r = (a.modified ?? .distantPast).compare(b.modified ?? .distantPast)
            case .passwordModified: r = (a.passwordModified ?? .distantPast).compare(b.passwordModified ?? .distantPast)
            case .accessed: r = (a.lastAccessed ?? .distantPast).compare(b.lastAccessed ?? .distantPast)
            case .expires: r = (a.expires ?? .distantFuture).compare(b.expires ?? .distantFuture)
            }
            if r == .orderedSame { return a0.title.localizedStandardCompare(b0.title) == .orderedAscending }
            return options.ascending ? r == .orderedAscending : r == .orderedDescending
        }

        if options.flat {
            return entries.sorted(by: sorter).map { TreeNode(kind: .entry($0.uuid), name: $0.title) }
        }

        let root = TreeNode(kind: .group(""), name: "")
        var groups: [String: TreeNode] = ["": root]
        func groupNode(_ parts: [String]) -> TreeNode {
            let path = Entry.joinGroup(parts)
            if let g = groups[path] { return g }
            let parent = groupNode(Array(parts.dropLast()))
            let g = TreeNode(kind: .group(path), name: parts.last ?? "")
            g.parent = parent
            parent.children.append(g)
            groups[path] = g
            return g
        }
        for g in db.emptyGroups where visible == nil || (emptyGroupVisible?(g) ?? false) {
            _ = groupNode(Entry.splitGroup(g))
        }
        for e in entries.sorted(by: sorter) {
            let parent = groupNode(e.groupPath)
            let n = TreeNode(kind: .entry(e.uuid), name: e.title)
            n.parent = parent
            parent.children.append(n)
        }
        func sortGroups(_ n: TreeNode) {
            let gs = n.children.filter(\.isGroup).sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            let es = n.children.filter { !$0.isGroup }
            n.children = options.groupsFirst ? gs + es : (gs + es).sorted {
                $0.name.localizedStandardCompare($1.name) == (options.ascending ? .orderedAscending : .orderedDescending)
            }
            gs.forEach(sortGroups)
        }
        sortGroups(root)
        for c in root.children { c.parent = nil }
        return root.children
    }
}
