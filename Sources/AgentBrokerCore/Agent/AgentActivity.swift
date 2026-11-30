// The access log as served to agentbroker-cli (`agentbroker-cli activity`, MCP read_activity).
// Records never contain secret values.

import Foundation

extension AgentProtocol {
    /// One access-log record.
    public struct ActivityRecord: Codable, Hashable, Sendable {
        public var time: Date
        /// agent, autofill or browser.
        public var source: String
        public var event: String
        public var database: String?
        public var client: String?
        public var process: String?
        public var pid: Int32?
        public var op: String?
        public var mode: String?
        public var refs: [String]?
        public var entries: [String]?
        public var reason: String?
        public var command: [String]?
        public var decision: String?
        public var method: String?
        public var detail: String?
        public init(time: Date, source: String, event: String) { self.time = time; self.source = source; self.event = event }
    }

    /// Filters for reading the log; every one given must match.
    public struct ActivityFilter: Codable, Hashable, Sendable {
        /// agent, autofill, browser (any of them).
        public var sources: [String]?
        /// e.g. approved, denied, revoked, rejected (any of them).
        public var decisions: [String]?
        /// e.g. request, token-minted, token-revoked (any of them; a trailing * matches a prefix).
        public var events: [String]?
        /// Text in an entry name.
        public var entry: String?
        /// Database name.
        public var database: String?
        /// Text anywhere in the record (case-insensitive).
        public var search: String?
        public var since: Date?
        public var until: Date?
        /// Newest first, at most this many (default 50, at most 1000).
        public var limit: Int?
        public init() {}

        public func matches(_ r: ActivityRecord) -> Bool {
            func any(_ list: [String]?, _ v: String?) -> Bool {
                guard let list, !list.isEmpty else { return true }
                let v = (v ?? "").lowercased()
                return list.contains { f in
                    let f = f.lowercased()
                    return f.hasSuffix("*") ? v.hasPrefix(String(f.dropLast())) : v == f
                }
            }
            guard any(sources, r.source), any(decisions, r.decision), any(events, r.event) else { return false }
            if let since, r.time < since { return false }
            if let until, r.time > until { return false }
            if let entry, !entry.isEmpty, !(r.entries ?? []).contains(where: { $0.localizedCaseInsensitiveContains(entry) }) { return false }
            if let database, !database.isEmpty, !(r.database ?? "").localizedCaseInsensitiveContains(database) { return false }
            if let search, !search.isEmpty {
                let hay = [r.event, r.source, r.database, r.client, r.process, r.op, r.mode, r.reason, r.decision, r.method, r.detail]
                    .compactMap { $0 } + (r.refs ?? []) + (r.entries ?? []) + (r.command ?? [])
                if !hay.contains(where: { $0.localizedCaseInsensitiveContains(search) }) { return false }
            }
            return true
        }

        /// The newest matching records, newest first.
        public func apply(_ all: [ActivityRecord]) -> [ActivityRecord] {
            let n = min(max(limit ?? 50, 1), 1000)
            var out: [ActivityRecord] = []
            for r in all.reversed() where matches(r) {
                out.append(r)
                if out.count == n { break }
            }
            return out
        }

        /// "30m", "2h", "7d" or an ISO 8601 time.
        public static func time(_ s: String, now: Date = Date()) -> Date? {
            let t = s.trimmingCharacters(in: .whitespaces).lowercased()
            if let unit = t.last, let n = Double(t.dropLast()), n >= 0 {
                switch unit {
                case "s": return now.addingTimeInterval(-n)
                case "m": return now.addingTimeInterval(-n * 60)
                case "h": return now.addingTimeInterval(-n * 3600)
                case "d": return now.addingTimeInterval(-n * 86400)
                default: break
                }
            }
            let f = ISO8601DateFormatter()
            if let d = f.date(from: s) { return d }
            f.formatOptions = [.withFullDate]
            return f.date(from: s)
        }
    }
}
