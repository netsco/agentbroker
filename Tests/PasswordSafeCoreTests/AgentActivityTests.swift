import Foundation
import Testing
@testable import PasswordSafeCore

@Suite struct AgentActivityTests {
    func rec(_ t: Double, _ source: String, _ event: String, _ decision: String?, entries: [String] = [], detail: String? = nil) -> AgentProtocol.ActivityRecord {
        var r = AgentProtocol.ActivityRecord(time: Date(timeIntervalSince1970: t), source: source, event: event)
        r.decision = decision; r.entries = entries; r.detail = detail
        return r
    }

    @Test func filters() {
        let all = [rec(1, "agent", "request", "approved", entries: ["Cloudflare"]),
                   rec(2, "agent", "token-minted", "approved", entries: ["Cloudflare"], detail: "id abc"),
                   rec(3, "autofill", "autofill", "approved", entries: ["GitHub"]),
                   rec(4, "agent", "token-revoked", "revoked", entries: ["Cloudflare"], detail: "id abc")]
        var f = AgentProtocol.ActivityFilter()
        #expect(f.apply(all).map(\.time.timeIntervalSince1970) == [4, 3, 2, 1])   // newest first
        f.events = ["token-*"]
        #expect(f.apply(all).map(\.event) == ["token-revoked", "token-minted"])
        f = .init(); f.sources = ["autofill"]
        #expect(f.apply(all).count == 1)
        f = .init(); f.search = "ABC"; f.decisions = ["revoked"]
        #expect(f.apply(all).map(\.event) == ["token-revoked"])
        f = .init(); f.since = Date(timeIntervalSince1970: 2.5); f.entry = "cloud"
        #expect(f.apply(all).map(\.event) == ["token-revoked"])
        f = .init(); f.limit = 2
        #expect(f.apply(all).count == 2)
    }

    @Test func times() {
        let now = Date(timeIntervalSince1970: 100_000)
        #expect(AgentProtocol.ActivityFilter.time("30m", now: now) == now.addingTimeInterval(-1800))
        #expect(AgentProtocol.ActivityFilter.time("2d", now: now) == now.addingTimeInterval(-172_800))
        #expect(AgentProtocol.ActivityFilter.time("2026-11-30T09:00:00Z") != nil)
        #expect(AgentProtocol.ActivityFilter.time("soon") == nil)
    }
}
