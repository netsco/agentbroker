// Options › Password History bulk actions (upstream PWScore::DoUpdatePasswordHistory).
// Upstream has no gtest for these; the cases follow the HistoryUpdater functors.
import Foundation
import Testing
@testable import PasswordSafeCore

@Suite struct PasswordHistoryUpdateTests {
    func db(_ histories: [String?], protected: Set<Int> = []) -> PasswordDatabase {
        var d = PasswordDatabase()
        for (i, h) in histories.enumerated() {
            var e = Entry(title: "e\(i)")
            if let h { e.setText(FieldType.pwHistory, h) }
            if protected.contains(i) { e.isProtected = true }
            d.entries.append(e)
        }
        return d
    }
    func histories(_ d: PasswordDatabase) -> [String] { d.entries.map { $0.text(FieldType.pwHistory) } }

    @Test func stopSaving() {
        var d = db(["10300", "00300", nil, "103011234567800036ab"])
        let n = PasswordHistoryUpdate.stopSaving.apply(to: &d, newDefaultMax: 5, includeProtected: false)
        #expect(n.count == 2)
        #expect(histories(d) == ["00300", "00300", "", "003011234567800036ab"])
    }

    @Test func startSaving() {
        var d = db(["00300", nil, "10300", "0"])
        let n = PasswordHistoryUpdate.startSaving.apply(to: &d, newDefaultMax: 10, includeProtected: false)
        #expect(n.count == 3)
        #expect(histories(d) == ["10300", "10a00", "10300", "10a00"])
    }

    @Test func setMaximumOnlyWhenSavingAndNotOverNewMax() {
        var d = db(["10302", "00302", "10305", nil])
        let n = PasswordHistoryUpdate.setMaximum.apply(to: &d, newDefaultMax: 4, includeProtected: false)
        #expect(n.count == 1)
        #expect(histories(d) == ["10402", "00302", "10305", ""])
    }

    @Test func clearAll() {
        var d = db(["10302abc", "00000", nil, "00300"])
        let n = PasswordHistoryUpdate.clearAll.apply(to: &d, newDefaultMax: 3, includeProtected: false)
        #expect(n.count == 2)
        #expect(histories(d) == ["", "00000", "", ""])
        #expect(d.entries[0].raw(FieldType.pwHistory) == nil)
    }

    @Test func protectedEntriesSkippedUnlessIncluded() {
        var d = db(["10300", "10300"], protected: [1])
        #expect(PasswordHistoryUpdate.stopSaving.apply(to: &d, newDefaultMax: 3, includeProtected: false).count == 1)
        #expect(histories(d) == ["00300", "10300"])
        #expect(PasswordHistoryUpdate.stopSaving.apply(to: &d, newDefaultMax: 3, includeProtected: true).count == 1)
        #expect(histories(d) == ["00300", "00300"])
    }
}
