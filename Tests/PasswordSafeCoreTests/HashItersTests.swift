// Ported from upstream src/test/HashItersTest.cpp (Unlock Difficulty <-> hash
// iterations mapping, SF1640).
import Testing
@testable import PasswordSafeCore

@Suite struct HashItersTests {
    let kMinIters = HashIters.minIterations
    let kMaxIters = HashIters.maxUsableIterations
    let maxLevel = HashIters.maxUnlockDifficulty

    @Test func endpoints() {
        #expect(HashIters.iterations(forUnlockDifficulty: 0) == kMinIters)
        #expect(HashIters.iterations(forUnlockDifficulty: maxLevel) == kMaxIters)
        // out of range levels are clamped
        #expect(HashIters.iterations(forUnlockDifficulty: -1) == kMinIters)
        #expect(HashIters.iterations(forUnlockDifficulty: maxLevel + 1) == kMaxIters)

        #expect(HashIters.unlockDifficulty(forIterations: 0) == 0)
        #expect(HashIters.unlockDifficulty(forIterations: kMinIters - 1) == 0)
        #expect(HashIters.unlockDifficulty(forIterations: kMinIters) == 0)
        #expect(HashIters.unlockDifficulty(forIterations: kMaxIters) == maxLevel)
        #expect(HashIters.unlockDifficulty(forIterations: 0xffff_ffff) == maxLevel)
    }

    @Test func strictlyIncreasingAndRoundTrips() {
        var prev: UInt32 = 0
        for level in 0...maxLevel {
            let iters = HashIters.iterations(forUnlockDifficulty: level)
            #expect(iters >= kMinIters)
            if level > 0 { #expect(iters > prev, "level \(level)") }
            #expect(HashIters.unlockDifficulty(forIterations: iters) == level, "level \(level)")
            prev = iters
        }
    }

    @Test func inBetweenValuesRoundUp() {
        // A value between two levels is shown at the higher one,
        // so it's never displayed as weaker than it is.
        for level in 1...maxLevel {
            let lo = HashIters.iterations(forUnlockDifficulty: level - 1)
            let hi = HashIters.iterations(forUnlockDifficulty: level)
            #expect(HashIters.unlockDifficulty(forIterations: lo + 1) == level, "level \(level)")
            #expect(HashIters.unlockDifficulty(forIterations: hi - 1) == level, "level \(level)")
            #expect(HashIters.iterations(forUnlockDifficulty: HashIters.unlockDifficulty(forIterations: lo + 1)) >= lo + 1)
        }
    }

    /// If the slider isn't moved, v is kept as is; moving it one step either
    /// way yields that level's value.
    func checkUnchangedLevelKeepsValue(_ v: UInt32) {
        let level = HashIters.unlockDifficulty(forIterations: v)
        #expect(HashIters.iterations(forUnlockDifficulty: level, current: v) == v, "\(v)")
        if level > 0 {
            #expect(HashIters.iterations(forUnlockDifficulty: level - 1, current: v) == HashIters.iterations(forUnlockDifficulty: level - 1), "\(v)")
        }
        if level < maxLevel {
            #expect(HashIters.iterations(forUnlockDifficulty: level + 1, current: v) == HashIters.iterations(forUnlockDifficulty: level + 1), "\(v)")
        }
    }

    @Test func unchangedLevelKeepsCurrentValue() {
        // Values that aren't on a level, e.g., with a lower MIN_HASH_ITERATIONS
        for v in [kMinIters - 1, HashIters.iterations(forUnlockDifficulty: 3) + 12345, kMaxIters + 1] {
            checkUnchangedLevelKeepsValue(v)
        }
        // This app's format floor (PWSV3File.minIterations) is below upstream's minimum.
        checkUnchangedLevelKeepsValue(PWSV3File.minIterations)
    }

    @Test func legacyWindowsValuesKept() {
        // Before SF1640, the Windows slider (0..31) stored level * (MAX_USABLE_HASH_ITERS / 31),
        // with level 0 storing MIN_HASH_ITERATIONS
        let step = kMaxIters / 31
        for k in UInt32(1)...31 { checkUnchangedLevelKeepsValue(k * step) }
    }

    @Test func legacyWxValuesKept() {
        // Before SF1640, the wx slider (0..100) stored level * (MAX_USABLE_HASH_ITERS / 100),
        // with level 0 storing MIN_HASH_ITERATIONS
        let step = kMaxIters / 100
        for k in UInt32(1)...100 { checkUnchangedLevelKeepsValue(k * step) }
    }
}
