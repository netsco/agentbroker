// Port of upstream src/core/HashIters.h: key-stretching iteration limits and
// the mapping between hash iterations (stored in the file) and the
// "Unlock Difficulty" slider shown in Options › Security.
//
// Note: upstream's MIN_HASH_ITERATIONS (0x50000) is higher than
// PWSV3File.minIterations (262,144 = 0x40000, the format's floor). The
// slider's level 0 is upstream's minimum; files below it show as level 0 and
// are left unchanged unless the slider is moved (SF1640).

public enum HashIters {
    /// MIN_HASH_ITERATIONS: anything lower is considered inherently insecure.
    public static let minIterations: UInt32 = 0x50000 // 327,680
    /// MAX_USABLE_HASH_ITERS: what's acceptable on a reasonably powerful CPU.
    public static let maxUsableIterations: UInt32 = 1 << 25
    /// MAX_UNLOCK_DIFFICULTY.
    public static let maxUnlockDifficulty = 31

    private static var range: UInt64 { UInt64(maxUsableIterations - minIterations) }

    /// The lowest level whose iteration count is >= `iters`, so a value
    /// between levels is never shown as weaker than it is.
    public static func unlockDifficulty(forIterations iters: UInt32) -> Int {
        if iters <= minIterations { return 0 }
        if iters >= maxUsableIterations { return maxUnlockDifficulty }
        let delta = UInt64(iters - minIterations)
        return Int((delta * UInt64(maxUnlockDifficulty) + range - 1) / range)
    }

    public static func iterations(forUnlockDifficulty level: Int) -> UInt32 {
        if level <= 0 { return minIterations }
        if level >= maxUnlockDifficulty { return maxUsableIterations }
        return minIterations + UInt32(range * UInt64(level) / UInt64(maxUnlockDifficulty))
    }

    /// As above, but if `level` is what `current` maps to (the user didn't move
    /// the slider), returns `current` unchanged so it's never modified unintentionally.
    public static func iterations(forUnlockDifficulty level: Int, current: UInt32) -> UInt32 {
        level == unlockDifficulty(forIterations: current) ? current : iterations(forUnlockDifficulty: level)
    }
}
