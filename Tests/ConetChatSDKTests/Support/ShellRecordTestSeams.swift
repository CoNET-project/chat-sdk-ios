@_private(sourceFile: "BeamioShellRecord.swift") @testable import ConetChatSDK

/// Test-target seam for the shell record: the not-ready streak it resets is private in the product file.
extension BeamioShellRecord {
	/// Test only: forgets the streak.
	static func resetNotReadyStreakForTests() {
		streakLock.lock(); streakReason = nil; streakCount = 0; streakLock.unlock()
	}
}
