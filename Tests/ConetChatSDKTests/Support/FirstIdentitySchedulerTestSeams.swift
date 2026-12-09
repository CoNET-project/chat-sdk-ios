import Foundation
@_private(sourceFile: "BeamioFirstIdentityRegistration.swift") @testable import ConetChatSDK

/// Test-target seams for the first-identity scheduler: its running set and terminal latch are private in the product file.
extension BeamioFirstIdentityScheduler {
	/// Forgets the accounts of this process (the running set and the terminal latch), so that one test's `registered` does not silence the next (tests only).
	static func forgetAccountsForTests() {
		lock.lock()
		running = [:]
		terminal = []
		lock.unlock()
	}

	/// Puts the seams and the per-process state back to the production values (tests only).
	static func resetForTests() {
		forgetAccountsForTests()
		delays = defaultDelays
		sleep = { Thread.sleep(forTimeInterval: $0) }
		now = { Date() }
		gate = { _ in BeamioConetChatModule.nativeGate() == .g2 }
		run = { BeamioFirstIdentityCoordinator.run(eoa: $0, onWork: $1, isCurrent: $2) }
		captureOwner = { BeamioConetChatModule.captureFirstIdentityOwner(eoa: $0) }
		synchronous = false
	}
}
