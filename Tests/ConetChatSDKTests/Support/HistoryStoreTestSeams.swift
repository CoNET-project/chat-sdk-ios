@_private(sourceFile: "BeamioConetChatHistoryStore.swift") @testable import ConetChatSDK

/// Test-target seam for the history store: the members it reads are private in the product file, so this helper uses a private import.
extension BeamioConetChatHistoryStore {
	/// Whether the master is held in memory (tests).
	var holdsMasterForTests: Bool {
		stateLock.lock()
		defer { stateLock.unlock() }
		return master != nil
	}
}
