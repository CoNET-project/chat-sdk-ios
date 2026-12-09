@_private(sourceFile: "BeamioPwaWalletSync.swift") @testable import ConetChatSDK

/// Test-target seam for the wallet sync: the sequence ledger it clears is private in the product file.
extension BeamioPwaWalletSync {
	/// Test seam: a process restart clears the ledger (第 56(2) 项), and the preread forgets its published value.
	static func restartForTests() {
		lock.lock()
		lastAcceptedSeq = nil
		lock.unlock()
		BeamioPwaPreread.advance(pending: false)
	}
}
