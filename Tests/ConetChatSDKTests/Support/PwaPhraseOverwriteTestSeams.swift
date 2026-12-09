@_private(sourceFile: "BeamioPwaPhraseOverwrite.swift") @testable import ConetChatSDK

/// Test-target seam for the phrase overwrite: the start-up flag it resets is private in the product file.
extension BeamioPwaPhraseOverwrite {
	/// Forgets that the start-up settling ran in this process.
	static func resetStartupForTests() {
		startLock.lock()
		settledAtStart = false
		startLock.unlock()
	}
}
