@_private(sourceFile: "BeamioNativeKeyImport.swift") @testable import ConetChatSDK

/// Test-target seam for the native key import: the start-up state it resets is private in the product file.
extension BeamioNativeKeyImport {
	/// Forgets that the start-up reconciliation ran, and the unavailable marks.
	static func resetStartupForTests() {
		intentLock.lock()
		reconciledOnce = false
		unavailableOwners.removeAll()
		intentLock.unlock()
	}
}
