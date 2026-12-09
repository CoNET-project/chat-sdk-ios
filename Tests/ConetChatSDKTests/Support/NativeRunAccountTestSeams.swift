@testable import ConetChatSDK

extension BeamioNativeAccountPointer {
	/// Sets this run's account as an accepted `pwaWalletSync` does (`nil` drops it). The persistent value is not written.
	static func setRunAccountForTests(_ eoa: String?) {
		if let eoa { acceptRun(eoa) } else { dropRun() }
	}
}
