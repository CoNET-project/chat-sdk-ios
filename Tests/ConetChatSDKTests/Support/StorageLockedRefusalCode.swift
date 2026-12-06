import Foundation
import XCTest
@testable import ConetChatSDK

// Batch 4 part 2 (verbatim from StorageLockedVectorTests, the private extension made internal).
extension Result where Success == Data, Failure == BeamioNativeWallet.Failure {
	/// The refusal code of a failed C4 call (nil when it signed or has no code).
	var failureRefusalCode: String? {
		if case .failure(let f) = self { return f.refusalCode }
		return nil
	}
}
