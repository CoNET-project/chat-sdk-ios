import Foundation
@testable import ConetChatSDK

extension AddressPGPChain.JudgementTiming {
	/// The live clock and waits, with no sleep between attempts.
	static var noSleep: AddressPGPChain.JudgementTiming {
		var timing = live
		timing.sleep = { _ in }
		return timing
	}
}

extension AddressPGPChain {
	/// `profile` with no sleep between attempts.
	static func noSleep(_ profile: JudgementProfile) -> JudgementProfile {
		var next = profile
		next.timing = .noSleep
		return next
	}
}
