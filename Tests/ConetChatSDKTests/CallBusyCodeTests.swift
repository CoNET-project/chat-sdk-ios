import Foundation
import XCTest
@testable import ConetChatSDK

/// The shared busy code is spelled `busy`, in lower case. A reject whose `reason` is "busy" carries the code `busy`, the spelling the page and the
/// other clients read. Synthetic identifiers only.
final class CallBusyCodeTests: XCTestCase {
	func testTheBusyCodeIsSpelledBusyInLowerCase() throws {
		let text = "{\"type\":\"voice_call_reject_v1\",\"callId\":\"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1\","
			+ "\"sessionId\":\"b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2\",\"reason\":\"busy\"}"
		let hit = try XCTUnwrap(BeamioConetChatCallSignal.hit(in: text))
		XCTAssertEqual(hit.signal.rejectReason, "busy", "the busy code is spelled busy, in lower case")
	}
}
