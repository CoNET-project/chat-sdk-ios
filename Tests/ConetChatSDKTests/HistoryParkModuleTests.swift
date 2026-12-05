import XCTest
@testable import ConetChatSDK

/// J71/J72 (iOS, module level): a history request is parked, not answered not_ready. It is answered once, by an end event:
/// the teardown ends it with `history_owner_changed`, and a drain while its state is still not ready keeps it waiting.
/// Tests call the module functions directly (no UI, no session fixture).
final class HistoryParkModuleTests: XCTestCase {
	private var savedEmit: BeamioConetChatModule.WebEmit?

	override func setUp() {
		super.setUp()
		savedEmit = BeamioConetChatModule.emit
		BeamioConetChatModule.endHistoryWaitsForTeardown()
	}

	override func tearDown() {
		BeamioConetChatModule.endHistoryWaitsForTeardown()
		BeamioConetChatModule.emit = savedEmit
		super.tearDown()
	}

	func testParkedHistoryReadIsAnsweredOnceByTeardownAndNotByADrain() {
		var answers: [[String: Any]] = []
		let answered = expectation(description: "the teardown answers the parked read")
		BeamioConetChatModule.emit = { payload in
			guard let event = payload["event"] as? [String: Any], event["reqId"] as? String == "h-park-1" else { return }
			answers.append(event)
			answered.fulfill()
		}
		BeamioConetChatModule.historyPark(["type": "historyRead", "reqId": "h-park-1"], command: "historyRead")
		XCTAssertEqual(BeamioConetChatModule.historyParks.count, 1, "the request waits for its end event")
		// a drain while the state is still not ready parks the request again; it is not answered not_ready
		BeamioConetChatModule.historyParks.drain()
		XCTAssertEqual(BeamioConetChatModule.historyParks.count, 1, "a drain with no change keeps the request waiting")
		BeamioConetChatModule.endHistoryWaitsForTeardown()
		wait(for: [answered], timeout: 5)
		drainMainQueue()
		XCTAssertEqual(answers.count, 1, "the request is answered exactly once")
		XCTAssertEqual(answers.first?["ok"] as? Bool, false)
		XCTAssertEqual(answers.first?["error"] as? String, "history_owner_changed", "a teardown ends a wait with history_owner_changed")
		XCTAssertEqual(BeamioConetChatModule.historyParks.count, 0, "nothing is left behind after a teardown")
	}

	func testAHistoryRequestWithoutAReqIdIsNotParked() {
		BeamioConetChatModule.historyPark(["type": "historyRead"], command: "historyRead")
		XCTAssertEqual(BeamioConetChatModule.historyParks.count, 0, "a request with no valid reqId is not answered and not parked")
	}

	private func drainMainQueue() {
		let drained = expectation(description: "main queue drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 5)
	}
}
