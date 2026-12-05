import XCTest
@testable import ConetChatSDK

/// J71/J72 (iOS): the park registry, driven end by end. Pure: no module state.
final class HistoryParkRegistryTests: XCTestCase {
	private final class Owner {}

	private func makeEntry(_ reg: HistoryParkRegistry<Owner>, reqId: Any = "r1", kind: HistoryParkRegistry<Owner>.Kind = .read,
	                       owner: Owner? = nil, log: @escaping (String) -> Void) -> HistoryParkRegistry<Owner>.Entry {
		HistoryParkRegistry<Owner>.Entry(reqId: reqId, kind: kind, command: "historyRead", owner: owner,
		                                 serve: { e in log("serve \(e.wait.rawValue)") },
		                                 reply: { ok, _, error in log("reply ok=\(ok) error=\(error ?? "-")") })
	}

	/// F1: an event (a drain) between the judgement and the park makes the park refused; the caller judges again, so the wake-up is not lost.
	func testAParkDecidedBeforeADrainIsRefusedSoTheRequestIsJudgedAgain() {
		let reg = HistoryParkRegistry<Owner>()
		var log: [String] = []
		let e = makeEntry(reg, log: { log.append($0) })
		e.wait = .session
		let judgedAt = reg.currentGeneration
		reg.drain()
		XCTAssertFalse(reg.park(e, since: judgedAt), "the event after the judgement refuses the park")
		XCTAssertEqual(reg.count, 0, "nothing is registered for the stale judgement")
		XCTAssertTrue(reg.park(e, since: reg.currentGeneration), "a judgement made after the event parks")
		XCTAssertEqual(reg.count, 1)
	}

	func testAParkedRequestIsNotAnsweredUntilAnEndEventAndIsAnsweredOnce() {
		let reg = HistoryParkRegistry<Owner>()
		var log: [String] = []
		let e = makeEntry(reg, log: { log.append($0) })
		e.wait = .session
		reg.park(e)
		XCTAssertEqual(reg.count, 1)
		XCTAssertTrue(log.isEmpty, "a parked request gets no answer by itself (no timer)")
		reg.failWhere({ _ in true })
		reg.failWhere({ _ in true })
		e.answer(ok: true, result: nil, error: nil)
		XCTAssertEqual(log, ["reply ok=false error=history_read_failed"], "one answer only, and the first one wins")
		XCTAssertEqual(reg.count, 0, "an ended request leaves the registry")
	}

	func testDrainServesEveryWaitingRequestOnceAndAnswersOnlyTheReadyOnes() {
		let reg = HistoryParkRegistry<Owner>()
		var served: [String] = []
		let ready = HistoryParkRegistry<Owner>.Entry(reqId: "a", kind: .load, command: "historyLoad", owner: nil,
		                                              serve: { e in served.append("a"); e.answer(ok: true, result: nil, error: nil) },
		                                              reply: { _, _, _ in })
		let stillLocked = HistoryParkRegistry<Owner>.Entry(reqId: "b", kind: .page, command: "historyLoadOlder", owner: nil,
		                                                    serve: { e in served.append("b"); e.wait = .locked; reg.park(e) },
		                                                    reply: { _, _, _ in })
		ready.wait = .store
		stillLocked.wait = .locked
		reg.park(ready)
		reg.park(stillLocked)
		reg.drain()
		XCTAssertEqual(served, ["a", "b"], "each waiting request is served once per drain")
		XCTAssertEqual(reg.count, 1, "the still-locked request parks again; the ready one ends")
		reg.drain()
		XCTAssertEqual(served, ["a", "b", "b"], "the parked request is served again on the next event")
	}

	func testAdoptOwnerBindsOnlyRequestsWithoutAnOwner() {
		let reg = HistoryParkRegistry<Owner>()
		let first = Owner()
		let bound = Owner()
		var log: [String] = []
		let unowned = makeEntry(reg, log: { log.append($0) })
		let owned = makeEntry(reg, reqId: "owned", owner: bound, log: { log.append($0) })
		unowned.wait = .session
		owned.wait = .session
		reg.park(unowned)
		reg.park(owned)
		reg.adoptOwner(first)
		XCTAssertTrue(unowned.owner === first)
		XCTAssertTrue(owned.owner === bound, "an entry that already has an owner keeps it")
	}

	func testFailWhereEndsOnlyTheMatchingWaitWithTheCodeOfItsKind() {
		let reg = HistoryParkRegistry<Owner>()
		var replies: [String] = []
		func entry(_ id: String, _ kind: HistoryParkRegistry<Owner>.Kind, _ wait: HistoryParkRegistry<Owner>.Wait) -> HistoryParkRegistry<Owner>.Entry {
			let e = HistoryParkRegistry<Owner>.Entry(reqId: id, kind: kind, command: "x", owner: nil,
			                                          serve: { _ in }, reply: { ok, _, err in replies.append("\(id):\(ok):\(err ?? "-")") })
			e.wait = wait
			return e
		}
		reg.park(entry("s", .read, .session))
		reg.park(entry("l", .load, .locked))
		reg.park(entry("t", .load, .store))
		reg.failWhere({ $0.wait == .session }, code: { $0.kind.failCode })
		XCTAssertEqual(replies, ["s:false:history_read_failed"])
		XCTAssertEqual(reg.count, 2, "locked and store waits keep waiting")
		reg.failWhere({ _ in true }, code: { _ in "history_owner_changed" })
		XCTAssertEqual(replies.last, "t:false:history_owner_changed", "a teardown ends every waiting request with history_owner_changed")
		XCTAssertEqual(reg.count, 0, "nothing is left behind after a teardown")
	}

	func testKindFailCodesMatchTable() {
		XCTAssertEqual(HistoryParkRegistry<Owner>.Kind.read.failCode, "history_read_failed")
		XCTAssertEqual(HistoryParkRegistry<Owner>.Kind.page.failCode, "history_read_failed")
		XCTAssertEqual(HistoryParkRegistry<Owner>.Kind.load.failCode, "history_load_incomplete")
	}
}
