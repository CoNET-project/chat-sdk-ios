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

	/// The first serve parks the read on its wait; a drain replays it, and a replay at no key (G0) is judged again: answered no_key once (F2).
	func testAReplayAtNoKeyIsAnsweredOnceAndNotParkedAgain() {
		var answers: [[String: Any]] = []
		BeamioConetChatModule.emit = { payload in
			guard let event = payload["event"] as? [String: Any], event["reqId"] as? String == "h-park-1" else { return }
			answers.append(event)
		}
		BeamioConetChatModule.historyPark(["type": "historyRead", "reqId": "h-park-1"], command: "historyRead")
		XCTAssertEqual(BeamioConetChatModule.historyParks.waitingFor, [.session], "the first serve parks on SESSION (no session)")
		BeamioConetChatModule.historyParks.drain()
		drainMainQueue()
		XCTAssertEqual(answers.count, 1, "the replay is answered exactly once")
		XCTAssertEqual(answers.first?["error"] as? String, "no_key", "F2: the replay judges the gate again; no key is no_key")
		XCTAssertEqual(BeamioConetChatModule.historyParks.count, 0, "nothing is parked again")
	}

	func testAHistoryRequestWithoutAReqIdIsNotParked() {
		var answers: [[String: Any]] = []
		BeamioConetChatModule.emit = { payload in
			if let event = payload["event"] as? [String: Any] { answers.append(event) }
		}
		BeamioConetChatModule.historyPark(["type": "historyRead"], command: "historyRead")
		XCTAssertEqual(BeamioConetChatModule.historyParks.count, 0, "a request with no valid reqId is not parked")
		drainMainQueue()
		XCTAssertEqual(answers.first?["error"] as? String, "bad_request", "F8: answered bad_request, as on the main path")
	}

	/// Driving test (PM ruling d2): an unknown key snapshot parks the history read on SESSION, not LOCKED. It is judged again when the session is ready.
	func testAnUnknownSnapshotParksTheHistoryReadOnSession() {
		BeamioNativeKeySnapshot.pinUnknownForTests(true)
		defer {
			BeamioNativeKeySnapshot.pinUnknownForTests(false)
			BeamioConetChatModule.endHistoryWaitsForTeardown()
		}
		BeamioConetChatModule.historyPark(["type": "historyRead", "reqId": "h-snap-1"], command: "historyRead")
		XCTAssertEqual(BeamioConetChatModule.historyParks.waitingFor, [.session], "an unknown snapshot waits on SESSION")
	}

	/// Driving test (PM ruling d3): a wrong passcode does not end a LOCKED wait. Only a successful unlock (install, hold, supersede) drains it.
	func testAWrongPasscodeKeepsALockedHistoryWait() throws {
		let suffix = UUID().uuidString.lowercased()
		let records = BeamioPasscodeKeychainRecords(service: "com.beamio.qa.j76-d3.\(suffix)")
		let hardware = BeamioPasscodeKeychainHardware(seTagPrefix: "com.beamio.qa.j76-d3.h.\(suffix).", fallbackService: "com.beamio.qa.j76-d3.h-fallback.\(suffix)")
		let vault = BeamioPasscodeVault(records: records, hardware: hardware)
		let eoa = "0x00000000000000000000000000000000000d3d3d3d"
		let record = BeamioPasscodeRecord(mode: "passcode", salt: Data(repeating: 0x71, count: 16), blob: Data(repeating: 0x72, count: 48))
		XCTAssertTrue(records.writeRecord(eoa: eoa, try JSONEncoder().encode(record)))
		defer { records.deleteRecord(eoa: eoa); hardware.deleteKey(eoa: eoa) }
		let parked = HistoryParkRegistry<BeamioConetChatModule.Session>.Entry(
			reqId: "h-lock-1", kind: .read, command: "historyRead", owner: nil,
			serve: { _ in }, reply: { _, _, _ in })
		parked.wait = .locked
		BeamioConetChatModule.historyParks.park(parked)
		defer { BeamioConetChatModule.endHistoryWaitsForTeardown() }
		if case .success = vault.unlock(eoa: eoa, passcode: Array("000000".utf8)) {
			XCTFail("a wrong passcode must not unlock")
		}
		XCTAssertEqual(BeamioConetChatModule.historyParks.waitingFor, [.locked], "a failed unlock leaves the LOCKED wait in place")
	}

	/// Driving test (PM ruling e): a backup that cannot be decrypted is answered without failureClass (the internal name stays in the SDK).
	func testAnUndecryptableBackupSendsNoFailureClass() {
		let result = BeamioPGPRestoreCommands.evaluationResult(BeamioPGPRestoreCommands.failedInternal("authentication_failed", code: "pgp_backup_undecryptable"))
		XCTAssertEqual(result["state"] as? String, "failed")
		XCTAssertEqual(result["code"] as? String, "pgp_backup_undecryptable")
		XCTAssertNil(result["failureClass"], "a non-decryptable backup has no failureClass on the bridge")
	}

#if BEAMIO_TEST_HOOKS
	/// Driving test (r5 section 2 and 1): an interrupted clear (clear_pending) parks the history read on CLEAR, not not_ready. A drain after the clear is
	/// completed judges it again (it is no longer waiting on CLEAR).
	func testAnInterruptedClearParksTheHistoryReadOnClear() {
		ClearPendingIsolation.begin()
		defer {
			BeamioConetChatModule.endHistoryWaitsForTeardown()
			ClearPendingIsolation.end()
		}
		XCTAssertTrue(BeamioNativeClearPending.set(owners: ["0x00000000000000000000000000000000000c1ea0"]))
		BeamioConetChatModule.historyPark(["type": "historyRead", "reqId": "h-clear-1"], command: "historyRead")
		XCTAssertEqual(BeamioConetChatModule.historyParks.waitingFor, [.clear], "an interrupted clear waits on CLEAR")
		var answers: [[String: Any]] = []
		BeamioConetChatModule.emit = { payload in
			if let event = payload["event"] as? [String: Any], event["reqId"] as? String == "h-clear-1" { answers.append(event) }
		}
		BeamioNativeClearPending.clear()
		BeamioConetChatModule.historyParks.drain()
		drainMainQueue()
		XCTAssertEqual(answers.count, 1, "the completed clear replays the request once")
		XCTAssertEqual(answers.first?["error"] as? String, "no_key", "F2: the replay after the clear judges the gate again (no key at G0), it is not parked on SESSION")
		XCTAssertEqual(BeamioConetChatModule.historyParks.count, 0)
	}
#endif


	/// Counts the replays of one parked request (its serve runs once per drain).
	private final class ReplayCounter { var count = 0 }

	private func parkLockedReplayCounter(_ id: String) -> ReplayCounter {
		let counter = ReplayCounter()
		let e = HistoryParkRegistry<BeamioConetChatModule.Session>.Entry(
			reqId: id, kind: .read, command: "historyRead", owner: nil,
			serve: { _ in counter.count += 1 }, reply: { _, _, _ in })
		e.wait = .locked
		BeamioConetChatModule.historyParks.park(e)
		return counter
	}

	/// F5: a session that is replaced ends its waits at once with history_owner_changed (not at the next drain).
	func testAReplacedSessionEndsItsWaitsWithOwnerChanged() {
		let old = BeamioConetChatModule.Session()
		var error: String?
		var answered = 0
		let e = HistoryParkRegistry<BeamioConetChatModule.Session>.Entry(
			reqId: "h-own-1", kind: .read, command: "historyRead", owner: old,
			serve: { _ in }, reply: { _, _, err in answered += 1; error = err })
		e.wait = .session
		BeamioConetChatModule.historyParks.park(e)
		XCTAssertEqual(BeamioConetChatModule.historyParks.count, 1)
		BeamioConetChatModule.endHistoryWaits(forReplaced: old)
		XCTAssertEqual(BeamioConetChatModule.historyParks.count, 0, "the replaced session's wait is gone at once")
		XCTAssertEqual(answered, 1, "answered exactly once")
		XCTAssertEqual(error, "history_owner_changed")
	}

	/// Landing hold (the pwaWalletSync cipher path, an unlock event): a LOCKED wait is replayed.
	func testHoldReplaysTheLockedWait() {
		let counter = parkLockedReplayCounter("h-hold-1")
		defer { BeamioConetChatModule.endHistoryWaitsForTeardown() }
		BeamioCipherUnlock.hold(eoa: "0x00000000000000000000000000000000000f0d01", key: Array(repeating: 0x11, count: 32))
		drainMainQueue()
		XCTAssertEqual(counter.count, 1, "hold is an unlock event: the LOCKED wait is replayed once")
	}

	/// Landing install (a successful passcode unlock installs the session's bundle): a LOCKED wait is replayed.
	func testInstallReplaysTheLockedWait() {
		let counter = parkLockedReplayCounter("h-install-1")
		defer { BeamioConetChatModule.endHistoryWaitsForTeardown() }
		BeamioPasscodeSession.shared.install(eoa: "0x00000000000000000000000000000000000f0d02", bundle: Array(repeating: 0x22, count: 32))
		drainMainQueue()
		XCTAssertEqual(counter.count, 1, "install is an unlock event: the LOCKED wait is replayed once")
	}

	/// Landing supersede (a committed plaintext sync removes the passcode state): a LOCKED wait is replayed.
	func testCommittedSupersedeReplaysTheLockedWait() {
		let counter = parkLockedReplayCounter("h-super-1")
		defer { BeamioConetChatModule.endHistoryWaitsForTeardown() }
		BeamioPasscodeSession.shared.endSupersede(eoa: "0x00000000000000000000000000000000000f0d03", committed: true)
		drainMainQueue()
		XCTAssertEqual(counter.count, 1, "a committed supersede is an unlock event: the LOCKED wait is replayed once")
	}

	/// N1: at G0 with an unreadable key store, the history commands answer their kind code (historyLoad history_load_incomplete, the others
	/// history_read_failed) through the command dispatcher. They never answer not_ready (retired for them).
	func testHistoryAtG0WithAnUnreadableStoreAnswersItsKindCodeNeverNotReady() {
		var answers: [String: [String: Any]] = [:]
		let collect: BeamioConetChatModule.WebEmit = { p in
			let ev = (p["event"] as? [String: Any]) ?? p
			if let id = ev["reqId"] as? String { answers[id] = ev }
		}
		BeamioNativeKeySnapshot.pinUnreadableForTests(true, gate: .g0)
		defer { BeamioNativeKeySnapshot.pinUnreadableForTests(false) }
		BeamioConetChatModule.handleCommand(["type": "historyLoad", "reqId": "n1-load"], emit: collect)
		BeamioConetChatModule.handleCommand(["type": "historyRead", "reqId": "n1-read"], emit: collect)
		BeamioConetChatModule.handleCommand(["type": "historyLoadOlder", "reqId": "n1-page"], emit: collect)
		drainMainQueue()
		XCTAssertEqual(answers["n1-load"]?["error"] as? String, "history_load_incomplete")
		XCTAssertEqual(answers["n1-read"]?["error"] as? String, "history_read_failed")
		XCTAssertEqual(answers["n1-page"]?["error"] as? String, "history_read_failed")
		for id in ["n1-load", "n1-read", "n1-page"] {
			XCTAssertNotEqual(answers[id]?["error"] as? String, "not_ready", id)
		}
		XCTAssertEqual(BeamioConetChatModule.historyParks.count, 0, "answered at once, nothing parked")
	}

	/// table r5 section 4 (F4): a failed startFromStore does not end a gate-marked wait (the snapshot is not known yet); it keeps waiting.
	/// An ordinary SESSION wait ends with its kind code at once.
	func testAFailedStartKeepsAGateMarkedWaitAndEndsAnOrdinaryOne() {
		var answers: [String: [String: Any]] = [:]
		BeamioConetChatModule.emit = { p in
			let ev = (p["event"] as? [String: Any]) ?? p
			if let id = ev["reqId"] as? String { answers[id] = ev }
		}
		defer {
			BeamioNativeKeySnapshot.pinUnknownForTests(false)
			BeamioConetChatModule.endHistoryWaitsForTeardown()
		}
		// gate-marked: the snapshot is not known, so the serve parks on SESSION and settles with the gate
		BeamioNativeKeySnapshot.pinUnknownForTests(true)
		BeamioConetChatModule.historyPark(["type": "historyRead", "reqId": "n1-gate"], command: "historyRead")
		XCTAssertEqual(BeamioConetChatModule.historyParks.waitingFor, [.session], "the unknown snapshot waits on SESSION")
		// ordinary: a SESSION wait without the gate mark, built directly
		let ordinary = HistoryParkRegistry<BeamioConetChatModule.Session>.Entry(
			reqId: "n1-ord", kind: .read, command: "historyRead", owner: nil,
			serve: { _ in }, reply: { _, _, err in answers["n1-ord"] = ["error": err ?? ""] })
		ordinary.wait = .session
		BeamioConetChatModule.historyParks.park(ordinary)
		XCTAssertEqual(BeamioConetChatModule.historyParks.waitingFor, [.session, .session])

		BeamioConetChatModule.endHistorySessionWaits()
		// the drain replays the gate-marked wait; its judged answer and the ordinary end are emitted on the main queue (two turns)
		drainMainQueue()
		drainMainQueue()
		XCTAssertEqual(answers["n1-ord"]?["error"] as? String, "history_read_failed", "an ordinary SESSION wait ends with its kind code")
		XCTAssertEqual(answers["n1-gate"]?["error"] as? String, "no_key", "a failed start does not end the gate-marked wait with a failure code; judged again at G0 it answers no_key")
		XCTAssertEqual(BeamioConetChatModule.historyParks.count, 0, "nothing is left parked")
	}

	/// N1 (item 3): historyOpenConversation (a page command) answers history_read_failed at G0 with an unreadable store; a readable G0 answers no_key;
	/// a request without a valid reqId answers bad_request.
	func testHistoryAtG0AnswersTheKindCodeNoKeyOrBadRequestByItsState() {
		var answers: [String: [String: Any]] = [:]
		let collect: BeamioConetChatModule.WebEmit = { p in
			let ev = (p["event"] as? [String: Any]) ?? p
			if let id = ev["reqId"] as? String { answers[id] = ev }
		}
		defer { BeamioNativeKeySnapshot.pinUnreadableForTests(false) }
		BeamioNativeKeySnapshot.pinUnreadableForTests(true, gate: .g0)
		BeamioConetChatModule.handleCommand(["type": "historyOpenConversation", "reqId": "n1-open"], emit: collect)
		drainMainQueue()
		XCTAssertEqual(answers["n1-open"]?["error"] as? String, "history_read_failed", "page command, unreadable store")
		BeamioNativeKeySnapshot.pinKnownForTests(gate: .g0)
		BeamioConetChatModule.handleCommand(["type": "historyRead", "reqId": "n1-nokey"], emit: collect)
		drainMainQueue()
		XCTAssertEqual(answers["n1-nokey"]?["error"] as? String, "no_key", "readable G0 is no_key, not a read failure")
		var bad: [[String: Any]] = []
		BeamioConetChatModule.emit = { p in
			let ev = (p["event"] as? [String: Any]) ?? p
			if ev["error"] as? String == "bad_request" { bad.append(ev) }
		}
		BeamioConetChatModule.historyPark(["type": "historyRead"], command: "historyRead")
		drainMainQueue()
		XCTAssertEqual(bad.count, 1, "a history request without a valid reqId answers bad_request (F8)")
		XCTAssertEqual(BeamioConetChatModule.historyParks.count, 0)
	}

	private func drainMainQueue() {
		let drained = expectation(description: "main queue drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 5)
	}
}
