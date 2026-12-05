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
		BeamioNativeClearPending.clear()
		BeamioConetChatModule.historyParks.drain()
		XCTAssertNotEqual(BeamioConetChatModule.historyParks.waitingFor, [.clear], "after the clear is completed the request is judged again")
	}
#endif

	private func drainMainQueue() {
		let drained = expectation(description: "main queue drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 5)
	}
}
