import XCTest
@testable import ConetChatSDK

final class HistoryParkModuleTestsIndependent: XCTestCase {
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

	private func drainMainQueue() {
		let drained = expectation(description: "main queue drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 5)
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

	/// Driving test (PM ruling e): a backup that cannot be decrypted is answered without failureClass (the internal name stays in the SDK).
	func testAnUndecryptableBackupSendsNoFailureClass() {
		let result = BeamioPGPRestoreCommands.evaluationResult(BeamioPGPRestoreCommands.failedInternal("authentication_failed", code: "pgp_backup_undecryptable"))
		XCTAssertEqual(result["state"] as? String, "failed")
		XCTAssertEqual(result["code"] as? String, "pgp_backup_undecryptable")
		XCTAssertNil(result["failureClass"], "a non-decryptable backup has no failureClass on the bridge")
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
}
