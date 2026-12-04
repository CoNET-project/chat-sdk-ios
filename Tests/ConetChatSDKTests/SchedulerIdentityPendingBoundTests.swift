#if BEAMIO_TEST_HOOKS
import XCTest
@testable import ConetChatSDK

/// 0.1.15, the scheduler's events (Android 0.2.34 alignment): `identity_pending` is reported at most once per schedule, a silence of four minutes
/// is reported as `identity_pending`, a stuck run counts to three, `registered` and `failed` are terminal for the account in this process, and an account
/// that is not unlocked waits with `identity_pending(awaiting_unlock)`. The run is stubbed and the clock is virtual: no real wait.
final class SchedulerIdentityPendingBoundTests: XCTestCase {
	private var world: FirstIdentityWorld!
	private let eoa = FirstIdentityWorld.eoa
	private let base = Date(timeIntervalSince1970: 1_000_000)
	private var clock: TimeInterval = 0
	private var script: [BeamioFirstIdentityCoordinator.Outcome] = []
	private var runAt: [TimeInterval] = []

	override func setUp() {
		super.setUp()
		world = FirstIdentityWorld()
		BeamioConetChatModule.firstIdentityStatusForTests = []
		BeamioFirstIdentityScheduler.resetForTests()
		BeamioFirstIdentityScheduler.synchronous = true
		BeamioFirstIdentityScheduler.gate = { _ in true }
		BeamioFirstIdentityScheduler.captureOwner = { _ in { true } }
		BeamioFirstIdentityScheduler.now = { [unowned self] in self.base.addingTimeInterval(self.clock) }
		BeamioFirstIdentityScheduler.sleep = { [unowned self] in self.clock += $0 }
		BeamioFirstIdentityScheduler.run = { [unowned self] _, _, _ in
			self.runAt.append(self.clock)
			return self.script.isEmpty ? .retryLater("chain_read") : self.script.removeFirst()
		}
	}

	override func tearDown() {
		BeamioFirstIdentityScheduler.resetForTests()
		world.restore()
		world = nil
		BeamioConetChatModule.firstIdentityStatusForTests = []
		super.tearDown()
	}

	/// state:reason:attempt:retryAfterMs, with `-` for an absent field.
	private func describe(_ event: [String: Any]) -> String {
		[
			event["state"] as? String ?? "-",
			event["reason"] as? String ?? "-",
			(event["attempt"] as? Int).map(String.init) ?? "-",
			(event["retryAfterMs"] as? Int).map(String.init) ?? "-",
		].joined(separator: ":")
	}

	private func run(_ outcomes: [BeamioFirstIdentityCoordinator.Outcome]) -> [String] {
		script = outcomes
		BeamioFirstIdentityScheduler.kick(eoa: eoa)
		return BeamioConetChatModule.firstIdentityStatusForTests.map(describe)
	}

	func testNotReadyThreeTimesIsIdentityPendingAndItIsReportedOnlyOnce() {
		let events = run([.notReady("route"), .notReady("route"), .notReady("route"), .notReady("route"), .notReady("route")])
		XCTAssertEqual(events, ["retry_later:-:1:30000", "retry_later:-:2:60000", "identity_pending:-:3:-"])
		XCTAssertEqual(runAt.count, 5, "the plan goes on: a later window can still register")
		XCTAssertFalse(events.contains { $0.hasPrefix("failed") }, "a route or a key that is not ready is never failed")
	}

	func testAChainReadThatNeverRecoversEndsAsIdentityPendingReadUnavailable() {
		let events = run([.retryLater("chain_read"), .retryLater("chain_read"), .retryLater("chain_read"), .retryLater("chain_read"), .retryLater("chain_read")])
		// the fifth window comes after four minutes of silence (300 s wait after the fourth retry): identity_pending is reported before it, once;
		// the fifth retry and the end of the plan report nothing more
		XCTAssertEqual(events, [
			"retry_later:read_unavailable:1:30000", "retry_later:read_unavailable:2:60000", "retry_later:read_unavailable:3:120000",
			"retry_later:read_unavailable:4:300000", "identity_pending:read_unavailable:-:-",
		])
		XCTAssertEqual(runAt, [0, 30, 90, 210, 510], "the fifth window runs after its wait; its event is held back by identity_pending")
	}

	func testASubmittedButNotVisibleEndsAsIdentityPendingReadbackTimeout() {
		let events = run([.retryLater("submit_5xx"), .retryLater("readback_timeout"), .retryLater("readback_timeout"), .retryLater("readback_timeout"),
		                  .retryLater("readback_timeout")])
		XCTAssertEqual(events, ["retry_later:submit_5xx:1:30000", "retry_later:readback_timeout:2:60000", "identity_pending:readback_timeout:3:-"])
	}

	/// The retry of the fourth attempt is the last event; the next attempt is five minutes later. At four minutes of silence the page is told
	/// `identity_pending`, before the next attempt runs (at 510 s; the report is at 450 s).
	func testFourMinutesOfSilenceAreReportedAsIdentityPendingBeforeTheNextAttempt() {
		let events = run([.retryLater("submit_5xx"), .retryLater("chain_read"), .retryLater("chain_read"), .retryLater("chain_read"), .activated(nil)])
		XCTAssertEqual(events, [
			"retry_later:submit_5xx:1:30000", "retry_later:read_unavailable:2:60000", "retry_later:read_unavailable:3:120000",
			"retry_later:read_unavailable:4:300000", "identity_pending:read_unavailable:-:-", "registered:-:-:-",
		])
		XCTAssertEqual(runAt, [0, 30, 90, 210, 510])
	}

	func testRegisteredIsTerminalAndTheAccountIsNotReportedAgainInThisProcess() {
		XCTAssertEqual(run([.activated(nil)]), ["registered:-:-:-"])
		// a second schedule of the same account: its events are dropped by the terminal latch
		let again = run([])
		XCTAssertEqual(again, ["registered:-:-:-"], "nothing after a terminal state")
	}

	func testARefusedSubmissionIsFailedAndTerminal() {
		XCTAssertEqual(run([.refused(403)]), ["failed:submit_4xx:-:-"])
		XCTAssertEqual(runAt.count, 1, "not sent again at once")
	}

	func testAnAccountThatIsNotUnlockedWaitsAsIdentityPendingAwaitingUnlock() {
		BeamioFirstIdentityScheduler.gate = { _ in false }
		XCTAssertEqual(run([.activated(nil)]), ["identity_pending:awaiting_unlock:-:-"])
		XCTAssertTrue(runAt.isEmpty, "nothing runs without the account")
	}

	func testAnExistingAccountEmitsNothing() {
		XCTAssertEqual(run([.active]), [])
	}

	func testARotatedIdentityIsRegisteredWithTheRotatedReason() {
		XCTAssertEqual(run([.activated("rotated")]), ["registered:rotated:-:-"])
	}

	func testANotFirstIdentityIsIdentityPendingWithoutAFailure() {
		XCTAssertEqual(run([.notFirst]), ["identity_pending:-:-:-"])
	}

	func testABusyRunIsSilentAndTheScheduleGoesOn() {
		XCTAssertEqual(run([.retryLater("busy"), .activated(nil)]), ["registered:-:-:-"])
		XCTAssertEqual(runAt.count, 2)
	}
}
#endif
