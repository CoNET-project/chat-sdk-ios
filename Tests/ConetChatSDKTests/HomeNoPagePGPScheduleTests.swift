#if BEAMIO_TEST_HOOKS
import XCTest
@testable import ConetChatSDK

/// addendum-4 S5 (R1): the first-identity schedule of an account is no longer dropped when a run is already in progress. A run of the same
/// session token is merged; a run of a newer session token starts. Synthetic account only; no chain, no server, no keychain.
final class HomeNoPagePGPScheduleTests: XCTestCase {
	private let eoa = "0x00000000000000000000000000000000000000b1"
	private var savedRun: ((String, @escaping (String?) -> Void, @escaping () -> Bool) -> BeamioFirstIdentityCoordinator.Outcome)!
	private var savedGate: ((String) -> Bool)!
	private var savedCapture: ((String) -> (() -> Bool)?)!
	private var savedDelays: [TimeInterval]!
	private var savedSynchronous = false
	private var savedConfiguration: AddressPGPChain.Configuration?

	override func setUp() {
		super.setUp()
		savedRun = BeamioFirstIdentityScheduler.run
		savedGate = BeamioFirstIdentityScheduler.gate
		savedCapture = BeamioFirstIdentityScheduler.captureOwner
		savedDelays = BeamioFirstIdentityScheduler.delays
		savedSynchronous = BeamioFirstIdentityScheduler.synchronous
		savedConfiguration = AddressPGPChain.configuration
		// The registration is configured (API origin https, one usable chain node); the gate and the owner check pass; one window only.
		AddressPGPChain.configuration = .init(contract: "0x1111111111111111111111111111111111111111", chainId: 224422,
		                                      rpcURL: URL(string: "https://rpc.invalid")!)
		BeamioFirstIdentityScheduler.gate = { _ in true }
		BeamioFirstIdentityScheduler.captureOwner = { _ in { true } }
		BeamioFirstIdentityScheduler.delays = [0]
		BeamioFirstIdentityScheduler.synchronous = true
	}

	override func tearDown() {
		BeamioFirstIdentityScheduler.run = savedRun
		BeamioFirstIdentityScheduler.gate = savedGate
		BeamioFirstIdentityScheduler.captureOwner = savedCapture
		BeamioFirstIdentityScheduler.delays = savedDelays
		BeamioFirstIdentityScheduler.synchronous = savedSynchronous
		AddressPGPChain.configuration = savedConfiguration
		// late events of a schedule (its reports are queued on the main queue) are drained here, so they do not reach the next test
		let drained = expectation(description: "late schedule events drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 5)
		BeamioConetChatModule.detachFirstIdentitySinkForTests()
		BeamioFirstIdentityScheduler.resetForTests()
		super.tearDown()
	}

	/// The same session's kick while its run is in progress is merged: nothing starts a second run for that session.
	func testSameTokenKickWhileRunningStartsNothingNew() {
		var runs = 0
		BeamioFirstIdentityScheduler.run = { account, _, _ in
			runs += 1
			if runs == 1 { BeamioFirstIdentityScheduler.kick(eoa: account, token: "session-1") }
			return .retryLater("test")
		}
		BeamioFirstIdentityScheduler.kick(eoa: eoa, token: "session-1")
		XCTAssertEqual(runs, 1)
	}

	/// A kick of a newer session while an older session's run is in progress starts its own run (it is not dropped, as before S5).
	func testNewerSessionTokenStartsItsOwnRun() {
		var runs = 0
		BeamioFirstIdentityScheduler.run = { account, _, _ in
			runs += 1
			if runs == 1 { BeamioFirstIdentityScheduler.kick(eoa: account, token: "session-2") }
			return .retryLater("test")
		}
		BeamioFirstIdentityScheduler.kick(eoa: eoa, token: "session-1")
		XCTAssertEqual(runs, 2)
	}

	/// T6 (scheduler part): the wake sources of one session (pwaWalletSync, incomingCall, startFromStore, each twice) kick with the same token while
	/// its run is in flight: they merge into that run, and no second run starts.
	func testT6WakeSourcesWithTheSameTokenMergeIntoOneRun() {
		var runs = 0
		BeamioFirstIdentityScheduler.run = { account, _, _ in
			runs += 1
			if runs == 1 {
				for _ in 0..<6 { BeamioFirstIdentityScheduler.kick(eoa: account, token: "session-1") }
			}
			return .retryLater("test")
		}
		BeamioFirstIdentityScheduler.kick(eoa: eoa, token: "session-1")
		XCTAssertEqual(runs, 1)
	}

	/// T10 (scheduler part): A to B to A: the run of the old session stops at its next owner check and starts no further window; the newer
	/// session's run is the only one that goes on.
	func testT10AnOldSessionRunStopsAtItsOwnerCheckAndTheNewerRunGoesOn() {
		BeamioFirstIdentityScheduler.delays = [0, 0]
		var generation = 0
		var seen: [String] = []
		BeamioFirstIdentityScheduler.captureOwner = { _ in
			let mine = generation
			return { mine == generation }
		}
		BeamioFirstIdentityScheduler.run = { account, _, _ in
			seen.append("run-\(generation)")
			generation += 1
			return .retryLater("test")
		}
		BeamioFirstIdentityScheduler.kick(eoa: eoa, token: "session-1")
		// the old session is gone; the newer session's kick starts its own run
		XCTAssertEqual(seen, ["run-0"], "the old run's second window never starts")
		BeamioFirstIdentityScheduler.run = { _, _, _ in
			seen.append("newer")
			return .active
		}
		BeamioFirstIdentityScheduler.kick(eoa: eoa, token: "session-2")
		XCTAssertEqual(seen, ["run-0", "newer"])
	}
}
#endif
