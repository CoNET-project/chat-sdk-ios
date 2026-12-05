#if BEAMIO_TEST_HOOKS
import XCTest
@testable import ConetChatSDK

/// Review r7 (e) and (5): a recovered key without a route is kept only after the chain is read again, and a pending migration of the account gets no
/// formal record from that keep. Synthetic keys only; no chain is reached (the world's seams).
final class SeventhItemFirstIdentityTests: XCTestCase {
	private var world: FirstIdentityWorld!

	override func setUp() {
		super.setUp()
		world = FirstIdentityWorld()
	}

	override func tearDown() {
		BeamioPGPRestoreCommands.testMigrationPending = nil
		world.restore()
		let drained = expectation(description: "late run events drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 5)
		BeamioConetChatModule.detachFirstIdentitySinkForTests()
		world = nil
		super.tearDown()
	}

	private func recoveredKey() -> BeamioPGPRestoreCommands.Evaluation {
		.init(state: "ok", failureClass: nil, code: nil, offerEntry: false, uiKey: nil, armor: FirstIdentityWorld.privateA,
		      chainPublicArmor: FirstIdentityWorld.publicA, chainSubkeyKeyID: nil, restoredSubkeyKeyID: nil)
	}

	/// The account's migration is pending: the route-less keep writes the prepared identity only. The formal record is not written (the guard of
	/// `writeLocal` applies to this path too). Red without the guard: the record would hold the key.
	func testAPendingMigrationGetsNoFormalRecordFromTheRouteLessKeep() {
		BeamioPGPRestoreCommands.testMigrationPending = true
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicA)
		world.recovery = recoveredKey()
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .retryLater("route_unknown"))
		XCTAssertNil(world.record, "a pending migration keeps its copy: no formal record is written")
		XCTAssertEqual(world.pending?.privateArmor, FirstIdentityWorld.privateA, "the prepared identity is kept")
	}

	/// The chain changes between the recovery and the route-less keep. The keep reads the chain again first: the chain no longer confirms the recovered
	/// key, so nothing is kept and the answer is not route_unknown. Red before the reorder: the keep wrote the record before this recheck.
	func testAChainChangeAfterTheRecoveryKeepsNothing() {
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicA)
		world.recovery = recoveredKey()
		var changed = false
		let w = world!
		BeamioFirstIdentityCoordinator.recover = { _, _ in
			w.recoveries += 1
			w.steps.append("recover")
			if !changed {
				changed = true
				w.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicB)
			}
			return w.recovery
		}
		let result = BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa)
		XCTAssertNotEqual(result, .retryLater("route_unknown"), "a key is not kept on a chain that has changed since it was read")
		XCTAssertNil(world.record, "no key is written from a read the chain no longer confirms")
	}
}
#endif
