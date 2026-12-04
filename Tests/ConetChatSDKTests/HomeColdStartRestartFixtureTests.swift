#if BEAMIO_TEST_HOOKS
import XCTest
@testable import ConetChatSDK

extension FirstIdentityWorld {
	/// A restart fixture (checklist r4 ⑭(g)). The protected storage stays: the PGP record and the pending identity held by
	/// `BeamioChatPgpKeychain.memory`. The process state is reset as a new process starts with it: the schedule, the in-flight and completed
	/// registries, and the counters. Nothing is restored from the chain by this call.
	func simulateRestart() {
		BeamioFirstIdentityScheduler.resetForTests()
		BeamioPGPIdentityCreate.resetInFlightIdentities()
		BeamioPGPIdentityCreate.resetCompletedIdentities()
		steps = []
		reads = 0
		posts = []
		generated = 0
		recoveries = 0
	}
}

/// Checklist r4 ⑭(g): a key kept by the first run is read from protected storage after a restart, with no second chain restore.
/// The restart fixture keeps the protected storage and resets the process state (see `simulateRestart`). Synthetic keys only.
final class HomeColdStartRestartFixtureTests: XCTestCase {
	private var world: FirstIdentityWorld!

	override func setUp() {
		super.setUp()
		world = FirstIdentityWorld()
	}

	override func tearDown() {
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

	/// The first run keeps the recovered key without a route. The restart keeps protected storage and resets the process state. The second run
	/// reads the kept key and does not restore it from the chain again. On 23e64ff8 (no keeping) the second run restores again: this test is red there.
	func testRestartKeepsTheKeyAndReadsItWithoutAChainRestore() {
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicA)
		world.recovery = recoveredKey()
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .retryLater("route_unknown"))
		XCTAssertEqual(world.recoveries, 1, "the first run restores once from the chain")

		world.simulateRestart()

		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .retryLater("route_unknown"))
		XCTAssertEqual(world.recoveries, 0, "after a restart the kept key is read from protected storage: no chain restore")
		XCTAssertEqual(world.record?.privateKeyArmor, FirstIdentityWorld.privateA, "the kept key reads back after the restart")
		XCTAssertEqual(world.record?.publicKeyArmor, FirstIdentityWorld.publicA)
		XCTAssertEqual(world.generated, 0)
		XCTAssertEqual(world.posts.count, 0)
	}
}
#endif
