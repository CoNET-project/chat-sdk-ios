#if BEAMIO_TEST_HOOKS
import XCTest
@testable import ConetChatSDK

/// Checklist r4 ⑭(g), review r7 (a): a key kept by the first run is read after a real restart. The restart is a new world: the first process's seams and
/// registries are put back, a new `FirstIdentityWorld` starts with fresh counters, and only the protected storage (the PGP record and the pending identity)
/// is carried over. Nothing is restored from the chain by the restart itself. Synthetic keys only.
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

	/// The new process: the protected storage of the first one is kept, everything else is new. The chain keeps its state (it is outside the process).
	private func restartKeepingProtectedStorage(chain: AddressPGPChain.Snapshot) {
		let protected = BeamioChatPgpKeychain.memory
		world.restore()
		world = FirstIdentityWorld()
		BeamioChatPgpKeychain.memory = protected
		world.onChain = chain
	}

	/// The first run keeps the recovered key without a route. After the restart (a new world, the same protected storage) the second run reads the kept key
	/// and does not restore it from the chain again. Red on 23e64ff8 (no keeping): the second run restores again.
	func testRestartKeepsTheKeyAndReadsItWithoutAChainRestore() {
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicA)
		world.recovery = recoveredKey()
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .retryLater("route_unknown"))
		XCTAssertEqual(world.recoveries, 1, "the first run restores once from the chain")

		restartKeepingProtectedStorage(chain: FirstIdentityWorld.registered(FirstIdentityWorld.publicA))

		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .retryLater("route_unknown"))
		XCTAssertEqual(world.recoveries, 0, "after a real restart the kept key is read from protected storage: no chain restore")
		XCTAssertEqual(world.record?.privateKeyArmor, FirstIdentityWorld.privateA, "the kept key reads back after the restart")
		XCTAssertEqual(world.record?.publicKeyArmor, FirstIdentityWorld.publicA)
		XCTAssertEqual(world.generated, 0)
		XCTAssertEqual(world.posts.count, 0)
	}
}
#endif
