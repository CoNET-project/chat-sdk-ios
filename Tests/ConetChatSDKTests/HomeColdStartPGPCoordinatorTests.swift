#if BEAMIO_TEST_HOOKS
import XCTest
@testable import ConetChatSDK

/// Protocol 3 of the cold start (addendum-4 §六, T1–T4): the coordinator's first-identity judgement with a local key that is missing or
/// unreadable. Synthetic keys and the world's seams only; no chain, no server, no keychain outside the memory store.
final class HomeColdStartPGPCoordinatorTests: XCTestCase {
	private var world: FirstIdentityWorld!

	override func setUp() {
		super.setUp()
		world = FirstIdentityWorld()
	}

	override func tearDown() {
		world.restore()
		// events that the run queued on the main queue are drained, and the sink is detached, so they do not reach the next test
		let drained = expectation(description: "late run events drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 5)
		BeamioConetChatModule.detachFirstIdentitySinkForTests()
		world = nil
		super.tearDown()
	}

	/// T1: no local key, the chain holds a key whose backup opens with the account key and matches the chain: the key is restored, the record
	/// keeps the chain's key, and the identity is activated (the listen may open after that).
	func testT1LocalKeyMissingChainKeyRecoverableIsRestored() {
		// Expected failure (open protocol decision, not a fix): PendingMissingPrivateChainFirstTests pins `route_unknown` when the original route is
		// unknown, so a route cannot be taken from the chain registry here. Reported to the PM; remove the wrapper once Peter decides.
		XCTExpectFailure("T1 blocked: the original route is unknown here; the 0.1.15 protocol pins route_unknown") {
			world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicA)
			world.recovery = .init(state: "ok", failureClass: nil, code: nil, offerEntry: false, uiKey: nil, armor: FirstIdentityWorld.privateA,
			                       chainPublicArmor: FirstIdentityWorld.publicA, chainSubkeyKeyID: nil, restoredSubkeyKeyID: nil)
			let result = BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa)
			XCTAssertEqual(result, .activated(nil))
			XCTAssertEqual(world.record?.publicKeyArmor, FirstIdentityWorld.publicA)
			XCTAssertEqual(world.record?.privateKeyArmor, FirstIdentityWorld.privateA)
			XCTAssertEqual(world.record?.hasRoutePublic, true)
			XCTAssertEqual(world.generated, 0)
			XCTAssertEqual(world.posts.count, 0)
		}
	}

	/// T2a: no local key, the chain holds a key, and the chain read fails: nothing is submitted, nothing is made, nothing is replaced, and the state
	/// stays unknown (retry later).
	func testT2aLocalKeyMissingChainReadFailsChangesNothing() {
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicA)
		world.chainFails = true
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .retryLater("chain_read"))
		XCTAssertEqual(world.generated, 0)
		XCTAssertEqual(world.posts.count, 0)
		XCTAssertEqual(world.recoveries, 0)
		XCTAssertNil(world.record)
		XCTAssertNil(world.pending)
	}

	/// T2b (characterization, P-F2 open to Peter): no local key, the chain holds a key and its backup is confirmed invalid: the current behaviour is
	/// kept, which rotates to one new key. This test fixes that behaviour; it does not assert that replacement is forbidden.
	func testT2bChainKeyWithConfirmedInvalidBackupKeepsBaselineRotation() {
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicA)
		world.nextKey = (FirstIdentityWorld.privateB, FirstIdentityWorld.publicB)
		world.recovery = .init(state: "failed", failureClass: "invalid_private", code: "pgp_backup_invalid", offerEntry: true, uiKey: nil,
		                       armor: nil, chainPublicArmor: nil, chainSubkeyKeyID: nil, restoredSubkeyKeyID: nil)
		let result = BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa)
		XCTAssertEqual(result, .activated("rotated"))
		XCTAssertEqual(world.generated, 1)
		XCTAssertEqual(world.posts.count, 1)
		XCTAssertEqual(world.record?.publicKeyArmor, FirstIdentityWorld.publicB)
	}

	/// T3: no local key and the chain holds nothing, confirmed at both reads: one key is made, submitted once, and activated.
	func testT3NothingOnChainAndNoLocalKeyCreatesOneKey() {
		world.onChain = FirstIdentityWorld.unregistered
		let result = BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa)
		XCTAssertEqual(result, .activated(nil))
		XCTAssertEqual(world.generated, 1)
		XCTAssertEqual(world.posts.count, 1)
		XCTAssertEqual(world.record?.publicKeyArmor, FirstIdentityWorld.publicA)
	}

	/// T4: a local key exists and the chain read fails: the key is kept, nothing is submitted, nothing is made or replaced, and no terminal event.
	func testT4LocalKeyKeptWhenChainReadFailsAndNothingIsReplaced() {
		world.seedRecord(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA)
		world.chainFails = true
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .retryLater("chain_read"))
		XCTAssertEqual(world.generated, 0)
		XCTAssertEqual(world.posts.count, 0)
		XCTAssertEqual(world.recoveries, 0)
		XCTAssertEqual(world.record?.publicKeyArmor, FirstIdentityWorld.publicA)
	}

	/// P-F1: a recovery whose read is unknown (`undetermined`) never replaces or makes a key: nothing is posted, nothing is made, the state stays unknown.
	func testP_F1UnknownRecoveryReplacesNothing() {
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicA)
		world.recovery = BeamioPGPRestoreCommands.retry()
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .retryLater("local_key_missing"))
		XCTAssertEqual(world.recoveries, 1)
		XCTAssertEqual(world.generated, 0)
		XCTAssertEqual(world.posts.count, 0)
		XCTAssertNil(world.record)
		XCTAssertNil(world.pending)
	}

	/// T9: the owner of the run changes (A to B) while A's POST is in flight. The POST of A may complete; nothing is written under B.
	func testT9InFlightPostOfTheOldOwnerWritesNothingUnderTheNewOwner() {
		let accountB = "0x00000000000000000000000000000000000000b9"
		var switched = false
		let worldPost = BeamioPGPRegistrar.post
		BeamioPGPRegistrar.post = { url, body in
			let status = worldPost(url, body)
			switched = true
			return status
		}
		let result = BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa, isCurrent: { !switched })
		XCTAssertEqual(world.posts.count, 1, "the POST of A was sent before the owner changed")
		XCTAssertNotEqual(result, .activated(nil), "A is not activated for the owner that has gone")
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: accountB))
		XCTAssertNil(BeamioChatPgpKeychain.loadPending(eoa: accountB))
	}
}
#endif
