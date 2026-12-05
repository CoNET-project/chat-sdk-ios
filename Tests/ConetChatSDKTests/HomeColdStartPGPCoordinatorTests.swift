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

	/// T1 (route-only ruling r4, a real assertion): no local key, the chain holds a key whose backup opens with the account key and matches the chain.
	/// The recovered key is KEPT locally, as the prepared identity and as the local record, both without a route. No route is guessed, nothing is
	/// activated, nothing is made or posted, and the answer is route_unknown (it blocks neither Home nor history). The route-only upgrade is out of scope.
	func testT1LocalKeyMissingChainKeyRecoverableIsKeptWithoutRoute() {
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicA)
		world.recovery = .init(state: "ok", failureClass: nil, code: nil, offerEntry: false, uiKey: nil, armor: FirstIdentityWorld.privateA,
		                       chainPublicArmor: FirstIdentityWorld.publicA, chainSubkeyKeyID: nil, restoredSubkeyKeyID: nil)
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .retryLater("route_unknown"))
		XCTAssertEqual(world.record?.privateKeyArmor, FirstIdentityWorld.privateA, "the recovered private key is stored locally")
		XCTAssertEqual(world.record?.publicKeyArmor, FirstIdentityWorld.publicA)
		XCTAssertEqual(world.record?.hasRoutePublic, false, "no route is guessed")
		XCTAssertEqual(world.pending?.privateArmor, FirstIdentityWorld.privateA, "the prepared identity keeps the recovered key too")
		XCTAssertEqual(world.pending?.routeArmor, "")
		XCTAssertEqual(world.generated, 0)
		XCTAssertEqual(world.posts.count, 0)
	}

	/// Ruling r4: a prepared key of another key is never replaced by a recovered one: it stays. No local record was held, so the recovered key is stored
	/// as the record (without a route), and the answer is route_unknown.
	func testRecoveredKeyWithoutRouteDoesNotReplaceAnotherPreparedKey() {
		world.seedPending(privateArmor: FirstIdentityWorld.privateB, publicArmor: FirstIdentityWorld.publicB)
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicA)
		world.recovery = .init(state: "ok", failureClass: nil, code: nil, offerEntry: false, uiKey: nil, armor: FirstIdentityWorld.privateA,
		                       chainPublicArmor: FirstIdentityWorld.publicA, chainSubkeyKeyID: nil, restoredSubkeyKeyID: nil)
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .retryLater("route_unknown"))
		XCTAssertEqual(world.pending?.privateArmor, FirstIdentityWorld.privateB, "the other prepared key stays")
		XCTAssertEqual(world.record?.privateKeyArmor, FirstIdentityWorld.privateA, "the recovered key is kept as the local record")
		XCTAssertEqual(world.record?.hasRoutePublic, false)
	}

	/// Checklist ⑩: the kept key is read back by the next run from the protected record, so it is not restored from the chain again. The memory store
	/// survives within this process only; this is a second run, not a process restart (the restart itself is not covered by a unit test).
	func testKeptKeyIsReadBackOnTheNextRunWithoutAnotherChainRestore() {
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicA)
		world.recovery = .init(state: "ok", failureClass: nil, code: nil, offerEntry: false, uiKey: nil, armor: FirstIdentityWorld.privateA,
		                       chainPublicArmor: FirstIdentityWorld.publicA, chainSubkeyKeyID: nil, restoredSubkeyKeyID: nil)
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .retryLater("route_unknown"))
		XCTAssertEqual(world.recoveries, 1)
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .retryLater("route_unknown"))
		XCTAssertEqual(world.recoveries, 1, "the kept key is read from the record: no second chain restore")
		XCTAssertEqual(world.record?.privateKeyArmor, FirstIdentityWorld.privateA, "the kept key is still readable")
		XCTAssertEqual(world.generated, 0)
		XCTAssertEqual(world.posts.count, 0)
	}

	/// Checklist ⑬: a failed chain read after the key is kept loses nothing; the next window reads the chain again and answers route_unknown again.
	func testKeptKeySurvivesAFailedChainReadAndTheNextWindow() {
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicA)
		world.recovery = .init(state: "ok", failureClass: nil, code: nil, offerEntry: false, uiKey: nil, armor: FirstIdentityWorld.privateA,
		                       chainPublicArmor: FirstIdentityWorld.publicA, chainSubkeyKeyID: nil, restoredSubkeyKeyID: nil)
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .retryLater("route_unknown"))
		world.chainFails = true
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .retryLater("chain_read"))
		XCTAssertEqual(world.record?.privateKeyArmor, FirstIdentityWorld.privateA, "the key is not lost to the failed read")
		world.chainFails = false
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .retryLater("route_unknown"))
		XCTAssertEqual(world.record?.privateKeyArmor, FirstIdentityWorld.privateA)
		XCTAssertEqual(world.generated, 0)
		XCTAssertEqual(world.posts.count, 0)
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
		world.recovery = .init(state: "failed", failureClass: nil, code: "pgp_backup_invalid", offerEntry: true, uiKey: nil,
		                       armor: nil, chainPublicArmor: nil, chainSubkeyKeyID: nil, restoredSubkeyKeyID: nil,
		                       internalFailure: "invalid_private")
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
