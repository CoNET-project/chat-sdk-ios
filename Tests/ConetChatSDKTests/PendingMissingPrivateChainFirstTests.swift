#if BEAMIO_TEST_HOOKS
import XCTest
@testable import ConetChatSDK

/// 0.1.15: a prepared identity whose private key is lost (the meta is there, the key is not) is never used as it is. The chain is read first; nothing
/// is generated or submitted before that read; a registration on the chain is recovered from its backup, not made again.
final class PendingMissingPrivateChainFirstTests: XCTestCase {
	private var world: FirstIdentityWorld!

	override func setUp() {
		super.setUp()
		world = FirstIdentityWorld()
	}

	override func tearDown() {
		world.restore()
		world = nil
		super.tearDown()
	}

	func testAMissingPrivateKeyIsJudgedByTheChainBeforeAnyGeneration() {
		world.seedPending(privateArmor: "", publicArmor: FirstIdentityWorld.publicB)
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .activated(nil))
		XCTAssertEqual(Array(world.steps.prefix(2)), ["read", "generate"], "the chain is read before the key is made")
		XCTAssertEqual(world.generated, 1)
		XCTAssertEqual(world.record?.publicKeyArmor, FirstIdentityWorld.publicA)
		XCTAssertNil(world.pending, "the prepared identity is finished and erased")
	}

	func testAMissingPrivateKeyWithARegistrationOnTheChainIsRecoveredNotMadeAgain() {
		world.seedPending(privateArmor: "", publicArmor: FirstIdentityWorld.publicB)
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicB)
		world.recovery = BeamioPGPRestoreCommands.Evaluation(state: "ok", failureClass: nil, code: nil, offerEntry: false, uiKey: nil,
		                                             armor: FirstIdentityWorld.privateB, chainPublicArmor: FirstIdentityWorld.publicB,
		                                             chainSubkeyKeyID: "AAAAAAAAAAAAAAAA", restoredSubkeyKeyID: "AAAAAAAAAAAAAAAA")
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .activated(nil))
		XCTAssertEqual(world.recoveries, 1, "the chain backup is the source")
		XCTAssertEqual(world.generated, 0, "no key is made")
		XCTAssertTrue(world.posts.isEmpty, "nothing is posted")
		XCTAssertEqual(world.record?.privateKeyArmor, FirstIdentityWorld.privateB, "the registered key is restored")
	}

	func testAnUnreadableChainWithAMissingPrivateKeyMakesNothingAndKeepsThePreparedIdentity() {
		world.seedPending(privateArmor: "", publicArmor: FirstIdentityWorld.publicB)
		world.chainFails = true
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .retryLater("chain_read"))
		XCTAssertEqual(world.generated, 0)
		XCTAssertTrue(world.posts.isEmpty)
		XCTAssertNotNil(world.pending, "the prepared identity is kept: the next run judges it again")
	}

	func testAPendingKeyThatIsStillThereIsSubmittedNotRegenerated() {
		world.seedPending(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA)
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .activated(nil))
		XCTAssertEqual(world.generated, 0)
		XCTAssertEqual(world.posts.count, 1)
	}
}
#endif
