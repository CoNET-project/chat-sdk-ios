#if BEAMIO_TEST_HOOKS
import XCTest
@testable import ConetChatSDK

/// 0.1.15: a registration on the chain that the device cannot recover (the backup is missing, does not open, or is not this key) is replaced by one new
/// key (rotation). Messages sealed to the old key become unreadable; the user accepted that. A recovery that cannot be decided now rotates nothing.
final class RotationOnUnrecoverableTests: XCTestCase {
	private var world: FirstIdentityWorld!
	private let eoa = FirstIdentityWorld.eoa

	override func setUp() {
		super.setUp()
		world = FirstIdentityWorld()
	}

	override func tearDown() {
		world.restore()
		world = nil
		super.tearDown()
	}

	private func unrecoverable(_ failureClass: String, _ code: String) -> BeamioPGPRestoreCommands.Evaluation {
		BeamioPGPRestoreCommands.Evaluation(state: "failed", failureClass: failureClass, code: code, offerEntry: true, uiKey: "chat.restore_failed.body",
		                            armor: nil, chainPublicArmor: nil, chainSubkeyKeyID: nil, restoredSubkeyKeyID: nil)
	}

	private func undetermined() -> BeamioPGPRestoreCommands.Evaluation {
		BeamioPGPRestoreCommands.Evaluation(state: "undetermined", failureClass: nil, code: "pgp_source_unavailable", offerEntry: false, uiKey: "chat.restore_retry.body",
		                            armor: nil, chainPublicArmor: nil, chainSubkeyKeyID: nil, restoredSubkeyKeyID: nil)
	}

	func testAMissingBackupRotatesToOneNewKey() {
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicB)
		world.recovery = unrecoverable("backup_missing", "pgp_backup_missing")
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .activated("rotated"))
		XCTAssertEqual(world.recoveries, 1)
		XCTAssertEqual(world.generated, 1, "one new key")
		XCTAssertEqual(world.posts.count, 1, "one registration")
		XCTAssertEqual(world.record?.publicKeyArmor, FirstIdentityWorld.publicA, "the new key is the record after its read back")
	}

	func testAuthenticatedBackupFailureRotatesTheSame() {
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicB)
		world.recovery = unrecoverable("authentication_failed", "pgp_backup_undecryptable")
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .activated("rotated"))
		XCTAssertEqual(world.generated, 1)
	}

	func testGenericDecryptFailureDoesNotRotate() {
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicB)
		world.recovery = unrecoverable("decrypt_failed", "pgp_backup_undecryptable")
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .retryLater("recovery_required"))
		XCTAssertEqual(world.generated, 0)
		XCTAssertTrue(world.posts.isEmpty)
	}

	func testAnotherDeviceChangesChainDuringGenerationSoNoPostUsesStaleDecision() {
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicB)
		world.recovery = unrecoverable("backup_missing", "pgp_backup_missing")
		BeamioPGPIdentityCreate.generateKeyPair = { [unowned self] _ in
			self.world.generated += 1
			self.world.onChain = FirstIdentityWorld.registered("-----BEGIN PGP PUBLIC KEY BLOCK-----\nthird-device\n-----END PGP PUBLIC KEY BLOCK-----")
			return .success((FirstIdentityWorld.privateA, FirstIdentityWorld.publicA))
		}
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .retryLater("chain_changed"))
		XCTAssertEqual(world.generated, 1)
		XCTAssertEqual(world.posts.count, 0)
		XCTAssertGreaterThanOrEqual(world.recoveries, 2, "the changed snapshot is re-evaluated")
	}

	func testAFingerprintMismatchRotatesTheSame() {
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicB)
		world.recovery = unrecoverable("fingerprint_mismatch", "pgp_fingerprint_mismatch")
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .activated("rotated"))
		XCTAssertEqual(world.posts.count, 1)
	}

	/// The recovery cannot be decided now: nothing is rotated, nothing is made, nothing is posted.
	func testAnUndeterminedRecoveryWithNoLocalKeyRotatesNothing() {
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicB)
		world.recovery = undetermined()
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .retryLater("local_key_missing"))
		XCTAssertEqual(world.generated, 0)
		XCTAssertTrue(world.posts.isEmpty)
	}

	func testAnUndeterminedRecoveryWithALocalKeyRotatesNothingAndKeepsTheRecord() {
		world.seedRecord(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA)
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicB)
		world.recovery = undetermined()
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .retryLater("recovery_required"))
		XCTAssertEqual(world.generated, 0)
		XCTAssertTrue(world.posts.isEmpty)
		XCTAssertEqual(world.record?.publicKeyArmor, FirstIdentityWorld.publicA)
	}

	/// The new key is not visible on the chain in the window: the record is not replaced (nothing is saved before the read back) and the new key stays pending.
	func testARotationNotVisibleInTheWindowSavesNothingAndKeepsTheNewKeyPending() {
		world.visibleAfterPost = false
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicB)
		world.recovery = unrecoverable("backup_missing", "pgp_backup_missing")
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .retryLater("readback_timeout"))
		XCTAssertEqual(world.posts.count, 1, "submitted once")
		XCTAssertNil(world.record, "no record before the new key reads back")
		XCTAssertEqual(world.pending?.privateArmor, FirstIdentityWorld.privateA, "the new key waits, it is not regenerated")
	}

	/// A rotation that was started and not finished goes on with its pending key: no second key is made.
	func testAResumedRotationReusesThePendingKey() {
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicB)
		world.seedPending(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA, mode: "rotate")
		var kept = try! XCTUnwrap(world.pending)
		kept.seen = BeamioPGPIdentityCreate.seenToken(world.onChain)
		XCTAssertTrue(BeamioChatPgpKeychain.savePending(eoa: eoa, kept))
		world.recovery = unrecoverable("backup_missing", "pgp_backup_missing")
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .activated("rotated"))
		XCTAssertEqual(world.generated, 0)
		XCTAssertEqual(world.record?.publicKeyArmor, FirstIdentityWorld.publicA)
	}
}
#endif
