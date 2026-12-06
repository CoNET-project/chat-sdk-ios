import XCTest
import Security
@testable import ConetChatSDK

final class FirstIdentitySafetyTestsIndependent: SecurityFakeTestCase {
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

	func testUnregisteredUnroutedOldKeyIsNeverDiscarded() {
		world.seedRecord(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA, route: "")
		let result = BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa)
		XCTAssertEqual(result, .retryLater("record_unregistered"))
		XCTAssertEqual(world.record?.privateKeyArmor, FirstIdentityWorld.privateA)
		XCTAssertEqual(world.generated, 0)
		XCTAssertEqual(world.posts.count, 0)
	}

	func testMismatchedPrivateAndPublicCandidateCannotOverwriteOldKey() {
		world.seedRecord(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA)
		let old = world.record
		let candidate = BeamioChatPgpKeychain.PendingIdentity(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicB,
			idempotencyKey: "bad-pair", seen: "seen", mode: "rotate", routeKeyID: "node1.test", routeArmor: FirstIdentityWorld.routeArmor)
		XCTAssertEqual(BeamioPGPIdentityCreate.activate(eoa: FirstIdentityWorld.eoa, pending: candidate, routeArmor: candidate.routeArmor), .failed("write_failed"))
		XCTAssertEqual(world.record, old)
	}

	func testRestartAfterChainConfirmationAndInterruptedActivationReusesCandidate() {
		world.seedRecord(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA)
		let candidate = BeamioChatPgpKeychain.PendingIdentity(privateArmor: FirstIdentityWorld.privateB, publicArmor: FirstIdentityWorld.publicB,
			idempotencyKey: "replacement", seen: "seen", mode: "rotate", routeKeyID: "node1.test", routeArmor: FirstIdentityWorld.routeArmor)
		let old = try! XCTUnwrap(BeamioChatPgpKeychain.recordImage(eoa: FirstIdentityWorld.eoa))
		XCTAssertTrue(BeamioChatPgpKeychain.savePending(eoa: FirstIdentityWorld.eoa, candidate))
		XCTAssertTrue(BeamioChatPgpKeychain.saveActivationTransaction(eoa: FirstIdentityWorld.eoa, .init(old: old, candidate: candidate, routeArmor: candidate.routeArmor)))
		XCTAssertTrue(BeamioChatPgpKeychain.save(.init(privateKeyArmor: candidate.privateArmor, publicKeyArmor: candidate.publicArmor,
			pgpKeyId: "AAAAAAAAAAAAAAAA", routePublicKeyArmor: candidate.routeArmor, entryDomains: [], siNodes: [], mailboxIp: "", eoa: FirstIdentityWorld.eoa)))
		world.onChain = FirstIdentityWorld.registered(candidate.publicArmor)
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .activated(nil))
		XCTAssertEqual(world.record?.privateKeyArmor, candidate.privateArmor)
		XCTAssertEqual(world.generated, 0)
		XCTAssertEqual(world.posts.count, 0)
		XCTAssertNil(world.pending)
	}

	func testManualPrepareRecoversActivationBeforePendingCleanup() {
		world.seedRecord(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA)
		let old = try! XCTUnwrap(BeamioChatPgpKeychain.recordImage(eoa: FirstIdentityWorld.eoa))
		let candidate = BeamioChatPgpKeychain.PendingIdentity(privateArmor: FirstIdentityWorld.privateB, publicArmor: FirstIdentityWorld.publicB,
			idempotencyKey: "replacement", seen: "seen", mode: "rotate", routeKeyID: "node1.test", routeArmor: FirstIdentityWorld.routeArmor)
		XCTAssertTrue(BeamioChatPgpKeychain.savePending(eoa: FirstIdentityWorld.eoa, candidate))
		XCTAssertTrue(BeamioChatPgpKeychain.saveActivationTransaction(eoa: FirstIdentityWorld.eoa, .init(old: old, candidate: candidate, routeArmor: candidate.routeArmor)))
		XCTAssertTrue(BeamioChatPgpKeychain.save(.init(privateKeyArmor: candidate.privateArmor, publicKeyArmor: candidate.publicArmor,
			pgpKeyId: "AAAAAAAAAAAAAAAA", routePublicKeyArmor: candidate.routeArmor, entryDomains: [], siNodes: [], mailboxIp: "", eoa: FirstIdentityWorld.eoa)))
		XCTAssertTrue(BeamioChatPgpKeychain.markCleanupPending(eoa: FirstIdentityWorld.eoa))
		_ = BeamioPGPIdentityCreate.prepare(eoa: FirstIdentityWorld.eoa, idempotencyKey: "new")
		XCTAssertEqual(BeamioChatPgpKeychain.recordImage(eoa: FirstIdentityWorld.eoa), old)
		XCTAssertNil(BeamioChatPgpKeychain.activationTransaction(eoa: FirstIdentityWorld.eoa))
	}

	func testCoordinatorWriteGateSerializesOneAccountButNotAnother() {
		let other = "0x00000000000000000000000000000000000000b2"
		XCTAssertTrue(BeamioPGPIdentityCreate.beginWrite(eoa: FirstIdentityWorld.eoa))
		defer { BeamioPGPIdentityCreate.endWrite(eoa: FirstIdentityWorld.eoa) }
		XCTAssertFalse(BeamioPGPIdentityCreate.beginWrite(eoa: FirstIdentityWorld.eoa))
		XCTAssertTrue(BeamioPGPIdentityCreate.beginWrite(eoa: other))
		BeamioPGPIdentityCreate.endWrite(eoa: other)
	}

	func testConcurrentRestoreCreateAndCancelCannotMutateCoordinatorCandidate() {
		world.seedPending(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA)
		let before = world.pending
		XCTAssertTrue(BeamioPGPIdentityCreate.beginWrite(eoa: FirstIdentityWorld.eoa))
		defer { BeamioPGPIdentityCreate.endWrite(eoa: FirstIdentityWorld.eoa) }
		XCTAssertEqual(BeamioPGPIdentityCreate.prepare(eoa: FirstIdentityWorld.eoa, idempotencyKey: "other"), .failed("retry_write"))
		XCTAssertEqual(BeamioPGPIdentityCreate.confirm(eoa: FirstIdentityWorld.eoa, idempotencyKey: "seed"), .idempotent)
		let restore = BeamioPGPRestoreCommands.writeLocal(eoa: FirstIdentityWorld.eoa, evaluation: BeamioPGPRestoreCommands.retry())
		XCTAssertEqual(restore.code, "busy") // P-G (protocol 3): a neutral answer while the run holds the write slot; it was not_ready (terminal)
		XCTAssertFalse(BeamioPGPIdentityCreate.cancel(eoa: FirstIdentityWorld.eoa))
		XCTAssertEqual(world.pending, before)
		XCTAssertEqual(world.posts.count, 0)
	}

	func testBackupWithoutRegistrationDoesNotRotate() {
		world.onChain = .init(exists: false, publicArmor: "", backupBase64: "QUJD")
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .retryLater("recovery_required"))
		XCTAssertEqual(world.generated, 0)
		XCTAssertEqual(world.posts.count, 0)
	}

	func testLegacyPendingMigratesToOneVerifiedItemBeforeOldFieldsAreRemoved() {
		// Batch 3b: the legacy three-item layout is written as raw Security items (the memory seam is gone); read-back goes through the fake.
		XCTAssertTrue(FirstIdentityWorld.addKeychainItem(account: FirstIdentityWorld.keychainAccount("pendingPgpPrivateArmor"), value: FirstIdentityWorld.privateA))
		XCTAssertTrue(FirstIdentityWorld.addKeychainItem(account: FirstIdentityWorld.keychainAccount("pendingPgpPublicArmor"), value: FirstIdentityWorld.publicA))
		XCTAssertTrue(FirstIdentityWorld.addKeychainItem(account: FirstIdentityWorld.keychainAccount("pendingPgpMetaJson"), value: "{\"idempotencyKey\":\"legacy\",\"seen\":\"s\",\"mode\":\"first\"}"))
		XCTAssertEqual(BeamioChatPgpKeychain.loadPending(eoa: FirstIdentityWorld.eoa)?.privateArmor, FirstIdentityWorld.privateA)
		XCTAssertNotNil(FirstIdentityWorld.keychainItem(account: FirstIdentityWorld.keychainAccount("pendingPgpIdentityV2")))
		XCTAssertNil(FirstIdentityWorld.keychainItem(account: FirstIdentityWorld.keychainAccount("pendingPgpPrivateArmor")))
		XCTAssertNil(FirstIdentityWorld.keychainItem(account: FirstIdentityWorld.keychainAccount("pendingPgpPublicArmor")))
		XCTAssertNil(FirstIdentityWorld.keychainItem(account: FirstIdentityWorld.keychainAccount("pendingPgpMetaJson")))
	}
}
