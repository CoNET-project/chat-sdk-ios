#if BEAMIO_TEST_HOOKS
import XCTest
import Security
@testable import ConetChatSDK

final class FirstIdentitySafetyTests: XCTestCase {
	private var world: FirstIdentityWorld!

	override func setUp() {
		super.setUp()
		world = FirstIdentityWorld()
	}

	override func tearDown() {
		BeamioFirstIdentityCoordinator.readOnlyQAPreflight = {
			#if DEBUG
			ProcessInfo.processInfo.environment["BEAMIO_PGP_REGISTRATION_READONLY_QA"] == "1"
			#else
			false
			#endif
		}
		BeamioFirstIdentityCoordinator.readRouteSupplementSnapshot = { BeamioRouteSupplementGate.read(owner: $0) }
		BeamioChatPgpKeychain.testWriteBudget = nil
		BeamioChatPgpKeychain.testWriteBudgetExemptFields = []
		BeamioChatPgpKeychain.testFailDeleteContains = []
		BeamioChatPgpKeychain.testFailWriteContains = []
		BeamioChatPgpKeychain.testFailWriteOnceContains = []
		BeamioChatPgpKeychain.testFailWriteOnNth = nil
		BeamioChatPgpKeychain.testReadCorruptContains = []
		BeamioChatPgpKeychain.testForcedUpdateStatus = nil
		BeamioChatPgpKeychain.testForcedAddStatus = nil
		BeamioChatPgpKeychain.testSecurityOperationCalls = []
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

	func testReadOnlyQAPreflightKeepsOriginalKeyAndNeverPostsForConfirmedMissingRoute() {
		world.seedRecord(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA, route: "")
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicA)
		let id = BeamioPGPRegistrar.identityOf(FirstIdentityWorld.publicA)!
		BeamioFirstIdentityCoordinator.readOnlyQAPreflight = { true }
		BeamioFirstIdentityCoordinator.readRouteSupplementSnapshot = { owner in
			.success(.init(owner: owner, identityBlockNumber: "0x10", identityBlockHash: "0x" + String(repeating: "a", count: 64),
			              routeBlockNumber: "0x10", routeBlockHash: "0x" + String(repeating: "a", count: 64),
			              identity: .init(fingerprint: id.fingerprint, encryptionSubkeyID: id.subkeyKeyID),
			              routeSlot: "0x" + String(repeating: "0", count: 64)))
		}
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .retryLater("route_writer_unavailable"))
		XCTAssertEqual(world.record?.privateKeyArmor, FirstIdentityWorld.privateA)
		XCTAssertEqual(world.record?.routePublicKeyArmor, "")
		XCTAssertEqual(world.generated, 0)
		XCTAssertEqual(world.posts.count, 0)
		XCTAssertNil(world.pending)
	}

	func testReadOnlyQAPreflightSuppressesNewIdentityGenerationAndPost() {
		BeamioFirstIdentityCoordinator.readOnlyQAPreflight = { true }
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .retryLater("qa_registration_suppressed"))
		XCTAssertEqual(world.generated, 0)
		XCTAssertEqual(world.posts.count, 0)
		XCTAssertNil(world.record)
		XCTAssertNil(world.pending)
	}

	func testReadOnlyQAPreflightBlocksExplicitPrepareConfirmAndCancelWithoutTouchingPending() {
		BeamioFirstIdentityCoordinator.readOnlyQAPreflight = { true }
		XCTAssertEqual(BeamioPGPIdentityCreate.prepare(eoa: FirstIdentityWorld.eoa, idempotencyKey: "qa-no-write"), .failed("qa_registration_suppressed"))
		let pending = BeamioChatPgpKeychain.PendingIdentity(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA,
			idempotencyKey: "already-pending", seen: "synthetic", mode: "first")
		XCTAssertTrue(BeamioChatPgpKeychain.savePending(eoa: FirstIdentityWorld.eoa, pending))
		XCTAssertEqual(BeamioPGPIdentityCreate.confirm(eoa: FirstIdentityWorld.eoa, idempotencyKey: pending.idempotencyKey), .failed("qa_registration_suppressed"))
		XCTAssertFalse(BeamioPGPIdentityCreate.cancel(eoa: FirstIdentityWorld.eoa))
		XCTAssertEqual(world.pending, pending)
		XCTAssertEqual(world.generated, 0)
		XCTAssertEqual(world.posts.count, 0)
	}

	func testSwitchFromAWithAnOldKeyLetsUnregisteredBRegister() {
		let accountA = "0x00000000000000000000000000000000000000a2"
		XCTAssertTrue(BeamioChatPgpKeychain.save(.init(privateKeyArmor: FirstIdentityWorld.privateA,
			publicKeyArmor: FirstIdentityWorld.publicA, pgpKeyId: "", routePublicKeyArmor: FirstIdentityWorld.routeArmor,
			entryDomains: [], siNodes: [], mailboxIp: "", eoa: accountA)))
		BeamioFirstIdentityCoordinator.legacy = { BeamioFirstIdentity.legacy(eoa: $0) }
		world.nextKey = (FirstIdentityWorld.privateB, FirstIdentityWorld.publicB)
		XCTAssertEqual(BeamioFirstIdentity.legacy(eoa: FirstIdentityWorld.eoa), .absent)
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .activated(nil))
		XCTAssertEqual(world.generated, 1)
		XCTAssertEqual(world.posts.count, 1)
		XCTAssertEqual(BeamioChatPgpKeychain.load(eoa: FirstIdentityWorld.eoa)?.privateKeyArmor, FirstIdentityWorld.privateB)
		XCTAssertEqual(BeamioChatPgpKeychain.load(eoa: accountA)?.privateKeyArmor, FirstIdentityWorld.privateA)
	}

	func testActivationWriteFailureRestoresCompleteOldRecord() {
		world.seedRecord(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA)
		let old = world.record
		let candidate = BeamioChatPgpKeychain.PendingIdentity(privateArmor: FirstIdentityWorld.privateB, publicArmor: FirstIdentityWorld.publicB,
			idempotencyKey: "replacement", seen: "seen", mode: "rotate", routeKeyID: "node1.test", routeArmor: FirstIdentityWorld.routeArmor)
		XCTAssertTrue(BeamioChatPgpKeychain.savePending(eoa: FirstIdentityWorld.eoa, candidate))
		BeamioChatPgpKeychain.testWriteBudget = 1
		XCTAssertNotEqual(BeamioPGPIdentityCreate.activate(eoa: FirstIdentityWorld.eoa, pending: candidate, routeArmor: FirstIdentityWorld.routeArmor), .ok)
		BeamioChatPgpKeychain.testWriteBudget = nil
		XCTAssertEqual(world.record, old)
		XCTAssertEqual(world.pending?.privateArmor, FirstIdentityWorld.privateB)
	}

	func testMismatchedPrivateAndPublicCandidateCannotOverwriteOldKey() {
		world.seedRecord(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA)
		let old = world.record
		let candidate = BeamioChatPgpKeychain.PendingIdentity(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicB,
			idempotencyKey: "bad-pair", seen: "seen", mode: "rotate", routeKeyID: "node1.test", routeArmor: FirstIdentityWorld.routeArmor)
		XCTAssertEqual(BeamioPGPIdentityCreate.activate(eoa: FirstIdentityWorld.eoa, pending: candidate, routeArmor: candidate.routeArmor), .failed("write_failed"))
		XCTAssertEqual(world.record, old)
	}

	func testRoutePersistenceFailurePreventsPost() {
		world.seedPending(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA)
		BeamioChatPgpKeychain.testWriteBudget = 0
		let result = BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa)
		XCTAssertEqual(result, .notReady("route_write"))
		XCTAssertEqual(world.posts.count, 0)
	}

	func testPartialFormalWriteRollsBackExactOldKAndMetadata() {
		world.seedRecord(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA)
		let before = BeamioChatPgpKeychain.recordImage(eoa: FirstIdentityWorld.eoa)
		let candidate = BeamioChatPgpKeychain.PendingIdentity(privateArmor: FirstIdentityWorld.privateB, publicArmor: FirstIdentityWorld.publicB,
			idempotencyKey: "replacement", seen: "seen", mode: "rotate", routeKeyID: "node1.test", routeArmor: FirstIdentityWorld.routeArmor)
		BeamioChatPgpKeychain.testFailWriteOnceContains = ["mailboxRoutePublicArmor"]
		XCTAssertEqual(BeamioPGPIdentityCreate.activate(eoa: FirstIdentityWorld.eoa, pending: candidate, routeArmor: FirstIdentityWorld.routeArmor), .failed("write_reverted"))
		XCTAssertEqual(BeamioChatPgpKeychain.recordImage(eoa: FirstIdentityWorld.eoa), before)
		XCTAssertEqual(world.pending?.privateArmor, FirstIdentityWorld.privateB)
		XCTAssertNil(BeamioChatPgpKeychain.activationTransaction(eoa: FirstIdentityWorld.eoa))
	}

	func testRollbackFailureKeepsTransactionAndRestartRecoversOldKey() {
		world.seedRecord(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA)
		let candidate = BeamioChatPgpKeychain.PendingIdentity(privateArmor: FirstIdentityWorld.privateB, publicArmor: FirstIdentityWorld.publicB,
			idempotencyKey: "replacement", seen: "seen", mode: "rotate", routeKeyID: "node1.test", routeArmor: FirstIdentityWorld.routeArmor)
		let old = try! XCTUnwrap(BeamioChatPgpKeychain.recordImage(eoa: FirstIdentityWorld.eoa))
		XCTAssertTrue(BeamioChatPgpKeychain.savePending(eoa: FirstIdentityWorld.eoa, candidate))
		XCTAssertTrue(BeamioChatPgpKeychain.saveActivationTransaction(eoa: FirstIdentityWorld.eoa, .init(old: old, candidate: candidate, routeArmor: candidate.routeArmor)))
		XCTAssertTrue(BeamioChatPgpKeychain.save(.init(privateKeyArmor: candidate.privateArmor, publicKeyArmor: candidate.publicArmor,
			pgpKeyId: "AAAAAAAAAAAAAAAA", routePublicKeyArmor: candidate.routeArmor, entryDomains: [], siNodes: [], mailboxIp: "", eoa: FirstIdentityWorld.eoa)))
		XCTAssertNil(world.record, "an uncommitted candidate cannot be exposed as the active key")
		XCTAssertNil(BeamioChatPgpKeychain.publicRecord(eoa: FirstIdentityWorld.eoa))
		XCTAssertEqual(BeamioChatPgpKeychain.recordState(eoa: FirstIdentityWorld.eoa), .unreadable)
		BeamioChatPgpKeychain.testFailWriteOnceContains = ["K.v1|"]
		XCTAssertFalse(BeamioPGPIdentityCreate.recoverActivation(eoa: FirstIdentityWorld.eoa))
		XCTAssertNotNil(BeamioChatPgpKeychain.activationTransaction(eoa: FirstIdentityWorld.eoa))
		XCTAssertTrue(BeamioPGPIdentityCreate.recoverActivation(eoa: FirstIdentityWorld.eoa))
		XCTAssertEqual(BeamioChatPgpKeychain.recordImage(eoa: FirstIdentityWorld.eoa), old)
		XCTAssertEqual(world.pending?.privateArmor, candidate.privateArmor)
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

	func testTransactionReadbackMismatchBlocksOverwriteAndCanRecover() {
		world.seedRecord(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA)
		let old = world.record
		let candidate = BeamioChatPgpKeychain.PendingIdentity(privateArmor: FirstIdentityWorld.privateB, publicArmor: FirstIdentityWorld.publicB,
			idempotencyKey: "replacement", seen: "seen", mode: "rotate", routeKeyID: "node1.test", routeArmor: FirstIdentityWorld.routeArmor)
		BeamioChatPgpKeychain.testReadCorruptContains = ["activationTransactionV1"]
		XCTAssertEqual(BeamioPGPIdentityCreate.activate(eoa: FirstIdentityWorld.eoa, pending: candidate, routeArmor: candidate.routeArmor), .failed("write_failed"))
		XCTAssertEqual(world.record, nil, "unreadable transaction makes the account unavailable")
		BeamioChatPgpKeychain.testReadCorruptContains = []
		XCTAssertTrue(BeamioPGPIdentityCreate.recoverActivation(eoa: FirstIdentityWorld.eoa))
		XCTAssertEqual(world.record, old)
	}

	func testCommitMarkerWriteFailureRollsBackOldRecordAndKeepsCandidate() {
		world.seedRecord(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA)
		let old = world.record
		let candidate = BeamioChatPgpKeychain.PendingIdentity(privateArmor: FirstIdentityWorld.privateB, publicArmor: FirstIdentityWorld.publicB,
			idempotencyKey: "replacement", seen: "seen", mode: "rotate", routeKeyID: "node1.test", routeArmor: FirstIdentityWorld.routeArmor)
		BeamioChatPgpKeychain.testFailWriteOnNth = ("activationTransactionV1", 2)
		XCTAssertEqual(BeamioPGPIdentityCreate.activate(eoa: FirstIdentityWorld.eoa, pending: candidate, routeArmor: candidate.routeArmor), .failed("write_reverted"))
		XCTAssertEqual(world.record, old)
		XCTAssertEqual(world.pending?.privateArmor, candidate.privateArmor)
	}

	func testActivationTransactionIsIsolatedByAccount() {
		let other = "0x00000000000000000000000000000000000000b2"
		let otherRecord = BeamioChatPgpKeychain.Secrets(privateKeyArmor: FirstIdentityWorld.privateA, publicKeyArmor: FirstIdentityWorld.publicA,
			pgpKeyId: "AAAAAAAAAAAAAAAA", routePublicKeyArmor: FirstIdentityWorld.routeArmor, entryDomains: ["kept"], siNodes: [], mailboxIp: "", eoa: other)
		XCTAssertTrue(BeamioChatPgpKeychain.save(otherRecord))
		let before = BeamioChatPgpKeychain.recordImage(eoa: other)
		world.seedRecord(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA)
		let candidate = BeamioChatPgpKeychain.PendingIdentity(privateArmor: FirstIdentityWorld.privateB, publicArmor: FirstIdentityWorld.publicB,
			idempotencyKey: "replacement", seen: "seen", mode: "rotate", routeKeyID: "node1.test", routeArmor: FirstIdentityWorld.routeArmor)
		BeamioChatPgpKeychain.testFailWriteOnceContains = [FirstIdentityWorld.eoa + ":default|mailboxRoutePublicArmor"]
		XCTAssertEqual(BeamioPGPIdentityCreate.activate(eoa: FirstIdentityWorld.eoa, pending: candidate, routeArmor: candidate.routeArmor), .failed("write_reverted"))
		XCTAssertEqual(BeamioChatPgpKeychain.recordImage(eoa: other), before)
		XCTAssertEqual(BeamioChatPgpKeychain.load(eoa: other)?.entryDomains, ["kept"])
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

	func testRouteReadbackMismatchPreventsPost() {
		world.seedPending(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA)
		BeamioChatPgpKeychain.testReadCorruptContains = ["pendingPgpIdentityV2"]
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .retryLater("pending_unreadable"))
		XCTAssertEqual(world.posts.count, 0)
	}

	func testBackupWithoutRegistrationDoesNotRotate() {
		world.onChain = .init(exists: false, publicArmor: "", backupBase64: "QUJD")
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .retryLater("recovery_required"))
		XCTAssertEqual(world.generated, 0)
		XCTAssertEqual(world.posts.count, 0)
	}

	func testCommittedCleanupFailureKeepsNewIdentityAcrossRestart() {
		world.seedRecord(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA)
		let candidate = BeamioChatPgpKeychain.PendingIdentity(privateArmor: FirstIdentityWorld.privateB, publicArmor: FirstIdentityWorld.publicB,
			idempotencyKey: "replacement", seen: "seen", mode: "rotate", routeKeyID: "node1.test", routeArmor: FirstIdentityWorld.routeArmor)
		BeamioChatPgpKeychain.testFailDeleteContains = ["activationTransactionV1"]
		XCTAssertEqual(BeamioPGPIdentityCreate.activate(eoa: FirstIdentityWorld.eoa, pending: candidate, routeArmor: candidate.routeArmor), .ok)
		XCTAssertEqual(world.record?.privateKeyArmor, candidate.privateArmor)
		XCTAssertTrue(BeamioChatPgpKeychain.activationTransaction(eoa: FirstIdentityWorld.eoa)?.committed == true)
		BeamioChatPgpKeychain.testFailDeleteContains = []
		XCTAssertTrue(BeamioPGPIdentityCreate.recoverActivation(eoa: FirstIdentityWorld.eoa))
		XCTAssertEqual(world.record?.privateKeyArmor, candidate.privateArmor)
		XCTAssertNil(BeamioChatPgpKeychain.activationTransaction(eoa: FirstIdentityWorld.eoa))
	}

	func testSecurityKeychainAddThenUpdateWhenHostAllowsIt() throws {
		let saved = BeamioChatPgpKeychain.memory
		BeamioChatPgpKeychain.memory = nil
		defer { BeamioChatPgpKeychain.memory = saved }
		guard let result = BeamioChatPgpKeychain.testSecurityAddUpdateRoundTrip() else {
			throw XCTSkip("Security Keychain unavailable to the sandboxed test host")
		}
		XCTAssertEqual(result, "ok", "SecItemUpdate status: \(String(describing: BeamioChatPgpKeychain.testLastUpdateStatus))")
	}

	func testSecurityStatusBranchesNeverDeleteBeforeUpdateOrOnError() {
		let saved = BeamioChatPgpKeychain.memory
		BeamioChatPgpKeychain.memory = nil
		defer { BeamioChatPgpKeychain.memory = saved }
		BeamioChatPgpKeychain.testForcedUpdateStatus = errSecSuccess
		XCTAssertTrue(BeamioChatPgpKeychain.testWriteStatusBranch())
		XCTAssertEqual(BeamioChatPgpKeychain.testSecurityOperationCalls, ["update"])
		BeamioChatPgpKeychain.testSecurityOperationCalls = []
		BeamioChatPgpKeychain.testForcedUpdateStatus = errSecItemNotFound
		BeamioChatPgpKeychain.testForcedAddStatus = errSecSuccess
		XCTAssertTrue(BeamioChatPgpKeychain.testWriteStatusBranch())
		XCTAssertEqual(BeamioChatPgpKeychain.testSecurityOperationCalls, ["update", "add"])
		BeamioChatPgpKeychain.testSecurityOperationCalls = []
		BeamioChatPgpKeychain.testForcedUpdateStatus = errSecAuthFailed
		XCTAssertFalse(BeamioChatPgpKeychain.testWriteStatusBranch())
		XCTAssertEqual(BeamioChatPgpKeychain.testSecurityOperationCalls, ["update"])
	}

	func testLegacyPendingMigratesToOneVerifiedItemBeforeOldFieldsAreRemoved() {
		let prefix = BeamioChatPgpKeychain.accountKey(eoa: FirstIdentityWorld.eoa) + "|"
		let memory = try! XCTUnwrap(BeamioChatPgpKeychain.memory)
		memory.values[prefix + "pendingPgpPrivateArmor"] = FirstIdentityWorld.privateA
		memory.values[prefix + "pendingPgpPublicArmor"] = FirstIdentityWorld.publicA
		memory.values[prefix + "pendingPgpMetaJson"] = "{\"idempotencyKey\":\"legacy\",\"seen\":\"s\",\"mode\":\"first\"}"
		XCTAssertEqual(BeamioChatPgpKeychain.loadPending(eoa: FirstIdentityWorld.eoa)?.privateArmor, FirstIdentityWorld.privateA)
		XCTAssertNotNil(memory.values[prefix + "pendingPgpIdentityV2"])
		XCTAssertNil(memory.values[prefix + "pendingPgpPrivateArmor"])
		XCTAssertNil(memory.values[prefix + "pendingPgpPublicArmor"])
		XCTAssertNil(memory.values[prefix + "pendingPgpMetaJson"])
	}
}
#endif
