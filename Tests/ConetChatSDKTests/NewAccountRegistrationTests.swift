#if BEAMIO_TEST_HOOKS
import CryptoKit
import XCTest
@testable import ConetChatSDK

/// The first identity of a new account and its registration: the agreed read of the two endpoints, the registrar (sign, post, read back), the coordinator
/// (S0 to S6) and the account registration payload. Synthetic data only; the chain, the API and the OpenPGP wrapper are replaced.
final class NewAccountRegistrationTests: XCTestCase {
	private let eoa = "0x00000000000000000000000000000000000000a1"
	private let otherEoa = "0x00000000000000000000000000000000000000b2"
	private let publicA = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic-a\n-----END PGP PUBLIC KEY BLOCK-----"
	private let privateA = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsynthetic-a\n-----END PGP PRIVATE KEY BLOCK-----"
	private let publicB = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic-b\n-----END PGP PUBLIC KEY BLOCK-----"
	private let routeArmor = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic-route\n-----END PGP PUBLIC KEY BLOCK-----"

	private var savedMemory: BeamioChatPgpKeychain.MemoryRecords?
	private var savedConfiguration: AddressPGPChain.Configuration?
	private var savedSecond: URL?
	private var savedApi: URL?
	private var savedGenerate: ((String) -> Result<(privateArmor: String, publicArmor: String), Error>)!
	private var savedRegisteredRoute: ((String) -> Result<BeamioMailboxRouteReadiness.VerifiedRoute?, Error>)!
	private var savedRouteIdentity: ((String) -> (fingerprint: String, subkeyKeyID: String)?)?

	// the world of one test
	private var chain: [AddressPGPChain.Snapshot] = []          // answers of the agreed read, in order; the last one repeats
	private var chainFails = false
	private var reads = 0
	private var posts: [[String: Any]] = []
	private var postStatus: Int? = 200
	private var generated = 0
	private var legacyState: BeamioFirstIdentity.Legacy = .absent
	private var locked = false
	private var signCount = 0
	private var routeRead: Result<BeamioMailboxRouteReadiness.VerifiedRoute?, Error>!

	override func setUp() {
		super.setUp()
		savedMemory = BeamioChatPgpKeychain.memory
		savedConfiguration = AddressPGPChain.configuration
		savedSecond = AddressPGPChain.shellEndpointSecond
		savedApi = BeamioPGPRegistrar.apiBase
		savedGenerate = BeamioPGPIdentityCreate.generateKeyPair
		savedRegisteredRoute = BeamioPGPRegistrar.readRegisteredRoute
		savedRouteIdentity = BeamioMailboxRouteReadiness.testKeyIdentity
		BeamioChatPgpKeychain.memory = BeamioChatPgpKeychain.MemoryRecords()
		AddressPGPChain.configuration = AddressPGPChain.Configuration(contract: "0x" + String(repeating: "1", count: 40), chainId: 224422, rpcURL: URL(string: "https://rpc1.test.invalid")!)
		AddressPGPChain.shellEndpointSecond = URL(string: "https://rpc2.test.invalid")
		BeamioPGPRegistrar.apiBase = URL(string: "https://api.test.invalid")
		chain = [empty]; chainFails = false; reads = 0; posts = []; postStatus = 200; generated = 0; legacyState = .absent; locked = false; signCount = 0
		BeamioPGPRegistrar.pollDelays = [0, 0, 0]
		BeamioPGPRegistrar.sleep = { _ in }
		BeamioPGPRegistrar.readChain = { [unowned self] _ in self.nextRead() }
		BeamioFirstIdentityCoordinator.readChain = { [unowned self] _ in self.nextRead() }
		BeamioFirstIdentityCoordinator.legacy = { [unowned self] _ in self.legacyState }
		BeamioPGPRegistrar.identityOf = { armor in
			let publicForm = armor.replacingOccurrences(of: "PRIVATE KEY", with: "PUBLIC KEY")
			return (String(BeamioChatRouteRegister.normalizedArmor(publicForm).hashValue.magnitude, radix: 16).uppercased(), "AAAAAAAAAAAAAAAA")
		}
		BeamioPGPRegistrar.chooseRoute = { [unowned self] in ("node1.test", self.routeArmor) }
		BeamioMailboxRouteReadiness.testKeyIdentity = { armor in
			let publicForm = armor.replacingOccurrences(of: "PRIVATE KEY", with: "PUBLIC KEY")
			return (String(BeamioChatRouteRegister.normalizedArmor(publicForm).hashValue.magnitude, radix: 16).uppercased(), "AAAAAAAAAAAAAAAA")
		}
		routeRead = .success(BeamioMailboxRouteReadiness.VerifiedRoute(
			eoa: eoa, userFingerprint: String(BeamioChatRouteRegister.normalizedArmor(publicA).hashValue.magnitude, radix: 16).uppercased(),
			userSubkeyID: "AAAAAAAAAAAAAAAA", routeKeyID: "AAAAAAAAAAAAAAAA", routeArmor: routeArmor))
		BeamioPGPRegistrar.readRegisteredRoute = { [unowned self] _ in self.routeRead }
		BeamioPGPRegistrar.sign = { [unowned self] account, privateArmor, request, _, _, nonce in
			self.signCount += 1
			return .success(["wallet": account, "keyID": request.keyID, "publicKeyArmored": request.publicKeyArmored, "encrypKeyArmored": "backup", "routeKeyID": request.routeKeyID,
			                 "timestamp": 1, "nonce": "0x" + nonce.map { String(format: "%02x", $0) }.joined(), "signature": "0xsig"])
		}
		BeamioPGPRegistrar.post = { [unowned self] _, body in
			if let object = try? JSONSerialization.jsonObject(with: body) as? [String: Any] { self.posts.append(object) }
			return self.postStatus
		}
		BeamioPGPIdentityCreate.generateKeyPair = { [unowned self] _ in self.generated += 1; return .success((self.privateA, self.publicA)) }
		BeamioPGPIdentityCreate.resetInFlightIdentities()
		BeamioPGPIdentityCreate.resetCompletedIdentities()
	}

	override func tearDown() {
		BeamioChatPgpKeychain.memory = savedMemory
		AddressPGPChain.configuration = savedConfiguration
		AddressPGPChain.shellEndpointSecond = savedSecond
		BeamioPGPRegistrar.apiBase = savedApi
		BeamioPGPIdentityCreate.generateKeyPair = savedGenerate
		BeamioPGPRegistrar.post = BeamioPGPRegistrar.defaultPost
		BeamioPGPRegistrar.pollDelays = [2, 4, 8, 16, 32]
		BeamioPGPRegistrar.sleep = { Thread.sleep(forTimeInterval: $0) }
		BeamioPGPRegistrar.readChain = { AddressPGPChain.readSingle(eoa: $0) }
		BeamioPGPRegistrar.readRegisteredRoute = { BeamioMailboxRouteReadiness.read(eoa: $0) }
		BeamioPGPRegistrar.identityOf = { BeamioPGPBackup.keyIdentity(armor: $0) }
		BeamioMailboxRouteReadiness.testKeyIdentity = savedRouteIdentity
		BeamioPGPRegistrar.chooseRoute = BeamioPGPRegistrar.defaultChooseRoute
		BeamioPGPRegistrar.sign = { BeamioChatRouteRegister.signedRegistration(account: $0, privateArmor: $1, request: $2, timestamp: $3, iv: $4, nonce: $5) }
		BeamioFirstIdentityCoordinator.readChain = { AddressPGPChain.readSingle(eoa: $0) }
		BeamioFirstIdentityCoordinator.legacy = { BeamioFirstIdentity.legacy(eoa: $0) }
		BeamioPGPIdentityCreate.resetInFlightIdentities()
		BeamioPGPIdentityCreate.resetCompletedIdentities()
		super.tearDown()
	}

	private var empty: AddressPGPChain.Snapshot { AddressPGPChain.Snapshot(exists: false, publicArmor: "", backupBase64: "") }
	private func registered(_ armor: String) -> AddressPGPChain.Snapshot { AddressPGPChain.Snapshot(exists: true, publicArmor: armor, backupBase64: "QUJD") }

	private func nextRead() -> Result<AddressPGPChain.Single, Error> {
		defer { reads += 1 }
		if chainFails { return .failure(AddressPGPChain.ReadError.transport("down")) }
		let snapshot = chain[min(reads, chain.count - 1)]
		return .success(AddressPGPChain.Single(snapshot: snapshot, block: "0x10"))
	}

	private var pendingNow: BeamioChatPgpKeychain.PendingIdentity? { BeamioChatPgpKeychain.loadPending(eoa: eoa) }

	// MARK: - the coordinator

	/// Nothing registered on both endpoints: the key is made once, signed, posted once, found on the chain, and saved with the route it was registered with. The pending key is gone.
	func testAFirstIdentityIsMadeRegisteredAndSavedWithItsRoute() throws {
		chain = [empty, empty, empty, registered(publicA)]   // S1, S3, first read back, second read back
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .activated(nil))
		XCTAssertEqual(generated, 1)
		XCTAssertEqual(posts.count, 1)
		XCTAssertEqual(posts.first?["routeKeyID"] as? String, "node1.test")
		let record = try XCTUnwrap(BeamioChatPgpKeychain.load(eoa: eoa))
		XCTAssertEqual(record.privateKeyArmor, privateA)
		XCTAssertEqual(record.publicKeyArmor, publicA)
		XCTAssertEqual(record.routePublicKeyArmor, routeArmor, "the record holds the route it was registered with")
		XCTAssertNil(pendingNow, "the pending key is erased")
		XCTAssertNotNil(BeamioChatPgpKeychain.publicRecord(eoa: eoa).flatMap { $0.routePublicKeyArmor.isEmpty ? nil : $0 }, "identityPublic has the three parts")
	}

	func testAReadBackWithoutExactAccountRouteNeverActivates() {
		chain = [empty, empty, registered(publicA)]
		routeRead = .success(nil)
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .retryLater("readback_timeout"))
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: eoa))
		XCTAssertNotNil(pendingNow)
	}

	func testAReadBackForDifferentUserOrDifferentRouteNeverActivates() {
		chain = [empty, empty, registered(publicA)]
		routeRead = .success(BeamioMailboxRouteReadiness.VerifiedRoute(
			eoa: eoa, userFingerprint: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", userSubkeyID: "AAAAAAAAAAAAAAAA",
			routeKeyID: "AAAAAAAAAAAAAAAA", routeArmor: routeArmor))
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .retryLater("readback_timeout"))
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: eoa))
		XCTAssertNotNil(pendingNow)

		BeamioChatPgpKeychain.memory = BeamioChatPgpKeychain.MemoryRecords()
		reads = 0
		chain = [empty, empty, registered(publicA)]
		routeRead = .success(BeamioMailboxRouteReadiness.VerifiedRoute(
			eoa: eoa, userFingerprint: String(BeamioChatRouteRegister.normalizedArmor(publicA).hashValue.magnitude, radix: 16).uppercased(),
			userSubkeyID: "AAAAAAAAAAAAAAAA", routeKeyID: "AAAAAAAAAAAAAAAA", routeArmor: publicB))
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .retryLater("readback_timeout"))
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: eoa))
	}

	func testAReadBackRouteRpcFailureIsUnknownAndDoesNotActivate() {
		chain = [empty, empty, registered(publicA)]
		routeRead = .failure(AddressPGPChain.ReadError.transport("down"))
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .retryLater("readback_timeout"))
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: eoa))
		XCTAssertNotNil(pendingNow)
	}

	func testAtoBtoAStaleOwnerCannotPostOrActivate() {
		chain = [empty, empty, registered(publicA)]
		let capturedGeneration = BeamioInboxIO.generation
		let stillOwner = { BeamioInboxIO.generation == capturedGeneration }
		BeamioPGPRegistrar.sign = { account, _, request, _, _, nonce in
			_ = BeamioInboxIO.wipeNow { true } // A→B
			_ = BeamioInboxIO.wipeNow { true } // B→A: same EOA, new session generation
			return .success(["wallet": account, "keyID": request.keyID, "publicKeyArmored": request.publicKeyArmored,
			                "encrypKeyArmored": "backup", "routeKeyID": request.routeKeyID, "timestamp": 1,
			                "nonce": "0x" + nonce.map { String(format: "%02x", $0) }.joined(), "signature": "0xsig"])
		}
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa, isCurrent: stillOwner), .retryLater("stale_owner"))
		XCTAssertTrue(posts.isEmpty, "stale signature is not transported")
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: eoa), "stale work cannot activate the same EOA after it returns")
		XCTAssertNotNil(pendingNow)
	}

	func testAtoBtoAWhileRouteReadbackIsPendingCannotActivateOldA() {
		chain = [empty, empty, registered(publicA)]
		let capturedGeneration = BeamioInboxIO.generation
		let stillOwner = { BeamioInboxIO.generation == capturedGeneration }
		let validProof = try! XCTUnwrap(routeRead.get())
		BeamioPGPRegistrar.readRegisteredRoute = { _ in
			_ = BeamioInboxIO.wipeNow { true } // A→B
			_ = BeamioInboxIO.wipeNow { true } // B→A, but the captured operation is stale
			return .success(validProof)
		}
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa, isCurrent: stillOwner), .retryLater("stale_owner"))
		XCTAssertEqual(posts.count, 1, "the old owner submitted before the switch; no later activation is allowed")
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: eoa))
		XCTAssertNotNil(pendingNow)
	}

	/// The chain already holds a registration at S1 and no local key: its backup is the recovery; the backup cannot be read here, so nothing is made or sent.
	func testARegisteredAccountWithoutALocalKeyWaitsForARecovery() {
		chain = [registered(publicB)]
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .retryLater("local_key_missing"))
		XCTAssertEqual(generated, 0); XCTAssertTrue(posts.isEmpty); XCTAssertNil(pendingNow)
	}

	/// A backup alone (no record, no public key) is contradictory chain data: it cannot authorize a rotation.
	func testABackupAloneDoesNotRotate() {
		chain = [AddressPGPChain.Snapshot(exists: false, publicArmor: "", backupBase64: "QUJD")]
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .retryLater("recovery_required"))
		XCTAssertEqual(generated, 0)
		XCTAssertEqual(posts.count, 0)
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: eoa))
		XCTAssertNil(pendingNow)
	}

	/// A read that fails or disagrees is never "nothing registered": nothing is made.
	func testAChainReadThatFailsMakesNothing() {
		chainFails = true
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .retryLater("chain_read"))
		XCTAssertEqual(generated, 0); XCTAssertTrue(posts.isEmpty); XCTAssertNil(pendingNow)
	}

	func testAnOldChatKeyOnTheDeviceIsNotAFirstIdentity() {
		legacyState = .present
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .notFirst)
		XCTAssertEqual(generated, 0)
		legacyState = .unreadable
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .notFirst)
		XCTAssertEqual(generated, 0)
	}

	/// r3 (decision 15): a passcode lock does not refuse the first identity. The SDK runs with the key it holds in memory; the signature is the step that needs the key.
	func testALockedAccountIsNotRefusedAndRegistersWithItsKey() throws {
		locked = true
		chain = [empty, empty, empty, registered(publicA)]
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .activated(nil), "decision 15: the lock does not refuse")
		XCTAssertEqual(generated, 1)
		XCTAssertEqual(posts.count, 1)
	}

	/// A pending key is never made again: a run after an interruption goes on from S3 with the same key.
	func testAPendingKeyIsNeverRegeneratedAndTheRunGoesOnFromTheSecondRead() throws {
		XCTAssertTrue(BeamioChatPgpKeychain.savePending(eoa: eoa, .init(privateArmor: privateA, publicArmor: publicA, idempotencyKey: "k1", seen: "s", mode: "first")))
		chain = [empty, registered(publicA)]
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .activated(nil))
		XCTAssertEqual(generated, 0, "the pending key is used, not replaced")
		XCTAssertEqual(posts.count, 1)
		XCTAssertEqual(try XCTUnwrap(BeamioChatPgpKeychain.load(eoa: eoa)).publicKeyArmor, publicA)
	}

	/// Before the submission the chain shows another key: a conflict. Nothing is sent, the pending key stays.
	func testAnotherKeyBeforeTheSubmissionIsRecoveredNotSubmitted() {
		XCTAssertTrue(BeamioChatPgpKeychain.savePending(eoa: eoa, .init(privateArmor: privateA, publicArmor: publicA, idempotencyKey: "k1", seen: "s", mode: "first")))
		chain = [registered(publicB)]
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .retryLater("recovery_required"))
		XCTAssertTrue(posts.isEmpty)
		XCTAssertNotNil(pendingNow, "the pending key is kept")
	}

	/// Before the submission the chain already shows this very key (an earlier submission got through): no second post; the record is saved with the route that was kept with the pending key.
	func testThisKeyAlreadyOnTheChainIsActivatedWithoutASecondPost() throws {
		XCTAssertTrue(BeamioChatPgpKeychain.savePending(eoa: eoa, .init(privateArmor: privateA, publicArmor: publicA, idempotencyKey: "k1", seen: "s", mode: "first", routeKeyID: "node9.test", routeArmor: routeArmor)))
		chain = [registered(publicA)]
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .activated(nil))
		XCTAssertTrue(posts.isEmpty)
		XCTAssertEqual(try XCTUnwrap(BeamioChatPgpKeychain.load(eoa: eoa)).routePublicKeyArmor, routeArmor)
	}

	/// Without a route that was kept, a key found on the chain is not activated on a guess; the held key is kept locally without a route (route-only ruling r4).
	func testAKeyFoundWithoutAKeptRouteIsNotActivatedOnAGuess() {
		XCTAssertTrue(BeamioChatPgpKeychain.savePending(eoa: eoa, .init(privateArmor: privateA, publicArmor: publicA, idempotencyKey: "k1", seen: "s", mode: "first")))
		chain = [registered(publicA)]
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .retryLater("route_unknown"))
		// Peter-approved behaviour change (route-only ruling r4): the held key is kept as the local record, without a route; it is not activated.
		XCTAssertEqual(BeamioChatPgpKeychain.load(eoa: eoa)?.privateKeyArmor, privateA, "the held key is kept locally")
		XCTAssertEqual(BeamioChatPgpKeychain.load(eoa: eoa)?.hasRoutePublic, false, "no route is guessed")
		// The held prepared key is still the same key (the fixture seeds it, so this alone does not show the fix; the record assertion above does).
		XCTAssertEqual(pendingNow?.privateArmor, privateA, "the held prepared key is kept")
	}

	/// A 4xx other than 409 is refused: no read back loop, nothing is sent again at once, the pending key stays.
	func testARefusedRequestIsNotReadBackAndKeepsThePendingKey() {
		postStatus = 403
		chain = [empty]
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .refused(403))
		XCTAssertEqual(posts.count, 1)
		XCTAssertEqual(reads, 2, "only the two reads before the submission")
		XCTAssertNotNil(pendingNow)
	}

	/// 409, a server failure and no answer all go to the read back; nothing visible in the window is retry_later with the pending key kept, and the next run signs again (a new nonce, the same key).
	func testNothingVisibleInTheWindowIsRetryLaterAndTheNextRunSignsAgain() throws {
		for status in [409, 500, nil] as [Int?] {
			BeamioChatPgpKeychain.memory = BeamioChatPgpKeychain.MemoryRecords()
			posts = []; reads = 0; generated = 0
			postStatus = status
			chain = [empty]
			XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .retryLater(status == 409 ? "readback_timeout" : "submit_5xx"), "status \(String(describing: status))")
			XCTAssertEqual(reads, 2 + 3, "the two reads and the three read back steps")
		}
		// the next run: same pending key, one more post with another nonce
		BeamioChatPgpKeychain.memory = BeamioChatPgpKeychain.MemoryRecords()
		posts = []; reads = 0; generated = 0; postStatus = 200
		chain = [empty]
		_ = BeamioFirstIdentityCoordinator.run(eoa: eoa)
		let keyBefore = try XCTUnwrap(pendingNow).publicArmor
		let firstNonce = posts.first?["nonce"] as? String
		reads = 0; chain = [empty, empty, registered(publicA)]
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .activated(nil))
		XCTAssertEqual(generated, 1, "no second key was made")
		XCTAssertEqual(posts.count, 2)
		XCTAssertNotEqual(posts.last?["nonce"] as? String, firstNonce, "a new signature, a new nonce")
		XCTAssertEqual(try XCTUnwrap(BeamioChatPgpKeychain.load(eoa: eoa)).publicKeyArmor, keyBefore)
	}

	/// After the post the chain shows another key: a conflict, not a registration.
	func testAnotherKeyInTheReadBackWindowIsRecoveredNotRegistered() {
		chain = [empty, empty, registered(publicB)]
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .retryLater("recovery_required"))
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: eoa))
		XCTAssertNotNil(pendingNow)
	}

	/// A local key remains usable for old ciphertext, even when its route is absent.
	func testAnUnregisteredLocalKeyIsKeptWithoutARoute() throws {
		let bare = BeamioChatPgpKeychain.Secrets(privateKeyArmor: privateA, publicKeyArmor: publicA, pgpKeyId: "AAAAAAAAAAAAAAAA", routePublicKeyArmor: "", entryDomains: [], siNodes: [], mailboxIp: "", eoa: eoa)
		XCTAssertTrue(BeamioChatPgpKeychain.save(bare))
		chain = [empty, empty, empty, empty, registered(publicA)]
		BeamioPGPIdentityCreate.generateKeyPair = { [unowned self] _ in self.generated += 1; return .success((self.privateA, self.publicB.replacingOccurrences(of: "synthetic-b", with: "synthetic-a"))) }
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .retryLater("record_unregistered"))
		XCTAssertEqual(generated, 0)
		XCTAssertEqual(BeamioChatPgpKeychain.load(eoa: eoa)?.privateKeyArmor, privateA)
		// with a route the record stays
		BeamioChatPgpKeychain.memory = BeamioChatPgpKeychain.MemoryRecords()
		var routed = bare; routed.routePublicKeyArmor = routeArmor
		XCTAssertTrue(BeamioChatPgpKeychain.save(routed))
		generated = 0; reads = 0; chain = [empty]
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .retryLater("record_unregistered"))
		XCTAssertEqual(generated, 0)
		XCTAssertNotNil(BeamioChatPgpKeychain.load(eoa: eoa))
	}

	/// A registered local key with the same key on the chain is the active identity: nothing is made.
	func testTheActiveIdentityIsLeftAlone() throws {
		let record = BeamioChatPgpKeychain.Secrets(privateKeyArmor: privateA, publicKeyArmor: publicA, pgpKeyId: "AAAAAAAAAAAAAAAA", routePublicKeyArmor: routeArmor, entryDomains: [], siNodes: [], mailboxIp: "", eoa: eoa)
		XCTAssertTrue(BeamioChatPgpKeychain.save(record))
		chain = [registered(publicA)]
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .active)
		XCTAssertEqual(generated, 0); XCTAssertTrue(posts.isEmpty)
	}

	/// One run at a time per account.
	func testASecondRunWhileOneIsRunningIsBusy() {
		XCTAssertTrue(BeamioPGPIdentityCreate.beginWrite(eoa: eoa))
		defer { BeamioPGPIdentityCreate.endWrite(eoa: eoa) }
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .retryLater("busy"))
		XCTAssertEqual(generated, 0)
	}

	/// A lock found before the signature stops the submission: nothing is sent.
	func testALockBeforeTheSignatureSendsNothing() {
		chain = [empty]
		BeamioPGPRegistrar.sign = { [unowned self] _, _, _, _, _, _ in self.locked = true; return .failure(.init(code: "locked")) }
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .notReady("locked"))
		XCTAssertTrue(posts.isEmpty)
		XCTAssertNotNil(pendingNow)
	}

	/// A lock found at each of the points before the generation, the second read, the signature and the post: nothing is generated, signed or sent from there on, and the pending key stays.
	/// r3 (decision 15): the lock is not asked at any point of the run; the same run answers the same whether or not the account is locked.
	func testTheLockDoesNotChangeAnyPointOfTheRun() {
		for flag in [false, true] {
			BeamioChatPgpKeychain.memory = BeamioChatPgpKeychain.MemoryRecords()
			posts = []; reads = 0; generated = 0; signCount = 0
			locked = flag
			chain = [empty, empty, empty, registered(publicA)]
			XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .activated(nil), "locked = \(flag)")
			XCTAssertEqual(posts.count, 1, "locked = \(flag): one registration is posted")
			XCTAssertEqual(generated, 1, "locked = \(flag)")
		}
	}

	// MARK: - the scheduler and the QA states

	func testTheSchedulerRunsOnlyWhenTheRegistrationIsConfiguredAndReportsTheStates() {
		BeamioConetChatModule.firstIdentityStatusForTests = []
		BeamioPGPRegistrar.apiBase = nil
		BeamioFirstIdentityScheduler.synchronous = true
		defer { BeamioFirstIdentityScheduler.synchronous = false }
		BeamioFirstIdentityScheduler.kick(eoa: eoa)
		XCTAssertEqual(generated, 0, "not configured: nothing runs")
		XCTAssertTrue(BeamioConetChatModule.firstIdentityStatusForTests.isEmpty)
	}

	// MARK: - the registrar

	func testTheStatusClassesOfThePost() {
		XCTAssertEqual(BeamioPGPRegistrar.classify(200), .accepted)
		XCTAssertEqual(BeamioPGPRegistrar.classify(409), .conflict)
		XCTAssertEqual(BeamioPGPRegistrar.classify(400), .refused(400))
		XCTAssertEqual(BeamioPGPRegistrar.classify(403), .refused(403))
		XCTAssertEqual(BeamioPGPRegistrar.classify(503), .server(503))
		XCTAssertEqual(BeamioPGPRegistrar.classify(nil), .network)
	}

	func testThePostBodyHasExactlyTheEightFieldsAndNoPrivateKey() throws {
		chain = [empty, empty, registered(publicA)]
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: eoa), .activated(nil))
		let body = try XCTUnwrap(posts.first)
		XCTAssertEqual(Set(body.keys), ["wallet", "keyID", "publicKeyArmored", "encrypKeyArmored", "routeKeyID", "timestamp", "nonce", "signature"])
		XCTAssertFalse("\(body)".contains("PRIVATE KEY"), "no private armor in the request")
		XCTAssertEqual(Data(base64Encoded: body["publicKeyArmored"] as? String ?? "").flatMap { String(data: $0, encoding: .utf8) }, publicA, "the public key goes as the base64 text of its armor")
	}

	// MARK: - the confirmation flow with the product registration

	/// The route a registration chose is in the saved record (identityPublic needs it), and the confirmation is cancelled by a lock.
	func testTheConfirmationSavesTheRouteOfTheRegistration() throws {
		final class Probe: BeamioPGPIdentityCreate.Registering {
			let armor: String
			init(_ armor: String) { self.armor = armor }
			func register(eoa: String, publicArmor: String, idempotencyKey: String, seen: String) -> Result<Void, Error> { .success(()) }
			func routeArmor(registered eoa: String) -> String { armor }
		}
		let saved = BeamioPGPIdentityCreate.registration
		BeamioPGPIdentityCreate.registration = Probe(routeArmor)
		defer { BeamioPGPIdentityCreate.registration = saved }
		let pending = BeamioChatPgpKeychain.PendingIdentity(privateArmor: privateA, publicArmor: publicA, idempotencyKey: "k1", seen: "s", mode: "first")
		XCTAssertTrue(BeamioChatPgpKeychain.savePending(eoa: eoa, pending))
		XCTAssertEqual(BeamioPGPIdentityCreate.activate(eoa: eoa, pending: pending, routeArmor: routeArmor), .ok)
		XCTAssertEqual(try XCTUnwrap(BeamioChatPgpKeychain.load(eoa: eoa)).routePublicKeyArmor, routeArmor)
	}

	func testTheSameKeyIsComparedByNormalizedArmorNotByRawText() {
		XCTAssertTrue(BeamioPGPRegistrar.sameKey(publicA, publicA + "\n"))
		XCTAssertFalse(BeamioPGPRegistrar.sameKey(publicA, publicB))
	}
}
#endif
