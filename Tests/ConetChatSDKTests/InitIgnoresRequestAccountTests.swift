import XCTest
@testable import ConetChatSDK

/// J587 (冷启动唯一变量第 9 条): `init` does not read or compare the request's account, and with no accepted `pwaWalletSync` it answers
/// `not_ready`. Kept in its own file because InitRecordStateGateTests.swift is on the target's exclude list. Synthetic data only.
final class InitIgnoresRequestAccountTests: XCTestCase {
	/// The test store: the record is present when a key is held, and the state follows from it (the default of).
	final class Store: BeamioChatWalletKeyStoring {
		var keys: [String: Data] = [:]
		var writes = 0
		func write(eoa: String, key: Data) -> Bool {
			writes += 1
			keys[eoa.lowercased()] = key
			return true
		}
		func read(eoa: String) -> Data? { keys[eoa.lowercased()] }
		func enumerateKeyOwners() -> [String]? { Array(keys.keys) }
		func delete(eoa: String) { keys[eoa.lowercased()] = nil }
		// Since the mnemonic ownership rule (Y.163 items 31 and 32) the account check lists mnemonic items; this double holds each key's account as a valid one.
		func enumerateMnemonicCreations() -> [BeamioChatKeyCreation]? { enumerateKeyOwners()?.map { BeamioChatKeyCreation(owner: $0, created: nil) } }
		func mnemonicAccountState(owner: String) -> BeamioMnemonicAccountState { (enumerateKeyOwners() ?? []).contains { $0.lowercased() == owner.lowercased() } ? .valid : .absent }
		func migrationMarkerExists(eoa: String) -> Bool { false }
		func setMigrationMarker(eoa: String) -> Bool { true }
	}

	/// A record that exists and cannot be read now: the storage is locked or damaged. `read` returns nothing, and the state is unreadable.
	final class UnreadableStore: BeamioChatWalletKeyStoring {
		func enumerateKeyOwners() -> [String]? { nil }
		var writes = 0
		func write(eoa: String, key: Data) -> Bool {
			writes += 1
			return false
		}
		func read(eoa: String) -> Data? { nil }
		func delete(eoa: String) {}
		func migrationMarkerExists(eoa: String) -> Bool { false }
		func setMigrationMarker(eoa: String) -> Bool { true }
		func keyRecordState(eoa: String) -> BeamioChatWalletKeyRecordState { .unreadable }
	}

	/// The derivation test key (synthetic, public test material) derives this address.
	private let account = "0x9858effd232b4033e47d90003d41ec34ecaeda94"
	private let other = "0x2222222222222222222222222222222222222222"
	private let keyData = Data(AddressPGPChain.bytes(fromHex: "1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727") ?? [])
	private let declared = [BeamioConetChatModule.identityNativeKeysCapability]
	private var savedStore: BeamioChatWalletKeyStoring!
	private var events: [[String: Any]] = []

	override func setUp() {
		super.setUp()
		savedStore = BeamioNativeWallet.keyStore
		NativeAccountPointerIsolation.begin()
		events = []
		BeamioConetChatModule.nativeObserver = { out in self.events.append(out) }
	}

	override func tearDown() {
		BeamioConetChatModule.nativeObserver = nil
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		BeamioNativeWallet.keyStore = savedStore
		BeamioConetChatSignBroker.clearSigner()
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	private func initPayload(_ eoa: String) -> [String: Any] {
		["identity": ["eoaAddress": eoa] as [String: Any]]
	}

	/// The events of one reqId, after the main queue has drained.
	private func answersFor(_ reqId: Int) -> [[String: Any]] {
		let drained = expectation(description: "main queue drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 2)
		return events.compactMap { $0["event"] as? [String: Any] }.filter { $0["reqId"] as? Int == reqId }
	}

	private func errors(_ reqId: Int) -> [String?] {
		answersFor(reqId).filter { $0["type"] as? String == "ack" }.map { $0["error"] as? String }
	}

	private func readyCount(_ reqId: Int) -> Int {
		answersFor(reqId).filter { $0["type"] as? String == "ready" }.count
	}

	/// J587: an `init` payload that names another account, an upper-case account, an identity with no account, or public fields at the top
	/// is not refused and not read. At G2 it is answered for the run's account: `ready` for the session's own account, the session unchanged.
	/// Without a run account the pure judgement answers `not_ready` and does not read the store.
	func testInitIgnoresRequestAccountFields() {
		let upper = "0x" + account.dropFirst(2).uppercased()
		let variants: [(String, [String: Any])] = [
			("other account", initPayload(other)),
			("upper-case account", initPayload(upper)),
			("identity without an account", ["identity": [String: Any]()]),
			("public fields at the top", ["eoa": other, "pgpPublicKeyArmored": "TEST-ONLY-SYNTHETIC"]),
		]
		var reqId = 1120
		for (name, payload) in variants {
			let store = Store()
			BeamioNativeWallet.keyStore = store
			store.keys[account] = keyData
			BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: true)
			let before = BeamioConetChatModule.currentSessionForTests()
			XCTAssertNotNil(before, name)
			BeamioConetChatModule.handleCommand(["type": "init", "reqId": reqId, "payload": payload], emit: { _ in })
			XCTAssertEqual(errors(reqId), [], "\(name): no refusal")
			XCTAssertEqual(readyCount(reqId), 1, "\(name): ready for the run's account, once")
			let after = BeamioConetChatModule.currentSessionForTests()
			XCTAssertTrue(before === after, "\(name): the session is not replaced")
			XCTAssertEqual(after?.eoa, account, "\(name): the session is the run's account")
			XCTAssertEqual(store.writes, 0, "\(name): nothing is written")
			reqId += 1
		}
		let outcome = BeamioConetChatModule.identityProvisionOutcome(
			payload: ["eoa": other], route: .initNested,
			readyFor: { _ in XCTFail("the store is not read without a run account"); return false }
		)
		XCTAssertEqual(outcome["error"] as? String, "not_ready", "the pure judgement has no run account: not_ready, not missing_identity")
	}

	/// J587 (Peter 2026-12-07, 第 9 条 (1)(2) and the wire rule): with no accepted `pwaWalletSync` in this run, `init` answers `not_ready`,
	/// whatever the record holds. Nothing is written and no session starts.
	func testInitWithoutWalletSyncIsNotReady() {
		let store = Store()
		BeamioNativeWallet.keyStore = store
		store.keys[account] = keyData
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: false, synced: false)
		BeamioConetChatModule.handleCommand(["type": "init", "reqId": 1130, "payload": initPayload(account)], emit: { _ in })
		XCTAssertEqual(errors(1130), ["not_ready"], "no run account: not_ready, not no_key or a field code")
		XCTAssertEqual(readyCount(1130), 0)
		XCTAssertEqual(store.writes, 0)
		XCTAssertNil(BeamioConetChatModule.currentSessionForTests())
	}

	/// add1 (D283, supervisor J727): `init` does not adopt the request's PGP public key or route into the session. A new session takes its
	/// public key and route from the SDK's own record only. The request values are synthetic sentinels, and the record here holds none.
	func testInitDoesNotAdoptTheRequestPublicKeysOrRoute() {
		let pgpSentinel = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-REQUEST-PGP-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----"
		let routeSentinel = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-REQUEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----"
		let store = Store()
		BeamioNativeWallet.keyStore = store
		store.keys[account] = keyData
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: false)
		let identity: [String: Any] = [
			"eoaAddress": account,
			"pgpPublicKeyArmored": pgpSentinel,
			"ownRouteArmoredPublicKey": routeSentinel,
		]
		let payload: [String: Any] = [
			"identity": identity,
			"nodes": [["region": "test", "ip_addr": "192.0.2.1"]] as [[String: Any]],
		]
		BeamioConetChatModule.handleCommand(["type": "init", "reqId": 1140, "payload": payload], emit: { _ in })
		_ = answersFor(1140)
		let session = BeamioConetChatModule.currentSessionForTests()
		XCTAssertNotNil(session, "init entered a session")
		XCTAssertNotEqual(session?.pgpPublicKeyArmored, pgpSentinel, "the request's PGP public key is not adopted")
		XCTAssertNotEqual(session?.ownRouteArmoredPublicKey, routeSentinel, "the request's route is not adopted")
	}
}
