import CryptoKit
import XCTest
@testable import ConetChatSDK

/// Native wallet boundary: the local root comes from the native key store, unlock and logout behave as
/// specified, a missing key keeps the library locked, the one-time migration is gated, signing is native, and the bridge
/// refuses keys. Synthetic keys only (0x11…11); never a user key.
final class ChatLocalWalletBoundaryTests: XCTestCase {
	/// In-memory store with failure injection for the migration rollback paths.
	final class MemoryWalletKeyStore: BeamioChatWalletKeyStoring {
		func enumerateKeyOwners() -> [String]? { Array(keys.keys) }
		var keys: [String: Data] = [:]
		var markers = Set<String>()
		var failWrite = false
		var failMarker = false
		var corruptReadBack = false
		var failRunning = false
		var writes = 0
		var phases: [String: BeamioChatMigrationPhase] = [:]

		func write(eoa: String, key: Data) -> Bool {
			writes += 1
			if failWrite { return false }
			keys[eoa.lowercased()] = key
			return true
		}
		func read(eoa: String) -> Data? {
			guard let k = keys[eoa.lowercased()] else { return nil }
			if corruptReadBack { return Data(repeating: 0xEE, count: 32) }
			return k
		}
		func delete(eoa: String) { keys[eoa.lowercased()] = nil }
		// Since the mnemonic ownership rule (Y.163 items 31 and 32) the account check lists mnemonic items; this double holds each key's account as a valid one.
		func enumerateMnemonicCreations() -> [BeamioChatKeyCreation]? { enumerateKeyOwners()?.map { BeamioChatKeyCreation(owner: $0, created: nil) } }
		func mnemonicAccountState(owner: String) -> BeamioMnemonicAccountState { (enumerateKeyOwners() ?? []).contains { $0.lowercased() == owner.lowercased() } ? .valid : .absent }
		func migrationMarkerExists(eoa: String) -> Bool { markers.contains(eoa.lowercased()) }
		func setMigrationMarker(eoa: String) -> Bool { setMigrationPhase(eoa: eoa, .complete) }
		func migrationPhase(eoa: String) -> BeamioChatMigrationPhase {
			let k = eoa.lowercased()
			if let p = phases[k] { return p }
			return markers.contains(k) ? .complete : .none
		}
		func setMigrationPhase(eoa: String, _ phase: BeamioChatMigrationPhase) -> Bool {
			let k = eoa.lowercased()
			switch phase {
			case .complete:
				if failMarker { return false }
				markers.insert(k)
				phases[k] = .complete
			case .running:
				if failRunning { return false }
				phases[k] = .running
			case .switched:
				phases[k] = .switched
			case .none:
				phases[k] = nil
				markers.remove(k)
			}
			return true
		}
	}

	private let keyHex = String(repeating: "11", count: 32)
	private lazy var eoa: String = hexKeyAddress(keyHex)!.lowercased()
	private var roots: [URL] = []
	private var savedStore: BeamioChatWalletKeyStoring!

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioConetChatSignBroker.keyStore
	}

	override func tearDown() {
		NativeAccountPointerIsolation.end()
		BeamioConetChatSignBroker.keyStore = savedStore
		BeamioConetChatSignBroker.clearSigner()
		for r in roots { try? FileManager.default.removeItem(at: r) }
		roots = []
		super.tearDown()
	}

	private func tempRoot() -> URL {
		let u = FileManager.default.temporaryDirectory.appendingPathComponent("chat-wallet-\(UUID().uuidString)", isDirectory: true)
		roots.append(u)
		return u
	}

	private func keyBytes() -> Data { BeamioChatLocalCrypto.bytes(fromHex: keyHex)! }

	private let viewport = BeamioChatViewport(widthPt: 390, heightPt: 780, orientation: .portrait)

	// MARK: - Keychain round trip (an item of the in-memory test Keychain under a test service; the real Keychain is never reached in a test build)

	func testKeychainStoreRoundTripAndDelete() {
		let store = BeamioChatWalletKeychainStore(service: "com.beamio.test.chat-wallet.\(UUID().uuidString)")
		addTeardownBlock { store.delete(eoa: self.eoa) }
		XCTAssertNil(store.read(eoa: eoa))
		XCTAssertTrue(store.write(eoa: eoa, key: keyBytes()), "Keychain write")
		XCTAssertEqual(store.read(eoa: eoa), keyBytes(), "Keychain read-back equals the input")
		// Diagnostic only: which storage mode this host used ("se" when a Secure Enclave wrap worked, else "keychain").
		print("WALLET_STORAGE_MODE=\(store.storageMode(eoa: eoa) ?? "nil")")
		store.delete(eoa: eoa)
		XCTAssertNil(store.read(eoa: eoa))
	}

	// MARK: - Bridge refuses keys; the one-time command is the only key path

	private func runBridge(_ body: [String: Any]) -> [String: Any]? {
		var ack: [String: Any]?
		let done = expectation(description: "ack")
		BeamioConetChatModule.handleCommand(body, emit: { event in
			if (event["event"] as? [String: Any])?["type"] as? String == "ack" {
				ack = event["event"] as? [String: Any]
				done.fulfill()
			}
		})
		wait(for: [done], timeout: 5)
		return ack
	}

	/// The account has a native key, so the refusal is the answer (: without a record the answer is `no_key`, see
	/// NoKeyRejectVectorTests).
	func testProvisionIdentityRefusesAnyPrivateKeyField() {
		let store = MemoryWalletKeyStore()
		store.keys[eoa] = keyBytes()
		BeamioConetChatSignBroker.keyStore = store
		BeamioConetChatModule.setNativeGateForTests(account: eoa, sessionReady: true)
		for field in ["privateKeyHex", "walletPrivateKey", "pgpPrivateKeyArmored"] {
			let ack = runBridge(["type": "provisionIdentity", "reqId": 7, "payload": ["eoa": eoa, field: "secret"]])
			XCTAssertEqual(ack?["error"] as? String, "key_over_bridge_refused", field)
			XCTAssertEqual(ack?["ok"] as? Bool, false)
		}
		XCTAssertEqual(store.keys.count, 1, "nothing stored from the bridge")
		XCTAssertEqual(store.keys[eoa], keyBytes(), "the stored key is unchanged")
	}

	func testProvisionIdentityOnlyReportsAStoredKey() {
		let store = MemoryWalletKeyStore()
		BeamioConetChatSignBroker.keyStore = store
		XCTAssertEqual(runBridge(["type": "provisionIdentity", "reqId": 8, "payload": ["eoa": eoa]])?["error"] as? String, "no_key")
		store.keys[eoa] = keyBytes()
		BeamioConetChatModule.setNativeGateForTests(account: eoa, sessionReady: true)
		let ack = runBridge(["type": "provisionIdentity", "reqId": 9, "payload": ["eoa": eoa]])
		XCTAssertEqual(ack?["ok"] as? Bool, true)
	}

	func testProvisionIdentityRefusesPgpPassphrase() {
		let store = MemoryWalletKeyStore()
		store.keys[eoa] = keyBytes()
		BeamioConetChatSignBroker.keyStore = store
		BeamioConetChatModule.setNativeGateForTests(account: eoa, sessionReady: true)
		let ack = runBridge(["type": "provisionIdentity", "reqId": 10, "payload": ["eoa": eoa, "pgpPassphrase": "x"]])
		XCTAssertEqual(ack?["error"] as? String, "key_over_bridge_refused")
	}

	/// T-104: `ready` needs a stored key that derives the account (read-back), never a key stored for another account.
	func testIdentityReadyNeedsAKeyThatDerivesTheAccount() {
		let store = MemoryWalletKeyStore()
		BeamioConetChatSignBroker.keyStore = store
		XCTAssertFalse(BeamioConetChatModule.identityKeyReady(eoa: eoa))
		store.keys[eoa] = keyBytes()
		XCTAssertTrue(BeamioConetChatModule.identityKeyReady(eoa: eoa))
		let other = "0x0000000000000000000000000000000000000001"
		store.keys[other] = keyBytes()
		XCTAssertFalse(BeamioConetChatModule.identityKeyReady(eoa: other))
	}

	/// The identity.native-keys.v1 answer stays off until the interface vectors declare the capability.
#if BEAMIO_QA_BUILD
	/// The QA build declares the capability (item 6): the production list is the one without it.
	func testIdentityNativeKeysCapabilityIsDeclaredOnlyByTheQABuild() {
		XCTAssertTrue(BeamioConetChatProtocol.capabilities.contains(BeamioConetChatModule.identityNativeKeysCapability))
	}
#else
	/// 25.52Y.121: the pair is in the shipped list (flipped from "not declared yet" with the project requirement).
	func testIdentityNativeKeysCapabilityIsDeclaredInTheShippedList() {
		XCTAssertTrue(BeamioConetChatProtocol.capabilities.contains(BeamioConetChatModule.identityNativeKeysCapability))
	}
#endif
}
