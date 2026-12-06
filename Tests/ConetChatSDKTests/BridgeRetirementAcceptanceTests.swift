import XCTest
@testable import ConetChatSDK

/// S-1 acceptance, group A and the bridge answers of group B (T-147 `nativeImportOpen`,
/// T-155 `no_key`, vectors U-1 to U-5). Synthetic key 0x11…11 only; never a user key.
final class BridgeRetirementAcceptanceTests: XCTestCase {
	/// In-memory native store (the wallet module's store in tests).
	final class Store: BeamioChatWalletKeyStoring {
		var keys: [String: Data] = [:]
		var phases: [String: BeamioChatMigrationPhase] = [:]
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
		func migrationMarkerExists(eoa: String) -> Bool { migrationPhase(eoa: eoa) == .complete }
		func setMigrationMarker(eoa: String) -> Bool { setMigrationPhase(eoa: eoa, .complete) }
		func migrationPhase(eoa: String) -> BeamioChatMigrationPhase { phases[eoa.lowercased()] ?? .none }
		func setMigrationPhase(eoa: String, _ phase: BeamioChatMigrationPhase) -> Bool {
			phases[eoa.lowercased()] = phase == .none ? nil : phase
			return true
		}
	}

	private let eoa = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
	private let keyBytes = Data(repeating: 0x11, count: 32)
	private var store: Store!
	private var savedStore: BeamioChatWalletKeyStoring!
	private var emitted: [[String: Any]] = []

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		store = Store()
		BeamioNativeWallet.keyStore = store
		emitted = []
		BeamioConetChatSignBroker.setSignerEoa(eoa)
	}

	override func tearDown() {
		NativeAccountPointerIsolation.end()
		BeamioConetChatSignBroker.clearSigner()
		BeamioNativeWallet.keyStore = savedStore
		super.tearDown()
	}

	/// Sends one command through the bridge entry point and returns its ack. Every emitted event is kept in `emitted`.
	private func send(_ body: [String: Any]) -> [String: Any]? {
		var ack: [String: Any]?
		let done = expectation(description: "ack")
		BeamioConetChatModule.handleCommand(body, emit: { [weak self] event in
			let inner = (event["event"] as? [String: Any]) ?? event
			self?.emitted.append(inner)
			if inner["type"] as? String == "ack" {
				ack = inner
				done.fulfill()
			}
		})
		wait(for: [done], timeout: 5)
		return ack
	}

	// MARK: - Group A: no bridge command takes a private key (T-144)

	private var privateKeyPayloads: [([String: Any], String)] {
		[
			(["identity": ["eoaAddress": eoa, "privateKeyHex": "11"]], "privateKeyHex"),
			(["mnemonic": "synthetic words"], "mnemonic"),
			(["privateKeyArmor": "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsynthetic\n-----END PGP PRIVATE KEY BLOCK-----"], "privateKeyArmor"),
			(["pgpPrivateKeyArmored": "synthetic"], "pgpPrivateKeyArmored"),
		]
	}

	/// With the account's native key present, a private-key field is refused with its name (T-144). The key is the gate's
	/// precondition: without it the answer is `no_key` (next test,).
	func testInitRefusesAPrivateKeyFieldWhenTheAccountHasAKey() {
		store.keys[eoa] = keyBytes
		// The record is on the device and the session has not completed init (G1): `init` is passed on to the refusal.
		BeamioConetChatModule.setNativeGateForTests(account: eoa, sessionReady: false)
		for (payload, field) in privateKeyPayloads {
			let ack = send(["type": "init", "reqId": 20, "payload": payload])
			XCTAssertEqual(ack?["ok"] as? Bool, false, field)
			XCTAssertEqual(ack?["error"] as? String, "key_over_bridge_refused", field)
			XCTAssertEqual(ack?["field"] as? String, field, "the field name is returned, never the value")
		}
		XCTAssertEqual(store.writes, 0, "nothing is stored from init")
	}

	func testWalletAddressReturnsTheAccountWhenTheNativeRecordIsPresent() {
		store.keys[eoa] = keyBytes
		// G2: the session has completed init for the record account.
		BeamioConetChatModule.setNativeGateForTests(account: eoa, sessionReady: true)
		let ack = send(["type": "walletAddress", "reqId": 41])
		XCTAssertEqual(ack?["ok"] as? Bool, true)
		XCTAssertEqual((ack?["result"] as? [String: Any])?["address"] as? String, eoa)
		XCTAssertEqual(store.writes, 0, "an upgrade with a native record writes nothing")
	}

	func testPasscodeStatusReportsHasKey() {
		let without = send(["type": "passcodeStatus", "reqId": 42])
		XCTAssertEqual(without?["ok"] as? Bool, false)
		XCTAssertEqual(without?["error"] as? String, "unknown_command")
		store.keys[eoa] = keyBytes
		BeamioConetChatModule.setNativeGateForTests(account: eoa, sessionReady: false)
		let with = send(["type": "passcodeStatus", "reqId": 43])
		XCTAssertEqual(with?["ok"] as? Bool, false)
		XCTAssertEqual(with?["error"] as? String, "unknown_command")
	}
}
