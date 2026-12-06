import CryptoKit
import XCTest
@testable import ConetChatSDK

final class ChatRouteRegisterStageTestsIndependent: XCTestCase {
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

	/// Memory records and hardware for a passcode vault, so that the account reads as set (LOCKED when not unlocked).
	private final class MemoryRecords: BeamioPasscodeRecordStoring {
		func enumerateRecordOwners() -> [String]? { Array(data.keys) }
		var data: [String: Data] = [:]
		func readRecord(eoa: String) -> Data? { data[eoa.lowercased()] }
		func writeRecord(eoa: String, _ value: Data) -> Bool { data[eoa.lowercased()] = value; return true }
		func deleteRecord(eoa: String) { data[eoa.lowercased()] = nil }
	}

	private final class MemoryHardware: BeamioPasscodeHardwareKeyStoring {
		var keys: [String: SymmetricKey] = [:]
		var isSecureEnclave: Bool { false }
		func hasKey(eoa: String) -> Bool { keys[eoa.lowercased()] != nil }
		func createKey(eoa: String) -> Bool { keys[eoa.lowercased()] = SymmetricKey(size: .bits256); return true }
		func wrap(_ plain: Data, eoa: String, aad: Data) throws -> Data {
			guard let k = keys[eoa.lowercased()] else { throw BeamioPasscodeError.hardwareUnavailable }
			return try BeamioPasscodeWrap.seal(plain, key: k, aad: aad)
		}
		func unwrap(_ blob: Data, eoa: String, aad: Data) throws -> Data {
			guard let k = keys[eoa.lowercased()] else { throw BeamioPasscodeError.hardwareUnavailable }
			return try BeamioPasscodeWrap.open(blob, key: k, aad: aad)
		}
		func deleteKey(eoa: String) { keys[eoa.lowercased()] = nil }
	}

	private let eoa = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
	private var store: Store!
	private var savedStore: BeamioChatWalletKeyStoring!
	private var savedVault: BeamioPasscodeVault?
	private let session = BeamioPasscodeSession.shared

	/// A well-formed request (the values are synthetic: 3 bytes of base64 and a fixed keyID and route).
	private var valid: [String: Any] {
		[
			"type": "chatRouteRegister", "reqId": 1,
			"keyID": "6629DED57B806861", "publicKeyArmored": "QUJD", "routeKeyID": "SYN-ROUTE-KEYID-0001",
		]
	}

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		store = Store()
		BeamioNativeWallet.keyStore = store
		BeamioConetChatSignBroker.clearSigner()
		savedVault = session.vault
		// An empty in-memory vault: no passcode is set, so the account is not LOCKED and the host Keychain is not read.
		session.vault = BeamioPasscodeVault(records: MemoryRecords(), hardware: MemoryHardware())
		session.lockAll()
	}

	override func tearDown() {
		session.lockAll()
		session.vault = savedVault
		NativeAccountPointerIsolation.end()
		BeamioConetChatSignBroker.clearSigner()
		BeamioNativeWallet.keyStore = savedStore
		super.tearDown()
	}

	// MARK: - The bridge answer (the handler maps.proceed to native_unavailable: the signing stage is not implemented)

	private func send(_ body: [String: Any]) -> [String: Any]? {
		var ack: [String: Any]?
		let done = expectation(description: "ack")
		BeamioConetChatModule.handleCommand(body, emit: { event in
			let inner = (event["event"] as? [String: Any]) ?? event
			if inner["type"] as? String == "ack" {
				ack = inner
				done.fulfill()
			}
		})
		wait(for: [done], timeout: 5)
		return ack
	}

	func testTheBridgeAnswersNoKeyOnAFreshDevice() {
		let ack = send(valid)
		XCTAssertEqual(ack?["ok"] as? Bool, false)
		XCTAssertEqual(ack?["error"] as? String, "no_key")
		XCTAssertNil(ack?["result"])
	}
}
