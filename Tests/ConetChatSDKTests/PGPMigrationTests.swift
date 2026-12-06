import XCTest
@testable import ConetChatSDK

/// PGP identity restore for a migrated account. Backup vectors from
/// pgp-backup-compat-vectors.v1.json (P-1, P-2) with their EOA keys. Synthetic data only. Runs with PGP_BACKUP_VECTORS
/// (TEST_RUNNER_ prefix). The identity steps need the X-19 framework, so they run only on iOS builds where it is linked.
final class PGPMigrationTests: XCTestCase {
	/// In-memory native key store (the wallet module's store in tests).
	private final class KeyStore: BeamioChatWalletKeyStoring {
		var keys: [String: Data] = [:]
		var phases: [String: BeamioChatMigrationPhase] = [:]
		func write(eoa: String, key: Data) -> Bool { keys[eoa.lowercased()] = key; return true }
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


	private var savedStore: BeamioChatWalletKeyStoring!

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		BeamioNativeWallet.keyStore = KeyStore()
		BeamioChatPgpKeychain.memory = BeamioChatPgpKeychain.MemoryRecords()
	}

	override func tearDown() {
		BeamioChatPgpKeychain.memory = nil
		BeamioNativeWallet.keyStore = savedStore
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	private func vectors() throws -> [String: Any] {
		guard let path = try VectorFileResolver.path("PGP_BACKUP_VECTORS") else {
			throw XCTSkip("set PGP_BACKUP_VECTORS to interface/protocol/pgp-backup-compat-vectors.v1.json")
		}
		let data = try Data(contentsOf: URL(fileURLWithPath: path))
		return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
	}

	private func hexBytes(_ text: String) -> [UInt8] {
		var out: [UInt8] = []
		var index = text.startIndex
		while index < text.endIndex {
			let next = text.index(index, offsetBy: 2)
			out.append(UInt8(text[index..<next], radix: 16) ?? 0)
			index = next
		}
		return out
	}

	/// Installs the EOA key of positive `index` for its account. The key is the one in the vector's password string.
	/// The restore of an account, inside that account's G2 gate: the restore reads the account key through the wallet function.
	private func restoreAsG2(_ eoa: String, backupBase64: String, oldPublicArmor: String) -> BeamioPGPMigration.Outcome {
		let restoreG2 = WalletG2Gate.enter(account: eoa)
		defer { restoreG2() }
		return BeamioPGPMigration.restore(eoa: eoa, backupBase64: backupBase64, oldPublicArmor: oldPublicArmor)
	}

	private func installAccount(_ index: Int) throws -> (eoa: String, backup: String, password: String, privateArmor: String, publicArmor: String) {
		let root = try vectors()
		let p = try XCTUnwrap((root["positives"] as? [[String: Any]])?[index])
		let eoa = try XCTUnwrap(p["eoa"] as? String)
		let password = try XCTUnwrap(p["passwordString"] as? String)
		let pgp = try XCTUnwrap(p["pgp"] as? [String: Any])
		let backup = try XCTUnwrap((p["backup"] as? [String: Any])?["base64"] as? String)
		let store = BeamioNativeWallet.keyStore as? KeyStore
		store?.keys[eoa.lowercased()] = Data(hexBytes(String(password.dropFirst(2))))
		return (eoa, backup, password, try XCTUnwrap(pgp["privateArmor"] as? String), try XCTUnwrap(pgp["publicArmor"] as? String))
	}
}
