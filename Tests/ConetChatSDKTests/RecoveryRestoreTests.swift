import CryptoKit
import XCTest
@testable import ConetChatSDK

/// Path A of the native recovery (spec.3): the steps with an injected registry and a stand-in KDF. The stand-in is
/// SHA-256 and is NOT argon2id: it exists only to test the pipeline around the KDF (format, hash, decrypt, mnemonic,
/// existing record, write, read-back). The real KDF is pending the dependency decision. The mnemonic is the public test
/// phrase, whose account is 0x9858…; no real credential is used.
final class RecoveryRestoreTests: XCTestCase {
	private let code = "Ab3dE5fG7hJ9kL1mN3pQ5r"        // 22 base62 characters
	private let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private let account = "0x9858effd232b4033e47d90003d41ec34ecaeda94"

	final class MemoryKeyStore: BeamioChatWalletKeyStoring {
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

	/// Test stand-in for argon2id: SHA-256 of the password. NOT the production KDF; it only exercises the pipeline around it.
	struct StandInKDF: BeamioNativeRecovery.KeyDerivation {
		func argon2id(password: [UInt8], salt: [UInt8], m: Int, t: Int, p: Int) -> Result<[UInt8], BeamioNativeRecovery.KeyDerivationError> {
			.success(Array(SHA256.hash(data: Data(password))))
		}
	}

	/// The registry for the pipeline: one record, returned for the path A hash and for any account name (path B reads).
	struct FixedRegistry: BeamioRecoveryRegistryReading {
		var record: String
		func recordByNameHash(_ nameHash: [UInt8]) -> Result<String, Error> { .success(record) }
		func recordByAccountName(_ name: String) -> Result<String, Error> { .success(record) }
		func legacyRecordByAccountName(_ name: String) -> Result<String, Error> { .success("") }
	}

	private var store: MemoryKeyStore!
	private var savedRegistry: BeamioRecoveryRegistryReading?
	private var savedKDF: BeamioNativeRecovery.KeyDerivation?

	override func setUp() {
		super.setUp()
		store = MemoryKeyStore()
		savedRegistry = BeamioNativeRecovery.registry
		savedKDF = BeamioNativeRecovery.keyDerivation
		NativeAccountPointerIsolation.begin()
	}

	override func tearDown() {
		BeamioNativeRecovery.registry = savedRegistry
		BeamioNativeRecovery.keyDerivation = savedKDF
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	/// The `{img, stored}` record, encrypted under the stand-in key for `code`.
	private func record(mnemonic: String = "", code: String, key: [UInt8]? = nil, tamper: Bool = false) throws -> String {
		let phraseText = mnemonic.isEmpty ? phrase : mnemonic
		let phraseBase64 = Data(phraseText.utf8).base64EncodedString()
		let k = key ?? Array(SHA256.hash(data: Data(code.utf8)))
		var sealed = try AES.GCM.seal(Data(phraseBase64.utf8), using: SymmetricKey(data: Data(k))).combined!
		if tamper { sealed[sealed.count - 1] ^= 0x01 }
		let object: [String: Any] = [
			"img": sealed.base64EncodedString(),
			"stored": ["algo": "argon2id", "v": 19, "salt": Data("salt-salt-salt!".utf8).base64EncodedString(), "hash": "synthetic", "m": 8192, "t": 1, "p": 1],
		]
		return try JSONSerialization.data(withJSONObject: object).base64EncodedString()
	}
	final class MemoryAttempts: BeamioNativeRecovery.PinAttemptStoring {
		var failures = 0
		var last: Date?
		func load() -> (failures: Int, lastFailure: Date?) { (failures, last) }
		func save(failures: Int, lastFailure: Date?) {
			self.failures = failures
			last = lastFailure
		}
	}

	/// A record with the given `stored` parameters, the phrase encrypted under `key`.
	private func recordWith(m: Int, t: Int, p: Int, key: [UInt8]) throws -> String {
		let phraseBase64 = Data(phrase.utf8).base64EncodedString()
		let sealed = try AES.GCM.seal(Data(phraseBase64.utf8), using: SymmetricKey(data: Data(key))).combined!
		let object: [String: Any] = [
			"img": sealed.base64EncodedString(),
			"stored": ["algo": "argon2id", "v": 19, "salt": Data("salt-salt-salt!".utf8).base64EncodedString(),
			           "hash": "synthetic", "m": m, "t": t, "p": p],
		]
		return try JSONSerialization.data(withJSONObject: object).base64EncodedString()
	}

	/// the parameter bounds are judged on the record, before any KDF call.
	/// Counts the calls of the KDF: a record out of bounds must never reach it.
	final class CountingKDF: BeamioNativeRecovery.KeyDerivation {
		var calls = 0
		func argon2id(password: [UInt8], salt: [UInt8], m: Int, t: Int, p: Int) -> Result<[UInt8], BeamioNativeRecovery.KeyDerivationError> {
			calls += 1
			return .success(Array(SHA256.hash(data: Data(password))))
		}
	}
}
