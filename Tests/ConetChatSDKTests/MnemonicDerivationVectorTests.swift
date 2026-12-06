import CryptoKit
import XCTest
@testable import ConetChatSDK

/// mnemonic-derivation-vectors.v1.json: the 14 derivation cases (MD-1 to MD-14)
/// and the 8 recovery-phrase import cases (MI-1 to MI-8). Public BIP-39 test phrases only. Runs with
/// MNEMONIC_DERIVATION_VECTORS=<path to the file>; skipped without it. The expectations are the vector file's, never
/// adjusted to the code. Phrases and keys are not printed by these tests.
final class MnemonicDerivationVectorTests: XCTestCase {
	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
	}

	static let expectedSHA256 = "3ddfa20649b283e8dc40cd054097b19e7648ca28ad82dd94ef4d24fb91136a0d"  // the registry value

	/// In-memory native store with the failure injections of the import vectors (writeFail, readbackFail).
	final class Store: BeamioChatWalletKeyStoring {
		func enumerateKeyOwners() -> [String]? { Array(keys.keys) }
		var keys: [String: Data] = [:]
		var phases: [String: BeamioChatMigrationPhase] = [:]
		var failWrite = false
		var corruptReadBack = false
		func write(eoa: String, key: Data) -> Bool {
			if failWrite { return false }
			keys[eoa.lowercased()] = key
			return true
		}
		func read(eoa: String) -> Data? {
			guard let k = keys[eoa.lowercased()] else { return nil }
			return corruptReadBack ? Data(repeating: 0xEE, count: k.count) : k
		}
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

	private func vectorRoot() throws -> [String: Any] {
		guard let path = ProcessInfo.processInfo.environment["MNEMONIC_DERIVATION_VECTORS"] else {
			throw XCTSkip("set MNEMONIC_DERIVATION_VECTORS to interface/protocol/mnemonic-derivation-vectors.v1.json")
		}
		let data = try Data(contentsOf: URL(fileURLWithPath: path))
		XCTAssertTrue(SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() == Self.expectedSHA256, "vector file sha256 differs from the published value (the digest is not printed, so a failure leaves no digest in the log)")
		return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
	}

	/// The account of a derived key (lower case), or nil for an invalid phrase.
	private func account(of phrase: String) -> (eoa: String, key: [UInt8])? {
		guard case .key(let key) = BeamioMnemonicDerivation.derive(phrase: phrase),
		      let address = BeamioNativeEthSigner.address(privateKey: key)
		else { return nil }
		return (address.lowercased(), key)
	}

	override func tearDown() {
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

}
