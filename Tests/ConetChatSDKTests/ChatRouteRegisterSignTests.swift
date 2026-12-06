import CryptoKit
import XCTest
@testable import ConetChatSDK

/// `chatRouteRegister` vault and signing stage, against chat-route-register-vectors.v1.json
/// (PV-1, PV-2, NR-11, NR-12), chat-route-decision-vectors.v1.json (A ack envelope, B reqId, C password) and
/// pgp-backup-compat-vectors.v1.json (the PGP private armor of PV-1 and PV-2). Synthetic data only. Runs with
/// CHAT_ROUTE_REGISTER_VECTORS, PGP_BACKUP_VECTORS and CHAT_ROUTE_DECISION_VECTORS (TEST_RUNNER_ prefix); skipped without them.
final class ChatRouteRegisterSignTests: XCTestCase {
	static let registerSHA256 = "634d98c25e7339b7dac18b0c97525700176d42b94e2ab3b784bb9b5503f3e5c5"
	static let decisionSHA256 = "a26a24cd"

	/// In-memory vault records and hardware, so that no passcode is set and the host Keychain is not read.
	private final class MemoryRecords: BeamioPasscodeRecordStoring {
		func enumerateRecordOwners() -> [String]? { Array(data.keys) }
		var data: [String: Data] = [:]
		func readRecord(eoa: String) -> Data? { data[eoa.lowercased()] }
		func writeRecord(eoa: String, _ value: Data) -> Bool { data[eoa.lowercased()] = value; return true }
		func deleteRecord(eoa: String) { data[eoa.lowercased()] = nil }
	}

	private final class MemoryHardware: BeamioPasscodeHardwareKeyStoring {
		var isSecureEnclave: Bool { false }
		func hasKey(eoa: String) -> Bool { false }
		func createKey(eoa: String) -> Bool { false }
		func wrap(_ plain: Data, eoa: String, aad: Data) throws -> Data { throw BeamioPasscodeError.hardwareUnavailable }
		func unwrap(_ blob: Data, eoa: String, aad: Data) throws -> Data { throw BeamioPasscodeError.hardwareUnavailable }
		func deleteKey(eoa: String) {}
	}

	private var savedStore: BeamioChatWalletKeyStoring!
	private var savedVault: BeamioPasscodeVault?

	override func setUp() {
		super.setUp()
		savedStore = BeamioNativeWallet.keyStore
		savedVault = BeamioPasscodeSession.shared.vault
		BeamioPasscodeSession.shared.vault = BeamioPasscodeVault(records: MemoryRecords(), hardware: MemoryHardware())
		BeamioPasscodeSession.shared.lockAll()
	}

	override func tearDown() {
		BeamioPasscodeSession.shared.lockAll()
		BeamioPasscodeSession.shared.vault = savedVault
		BeamioNativeWallet.keyStore = savedStore
		super.tearDown()
	}

	/// The bundled copy of each env-named file. `fallback` is the interface path, kept for reference only.
	private static let bundledResource: [String: String] = [
		"CHAT_ROUTE_REGISTER_VECTORS": "chat-route-register-vectors.v1",
		"CHAT_ROUTE_DECISION_VECTORS": "chat-route-decision-vectors.v1",
		"PGP_BACKUP_VECTORS": "pgp-backup-compat-vectors.v1",
	]

	private func load(_ env: String, _ fallback: String) throws -> [String: Any] {
		// The registered digest is checked for every file (BundledVectorFile). The env variable overrides the bundled copy when it is set.
		let resource = try XCTUnwrap(Self.bundledResource[env], "no bundled file for \(env)")
		let data = try BundledVectorFile.data(resource: resource, env: env)
		return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
	}

	private func bytes(hex: String) -> [UInt8] {
		var out: [UInt8] = []
		var index = hex.startIndex
		while index < hex.endIndex {
			let next = hex.index(index, offsetBy: 2)
			out.append(UInt8(hex[index..<next], radix: 16) ?? 0)
			index = next
		}
		return out
	}

	private func decodeBase64Text(_ base64: String) -> String {
		String(data: Data(base64Encoded: base64) ?? Data(), encoding: .utf8) ?? ""
	}

	/// The positive vector `index` (0 = PV-1, 1 = PV-2) as the register stage input, with its PGP record and EOA key.
	private func positive(_ index: Int) throws -> (request: BeamioChatRouteRegister.Request, secrets: BeamioChatPgpKeychain.Secrets,
	                                                 vector: [String: Any], iv: [UInt8], nonce: [UInt8], key: [UInt8]) {
		let register = try load("CHAT_ROUTE_REGISTER_VECTORS", "interface/protocol/chat-route-register-vectors.v1.json")
		let backup = try load("PGP_BACKUP_VECTORS", "interface/protocol/pgp-backup-compat-vectors.v1.json")
		let vector = try XCTUnwrap((register["positives"] as? [[String: Any]])?[index])
		let input = try XCTUnwrap(vector["input"] as? [String: Any])
		let backupPositive = try XCTUnwrap((backup["positives"] as? [[String: Any]])?[index])
		let armor = try XCTUnwrap((backupPositive["pgp"] as? [String: Any])?["privateArmor"] as? String)
		let publicBase64 = try XCTUnwrap(input["publicKeyArmoredBase64"] as? String)
		let request = BeamioChatRouteRegister.Request(
			keyID: input["keyID"] as? String ?? "", publicKeyArmored: publicBase64,
			routeKeyID: input["routeKeyID"] as? String ?? "")
		let wallet = try XCTUnwrap(input["wallet"] as? String)
		let secrets = BeamioChatPgpKeychain.Secrets(
			privateKeyArmor: armor, publicKeyArmor: decodeBase64Text(publicBase64), pgpKeyId: request.keyID,
			routePublicKeyArmor: "", entryDomains: [], siNodes: [], mailboxIp: "", eoa: wallet)
		let key = bytes(hex: String((input["eoaPrivateKeyString"] as? String ?? "").dropFirst(2)))
		let nonceHex = String((input["nonce"] as? String ?? "").dropFirst(2))
		return (request, secrets, vector, bytes(hex: input["backupIvHex"] as? String ?? ""), bytes(hex: nonceHex), key)
	}

	private func installKey(_ key: [UInt8], for wallet: String) {
		let store = BridgeRetirementStore()
		store.keys[wallet.lowercased()] = Data(key)
		BeamioNativeWallet.keyStore = store
	}

	// MARK: - B group: reqId rules

	/// The value of a B case. A case with a `jsonLiteral` is read as JSON text: a literal with a fraction or an exponent is not
	/// an integer literal and is refused, and 2^53−1 is legal. A structured case takes its value as it is.
	static func rawValue(_ c: [String: Any]) -> Any? {
		if c["valueAbsent"] as? Bool == true { return nil }
		guard let literal = c["jsonLiteral"] as? String else { return c["value"] }
		if literal.contains(".") || literal.contains("e") || literal.contains("E") { return nil }
		return (try? JSONSerialization.jsonObject(with: Data(literal.utf8), options: .fragmentsAllowed)) as? NSNumber
	}
}

private extension Result where Failure == BeamioChatRouteRegister.RouteRegisterRefusal {
	var failure: BeamioChatRouteRegister.RouteRegisterRefusal? {
		if case .failure(let refusal) = self { return refusal }
		return nil
	}
}
