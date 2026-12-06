import CryptoKit
import Foundation

/// The mnemonic cipher v3 (finalized section 2): Argon2id (m = 32 MiB, t = 3, p = 1, 32 bytes) of the passcode as UTF-8 bytes gives the AES-256-GCM key;
/// the AAD is `beamio-mnemonic-cipher-v3|argon2id-aes256gcm|<eoa lowercase>`; the envelope carries `v` 3, `mode` passcode, `eoa`, `kdf`, `salt` (16), `iv` (12), `alg`, `ct`
/// (ciphertext plus the 16-byte tag), all standard base64. Neither the key nor the derived output is ever stored with the envelope. The passcode is used only for this
/// call, in memory; nothing here logs a passcode, an envelope or a phrase. The SDK keeps no retry count and no cooldown.
enum BeamioMnemonicCipherV3 {
	static let version = 3
	static let kdfLabel = "argon2id/m=32768/t=3/p=1/dkLen=32"
	static let algorithm = "AES-256-GCM"
	static let aadPrefix = "beamio-mnemonic-cipher-v3|argon2id-aes256gcm|"
	/// V4 (SPEC-v2 section 1.3, D117): no `eoa` field and no address in the AAD; the account is the one the decrypted phrase derives. V3 stays readable.
	static let versionV4 = 4
	static let aadV4 = "beamio-mnemonic-cipher-v4|argon2id-aes256gcm"
	private static let fields: Set<String> = ["v", "mode", "eoa", "kdf", "salt", "iv", "alg", "ct"]
	private static let fieldsV4: Set<String> = ["v", "mode", "kdf", "salt", "iv", "alg", "ct"]

	struct Envelope: Equatable {
		/// 3 or 4 (`versionV4`).
		let version: Int
		/// The account a V3 envelope names (lower case). nil for V4: the account is taken from the decrypted phrase.
		let eoa: String?
		let salt: Data
		let iv: Data
		let ct: Data
		/// The envelope as canonical JSON (sorted keys, only the eight fields): what is stored and returned.
		let canonical: Data
	}

	/// The checks that come before any decryption: version, mode, algorithm, KDF label, the field set, the sizes and the address form. nil: `verify_failed`.
	static func parse(_ object: [String: Any]) -> Envelope? {
		if object["v"] as? Int == versionV4 { return parseV4(object) }
		guard Set(object.keys) == fields, object["v"] as? Int == version, object["mode"] as? String == "passcode",
		      object["alg"] as? String == algorithm, object["kdf"] as? String == kdfLabel,
		      let eoaRaw = object["eoa"] as? String, eoaRaw.count == 42, eoaRaw.hasPrefix("0x") || eoaRaw.hasPrefix("0X"),
		      eoaRaw.dropFirst(2).allSatisfy({ $0.isHexDigit }),
		      let salt = (object["salt"] as? String).flatMap({ Data(base64Encoded: $0) }), salt.count == 16,
		      let iv = (object["iv"] as? String).flatMap({ Data(base64Encoded: $0) }), iv.count == 12,
		      let ct = (object["ct"] as? String).flatMap({ Data(base64Encoded: $0) }), ct.count > 16,
		      let canonical = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
		else { return nil }
		return Envelope(version: version, eoa: eoaRaw.lowercased(), salt: salt, iv: iv, ct: ct, canonical: canonical)
	}

	/// V4 (D117): the same KDF and cipher, the field set without `eoa`. The checks run before any decryption, as for V3.
	private static func parseV4(_ object: [String: Any]) -> Envelope? {
		guard Set(object.keys) == fieldsV4, object["mode"] as? String == "passcode",
		      object["alg"] as? String == algorithm, object["kdf"] as? String == kdfLabel,
		      let salt = (object["salt"] as? String).flatMap({ Data(base64Encoded: $0) }), salt.count == 16,
		      let iv = (object["iv"] as? String).flatMap({ Data(base64Encoded: $0) }), iv.count == 12,
		      let ct = (object["ct"] as? String).flatMap({ Data(base64Encoded: $0) }), ct.count > 16,
		      let canonical = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
		else { return nil }
		return Envelope(version: versionV4, eoa: nil, salt: salt, iv: iv, ct: ct, canonical: canonical)
	}

	enum Opened: Equatable { case ok, unlockFailed, verifyFailed }

	/// Decrypts in memory and checks the address. A wrong passcode, a tampered ciphertext and a wrong AAD are all `unlockFailed` (an AES-GCM authentication failure cannot
	/// tell them apart); a phrase that fails the checksum or derives another address is `verifyFailed`. The plaintext is wiped before returning.
	static func open(_ envelope: Envelope, passcode: [UInt8]) -> Opened {
		var privateKey: [UInt8]?
		let opened = open(envelope, passcode: passcode, privateKey: &privateKey)
		if privateKey != nil { BeamioNativeWallet.wipe(&privateKey!) }
		return opened
	}

	/// The same judgement, and on `ok` the private key of the account the phrase derives (in memory; the caller wipes it).
	static func open(_ envelope: Envelope, passcode: [UInt8], privateKey: inout [UInt8]?) -> Opened {
		var account: String?
		return open(envelope, passcode: passcode, privateKey: &privateKey, account: &account)
	}

	/// The AAD of an envelope: V3 names its account, V4 names none (D117).
	static func aad(_ envelope: Envelope) -> String {
		envelope.version == versionV4 ? aadV4 : aadPrefix + (envelope.eoa ?? "")
	}

	/// D117: the same judgement; on `ok` the private key and the account of the phrase (both in memory; the caller wipes the key).
	static func open(_ envelope: Envelope, passcode: [UInt8], privateKey: inout [UInt8]?, account: inout String?) -> Opened {
		privateKey = nil
		account = nil
		guard case .success(var key) = BeamioArgon2id.deriveV3Key(passcode: passcode, salt: Array(envelope.salt)) else { return .verifyFailed }
		defer { BeamioNativeWallet.wipe(&key) }
		guard let nonce = try? AES.GCM.Nonce(data: envelope.iv),
		      let box = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: envelope.ct.dropLast(16), tag: envelope.ct.suffix(16)),
		      var plain = try? AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: Data(aad(envelope).utf8))
		else { return .unlockFailed }
		defer { BeamioNativeWallet.wipe(&plain) }
		// D117 (SPEC-v2 section 1.3, step 3): the phrase must be a valid mnemonic; the account is the one it derives. No address is compared:
		// the V3 `eoa` only names the AAD, and the record is named by the derived account.
		guard let phrase = String(data: plain, encoding: .utf8), var derived = BeamioPwaWalletSync.derivedAccount(phrase: phrase) else { return .verifyFailed }
		defer { BeamioNativeWallet.wipe(&derived.key) }
		privateKey = [UInt8](derived.key)
		account = derived.eoa
		return .ok
	}

}
