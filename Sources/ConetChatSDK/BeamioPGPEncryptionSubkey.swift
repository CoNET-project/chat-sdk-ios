import CryptoKit
import Foundation

/// The encryption subkey of an armored public key, for the caller key judgement. The PWA takes it from OpenPGP.js `getEncryptionKey()`.
/// This is the same key only when the choice is unambiguous, so the answer is given in that case alone: exactly one subkey, one binding signature
/// (0x18) whose hashed key flags include an encryption flag (0x04 or 0x08), no subkey revocation (0x28), not expired at `now`, a v4 key packet.
/// Every other shape is `notUsable` (deny_mismatch): several subkeys, no subkey, sign-only or missing flags, revoked, expired, version 6, malformed
/// packets. The primary key is Ed25519 (algorithm 22) and the subkey is ECDH (algorithm 18) on Curve25519, the shapes the SDK generates; the binding signature must verify
/// under the primary key (`BeamioPGPBinding`, CryptoKit). One that does not verify is `notUsable` too. A primary key or signature algorithm this device does not verify is invalid (deny_mismatch): the check has two outcomes only, valid and invalid.
extension BeamioPGPFingerprint {
	/// The outcome of the encryption subkey choice: the one usable subkey, or a key that is not usable (deny_mismatch). A binding that does not verify,
	/// and an algorithm this device does not verify, are both not usable.
	enum EncryptionSubkeyResult: Equatable {
		case fingerprint(String)
		case notUsable
	}

	/// The encryption subkey choice with its outcome: the one usable subkey whose binding signature verifies, or a key that is not usable.
	static func encryptionSubkeyResult(armor: String, now: Date = Date()) -> EncryptionSubkeyResult {
		guard let selected = selectedSubkey(armor: armor, now: now) else { return .notUsable }
		switch BeamioPGPBinding.check(primary: selected.primary, subkey: selected.subkey, signature: selected.binding) {
		case .valid: return subkeyAlgorithmIsExperimental(selected.subkey) ? .notUsable : .fingerprint(selected.fingerprint)
		case .invalid: return .notUsable
		}
	}

	/// The v4 fingerprint of the one encryption subkey, 40 lower-case hex, or nil when the result is not `.fingerprint` (see above).
	static func encryptionSubkeyFingerprint(armor: String, now: Date = Date()) -> String? {
		if case .fingerprint(let fingerprint) = encryptionSubkeyResult(armor: armor, now: now) { return fingerprint }
		return nil
	}

	/// The one encryption subkey the shape rules select, before its binding is verified: the primary and subkey bodies, the binding signature, and
	/// the subkey fingerprint. Nil for every shape the rules reject.
	private static func selectedSubkey(armor: String, now: Date) -> (primary: [UInt8], subkey: [UInt8], binding: [UInt8], fingerprint: String)? {
		guard let layout = subkeyLayout(armor: armor) else { return nil }
		let subkeys = layout.subkeys
		guard subkeys.count == 1, let subkey = subkeys.first, subkey.body.first == 4, subkey.body.count >= 6, subkey.body.count <= 0xFFFF,
		      subkey.body[5] == subkeyEcdhAlgorithm, subkeyIsCurve25519(subkey.body)
		else { return nil }
		var binding: [UInt8]?
		for signature in subkey.signatures {
			guard signature.count >= 6, signature[0] == 4 else { return nil }
			switch signature[1] {
			case 0x18:
				guard binding == nil else { return nil }
				binding = signature
			default:
				// a subkey revocation (0x28) or any other signature type on the subkey: not selected
				return nil
			}
		}
		guard let sig = binding, let hashed = subkeyHashedSubpackets(sig),
		      let flags = subkeySubpacket(hashed, type: 27), flags.count >= 1, flags[0] & 0x0C != 0
		else { return nil }
		if subkeyExpiredOrMalformed(body: subkey.body, hashed: hashed, now: now) { return nil }
		var hashedKey = Data([0x99, UInt8(subkey.body.count >> 8), UInt8(subkey.body.count & 0xFF)])
		hashedKey.append(contentsOf: subkey.body)
		let fingerprint = Insecure.SHA1.hash(data: hashedKey).map { String(format: "%02x", $0) }.joined()
		return (layout.primary, subkey.body, sig, fingerprint)
	}

	/// The primary body of an armored key and its subkeys, each with the signatures that follow it. Nil when the armor or the packets are malformed, or the
	/// first packet is not a v4 public key.
	private static func subkeyLayout(armor: String) -> (primary: [UInt8], subkeys: [(body: [UInt8], signatures: [[UInt8]])])? {
		guard let data = subkeyArmorBinary(armor), let packets = subkeyPackets(data),
		      let primary = packets.first, primary.tag == 6, primary.body.first == 4
		else { return nil }
		var subkeys: [(body: [UInt8], signatures: [[UInt8]])] = []
		var collecting = false
		for packet in packets.dropFirst() {
			switch packet.tag {
			case 14:
				subkeys.append((packet.body, []))
				collecting = true
			case 2:
				// A signature belongs to the subkey it follows. After a user ID or any other packet it belongs to nothing counted here.
				if collecting { subkeys[subkeys.count - 1].signatures.append(packet.body) }
			default:
				collecting = false
			}
		}
		return (primary.body, subkeys)
	}

	/// The only subkey algorithm the SDK generates: ECDH (18). Any other subkey algorithm is not usable.
	private static let subkeyEcdhAlgorithm: UInt8 = 18

	/// The OID of Curve25519 as an ECDH key packet writes it, after its length octet (10): 1.3.6.1.4.1.3029.1.5.1 (RFC 6637 §9). The only curve the SDK
	/// generates; any other curve, or an OID of another length or value, is not usable.
	private static let curve25519Oid: [UInt8] = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01]

	/// Whether a subkey body carries the Curve25519 OID: the length octet at index 6 is 10, and the 10 octets after it are the OID. A body too short to hold
	/// the OID is not Curve25519.
	private static func subkeyIsCurve25519(_ body: [UInt8]) -> Bool {
		let start = 7
		guard body.count >= start + curve25519Oid.count, body[6] == UInt8(curve25519Oid.count) else { return false }
		return Array(body[start ..< start + curve25519Oid.count]) == curve25519Oid
	}

	/// The public-key algorithm IDs 100 to 110 are the experimental range: a subkey with one of them is not verified by this device, so it is not usable (deny).
	private static func subkeyAlgorithmIsExperimental(_ body: [UInt8]) -> Bool {
		body.count > 5 && (100 ... 110).contains(body[5])
	}

	/// Whether a subkey is past its key expiry at `now`, or its expiry subpacket is malformed. The expiry counts from the subkey's creation; at or after it the
	/// subkey is no longer usable. A subkey without an expiry subpacket never expires.
	private static func subkeyExpiredOrMalformed(body: [UInt8], hashed: [UInt8], now: Date) -> Bool {
		guard let expiry = subkeySubpacket(hashed, type: 9) else { return false }
		return expiry.count != 4 || subkeyExpired(body: body, hashed: hashed, now: now)
	}

	/// Whether a subkey's key expiry has passed at `now`. The expiry counts from the subkey's creation; no expiry subpacket means it never expires.
	private static func subkeyExpired(body: [UInt8], hashed: [UInt8], now: Date) -> Bool {
		guard let expiry = subkeySubpacket(hashed, type: 9), expiry.count == 4 else { return false }
		let seconds = UInt64(expiry[0]) << 24 | UInt64(expiry[1]) << 16 | UInt64(expiry[2]) << 8 | UInt64(expiry[3])
		let creation = UInt64(body[1]) << 24 | UInt64(body[2]) << 16 | UInt64(body[3]) << 8 | UInt64(body[4])
		return seconds != 0 && Double(creation + seconds) <= now.timeIntervalSince1970
	}

	/// The result of checking every subkey of a key whose primary fingerprint is pinned.
	enum PinnedBindingResult: Equatable {
		case verified
		case notUsable
	}

	/// The check of a key whose primary fingerprint is pinned (§2.5 step 1). The pinned primary does not name the subkey in use, so every subkey is read:
	/// each carries exactly one binding signature (0x18), its only other signature may be a revocation (0x28), and every binding verifies under the primary
	/// key. A malformed structure or a binding that does not verify, on any subkey, is `notUsable`. Expiry and revocation count only for an encryption subkey:
	/// the key passes while at least one encryption subkey is unexpired, unrevoked and bound, and is `notUsable` when there is none. A binding this device
	/// cannot verify is not usable (deny), the same as one that does not verify.
	static func pinnedBindingResult(armor: String, now: Date = Date()) -> PinnedBindingResult {
		guard let layout = subkeyLayout(armor: armor), !layout.subkeys.isEmpty else { return .notUsable }
		var usable = 0
		for subkey in layout.subkeys {
			guard subkey.body.first == 4, subkey.body.count >= 6, subkey.body.count <= 0xFFFF, subkey.body[5] == subkeyEcdhAlgorithm,
			      subkeyIsCurve25519(subkey.body)
			else { return .notUsable }
			var binding: [UInt8]?
			var revoked = false
			for signature in subkey.signatures {
				guard signature.count >= 6, signature[0] == 4 else { return .notUsable }
				switch signature[1] {
				case 0x18:
					guard binding == nil else { return .notUsable }
					binding = signature
				case 0x28:
					revoked = true
				default:
					return .notUsable
				}
			}
			guard let signature = binding, let hashed = subkeyHashedSubpackets(signature) else { return .notUsable }
			// A key expiry of the wrong length is a malformed key, on any subkey.
			if let expiry = subkeySubpacket(hashed, type: 9), expiry.count != 4 { return .notUsable }
			switch BeamioPGPBinding.check(primary: layout.primary, subkey: subkey.body, signature: signature) {
			case .valid: break
			case .invalid: return .notUsable
			}
			// An experimental algorithm is not verified here: not usable, never a pass.
			if subkeyAlgorithmIsExperimental(subkey.body) { return .notUsable }
			// Expiry and revocation decide only for an encryption subkey, the one its binding flags for encryption.
			guard let flags = subkeySubpacket(hashed, type: 27), flags.count >= 1, flags[0] & 0x0C != 0 else { continue }
			if revoked || subkeyExpired(body: subkey.body, hashed: hashed, now: now) { continue }
			usable += 1
		}
		return usable > 0 ? .verified : .notUsable
	}

	/// The packet bytes of a `-----BEGIN PGP PUBLIC KEY BLOCK-----` armor. Headers and the checksum line are skipped; anything else is nil.
	private static func subkeyArmorBinary(_ armor: String) -> [UInt8]? {
		let lines = armor.replacingOccurrences(of: "\r\n", with: "\n").split(separator: "\n", omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
		guard let begin = lines.firstIndex(of: "-----BEGIN PGP PUBLIC KEY BLOCK-----"),
		      let end = lines[(begin + 1)...].firstIndex(of: "-----END PGP PUBLIC KEY BLOCK-----")
		else { return nil }
		var index = begin + 1
		if index < end, lines[index].contains(":") {
			while index < end, !lines[index].isEmpty { index += 1 }
		}
		var text = ""
		for line in lines[index ..< end] where !line.isEmpty && !line.hasPrefix("=") { text += line }
		guard !text.isEmpty, let data = Data(base64Encoded: text) else { return nil }
		return [UInt8](data)
	}

	/// Every packet of a binary key block as (tag, body). Partial body lengths are refused: no key packet uses them.
	private static func subkeyPackets(_ bytes: [UInt8]) -> [(tag: Int, body: [UInt8])]? {
		var out: [(tag: Int, body: [UInt8])] = []
		var pos = 0
		while pos < bytes.count {
			let head = Int(bytes[pos])
			guard head & 0x80 != 0 else { return nil }
			let tag: Int
			let length: Int
			let header: Int
			if head & 0x40 != 0 {
				tag = head & 0x3F
				guard pos + 1 < bytes.count else { return nil }
				let first = Int(bytes[pos + 1])
				if first < 192 {
					length = first
					header = 2
				} else if first < 224 {
					guard pos + 2 < bytes.count else { return nil }
					length = ((first - 192) << 8) + Int(bytes[pos + 2]) + 192
					header = 3
				} else if first == 255 {
					guard pos + 5 < bytes.count else { return nil }
					length = Int(bytes[pos + 2]) << 24 | Int(bytes[pos + 3]) << 16 | Int(bytes[pos + 4]) << 8 | Int(bytes[pos + 5])
					header = 6
				} else {
					return nil
				}
			} else {
				tag = (head >> 2) & 0x0F
				switch head & 0x03 {
				case 0:
					guard pos + 1 < bytes.count else { return nil }
					length = Int(bytes[pos + 1])
					header = 2
				case 1:
					guard pos + 2 < bytes.count else { return nil }
					length = Int(bytes[pos + 1]) << 8 | Int(bytes[pos + 2])
					header = 3
				case 2:
					guard pos + 4 < bytes.count else { return nil }
					length = Int(bytes[pos + 1]) << 24 | Int(bytes[pos + 2]) << 16 | Int(bytes[pos + 3]) << 8 | Int(bytes[pos + 4])
					header = 5
				default:
					return nil
				}
			}
			guard length > 0, pos + header + length <= bytes.count else { return nil }
			out.append((tag, Array(bytes[(pos + header) ..< (pos + header + length)])))
			pos += header + length
		}
		return out
	}

	/// The hashed subpacket area of a v4 signature: version, type, public-key and hash algorithm, a 2-byte length, then the subpackets.
	private static func subkeyHashedSubpackets(_ sig: [UInt8]) -> [UInt8]? {
		guard sig.count >= 6 else { return nil }
		let length = Int(sig[4]) << 8 | Int(sig[5])
		guard sig.count >= 6 + length else { return nil }
		return Array(sig[6 ..< 6 + length])
	}

	/// The data of the first subpacket of `type` in a subpacket area, or nil. Lengths are 1, 2 or 5 octets; the critical bit is masked off the type.
	private static func subkeySubpacket(_ area: [UInt8], type: UInt8) -> [UInt8]? {
		var pos = 0
		while pos < area.count {
			let first = Int(area[pos])
			let length: Int
			let header: Int
			if first < 192 {
				length = first
				header = 1
			} else if first < 255 {
				guard pos + 1 < area.count else { return nil }
				length = ((first - 192) << 8) + Int(area[pos + 1]) + 192
				header = 2
			} else {
				guard pos + 4 < area.count else { return nil }
				length = Int(area[pos + 1]) << 24 | Int(area[pos + 2]) << 16 | Int(area[pos + 3]) << 8 | Int(area[pos + 4])
				header = 5
			}
			guard length >= 1, pos + header + length <= area.count else { return nil }
			if area[pos + header] & 0x7F == type {
				return Array(area[(pos + header + 1) ..< (pos + header + length)])
			}
			pos += header + length
		}
		return nil
	}
}
