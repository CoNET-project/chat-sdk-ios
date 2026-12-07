import CryptoKit
import Foundation
import Security

/// The check of a subkey binding signature (RFC 4880 §5.2.4, version 4): the primary key signs the primary key packet, the subkey packet and the
/// signature's hashed area. An Ed25519 primary key (EdDSA legacy, as OpenPGP.js makes it) is verified with CryptoKit; an RSA primary key is verified
/// with the system Security framework (PKCS #1 v1.5). The signed input is the digest of the hashed data (SHA-256, SHA-384 or SHA-512), since OpenPGP
/// signs that digest.
///
/// Hashed input, in this order (RFC 4880 §5.2.4): `0x99`, the 2-octet length and the primary key packet body; `0x99`, the 2-octet length and the
/// subkey packet body; the signature's version, type, algorithm, hash, the 2-octet hashed length and the hashed subpackets; then `0x04`, `0xFF` and
/// the 4-octet length of that hashed part.
enum BeamioPGPBinding {
	enum Check: Equatable {
		/// The signature verifies under the primary key.
		case valid
		/// The packets are readable and the algorithms are supported, but the signature does not verify, or a packet is malformed.
		case invalid
		/// An algorithm or hash this device does not verify.
		case unsupported
	}

	/// The primary key body layout: version (1), creation time (4), algorithm 22 (1), the OID (length 9 and the ed25519Legacy OID, 10 octets), then the
	/// public point as an MPI of 263 bits: `0x01 0x07`, the `0x40` prefix and 32 octets. The MPI starts at offset 16.
	private static let ed25519LegacyOID: [UInt8] = [0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01]
	private static let publicPointOffset = 16
	/// The public-key algorithm IDs this device verifies: EdDSA legacy (22) and RSA (1).
	private static let ed25519Algorithm: UInt8 = 22
	private static let rsaAlgorithm: UInt8 = 1

	static func check(primary: [UInt8], subkey: [UInt8], signature: [UInt8]) -> Check {
		// A primary body under the fixed header is not a readable key: it is malformed (invalid, deny), not an algorithm this device lacks.
		guard primary.count >= publicPointOffset else { return .invalid }
		guard primary.count > publicPointOffset, primary[5] == ed25519Algorithm || primary[5] == rsaAlgorithm else { return .unsupported }
		guard primary[5] != ed25519Algorithm || primary[6 ..< 16].elementsEqual(ed25519LegacyOID) else { return .unsupported }
		guard signature.count >= 6, signature[0] == 4 else { return .invalid }
		// A signature made with another algorithm than the primary key's is not a binding of that key: an algorithm this device verifies is invalid here,
		// one it does not verify is unsupported.
		guard signature[2] == primary[5] else { return [ed25519Algorithm, rsaAlgorithm].contains(signature[2]) ? .invalid : .unsupported }
		guard [8, 9, 10].contains(signature[3]) else { return .unsupported }

		let hashedEnd = 6 + (Int(signature[4]) << 8 | Int(signature[5]))
		guard signature.count >= hashedEnd + 2 else { return .invalid }
		let unhashedLength = Int(signature[hashedEnd]) << 8 | Int(signature[hashedEnd + 1])
		let prefixOffset = hashedEnd + 2 + unhashedLength
		let mpiStart = prefixOffset + 2
		let input = hashedInput(primary: primary, subkey: subkey, hashed: Array(signature[0 ..< hashedEnd]))
		guard let digest = digest(algorithm: signature[3], of: input) else { return .unsupported }
		// The two-octet digest prefix (RFC 4880 §5.2.3.2) is the first two octets of the digest. It sits outside the signed values, so it is compared here.
		guard mpiStart <= signature.count, Array(digest.prefix(2)) == Array(signature[prefixOffset ..< mpiStart]) else { return .invalid }
		if primary[5] == rsaAlgorithm {
			return rsaCheck(primary: primary, signature: signature, mpiStart: mpiStart, hash: signature[3], digest: digest)
		}
		guard let r = mpi(signature, at: mpiStart), let s = mpi(signature, at: r.next), s.next == signature.count,
		      let point = publicPoint(primary), let key = try? Curve25519.Signing.PublicKey(rawRepresentation: Data(point))
		else { return .invalid }

		guard r.value.count <= 32, s.value.count <= 32 else { return .invalid }
		let rs = Data(leftPadded(r.value) + leftPadded(s.value))
		return key.isValidSignature(rs, for: digest) ? .valid : .invalid
	}

	/// The RSA case: the signature is one MPI, and the system Security framework verifies it with the primary key's modulus and exponent (PKCS #1 v1.5
	/// over the digest). A key the framework cannot load is unsupported; a signature that does not verify is invalid.
	private static func rsaCheck(primary: [UInt8], signature: [UInt8], mpiStart: Int, hash: UInt8, digest: Data) -> Check {
		guard let modulus = mpi(primary, at: 6), let exponent = mpi(primary, at: modulus.next), exponent.next == primary.count,
		      let s = mpi(signature, at: mpiStart), s.next == signature.count, s.value.count <= modulus.value.count
		else { return .invalid }
		guard let key = rsaPublicKey(modulus: modulus.value, exponent: exponent.value) else { return .unsupported }
		let algorithm: SecKeyAlgorithm
		switch hash {
		case 8: algorithm = .rsaSignatureDigestPKCS1v15SHA256
		case 9: algorithm = .rsaSignatureDigestPKCS1v15SHA384
		default: algorithm = .rsaSignatureDigestPKCS1v15SHA512
		}
		let value = [UInt8](repeating: 0, count: modulus.value.count - s.value.count) + s.value
		return SecKeyVerifySignature(key, algorithm, digest as CFData, Data(value) as CFData, nil) ? .valid : .invalid
	}

	/// The RSA public key as a SecKey, from its PKCS #1 RSAPublicKey structure. Nil when the framework does not load it.
	private static func rsaPublicKey(modulus: [UInt8], exponent: [UInt8]) -> SecKey? {
		let der = derSequence(derInteger(modulus) + derInteger(exponent))
		let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeyClass as String: kSecAttrKeyClassPublic]
		return SecKeyCreateWithData(Data(der) as CFData, attributes as CFDictionary, nil)
	}

	/// A DER SEQUENCE of `content`.
	private static func derSequence(_ content: [UInt8]) -> [UInt8] {
		let tag: [UInt8] = [0x30]
		return tag + derLength(content.count) + content
	}

	/// A DER INTEGER of the unsigned big-endian `value`: leading zeros dropped, and a zero octet in front when the high bit is set.
	private static func derInteger(_ value: [UInt8]) -> [UInt8] {
		var content = Array(value.drop { $0 == 0 })
		if content.isEmpty { content = [0] }
		if content[0] & 0x80 != 0 { content.insert(0, at: 0) }
		let tag: [UInt8] = [0x02]
		return tag + derLength(content.count) + content
	}

	/// A DER length: the short form below 128 octets, otherwise the long form.
	private static func derLength(_ length: Int) -> [UInt8] {
		guard length >= 0x80 else { return [UInt8(length)] }
		var octets: [UInt8] = []
		var rest = length
		while rest > 0 {
			octets.insert(UInt8(rest & 0xFF), at: 0)
			rest >>= 8
		}
		let prefix: UInt8 = 0x80 | UInt8(octets.count)
		return [prefix] + octets
	}

	/// The 32-octet public point of an Ed25519 primary key, or nil when the body is not in that layout.
	private static func publicPoint(_ primary: [UInt8]) -> [UInt8]? {
		guard let mpi = mpi(primary, at: publicPointOffset), mpi.value.count == 33, mpi.value.first == 0x40,
		      mpi.next == primary.count
		else { return nil }
		return Array(mpi.value.dropFirst())
	}

	/// An MPI at `offset`: its value octets and the offset after it, or nil when the octets run past the end or the bit count is not the value's bit
	/// length. The bit count is part of the signature packet but outside the signed data, so a count that does not match is rejected here.
	private static func mpi(_ bytes: [UInt8], at offset: Int) -> (value: [UInt8], next: Int)? {
		guard offset >= 0, offset + 2 <= bytes.count else { return nil }
		let bits = Int(bytes[offset]) << 8 | Int(bytes[offset + 1])
		let length = (bits + 7) / 8
		guard length <= bytes.count, offset + 2 + length <= bytes.count else { return nil }
		let value = Array(bytes[(offset + 2) ..< (offset + 2 + length)])
		guard bitLength(value) == bits else { return nil }
		return (value, offset + 2 + length)
	}

	/// The number of bits up to and including the most significant set bit of `value`; 0 when every octet is zero.
	private static func bitLength(_ value: [UInt8]) -> Int {
		guard let first = value.firstIndex(where: { $0 != 0 }) else { return 0 }
		return (value.count - first - 1) * 8 + (8 - value[first].leadingZeroBitCount)
	}

	/// The 32-octet form of an EdDSA integer, left-padded with zeros. Longer values are not a valid Ed25519 integer.
	private static func leftPadded(_ value: [UInt8]) -> [UInt8] {
		[UInt8](repeating: 0, count: max(0, 32 - value.count)) + value.suffix(32)
	}

	private static func hashedInput(primary: [UInt8], subkey: [UInt8], hashed: [UInt8]) -> [UInt8] {
		var input: [UInt8] = [0x99, UInt8(primary.count >> 8), UInt8(primary.count & 0xFF)] + primary
		input += [0x99, UInt8(subkey.count >> 8), UInt8(subkey.count & 0xFF)] + subkey
		input += hashed
		input += [0x04, 0xFF] + [UInt8(hashed.count >> 24), UInt8((hashed.count >> 16) & 0xFF), UInt8((hashed.count >> 8) & 0xFF), UInt8(hashed.count & 0xFF)]
		return input
	}

	/// The digest for OpenPGP hash IDs 8 (SHA-256), 9 (SHA-384) and 10 (SHA-512). Other IDs have no digest here.
	private static func digest(algorithm: UInt8, of input: [UInt8]) -> Data? {
		switch algorithm {
		case 8: return Data(SHA256.hash(data: Data(input)))
		case 9: return Data(SHA384.hash(data: Data(input)))
		case 10: return Data(SHA512.hash(data: Data(input)))
		default: return nil
		}
	}
}
