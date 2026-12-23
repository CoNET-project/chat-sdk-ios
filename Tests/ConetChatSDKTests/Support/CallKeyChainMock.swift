import CryptoKit
import Foundation
@testable import ConetChatSDK

/// Synthetic OpenPGP armor and a mock chain for the caller key tests. Test only: no real node. The primary keys are Ed25519 keys from fixed seeds
/// and their binding signatures are real (signed here), so the verifying path runs. The packet shapes are RFC 4880 v4 keys and binding signatures.
/// 临时夹具，三端共用向量 v3 落地后替换。
enum CallKeySynthetic {
	static func be32(_ value: UInt32) -> [UInt8] {
		[UInt8(value >> 24), UInt8((value >> 16) & 0xFF), UInt8((value >> 8) & 0xFF), UInt8(value & 0xFF)]
	}

	/// The Ed25519 public key of the seed made of `material` repeated.
	static func publicKey(material: UInt8) -> Curve25519.Signing.PublicKey {
		try! Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: material, count: 32)).publicKey
	}

	/// A v4 key body: version, creation time, Ed25519 (EdDSA legacy) algorithm, the OID, and the public point as an MPI with the `0x40` prefix.
	static func keyBody(creation: UInt32, material: UInt8, algorithm: UInt8 = 22) -> [UInt8] {
		var body: [UInt8] = [4] + be32(creation)
		if algorithm == 18 {
			// An ECDH subkey on Curve25519 (RFC 6637 §9): the OID with its length octet, the point as an MPI, then the KDF parameters.
			body += [18, 10, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01, 0x01, 0x07, 0x40]
			body += Array(publicKey(material: material).rawRepresentation)
			body += [0x03, 0x01, 0x08, 0x07]
			return body
		}
		body += [algorithm, 9, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01, 0x01, 0x07, 0x40]
		body += Array(publicKey(material: material).rawRepresentation)
		return body
	}

	static func packet(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] {
		[0x80 | (tag << 2), UInt8(body.count)] + body
	}

	/// A v4 subkey binding signature (0x18) whose hashed area carries the key flags.
	static func bindingSignature(flags: UInt8) -> [UInt8] {
		let hashed: [UInt8] = [2, 27, flags]
		return [4, 0x18, 22, 8, 0, UInt8(hashed.count)] + hashed + [0, 0, 0, 0]
	}

	/// An MPI of an unsigned integer as RFC 4880 §3.2 writes it: the bit count is the bit length of the value, and leading zero octets are dropped.
	static func mpi(_ value: [UInt8]) -> [UInt8] {
		let trimmed = Array(value.drop(while: { $0 == 0 }))
		guard let first = trimmed.first else { return [0, 0] }
		let bits = (trimmed.count - 1) * 8 + (8 - first.leadingZeroBitCount)
		return [UInt8(bits >> 8), UInt8(bits & 0xFF)] + trimmed
	}

	/// A binding signature over the primary and subkey bodies, made with the primary key of seed `primaryMaterial`. `header` is the hashed area:
	/// version, type 0x18, Ed25519, SHA-256, the 2-octet hashed length and its subpackets. Returns the whole signature body.
	static func signBinding(header: [UInt8], primaryBody: [UInt8], subkeyBody: [UInt8], signer: Curve25519.Signing.PrivateKey) -> [UInt8] {
		var input: [UInt8] = [0x99, UInt8(primaryBody.count >> 8), UInt8(primaryBody.count & 0xFF)] + primaryBody
		input += [0x99, UInt8(subkeyBody.count >> 8), UInt8(subkeyBody.count & 0xFF)] + subkeyBody
		input += header + [4, 0xFF] + be32(UInt32(header.count))
		let digest = Data(SHA256.hash(data: Data(input)))
		let signature = try! signer.signature(for: digest)
		let rs: [UInt8] = mpi(Array(signature.prefix(32))) + mpi(Array(signature.suffix(32)))
		return header + [0, 0] + Array(digest.prefix(2)) + rs
	}

	/// A signed subkey binding (0x18) carrying the key flags, for the primary key of seed `primaryMaterial`.
	static func signedBinding(flags: UInt8, primaryMaterial: UInt8, primary: [UInt8], subkey: [UInt8]) -> [UInt8] {
		let hashed: [UInt8] = [2, 27, flags]
		let header: [UInt8] = [4, 0x18, 22, 8, 0, UInt8(hashed.count)] + hashed
		let signer = try! Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: primaryMaterial, count: 32))
		return signBinding(header: header, primaryBody: primary, subkeyBody: subkey, signer: signer)
	}

	static func fingerprint(_ body: [UInt8]) -> String {
		var input = Data([0x99, UInt8(body.count >> 8), UInt8(body.count & 0xFF)])
		input.append(contentsOf: body)
		return Insecure.SHA1.hash(data: input).map { String(format: "%02x", $0) }.joined()
	}

	/// One primary and one encryption subkey, the usual shape. Returns the armor and the two v4 fingerprints.
	static func singleSubkeyKey() -> (armor: String, primaryFp: String, subkeyFp: String) {
		let primary = keyBody(creation: 1_700_000_000, material: 3)
		let subkey = keyBody(creation: 1_700_000_000, material: 9, algorithm: 18)
		var packets = packet(6, primary) + packet(13, Array("alice".utf8)) + packet(2, bindingSignature(flags: 0x03))
		packets += packet(14, subkey) + packet(2, signedBinding(flags: 0x0C, primaryMaterial: 3, primary: primary, subkey: subkey))
		let text = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + Data(packets).base64EncodedString() + "\n=AAAA\n-----END PGP PUBLIC KEY BLOCK-----\n"
		return (text, fingerprint(primary), fingerprint(subkey))
	}

	/// The mailbox route of the synthetic caller: a text that carries the public-key armor header, as the route of `searchKey` does. Test only.
	static let routeArmorText = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nsynthetic-route-armor\n-----END PGP PUBLIC KEY BLOCK-----\n"
}

/// The mock node of the chain read: chain id 224422, one block (`0x1f4`), and the view calls of a caller (`_pgpKeys`, `getEncryptedPrivateKey`,
/// `searchKey`). Set `exists`, `keyID`, `armor` for the record and `readable = false` for a read that times out. `routeArmor` is the route `searchKey`
/// answers (nil or empty: no route); `searchKeyFails` makes that call fail. The calls are recorded so a test can check the address and the block.
final class CallKeyChainMock {
	var exists = false
	var keyID = ""
	var armor = ""
	var readable = true
	/// The chain id the mock node reports. The whitelisted chain is 224422 (0x36ca6); another value makes the read fail.
	var chainIdHex = "0x36ca6"
	/// When set, the `_pgpKeys` call answers with this raw result instead of the encoded record (an answer that does not decode).
	var keysAnswer: String?
	/// The mailbox route `searchKey` answers (`routePublicKeyArmored`, as base64 of this text). Nil or empty: the account has no route on chain.
	var routeArmor: String? = CallKeySynthetic.routeArmorText
	/// When true, the `searchKey` call fails with an RPC error.
	var searchKeyFails = false
	/// When set, the `searchKey` call answers with this raw result instead of the encoded route (an answer that does not decode).
	var searchKeyAnswer: String?
	/// The address (40 hex, no prefix) and the block of every `_pgpKeys` call, in order.
	private(set) var keysCalls: [(eoa: String, block: String)] = []
	/// The address (40 hex, no prefix) and the block of every `searchKey` call, in order.
	private(set) var searchKeyCalls: [(eoa: String, block: String)] = []
	/// The two records of the calls are written by requests that run at the same time.
	private let callsLock = NSLock()

	/// Installs the mock as the chain transport. The test saves the previous transport and restores it.
	func install() {
		AddressPGPChain.transport = { [self] _, body in self.answer(body) }
	}

	private func word(_ n: Int) -> [UInt8] {
		[UInt8](repeating: 0, count: 24) + withUnsafeBytes(of: UInt64(n).bigEndian) { Array($0) }
	}

	private func encodedString(_ s: String) -> [UInt8] {
		let data = Array(s.utf8)
		let padded = data + [UInt8](repeating: 0, count: (32 - data.count % 32) % 32)
		return word(data.count) + padded
	}

	private func encodedKeys() -> [UInt8] {
		let s1 = encodedString(exists ? keyID : "")
		let s2 = encodedString(exists ? armor : "")
		let s3 = encodedString("")
		let head = 4 * 32
		let offset2 = head + s1.count
		let offset3 = offset2 + s2.count
		return word(head) + word(offset2) + word(offset3) + word(exists ? 1 : 0) + s1 + s2 + s3
	}

	/// The `searchKey` answer: (userPgpKeyID, userPublicKeyArmored, routePgpKeyID, routePublicKeyArmored as base64, routeOnline).
	private func encodedRoute() -> [UInt8] {
		let present = !(routeArmor ?? "").isEmpty
		let text0 = encodedString("")
		let text1 = encodedString("")
		let text2 = encodedString(present ? "0000000000000000" : "")
		let text3 = encodedString(present ? Data((routeArmor ?? "").utf8).base64EncodedString() : "")
		let head = 5 * 32
		let offset1 = head + text0.count
		let offset2 = offset1 + text1.count
		let offset3 = offset2 + text2.count
		return word(head) + word(offset1) + word(offset2) + word(offset3) + word(1) + text0 + text1 + text2 + text3
	}

	private func hex(_ bytes: [UInt8]) -> String {
		"0x" + bytes.map { String(format: "%02x", $0) }.joined()
	}

	private func rpcResult(_ id: Any?, _ result: Any) -> Result<Data, Error> {
		.success(try! JSONSerialization.data(withJSONObject: ["jsonrpc": "2.0", "id": id ?? 1, "result": result]))
	}

	private func answer(_ body: Data) -> Result<Data, Error> {
		guard let object = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
		      let method = object["method"] as? String
		else {
			return .failure(AddressPGPChain.ReadError.malformed)
		}
		if !readable { return .failure(AddressPGPChain.ReadError.transport("timeout")) }
		switch method {
		case "eth_chainId":
			return rpcResult(object["id"], chainIdHex)
		case "eth_blockNumber":
			return rpcResult(object["id"], "0x1f4")
		case "eth_call":
			let params = object["params"] as? [Any] ?? []
			let call = (params.first as? [String: Any]) ?? [:]
			let data = (call["data"] as? String) ?? ""
			let block = (params.count > 1 ? params[1] as? String : nil) ?? ""
			if data.hasPrefix(hex(AddressPGPChain.selector("_pgpKeys(address)"))) {
				callsLock.lock()
				keysCalls.append((String(data.suffix(40)), block))
				callsLock.unlock()
				return rpcResult(object["id"], keysAnswer ?? hex(encodedKeys()))
			}
			if data == hex(AddressPGPChain.selector("getEncryptedPrivateKey()")) {
				return rpcResult(object["id"], hex(word(32) + encodedString("")))
			}
			if data.hasPrefix(hex(AddressPGPChain.selector("searchKey(address)"))) {
				callsLock.lock()
				searchKeyCalls.append((String(data.suffix(40)), block))
				callsLock.unlock()
				if searchKeyFails { return .failure(AddressPGPChain.ReadError.rpc("searchKey failed")) }
				return rpcResult(object["id"], searchKeyAnswer ?? hex(encodedRoute()))
			}
			return .failure(AddressPGPChain.ReadError.rpc("unknown selector"))
		default:
			return .failure(AddressPGPChain.ReadError.rpc("method not allowed in this mock"))
		}
	}
}
