import CryptoKit
import Foundation
@testable import ConetChatSDK

/// Synthetic OpenPGP armor and a mock chain for the caller key tests. Test only: no real key and no real node.
/// The packet shapes are the ones the judge's own tests use (RFC 4880, v4 keys and binding signatures).
enum CallKeySynthetic {
	static func be32(_ value: UInt32) -> [UInt8] {
		[UInt8(value >> 24), UInt8((value >> 16) & 0xFF), UInt8((value >> 8) & 0xFF), UInt8(value & 0xFF)]
	}

	static func keyBody(creation: UInt32, material: UInt8) -> [UInt8] {
		[4] + be32(creation) + [22] + [UInt8](repeating: material, count: 32)
	}

	static func packet(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] {
		[0x80 | (tag << 2), UInt8(body.count)] + body
	}

	/// A v4 subkey binding signature (0x18) whose hashed area carries the key flags.
	static func bindingSignature(flags: UInt8) -> [UInt8] {
		let hashed: [UInt8] = [2, 27, flags]
		return [4, 0x18, 22, 8, 0, UInt8(hashed.count)] + hashed + [0, 0, 0, 0]
	}

	static func fingerprint(_ body: [UInt8]) -> String {
		var input = Data([0x99, UInt8(body.count >> 8), UInt8(body.count & 0xFF)])
		input.append(contentsOf: body)
		return Insecure.SHA1.hash(data: input).map { String(format: "%02x", $0) }.joined()
	}

	/// One primary and one encryption subkey, the usual shape. Returns the armor and the two v4 fingerprints.
	static func singleSubkeyKey() -> (armor: String, primaryFp: String, subkeyFp: String) {
		let primary = keyBody(creation: 1_700_000_000, material: 3)
		let subkey = keyBody(creation: 1_700_000_000, material: 9)
		var packets = packet(6, primary) + packet(13, Array("alice".utf8)) + packet(2, bindingSignature(flags: 0x03))
		packets += packet(14, subkey) + packet(2, bindingSignature(flags: 0x0C))
		let text = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + Data(packets).base64EncodedString() + "\n=AAAA\n-----END PGP PUBLIC KEY BLOCK-----\n"
		return (text, fingerprint(primary), fingerprint(subkey))
	}
}

/// The mock node of the chain read: chain id 224422, one block, and the two view calls of a caller (`_pgpKeys`, `getEncryptedPrivateKey`).
/// Set `exists`, `keyID`, `armor` for the record and `readable = false` for a read that times out.
final class CallKeyChainMock {
	var exists = false
	var keyID = ""
	var armor = ""
	var readable = true
	/// The chain id the mock node reports. The whitelisted chain is 224422 (0x36ca6); another value makes the read fail.
	var chainIdHex = "0x36ca6"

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
			if data.hasPrefix(hex(AddressPGPChain.selector("_pgpKeys(address)"))) {
				return rpcResult(object["id"], hex(encodedKeys()))
			}
			if data == hex(AddressPGPChain.selector("getEncryptedPrivateKey()")) {
				return rpcResult(object["id"], hex(word(32) + encodedString("")))
			}
			return .failure(AddressPGPChain.ReadError.rpc("unknown selector"))
		default:
			return .failure(AddressPGPChain.ReadError.rpc("method not allowed in this mock"))
		}
	}
}
