import CryptoKit
import XCTest
@testable import ConetChatSDK


/// `identity.provision` and `init` against identity-native-keys-vectors.v1 (interface notice, 17th batch). The vector file
/// is read from IDENTITY_VECTORS and its SHA256 is checked. All cases use the declared capability list, because the vectors
/// describe the `identity.native-keys.v1` answer. The production list does not declare it (the PWA and Android have not passed).
final class IdentityVectorTests: XCTestCase {
	private static let expectedSHA = "c34a4a2129c6880dfb8d843bf4145572cb15e074fec98867dfde477136e9063b"
	private let declared = BeamioConetChatProtocol.capabilities + [BeamioConetChatModule.identityNativeKeysCapability]

	private func loadVectors() throws -> [String: Any] {
		guard let path = try VectorFileResolver.path("IDENTITY_VECTORS") else {
			throw XCTSkip("set IDENTITY_VECTORS to interface/protocol/identity-native-keys-vectors.v1.json")
		}
		let data = try Data(contentsOf: URL(fileURLWithPath: path))
		let sha = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
		XCTAssertEqual(sha, Self.expectedSHA, "vector file hash")
		return try Self.parseVectorFile(data)
	}

	/// Foundation's JSON parser drops U+FEFF (a literal one, and the \ufeff escape alike), so the loader moves it to a
	/// placeholder before parsing and restores it in every string and key afterwards. The placeholder (U+E000) must not
	/// occur in the file; the other characters of S (U+200B, U+00A0, U+2028, U+000B, …) survive the parser unchanged.
	static func parseVectorFile(_ data: Data) throws -> [String: Any] {
		let placeholder = Data([0xEE, 0x80, 0x80]) // U+E000
		XCTAssertNil(data.range(of: placeholder), "the vector file must not contain the placeholder U+E000")
		var bytes = data
		bytes = bytes.replacingAll(Data([0xEF, 0xBB, 0xBF]), with: placeholder)                  // literal U+FEFF
		bytes = bytes.replacingAll(Data("\\ufeff".utf8), with: Data("\\ue000".utf8))         // \ufeff escape
		bytes = bytes.replacingAll(Data("\\uFEFF".utf8), with: Data("\\ue000".utf8))         // \uFEFF escape
		let parsed = try JSONSerialization.jsonObject(with: bytes)
		return try XCTUnwrap(restoreBOM(parsed) as? [String: Any])
	}

	private static func restoreBOM(_ value: Any) -> Any {
		if let text = value as? String {
			return text.replacingOccurrences(of: "\u{E000}", with: "\u{FEFF}")
		}
		if let dict = value as? [String: Any] {
			var out: [String: Any] = [:]
			for (key, nested) in dict {
				out[key.replacingOccurrences(of: "\u{E000}", with: "\u{FEFF}")] = restoreBOM(nested)
			}
			return out
		}
		if let list = value as? [Any] {
			return list.map { restoreBOM($0) }
		}
		return value
	}

	/// Whether a loaded value holds the scalar anywhere in a string or key.
	private static func holdsScalar(_ value: Any, _ scalar: UInt32) -> Bool {
		if let text = value as? String { return text.unicodeScalars.contains { $0.value == scalar } }
		if let dict = value as? [String: Any] {
			return dict.keys.contains { $0.unicodeScalars.contains { $0.value == scalar } } || dict.values.contains { holdsScalar($0, scalar) }
		}
		if let list = value as? [Any] { return list.contains { holdsScalar($0, scalar) } }
		return false
	}

	/// The route of a case is decided by its request `command` field (init or provisionIdentity), never by its name. `init` uses the
	/// `init` placement (identity nested under payload.identity); `provisionIdentity` uses the flat placement.
	private func route(for command: String) -> BeamioConetChatModule.IdentityRoute {
		command == "init" ? .initNested : .provision
	}

	/// spec 23.2 public test key P. Test material only.
	private static let publicTestKeyPHex = "78c08ce2d2b3fcc5674235d61587b11daebeb0bd4b44a263b827f0ba7743b0bd"

	private static func publicTestKeyP() -> Data? {
		var out = Data()
		var index = publicTestKeyPHex.startIndex
		while index < publicTestKeyPHex.endIndex {
			let next = publicTestKeyPHex.index(index, offsetBy: 2)
			guard let byte = UInt8(publicTestKeyPHex[index ..< next], radix: 16) else { return nil }
			out.append(byte)
			index = next
		}
		return out
	}
}

private extension Data {
	/// Replaces every occurrence of `pattern` with `replacement`.
	func replacingAll(_ pattern: Data, with replacement: Data) -> Data {
		var out = Data()
		var index = startIndex
		while let found = range(of: pattern, in: index ..< endIndex) {
			out.append(self[index ..< found.lowerBound])
			out.append(replacement)
			index = found.upperBound
		}
		out.append(self[index ..< endIndex])
		return out
	}
}
