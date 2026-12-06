import XCTest
@testable import ConetChatSDK

/// C3 `pgpDecrypt` through the X-19 xcframework (gopenpgp v3.5.2), against openpgp.js 6.3.0 ciphertexts (X-19 interop,
/// 2026-11-13). Runs only where the framework is linked (iOS builds with Vendor/X19.xcframework). Synthetic keys only.
/// Runs with TEST_RUNNER_PGP_INTEROP_VECTORS=<path to pgp-native-interop-vectors.v1.json>; skipped without it.
final class PGPDecryptNativeTests: XCTestCase {
	private func vectors() throws -> [String: Any] {
		guard let path = try VectorFileResolver.path("PGP_INTEROP_VECTORS") else {
			throw XCTSkip("set PGP_INTEROP_VECTORS to the openpgp.js interop vector file")
		}
		let data = try Data(contentsOf: URL(fileURLWithPath: path))
		return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
	}

	/// The recipient key. Accepts the scratch layout (`recipient`) and the interop file layout (`keys.recipient`).
	private func recipientKey(_ root: [String: Any]) throws -> [String: Any] {
		if let recipient = root["recipient"] as? [String: Any] { return recipient }
		let keys = try XCTUnwrap(root["keys"] as? [String: Any])
		return try XCTUnwrap(keys["recipient"] as? [String: Any])
	}

	/// The openpgp.js ciphertext cases. Accepts `jsToNative` (scratch) and `openpgpjsToAndroid`.
	private func jsCases(_ root: [String: Any]) throws -> [[String: Any]] {
		if let cases = root["jsToNative"] as? [[String: Any]] { return cases }
		return try XCTUnwrap(root["openpgpjsToAndroid"] as? [[String: Any]])
	}

	override func setUp() {
		super.setUp()
		BeamioChatPgpKeychain.memory = BeamioChatPgpKeychain.MemoryRecords()
	}

	override func tearDown() {
		BeamioChatPgpKeychain.memory = nil
		super.tearDown()
	}
}
