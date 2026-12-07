import Foundation
import XCTest

/// Test-only keys for the caller key judgement, read from the shared voice-v4 fixture (`fixtures/test-only-pgp.json`). Those are openpgp.js keys with
/// an Ed25519 primary and a Curve25519 encryption subkey, publicly committed and disposable: never an account key.
/// 本端夹具，非共享向量：这里的角色（cv、cV、ev、eV）不映射到三端共用向量 v3 的任何用例。
enum CallKeyRealFixtures {
	/// The armored public key of the fixture entry with `role` (cv, cV, ev, eV).
	static func publicArmor(role: String) throws -> String {
		let url = try XCTUnwrap(Bundle.module.url(forResource: "test-only-pgp", withExtension: "json", subdirectory: "voice-v4/fixtures"))
		let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
		let keys = try XCTUnwrap(root["keys"] as? [[String: Any]])
		let row = try XCTUnwrap(keys.first(where: { ($0["role"] as? String) == role }))
		return try XCTUnwrap(row["publicKey"] as? String)
	}
}
