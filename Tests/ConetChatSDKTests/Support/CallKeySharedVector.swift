import Foundation
import XCTest

/// Reads cases of the shared call-key vectors v3 by ID, from the bundled copy `Resources/call-key-v3/firstContactChainTrust.v3.json`
/// (copied unchanged from beamio-UI, see that folder's SOURCE.md). Tests read a case from here; a key is never transcribed.
enum CallKeySharedVector {
	/// The case `id` of the bundled shared vector.
	static func caseNamed(_ id: String) throws -> [String: Any] {
		let found = FileManager.default.enumerator(at: Bundle.module.bundleURL, includingPropertiesForKeys: nil)?
			.compactMap { $0 as? URL }
			.first { $0.path.hasSuffix("/call-key-v3/firstContactChainTrust.v3.json") }
		let url = try XCTUnwrap(found, "bundled call-key-v3/firstContactChainTrust.v3.json (bundle: \(Bundle.module.bundlePath))")
		let data = try Data(contentsOf: url)
		let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
		let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
		return try XCTUnwrap(cases.first { $0["id"] as? String == id }, "shared case \(id)")
	}

	/// The armored public key of case `id`, as the vector gives it.
	static func armor(_ id: String) throws -> String {
		let read = try XCTUnwrap(caseNamed(id)["read"] as? [String: Any])
		return try XCTUnwrap(read["publicArmored"] as? String, "publicArmored of shared case \(id)")
	}
}
