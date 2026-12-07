import XCTest
@testable import ConetChatSDK

/// The removed key-only processing is absent from the production sources. The scan reads the sources of the run (SdkSourcesRoot). A negative control plants
/// every token in a temporary directory, so an empty result is not a blind scan.
final class KeyOnlyRemovalSourceGuardTests: XCTestCase {
	/// The names of the removed key-only processing. `key_only` is the closed-set value that clearIdentity no longer emits.
	static let forbidden = ["isKeyOnlyAccount", "clearIdentityIsKeyOnly", "storeKeyOnly", "p3ExemptionHolds", "key_only"]

	/// The forbidden tokens found in the Swift files under `root` (recursively), as `file:token` mapped to the count.
	static func hits(under root: URL) throws -> [String: Int] {
		var found: [String: Int] = [:]
		guard let walker = FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil) else {
			throw CocoaError(.fileReadNoSuchFile)
		}
		for case let file as URL in walker where file.pathExtension == "swift" {
			let text = try String(contentsOf: file, encoding: .utf8)
			for token in forbidden {
				let count = text.components(separatedBy: token).count - 1
				if count > 0 { found["\(file.lastPathComponent):\(token)"] = count }
			}
		}
		return found
	}

	func testProductionSourcesCarryNoKeyOnlyToken() throws {
		let module = SdkSourcesRoot.url().appendingPathComponent("ConetChatSDK", isDirectory: true)
		// A root that does not hold the module would make the scan empty and vacuously green.
		XCTAssertTrue(FileManager.default.fileExists(atPath: module.appendingPathComponent("BeamioConetChatModule.swift").path), "the scan root holds the module")
		let found = try Self.hits(under: module)
		XCTAssertEqual(found, [:], "the production sources still name the removed key-only processing")
	}

	/// Negative control: the same scan finds every token once it is planted in a file.
	func testTheScanFindsEveryPlantedToken() throws {
		let dir = FileManager.default.temporaryDirectory.appendingPathComponent("keyonly-guard-\(UUID().uuidString)")
		try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
		defer { try? FileManager.default.removeItem(at: dir) }
		let planted = Self.forbidden.map { "// planted \($0)" }.joined(separator: "\n")
		try planted.write(to: dir.appendingPathComponent("Planted.swift"), atomically: true, encoding: .utf8)
		let found = try Self.hits(under: dir)
		XCTAssertEqual(Set(found.keys), Set(Self.forbidden.map { "Planted.swift:\($0)" }), "the scan finds every planted token")
	}
}
