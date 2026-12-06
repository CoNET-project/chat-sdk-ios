import XCTest
@testable import ConetChatSDK

/// Native key import. Synthetic key 0x11…11 only.
final class BeamioNativeKeyImportTests: XCTestCase {
	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
	}

	/// Store with failure injection for the write and read-back paths.
	final class InjectedStore: BeamioChatWalletKeyStoring {
		func enumerateKeyOwners() -> [String]? { Array(keys.keys) }
		var keys: [String: Data] = [:]
		var failWrite = false
		var corruptReadBack = false
		var deletes = 0
		func write(eoa: String, key: Data) -> Bool {
			if failWrite { return false }
			keys[eoa.lowercased()] = key
			return true
		}
		func read(eoa: String) -> Data? {
			guard let k = keys[eoa.lowercased()] else { return nil }
			return corruptReadBack ? Data(repeating: 0xEE, count: k.count) : k
		}
		func delete(eoa: String) { deletes += 1; keys[eoa.lowercased()] = nil }
		func migrationMarkerExists(eoa: String) -> Bool { false }
		func setMigrationMarker(eoa: String) -> Bool { true }
	}

	private let keyHex = String(repeating: "11", count: 32)
	private let eoa = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"

	override func tearDown() {
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

}
