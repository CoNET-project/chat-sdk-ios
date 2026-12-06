import Foundation
@testable import ConetChatSDK

/// TK support (stage 2, batch 3c): the `InjectedStore` that `BeamioNativeKeyImportTests` (5b38b38) nests. That test class file stays excluded,
/// so the store is copied here verbatim under the name `NativeKeyImportTestStore`; the moved bodies refer to this name.
final class NativeKeyImportTestStore: BeamioChatWalletKeyStoring {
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
