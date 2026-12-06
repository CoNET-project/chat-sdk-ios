import Foundation
import XCTest
@testable import ConetChatSDK

// Batch 4 part 2 (verbatim from NativeAccountCreateKeyStore, top-level).
final class NativeAccountCreateKeyStore: BeamioChatMnemonicKeyStoring {
	var mnemonic = TestMnemonicItems()
	func itemState(_ kind: BeamioChatWalletItemKind, eoa: String) -> BeamioChatItemState {
		kind == .key ? (keys[eoa.lowercased()] == nil ? .absent : .present) : mnemonic.itemState(kind, eoa: eoa)
	}
	func writeItem(_ kind: BeamioChatWalletItemKind, eoa: String, value: Data) -> Bool {
		kind == .key ? write(eoa: eoa, key: value) : mnemonic.writeItem(kind, eoa: eoa, value: value)
	}
	func readItem(_ kind: BeamioChatWalletItemKind, eoa: String) -> Data? {
		kind == .key ? read(eoa: eoa) : mnemonic.readItem(kind, eoa: eoa)
	}
	func deleteItem(_ kind: BeamioChatWalletItemKind, eoa: String) -> Bool {
		if kind == .key { delete(eoa: eoa); return keys[eoa.lowercased()] == nil }
		return mnemonic.deleteItem(kind, eoa: eoa)
	}
	func intentOwners() -> [String]? { mnemonic.intentOwners() }
	func mnemonicRecordCreations() -> [BeamioChatKeyCreation]? { mnemonic.mnemonicRecordCreations() }
	func enumerateKeyOwners() -> [String]? { Array(keys.keys) }
	/// Every key held is a valid record for these tests (the vectors of the create tests write well-formed keys).
	func enumerateKeyEntries() -> [BeamioChatKeyEntryCheck]? { keys.keys.map { .valid(eoa: $0) } }
	var keys: [String: Data] = [:]
	var phases: [String: BeamioChatMigrationPhase] = [:]
	var writeFail = false
	var readbackFail = false
	var writes = 0

	func write(eoa: String, key: Data) -> Bool {
		writes += 1
		if writeFail { return false }
		keys[eoa.lowercased()] = key
		return true
	}

	/// With `readbackFail`, the bytes read back differ from the bytes written (step 4).
	func read(eoa: String) -> Data? {
		guard let value = keys[eoa.lowercased()] else { return nil }
		guard readbackFail, !value.isEmpty else { return value }
		var flipped = value
		flipped[flipped.count - 1] ^= 0x01
		return flipped
	}

	func delete(eoa: String) { keys[eoa.lowercased()] = nil }
	// Since the mnemonic ownership rule (Y.163 items 31 and 32) the account check lists mnemonic items; this double holds each key's account as a valid one.
	func enumerateMnemonicCreations() -> [BeamioChatKeyCreation]? { enumerateKeyOwners()?.map { BeamioChatKeyCreation(owner: $0, created: nil) } }
	func mnemonicAccountState(owner: String) -> BeamioMnemonicAccountState { (enumerateKeyOwners() ?? []).contains { $0.lowercased() == owner.lowercased() } ? .valid : .absent }
	func migrationMarkerExists(eoa: String) -> Bool { migrationPhase(eoa: eoa) == .complete }
	func setMigrationMarker(eoa: String) -> Bool { setMigrationPhase(eoa: eoa, .complete) }
	func migrationPhase(eoa: String) -> BeamioChatMigrationPhase { phases[eoa.lowercased()] ?? .none }
	func setMigrationPhase(eoa: String, _ phase: BeamioChatMigrationPhase) -> Bool {
		phases[eoa.lowercased()] = phase == .none ? nil : phase
		return true
	}
}
