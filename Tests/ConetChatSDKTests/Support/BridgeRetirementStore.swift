import Foundation
import XCTest
@testable import ConetChatSDK

// Batch 4 part 2 (verbatim from BridgeRetirementStore, top-level).
final class BridgeRetirementStore: BeamioChatWalletKeyStoring {
	var keys: [String: Data] = [:]
	var phases: [String: BeamioChatMigrationPhase] = [:]
	var writes = 0
	func write(eoa: String, key: Data) -> Bool {
		writes += 1
		keys[eoa.lowercased()] = key
		return true
	}
	func read(eoa: String) -> Data? { keys[eoa.lowercased()] }
	func enumerateKeyOwners() -> [String]? { Array(keys.keys) }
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
