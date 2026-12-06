import XCTest
@testable import ConetChatSDK

/// The silent cleanup core (v193 section 213.5, eight cases; v196 ack shape; vector accountCleanupOld v3). The command is registered (AccountCleanupCommandTests drive it through the bridge).
/// Synthetic accounts only.
final class AccountCleanupTests: XCTestCase {
	private let new = "0x1111111111111111111111111111111111111111"
	private let old = "0x2222222222222222222222222222222222222222"
	private var store: Set<String> = []   // "owner|name"
	private var deleteCalls = 0
	private var failDelete: Set<String> = []

	private func env(gate: Bool = true, pointer: String? = nil, derived: String?? = nil, newState: BeamioMnemonicAccountState = .valid,
	                 newRecord: BeamioChatWalletKeyRecordState = .present, accounts: [String]?? = nil, oldItemsListed: Bool = true) -> BeamioAccountCleanup.Environment {
		BeamioAccountCleanup.Environment(
			gatePassed: { gate },
			activeSnapshot: { (pointer ?? self.new, derived ?? self.new) },
			mnemonicState: { $0 == self.new ? newState : .valid },
			keyRecordState: { $0 == self.new ? newRecord : .present },
			accounts: { accounts ?? [self.new, self.old] },
			itemsOfOldAccount: { owner in
				oldItemsListed ? self.store.filter { $0.hasPrefix(owner + "|") }.map { BeamioAccountCleanup.Item(owner: owner, name: String($0.split(separator: "|")[1])) }.sorted { $0.name < $1.name } : nil
			},
			delete: { item in
				self.deleteCalls += 1
				if self.failDelete.contains(item.name) { return false }
				self.store.remove("\(item.owner)|\(item.name)")
				return true
			}
		)
	}

	private func run(_ e: BeamioAccountCleanup.Environment, key: String? = nil, idem: String = "idem-1") -> BeamioAccountCleanup.Answer {
		BeamioAccountCleanup.run(accountKey: key ?? new, idempotencyKey: idem, env: e)
	}

	override func setUp() { super.setUp(); store = ["\(old)|a", "\(old)|b", "\(new)|keep"]; deleteCalls = 0; failDelete = [] }

	// MARK: passcode items (v204 section 224, v205 section 225)

	private var records: Set<String> = []     // accounts with a passcode record
	private var hardware: Set<String> = []    // accounts with the Keychain fallback part of H (deletable)
	private var seKeys: Set<String> = []      // accounts with a Secure Enclave key (kept: requirement, item 5)
	private var seUnknown = false
	private var staging: [String: Date] = [:] // accounts with a staging copy and its modification time
	private var inProgress: Set<String> = []
	private var hardwareUnknown = false
	private var stagingUnavailable = false
	private var stagingAgeUnknown = false
	private var failHardwareDelete = false
	private let processStart = Date(timeIntervalSince1970: 1_000_000)

	private func passcodeItems() -> BeamioAccountCleanup.PasscodeItems {
		BeamioAccountCleanup.PasscodeItems(
			recordState: { self.records.contains($0) ? .present(Data([1])) : .absent },
			deleteRecord: { self.records.remove($0) },
			hardwareState: { self.hardwareUnknown ? .unknown : (self.hardware.contains($0) ? .present : .absent) },
			deleteHardware: { if !self.failHardwareDelete { self.hardware.remove($0) } },
			stagingState: { self.stagingUnavailable ? .unavailable : (self.staging[$0] != nil ? .present(Data([2])) : .absent) },
			stagingModified: { self.stagingAgeUnknown ? nil : self.staging[$0] },
			deleteStaging: { self.staging[$0] = nil },
			writeInProgress: { self.inProgress.contains($0) },
			processStart: processStart,
			seKeyState: { self.seUnknown ? .unknown : (self.seKeys.contains($0) ? .present : .absent) }
		)
	}

	private func withPasscode() -> BeamioAccountCleanup.Environment {
		var e = env()
		e.passcode = passcodeItems()
		return e
	}

	private func seedPasscode() {
		records = [old, new]; hardware = [old, new]; staging = [:]; inProgress = []
		hardwareUnknown = false; stagingUnavailable = false; failHardwareDelete = false
	}

	/// Every write or delete of a passcode record or staging copy goes through the record store's choke point and sets the marker for the account (all callers listed in
	/// the receipt: BeamioPasscodeVault, BeamioPasscodeSession, BeamioShellPasscode). The test proves the choke point does.
	func testTheRecordStoreSetsTheMarkerOnEveryWriteAndDelete() {
		let saved = BeamioChatWalletTestMemory.items
		BeamioChatWalletTestMemory.items = [:]
		defer { BeamioChatWalletTestMemory.items = saved; BeamioPasscodeWriteMarker.testOnBegin = nil }
		var begun: [String] = []
		BeamioPasscodeWriteMarker.testOnBegin = { begun.append($0) }
		for store in [BeamioPasscodeKeychainRecords.standard, BeamioPasscodeKeychainRecords.staging] {
			begun = []
			XCTAssertTrue(store.writeRecord(eoa: old.uppercased(), Data([1])))
			store.deleteRecord(eoa: old)
			XCTAssertEqual(begun, [old, old], "a write and a delete each set the marker")
			XCTAssertFalse(BeamioPasscodeWriteMarker.isInProgress(old), "and release it")
		}
	}

	/// H of an account: createKey and deleteKey (and the two creators inside createKey) set the account's marker and release it, nested, whatever the keychain answers.
	func testTheHardwareLayerSetsTheSameAccountMarker() {
		let eoa = "0x5555555555555555555555555555555555555555"
		var begun: [String] = []
		BeamioPasscodeWriteMarker.testOnBegin = { begun.append($0) }
		defer { BeamioPasscodeWriteMarker.testOnBegin = nil }
		let hardware = BeamioPasscodeKeychainHardware(seTagPrefix: "com.beamio.test.h.se.", fallbackService: "com.beamio.test.h-fallback")
		_ = hardware.createKey(eoa: eoa)
		XCTAssertGreaterThanOrEqual(begun.count, 2, "createKey and the creator it calls each begin (nested)")
		XCTAssertTrue(begun.allSatisfy { $0 == eoa })
		XCTAssertFalse(BeamioPasscodeWriteMarker.isInProgress(eoa), "released after createKey, whatever it answered")
		begun = []
		hardware.deleteKey(eoa: eoa)
		XCTAssertEqual(begun, [eoa])
		XCTAssertFalse(BeamioPasscodeWriteMarker.isInProgress(eoa))
	}

	/// There is no real-Keychain branch in a test build: with the in-memory items switched off (nil), a write through the test store creates them and the real Keychain gets nothing.
	func testTheTestKeychainStoreNeverFallsThroughToTheRealKeychain() {
		let saved = BeamioChatWalletTestMemory.items
		BeamioChatWalletTestMemory.items = nil
		defer { BeamioChatWalletTestMemory.items = saved }
		let service = "com.beamio.beamio.test-never-real.\(UUID().uuidString)"
		let before = BeamioProductPathGuard.productKeychainFacts()
		let status = BeamioTestKeychainStore.add([
			kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
			kSecAttrAccount as String: "a", kSecValueData as String: Data([1]),
		] as CFDictionary, nil)
		XCTAssertEqual(status, errSecSuccess)
		XCTAssertNotNil(BeamioChatWalletTestMemory.items, "the memory was created, not bypassed")
		XCTAssertNotNil(BeamioChatWalletTestMemory.get(service, "a"))
		let after = BeamioProductPathGuard.productKeychainFacts()
		XCTAssertEqual(before, after, "the real Keychain's product services did not change")
		XCTAssertFalse(after.contains { $0.path.contains(service) }, "nothing of the test item is in the real Keychain")
	}

	/// The guard's facts name keys and services, never a value or an account: no fact path of the real defaults or Keychain carries a value or a raw account name.
	func testTheGuardFactsCarryNoValueAndNoAccountName() {
		for fact in BeamioProductPathGuard.productDefaultsFacts() {
			XCTAssertTrue(fact.path.hasPrefix("defaults:"))
			XCTAssertFalse(fact.path.contains("="), "a defaults fact is the key name only: \(fact.path.prefix(20))")
		}
		for fact in BeamioProductPathGuard.productKeychainFacts() where fact.path.hasPrefix("keychain:com.beamio.beamio.") {
			let account = fact.path.split(separator: "|", maxSplits: 1).last.map(String.init) ?? ""
			XCTAssertEqual(account.count, 8, "the account is a short digest, not its name")
			XCTAssertFalse(account.hasPrefix("0x") && account.count > 8)
		}
	}
}
