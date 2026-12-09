import Foundation
import XCTest
@testable import ConetChatSDK

/// PY.19 (ruling B): an unreadable report does not latch an established account; it latches only a device whose account is not established.
/// The normal read path answers replicaAnswer for a readable key with no copy, and needs_native_recovery for an unreadable key. Synthetic keys only.
final class ShellEstablishedUnreadableTests: XCTestCase {
	/// The record environment of this test (test builds only). The window entries receive it as an argument.
	private var recordEnv: BeamioShellRecord.Environment?
	private let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private var account = ""
	private var key: [UInt8] = []
	private var savedKeyStore: BeamioChatWalletKeyStoring?

	private final class PageStore: BeamioShellRecord.ShellRecordStore {
		var result: BeamioShellRecord.ShellRecordRead = .absent
		var writes = 0
		func read(account: String) -> BeamioShellRecord.ShellRecordRead { result }
		@discardableResult func write(account: String, _ record: [String: Any]) -> Bool { writes += 1; return true }
		func hasAnyRecord() -> Bool { if case .absent = result { return false }; return true }
	}

	private final class Device: BeamioShellRecord.DeviceStateStore {
		var state = BeamioShellRecord.DeviceState()
		func load() -> BeamioShellRecord.DeviceState { state }
		@discardableResult func update(_ change: (inout BeamioShellRecord.DeviceState) -> Void) -> Bool { change(&state); return true }
	}

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		BeamioShellRecord.setLegacyReportWriteFailed(false)
		guard case .key(let derived) = BeamioMnemonicDerivation.derive(phrase: phrase),
		      let eoa = BeamioNativeEthSigner.address(privateKey: derived)?.lowercased()
		else { fatalError("the test vector does not derive") }
		account = eoa
		key = derived
		savedKeyStore = BeamioNativeWallet.keyStore
	}

	override func tearDown() {
		recordEnv = nil
		BeamioNativeWallet.keyStore = savedKeyStore ?? BeamioPasscodeWalletStore.standard
		BeamioConetChatSignBroker.clearSigner()
		BeamioNativeAccountPointer.clear()
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	private var armor: String { "0x" + key.map { String(format: "%02x", $0) }.joined() }

	/// `withMnemonic`: also the mnemonic item of the account (the phrase of this file derives it). Since the mnemonic ownership rule (Y.163 items 31 and 32) a key alone is no account:
	/// the tests that need the account on the device ask for the mnemonic.
	private func installKey(withMnemonic: Bool = false) {
		let nativeStore = MemoryNativeKeyStore()
		_ = nativeStore.write(eoa: account, key: Data(key))
		if withMnemonic { _ = nativeStore.writeItem(.mnemonic, eoa: account, value: BeamioPwaWalletSync.normalized(phrase)) }
		BeamioNativeWallet.keyStore = nativeStore
	}

	private func environment(_ page: PageStore, device: Device, account: String?) {
		recordEnv = BeamioShellRecord.Environment(
			account: { account }, store: page, device: device, originAllowed: false,
			migrating: { _ in false }, firstRun: { _ in .confirmedAbsent }, locked: { _ in false },
			walletCopyApproved: BeamioShellRecord.walletCopyApproved, gate: { .g2 }, creationMode: { false }
		)
	}

	private func windowRead(_ reqId: Int) -> [String: Any] {
		var out: [String: Any] = [:]
		BeamioWindowWallet.shellRecordRead(["reqId": reqId], trust: .trusted, env: recordEnv) {out = $0 }
		return out
	}

	/// A keychain whose records are locked: the account is named, but no key can be read.
	private final class LockedKeyStore: BeamioChatWalletKeyStoring {
		let inner = MemoryNativeKeyStore()
		func write(eoa: String, key: Data) -> Bool { inner.write(eoa: eoa, key: key) }
		func read(eoa: String) -> Data? { nil }
		func delete(eoa: String) { inner.delete(eoa: eoa) }
		func migrationMarkerExists(eoa: String) -> Bool { false }
		func setMigrationMarker(eoa: String) -> Bool { true }
		func migrationPhase(eoa: String) -> BeamioChatMigrationPhase { .none }
		func setMigrationPhase(eoa: String, _ phase: BeamioChatMigrationPhase) -> Bool { true }
		func keyRecordState(eoa: String) -> BeamioChatWalletKeyRecordState { .present }
		func hasAnyKeyRecord() -> Bool { inner.hasAnyKeyRecord() }
		func enumerateKeyEntries() -> [BeamioChatKeyEntryCheck]? { inner.keys.keys.map { .locked(eoa: $0) } }
		/// The attributes still name the owner while locked: the owner is read without a key.
		func enumerateKeyOwners() -> [String]? { Array(inner.keys.keys) }
		// the mnemonic ownership rule (Y.163 items 31 and 32): the locked record is a valid account by its header
		func enumerateMnemonicCreations() -> [BeamioChatKeyCreation]? { enumerateKeyOwners()?.map { BeamioChatKeyCreation(owner: $0, created: nil) } }
		func mnemonicAccountState(owner: String) -> BeamioMnemonicAccountState { (enumerateKeyOwners() ?? []).contains { $0.lowercased() == owner.lowercased() } ? .valid : .absent }
	}

	/// A store that cannot enumerate its records (fail closed), delegating the rest to a memory store.
	private final class UnenumerableKeyStore: BeamioChatWalletKeyStoring {
		func enumerateKeyOwners() -> [String]? { nil }
		let inner: MemoryNativeKeyStore
		init(inner: MemoryNativeKeyStore) { self.inner = inner }
		func write(eoa: String, key: Data) -> Bool { inner.write(eoa: eoa, key: key) }
		func read(eoa: String) -> Data? { inner.read(eoa: eoa) }
		func delete(eoa: String) { inner.delete(eoa: eoa) }
		func migrationMarkerExists(eoa: String) -> Bool { false }
		func setMigrationMarker(eoa: String) -> Bool { true }
		func migrationPhase(eoa: String) -> BeamioChatMigrationPhase { .none }
		func setMigrationPhase(eoa: String, _ phase: BeamioChatMigrationPhase) -> Bool { true }
		func keyRecordState(eoa: String) -> BeamioChatWalletKeyRecordState { inner.keyRecordState(eoa: eoa) }
		func hasAnyKeyRecord() -> Bool { inner.hasAnyKeyRecord() }
		func enumerateKeyEntries() -> [BeamioChatKeyEntryCheck]? { nil }
	}

	/// A store that counts every key read and every entry check. The timeout judgement must use the attributes only.
	private final class CountingStore: BeamioChatWalletKeyStoring {
		let inner = MemoryNativeKeyStore()
		var reads = 0
		var entryChecks = 0
		var owners: [String]?
		func write(eoa: String, key: Data) -> Bool { inner.write(eoa: eoa, key: key) }
		func read(eoa: String) -> Data? { reads += 1; return inner.read(eoa: eoa) }
		func delete(eoa: String) { inner.delete(eoa: eoa) }
		func migrationMarkerExists(eoa: String) -> Bool { false }
		func setMigrationMarker(eoa: String) -> Bool { true }
		func migrationPhase(eoa: String) -> BeamioChatMigrationPhase { .none }
		func setMigrationPhase(eoa: String, _ phase: BeamioChatMigrationPhase) -> Bool { true }
		func keyRecordState(eoa: String) -> BeamioChatWalletKeyRecordState { .present }
		func hasAnyKeyRecord() -> Bool { inner.hasAnyKeyRecord() }
		func enumerateKeyEntries() -> [BeamioChatKeyEntryCheck]? { entryChecks += 1; return nil }
		func enumerateKeyOwners() -> [String]? { owners }
		// the mnemonic ownership rule (Y.163 items 31 and 32): the account list is the owners; listing is not a key read and is not counted
		func enumerateMnemonicCreations() -> [BeamioChatKeyCreation]? { owners?.map { BeamioChatKeyCreation(owner: $0, created: nil) } }
		func mnemonicAccountState(owner: String) -> BeamioMnemonicAccountState { (owners ?? []).contains { $0.lowercased() == owner.lowercased() } ? .valid : .absent }
	}

	///: the timeout judgement, with the product keychain store, does not reach the key-record entry checks (no unwrap, no blob read).
	func testTheTimeoutJudgementWithTheProductStoreReachesNoEntryCheck() {
		let savedStore = BeamioNativeWallet.keyStore
		BeamioNativeWallet.keyStore = BeamioPasscodeWalletStore.standard
		defer { BeamioNativeWallet.keyStore = savedStore ?? BeamioPasscodeWalletStore.standard }
		BeamioKeychainCounters.reset()
		let page = PageStore()
		page.result = .record(["rev": 1, "schemaVersion": 2, "profiles": [["keyID": account, "privateKeyArmor": armor]]])
		_ = BeamioShellRecord.pageCopyState(eoa: account, store: page)
		XCTAssertEqual(BeamioKeychainCounters.entryChecks, 0, "no key record is checked on the timeout path")
		XCTAssertEqual(BeamioKeychainCounters.entryEnumerations, 0, "the entry enumeration is not used on the timeout path")
	}
}
