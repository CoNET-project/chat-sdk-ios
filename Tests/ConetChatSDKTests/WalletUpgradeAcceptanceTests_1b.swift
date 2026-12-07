import XCTest
@testable import ConetChatSDK

final class WalletUpgradeAcceptanceTestsIndependent: XCTestCase {
	final class Store: BeamioChatWalletKeyStoring {
		func enumerateKeyOwners() -> [String]? { Array(keys.keys) }
		var keys: [String: Data] = [:]
		var phases: [String: BeamioChatMigrationPhase] = [:]
		var writes = 0
		func write(eoa: String, key: Data) -> Bool {
			writes += 1
			keys[eoa.lowercased()] = key
			return true
		}
		func read(eoa: String) -> Data? { keys[eoa.lowercased()] }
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

	private let eoa = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
	private var store: Store!
	private var savedStore: BeamioChatWalletKeyStoring!

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		store = Store()
		BeamioNativeWallet.keyStore = store
	}

	override func tearDown() {
		NativeAccountPointerIsolation.end()
		BeamioNativeWallet.keyStore = savedStore
		super.tearDown()
	}

	/// True only when the native wallet signs for the account.
	private func canSign() -> Bool {
		if case .success(let sig) = BeamioNativeWallet.signEip191(eoa: eoa, message: "acceptance") {
			return sig.hasPrefix("0x")
		}
		return false
	}

	// MARK: - Group: fresh install

	func testFreshInstallIsLockedAndAsksForTheNativeImport() {
		XCTAssertFalse(BeamioNativeWallet.hasKey(eoa: eoa))
		XCTAssertFalse(canSign(), "nothing is signed while locked")
		RemovedImportHostHooks.assertAbsent()
		XCTAssertEqual(store.writes, 0, "the app never creates a key by itself")
	}

	// MARK: - Group: upgrade

	func testUpgradeWithANativeKeyKeepsTheWalletAndWritesNothing() {
		let restoreG2 = WalletG2Gate.enter(account: eoa)
		defer { restoreG2() }
		store.keys[eoa] = Data(repeating: 0x11, count: 32)
		let writes = store.writes
		XCTAssertTrue(BeamioNativeWallet.hasKey(eoa: eoa))
		XCTAssertTrue(canSign(), "the wallet works as before the upgrade")
		RemovedImportHostHooks.assertAbsent()
		XCTAssertEqual(store.writes, writes, "an upgrade with a native key writes nothing to the key store")
	}

	func testUpgradeWithoutANativeKeyStaysLockedAndAsksForTheImport() {
		// The WebView may still hold an old copy. The native side never reads it, so nothing is moved.
		XCTAssertFalse(BeamioNativeWallet.hasKey(eoa: eoa))
		XCTAssertFalse(canSign())
		RemovedImportHostHooks.assertAbsent()
		XCTAssertEqual(store.writes, 0, "nothing is written from the old copy")
		XCTAssertNil(store.keys[eoa])
	}

	// MARK: - Group: native import

	// J395 退役：testImportSuccessUnlocksTheWalletAndNoImportIsAskedAfterwards。以只给私钥后的导入成功为前提；只有私钥的账户不再导入。

	func testMalformedTextIsRefusedWithItsMessageAndStaysLocked() {
		let outcome = BeamioNativeKeyImport.importPrivateKey(text: "not-a-key", expectedEoa: eoa, store: store)
		XCTAssertEqual(outcome, .invalidFormat)
		XCTAssertEqual(BeamioNativeKeyImport.userMessage(for: outcome), "格式不正确")
		XCTAssertNil(store.keys[eoa])
		XCTAssertFalse(canSign())
	}

	func testAKeyForAnotherAccountIsRefusedWithItsMessageAndStaysLocked() {
		let outcome = BeamioNativeKeyImport.importPrivateKey(text: String(repeating: "22", count: 32),
		                                                     expectedEoa: eoa, store: store)
		XCTAssertEqual(outcome, .addressMismatch)
		XCTAssertEqual(BeamioNativeKeyImport.userMessage(for: outcome), "该密钥与当前账号不符")
		XCTAssertNil(store.keys[eoa])
		XCTAssertFalse(canSign())
	}

	// J395 退役：testAnExistingKeyIsNeverOverwrittenByAnImport。以私钥导入的已存在应答为前提；不覆盖的不变式由
	// BeamioNativeKeyImportTests_1b 的守卫用例覆盖（含已有记录的情形）。
	// J395 退役：testAWriteFailureIsShownAsASaveErrorAndStaysLocked。以私钥导入的写入步骤为前提。
	// J395 退役：testAFailedReadBackIsShownAsASaveErrorAndTheWriteIsDeleted。以私钥导入的写入与读回步骤为前提。
}
