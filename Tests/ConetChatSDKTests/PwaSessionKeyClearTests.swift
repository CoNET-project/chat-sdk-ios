import XCTest
@testable import ConetChatSDK

///task a session key that a sync holds in memory is dropped by an account switch, by a logout and by clearIdentity (the pointer names the
/// account). Synthetic BIP-39 test phrases only. Nothing here logs or writes a phrase, a passcode or a key.
/// System reclaim has no code path in this build: no willTerminate or memory-warning handler exists, and the held keys live in process memory only.
final class PwaSessionKeyClearTests: SecurityFakeTestCase {
	private let phraseA = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private let phraseB = "legal winner thank year wave sausage worth useful legal winner thank yellow"
	private var savedStore: BeamioChatWalletKeyStoring?
	private var events: [[String: Any]] = []

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		// The product store (BeamioPasscodeWalletStore) over the Keychain-backed legacy layer, as in the product. The gate reads the mnemonic records
		// through that layer, so a memory double that does not list raw sets would read "no record" (G0). The Keychain is the security fake of this base class.
		let suffix = UUID().uuidString.lowercased()
		BeamioNativeWallet.keyStore = BeamioPasscodeWalletStore(
			records: BeamioPasscodeKeychainRecords(service: "com.beamio.qa.d117c3.records.\(suffix)"),
			hardware: BeamioPasscodeKeychainHardware(seTagPrefix: "com.beamio.qa.d117c3.h.\(suffix).",
			                                         fallbackService: "com.beamio.qa.d117c3.hf.\(suffix)"),
			legacy: BeamioChatWalletKeychainStore(service: "com.beamio.qa.d117c3.legacy.\(suffix)", mnemonicDirectory: ValidTestAccounts.makeTemporaryDirectory()),
			session: BeamioPasscodeSession.shared)
		BeamioPwaWalletSync.restartForTests()
		BeamioCipherUnlock.clear()
		events = []
		BeamioConetChatModule.nativeObserver = { out in self.events.append(out) }
	}

	override func tearDown() {
		BeamioConetChatModule.nativeObserver = nil
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		BeamioConetChatSignBroker.clearSigner()
		BeamioCipherUnlock.clear()
		BeamioNativeWallet.keyStore = savedStore ?? BeamioPasscodeWalletStore.standard
		NativeAccountPointerIsolation.end()
		BeamioPwaWalletSync.restartForTests()
		super.tearDown()
	}

	private func derived(_ phrase: String) throws -> (eoa: String, key: [UInt8]) {
		let value = try XCTUnwrap(BeamioPwaWalletSync.derivedAccount(phrase: phrase))
		return (value.eoa, [UInt8](value.key))
	}

	/// After the clear: no held key, and the account is not judged matched (the stored records do not name it either).
	private func assertDropped(_ eoa: String, _ label: String, file: StaticString = #filePath, line: UInt = #line) {
		XCTAssertFalse(BeamioCipherUnlock.isUnlocked(eoa: eoa), "\(label): the held key is dropped", file: file, line: line)
		XCTAssertNotEqual(BeamioNativeWallet.verifyKeyAccount(eoa: eoa), .matched, "\(label): the account is not judged matched", file: file, line: line)
	}

	private func waitUntil(_ timeout: TimeInterval, _ condition: () -> Bool) -> Bool {
		let deadline = Date().addingTimeInterval(timeout)
		while !condition() && Date() < deadline {
			RunLoop.current.run(until: Date().addingTimeInterval(0.05))
		}
		return condition()
	}

	/// Sends clearIdentity through the command gate and returns its answer once it has come.
	private func clearIdentity(_ reqId: Int) -> [String: Any]? {
		BeamioConetChatModule.handleCommand(["type": "clearIdentity", "reqId": reqId], emit: { _ in })
		let answered = waitUntil(20) {
			self.events.contains { ($0["event"] as? [String: Any])?["reqId"] as? Int == reqId }
		}
		XCTAssertTrue(answered, "clearIdentity answers")
		return events.compactMap { $0["event"] as? [String: Any] }.first { $0["reqId"] as? Int == reqId }
	}

	/// Account switch (`BeamioNativeAccountPointer.set`, the pointer changes): the account left behind loses its held key; the new account keeps its own.
	func testAccountSwitchDropsTheHeldKeyOfTheAccountLeftBehind() throws {
		let a = try derived(phraseA)
		let b = try derived(phraseB)
		BeamioNativeAccountPointer.set(a.eoa)
		BeamioCipherUnlock.hold(eoa: a.eoa, key: a.key)
		BeamioCipherUnlock.hold(eoa: b.eoa, key: b.key)
		BeamioNativeAccountPointer.set(b.eoa)
		assertDropped(a.eoa, "the account left behind")
		XCTAssertTrue(BeamioCipherUnlock.isUnlocked(eoa: b.eoa), "the new account keeps its own held key")
	}

	/// The checked pointer switch (`writeChecked`, the path a sync takes) is the same account switch. The pointer is written before the drop reads it, so the
	/// new account's key survives and the account left behind is dropped.
	func testPointerWriteCheckedSwitchKeepsTheNewAccountsKey() throws {
		let a = try derived(phraseA)
		let b = try derived(phraseB)
		XCTAssertEqual(BeamioNativeAccountPointer.writeChecked(a.eoa), .written)
		BeamioCipherUnlock.hold(eoa: a.eoa, key: a.key)
		BeamioCipherUnlock.hold(eoa: b.eoa, key: b.key)
		XCTAssertEqual(BeamioNativeAccountPointer.writeChecked(b.eoa), .written)
		assertDropped(a.eoa, "the account left behind")
		XCTAssertTrue(BeamioCipherUnlock.isUnlocked(eoa: b.eoa), "the new account keeps its own held key")
	}

	/// Logout (`BeamioNativeAccountPointer.clear` with the pointer set): every held key is dropped, the account pointed at and any other.
	func testLogoutDropsEveryHeldKey() throws {
		let a = try derived(phraseA)
		let b = try derived(phraseB)
		BeamioNativeAccountPointer.set(a.eoa)
		BeamioCipherUnlock.hold(eoa: a.eoa, key: a.key)
		BeamioCipherUnlock.hold(eoa: b.eoa, key: b.key)
		BeamioNativeAccountPointer.clear()
		assertDropped(a.eoa, "the account pointed at")
		assertDropped(b.eoa, "the other account")
	}

	/// clearIdentity at G2 (the pointer names the signer, the record is there, the session is ready): the cleared account's held key is dropped by the wallet delete and by the pointer clear (both log out); the
	/// account is set up as a page sync leaves it: the plain record is written, the pointer names the account and the key is held.
	func testClearIdentityDropsTheHeldKeyOfTheClearedAccount() throws {
		let a = try derived(phraseA)
		let synced = BeamioPwaWalletSync.answer(
			["type": "pwaWalletSync", "reqId": 1611, "phrase": phraseA, "trustedOrigin": true],
			snapshotKnown: true, storageLocked: false)
		XCTAssertEqual(synced["ok"] as? Bool, true, "the sync: \(synced)")
		XCTAssertTrue(BeamioCipherUnlock.isUnlocked(eoa: a.eoa), "the sync holds the key")
		XCTAssertEqual(BeamioNativeAccountPointer.get(), a.eoa, "the sync points the device at the account")
		BeamioConetChatSignBroker.setSignerEoa(a.eoa)
		BeamioConetChatModule.setNativeGateForTests(account: a.eoa, sessionReady: true)
		BeamioRecoveryBackupFlag.confirmRecoveryBackup(eoa: a.eoa)
		defer { BeamioRecoveryBackupFlag.clear(eoa: a.eoa) }
		let answer = clearIdentity(1612)
		XCTAssertEqual(answer?["ok"] as? Bool, true, "clearIdentity is ok: \(String(describing: answer?["error"]))")
		assertDropped(a.eoa, "the cleared account")
	}

	/// ro35 row 9 (the retired session flow): a lock forgets the bundle and every held key. The bundle is present before the lock and absent after it.
	func testLockAllForgetsTheBundleAndTheHeldKey() throws {
		let a = try derived(phraseA)
		BeamioNativeAccountPointer.set(a.eoa)
		BeamioPasscodeSession.shared.install(eoa: a.eoa, bundle: a.key)
		BeamioCipherUnlock.hold(eoa: a.eoa, key: a.key)
		XCTAssertNotNil(BeamioPasscodeSession.shared.bundle(eoa: a.eoa), "the bundle is held before the lock")
		BeamioPasscodeSession.shared.lockAll()
		XCTAssertNil(BeamioPasscodeSession.shared.bundle(eoa: a.eoa), "the lock forgets the bundle")
		assertDropped(a.eoa, "after the lock")
	}
}
