import CryptoKit
import XCTest
@testable import ConetChatSDK

/// D117c2, SPEC-v2 section 2 steps 5 and 6, section 4 I1. The conditions that refused an envelope write before (the old code) now overwrite: the answer is
/// `updated`. One exception is kept on purpose: a pointer that cannot be confirmed answers `storage_write` and is not rolled back (the record stays).
/// Synthetic phrase and passcode only.
final class PwaCipherWriteRefusalTests: XCTestCase {
	private var store = MemoryNativeKeyStore()
	private var savedStore: BeamioChatWalletKeyStoring?
	private let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private let passcode = "482913"

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		store = MemoryNativeKeyStore()
		BeamioNativeWallet.keyStore = store
		BeamioPwaWalletSync.restartForTests()
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
	}

	override func tearDown() {
		BeamioCipherUnlock.clear()
		BeamioNativeWallet.keyStore = savedStore ?? BeamioPasscodeWalletStore.standard
		NativeAccountPointerIsolation.end()
		BeamioPwaWalletSync.restartForTests()
		super.tearDown()
	}

	/// A V4 envelope of `plain` under `passcode`, the same layout as the product writes.
	private func v4(_ plain: String, passcode: String) throws -> [String: Any] {
		let salt = Data(repeating: 0x07, count: 16)
		let iv = Data(repeating: 0x09, count: 12)
		guard case .success(let key) = BeamioArgon2id.deriveV3Key(passcode: Array(passcode.utf8), salt: Array(salt)) else {
			XCTFail("argon2id derivation failed")
			return [:]
		}
		let sealed = try AES.GCM.seal(Data(plain.utf8), using: SymmetricKey(data: key), nonce: AES.GCM.Nonce(data: iv),
		                              authenticating: Data("beamio-mnemonic-cipher-v4|argon2id-aes256gcm".utf8))
		return ["v": 4, "mode": "passcode", "kdf": "argon2id/m=32768/t=3/p=1/dkLen=32", "salt": salt.base64EncodedString(),
		        "iv": iv.base64EncodedString(), "alg": "AES-256-GCM", "ct": (sealed.ciphertext + sealed.tag).base64EncodedString()]
	}

	private func derivedEoa() throws -> String {
		try XCTUnwrap(BeamioPwaWalletSync.derivedAccount(phrase: phrase)).eoa
	}

	/// The item name of the envelope under the account its phrase derives (the name the write uses).
	private func itemName(_ envelope: [String: Any]) throws -> String {
		BeamioMnemonicSets.cipherItemName(try XCTUnwrap(BeamioMnemonicCipherV3.parse(envelope)), owner: try derivedEoa())
	}

	private func answer(_ envelope: [String: Any], snapshotKnown: Bool = true) -> [String: Any] {
		BeamioPwaWalletSync.answer(["type": "pwaWalletSync", "reqId": 61, "cipher": envelope, "passcode": passcode, "trustedOrigin": true],
		                           snapshotKnown: snapshotKnown, storageLocked: false)
	}

	private func assertUpdated(_ answer: [String: Any], file: StaticString = #filePath, line: UInt = #line) {
		XCTAssertEqual(answer["ok"] as? Bool, true, "the write is not refused: \(answer)", file: file, line: line)
		XCTAssertEqual((answer["result"] as? [String: Any])?["sync"] as? String, "updated", file: file, line: line)
	}

	private func storedBytes(_ account: String) -> Data? {
		if case .present(let bytes) = store.rawRead(account: account) { return bytes }
		return nil
	}

	/// I1 (1): a snapshot that is not known does not refuse the envelope (no pre-refusal, the cipher path of D117).
	func testASnapshotThatIsUnknownDoesNotRefuseTheCipherWrite() throws {
		let envelope = try v4(phrase, passcode: passcode)
		assertUpdated(answer(envelope, snapshotKnown: false))
		XCTAssertNotNil(storedBytes(try itemName(envelope)))
	}

	/// I1 (3): a damaged record of the same name is kept first and then overwritten.
	func testADamagedExistingRecordIsKeptAndOverwritten() throws {
		let envelope = try v4(phrase, passcode: passcode)
		let item = try itemName(envelope)
		let eoa = try derivedEoa()
		let damaged = Data("damaged record".utf8)
		store.rawAccounts[item] = damaged
		assertUpdated(answer(envelope))
		XCTAssertNotEqual(storedBytes(item), damaged, "the damaged record is overwritten")
		XCTAssertTrue(store.rawAccounts.keys.contains { $0.hasPrefix(BeamioMnemonicSets.keptPrefix + eoa + ".") }, "the damaged bytes are kept first")
	}

	/// I1 (4): an unreadable record of the same name is overwritten (the write replaces it, and the read-back then finds it).
	func testAnUnreadableExistingRecordIsOverwritten() throws {
		let envelope = try v4(phrase, passcode: passcode)
		let item = try itemName(envelope)
		store.rawAccounts[item] = Data("unreadable record".utf8)
		store.failRawReadAccounts = [item]
		store.healingReadFaults = [item]
		assertUpdated(answer(envelope))
		XCTAssertNotNil(storedBytes(item), "the record reads back after the overwrite")
	}

	/// I1 (5): a copy of the damaged record that cannot be kept does not refuse the write.
	func testACopyThatCannotBeKeptDoesNotRefuseTheWrite() throws {
		let envelope = try v4(phrase, passcode: passcode)
		let item = try itemName(envelope)
		let eoa = try derivedEoa()
		let damaged = Data("KEEP-REFUSED-MARK damaged".utf8)
		store.rawAccounts[item] = damaged
		store.failRawWriteContaining = "KEEP-REFUSED-MARK"
		assertUpdated(answer(envelope))
		XCTAssertNotEqual(storedBytes(item), damaged, "the record is overwritten although its copy was refused")
		XCTAssertFalse(store.rawAccounts.keys.contains { $0.hasPrefix(BeamioMnemonicSets.keptPrefix + eoa) }, "no copy was kept")
	}

	/// I1 (6): an unreadable current pointer is written over (the pointer that names it is replaced).
	func testAnUnreadableCurrentPointerIsWrittenOver() throws {
		let envelope = try v4(phrase, passcode: passcode)
		let item = try itemName(envelope)
		store.failRawReadAccounts = [BeamioMnemonicSets.currentName]
		store.healingReadFaults = [BeamioMnemonicSets.currentName]
		assertUpdated(answer(envelope))
		let pointer = try XCTUnwrap(storedBytes(BeamioMnemonicSets.currentName))
		let object = try XCTUnwrap(JSONSerialization.jsonObject(with: pointer) as? [String: Any])
		XCTAssertEqual(object["item"] as? String, item, "the pointer names the envelope written")
	}

	/// Not a pre-write refusal: a pointer whose read-back does not match is `storage_write`, and the record written before it is kept (no rollback).
	func testAPointerReadBackMismatchAnswersStorageWriteAndKeepsTheRecord() throws {
		let envelope = try v4(phrase, passcode: passcode)
		let item = try itemName(envelope)
		store.dropWriteAccounts = [BeamioMnemonicSets.currentName]
		let result = answer(envelope)
		XCTAssertEqual(result["ok"] as? Bool, false, "\(result)")
		XCTAssertEqual(result["error"] as? String, "write_failed")
		XCTAssertEqual(result["reason"] as? String, "storage_write")
		XCTAssertNotNil(storedBytes(item), "the record written before the pointer is kept")
		XCTAssertNil(storedBytes(BeamioMnemonicSets.currentName), "no pointer is confirmed")
	}
}

/// I1 (2): a locked owner does not refuse the envelope write. The lock is the product passcode store's, so this class uses it (with the Keychain fake).
final class PwaCipherLockedOwnerWriteTests: SecurityFakeTestCase {
	private var savedStore: BeamioChatWalletKeyStoring!
	private var savedVault: BeamioPasscodeVault?
	private var legacy: BeamioChatWalletKeychainStore?
	private var service = ""
	private var legacyService = ""
	private var eoa = ""
	private let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private let passcode = "482913"

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		savedVault = BeamioPasscodeSession.shared.vault
		BeamioPasscodeSession.shared.vault = nil
		let suffix = UUID().uuidString.lowercased()
		service = "com.beamio.qa.d117c2-locked.\(suffix)"
		legacyService = "com.beamio.qa.d117c2-legacy.\(suffix)"
		let legacyStore = BeamioChatWalletKeychainStore(service: legacyService, mnemonicDirectory: ValidTestAccounts.makeTemporaryDirectory())
		legacy = legacyStore
		let records = BeamioPasscodeKeychainRecords(service: service)
		let hardware = BeamioPasscodeKeychainHardware(seTagPrefix: "com.beamio.qa.d117c2.h.\(suffix).",
		                                              fallbackService: "com.beamio.qa.d117c2.h-fallback.\(suffix)")
		// the vault reads the passcode record of the account: a record of mode `passcode` with no unlocked bundle is the locked state (`appState` is `locked`)
		BeamioPasscodeSession.shared.vault = BeamioPasscodeVault(records: records, hardware: hardware)
		BeamioNativeWallet.keyStore = BeamioPasscodeWalletStore(records: records, hardware: hardware, legacy: legacyStore, session: BeamioPasscodeSession.shared)
		BeamioPwaWalletSync.restartForTests()
		if let derived = BeamioPwaWalletSync.derivedAccount(phrase: phrase) { eoa = derived.eoa } else { XCTFail("the fixture phrase must derive") }
	}

	override func tearDown() {
		BeamioCipherUnlock.clear()
		BeamioNativeWallet.keyStore = savedStore
		BeamioPasscodeSession.shared.vault = savedVault
		NativeAccountPointerIsolation.end()
		BeamioPwaWalletSync.restartForTests()
		super.tearDown()
	}

	/// A V4 envelope of `plain` under `passcode`, the same layout as the product writes.
	private func v4(_ plain: String, passcode: String) throws -> [String: Any] {
		let salt = Data(repeating: 0x07, count: 16)
		let iv = Data(repeating: 0x09, count: 12)
		guard case .success(let key) = BeamioArgon2id.deriveV3Key(passcode: Array(passcode.utf8), salt: Array(salt)) else {
			XCTFail("argon2id derivation failed")
			return [:]
		}
		let sealed = try AES.GCM.seal(Data(plain.utf8), using: SymmetricKey(data: key), nonce: AES.GCM.Nonce(data: iv),
		                              authenticating: Data("beamio-mnemonic-cipher-v4|argon2id-aes256gcm".utf8))
		return ["v": 4, "mode": "passcode", "kdf": "argon2id/m=32768/t=3/p=1/dkLen=32", "salt": salt.base64EncodedString(),
		        "iv": iv.base64EncodedString(), "alg": "AES-256-GCM", "ct": (sealed.ciphertext + sealed.tag).base64EncodedString()]
	}

	/// Test-only write of a passcode record (the record that makes the account locked). Not the product write path.
	private static func preset(service: String, account: String, bytes: Data) -> OSStatus {
		let add: [String: Any] = [
			kSecClass as String: kSecClassGenericPassword,
			kSecAttrService as String: service,
			kSecAttrAccount as String: account.lowercased(),
			kSecValueData as String: bytes,
			kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
			kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
		]
		return SecItemAdd(add as CFDictionary, nil)
	}

	func testALockedOwnerDoesNotRefuseTheCipherWrite() throws {
		let original = try JSONEncoder().encode(BeamioPasscodeRecord(mode: "passcode", salt: Data(repeating: 0x71, count: 16), blob: Data(repeating: 0x72, count: 48)))
		XCTAssertEqual(Self.preset(service: service, account: eoa, bytes: original), errSecSuccess, "test-only preset of the passcode record")
		XCTAssertTrue(BeamioPasscodeSession.shared.isLocked(eoa: eoa), "the owner is locked before the write")

		let envelope = try v4(phrase, passcode: passcode)
		let result = BeamioPwaWalletSync.answer(["type": "pwaWalletSync", "reqId": 71, "cipher": envelope, "passcode": passcode, "trustedOrigin": true],
		                                        snapshotKnown: true, storageLocked: false)
		XCTAssertEqual(result["ok"] as? Bool, true, "a locked owner does not refuse the write: \(result)")
		XCTAssertEqual((result["result"] as? [String: Any])?["sync"] as? String, "updated")
		let item = BeamioMnemonicSets.cipherItemName(try XCTUnwrap(BeamioMnemonicCipherV3.parse(envelope)), owner: eoa)
		// read through the legacy store: the product store refuses reads of a locked owner once the write is over
		guard case .present? = legacy?.rawRead(account: item) else {
			XCTFail("the envelope is not stored")
			return
		}
		guard case .present? = legacy?.rawRead(account: BeamioMnemonicSets.currentName) else {
			XCTFail("the pointer is not stored")
			return
		}
	}
}
