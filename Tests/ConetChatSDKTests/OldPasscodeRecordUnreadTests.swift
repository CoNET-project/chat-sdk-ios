import CryptoKit
import Foundation
import Security
import XCTest
@testable import ConetChatSDK

/// A leftover passcode-layer item is preset by the test (SecItem only). Product vault stays nil: `appState` then reads no passcode layer, so this
/// account is `.noPasscode` (not locked) and the preset record is never read. This test covers that no-vault path only; the locked-owner write path is
/// PwaCipherLockedOwnerWriteTests (real vault, locked).
/// Plaintext and v3 `pwaWalletSync` both succeed. A wrong passcode is refused as `unlock_failed` (口令协议 §2): nothing is written, the earlier cipher item stays.
/// The preset record bytes are the same afterwards.
final class OldPasscodeRecordUnreadTests: SecurityFakeTestCase {
	private var savedStore: BeamioChatWalletKeyStoring!
	private var savedPointer = ""
	private var savedVault: BeamioPasscodeVault?
	private var store: BeamioPasscodeWalletStore?
	private var hardware: BeamioPasscodeKeychainHardware?
	private var service = ""
	private var copyService = ""
	private var legacyService = ""
	private var eoa = ""
	private var phrase = ""

	override func setUp() {
		super.setUp()
		savedStore = BeamioNativeWallet.keyStore
		savedPointer = BeamioNativeAccountPointer.get()
		savedVault = BeamioPasscodeSession.shared.vault
		BeamioPasscodeSession.shared.vault = nil
		let suffix = UUID().uuidString.lowercased()
		service = "com.beamio.qa.d74c2-preset.\(suffix)"
		copyService = service + ".retained"
		legacyService = "com.beamio.qa.d74c2-legacy.\(suffix)"
		let legacy = BeamioChatWalletKeychainStore(service: legacyService, mnemonicDirectory: ValidTestAccounts.makeTemporaryDirectory())
		let records = BeamioPasscodeKeychainRecords(service: service)
		let madeHardware = BeamioPasscodeKeychainHardware(seTagPrefix: "com.beamio.qa.d74c2.h.\(suffix).",
		                                                 fallbackService: "com.beamio.qa.d74c2.h-fallback.\(suffix)")
		hardware = madeHardware
		let made = BeamioPasscodeWalletStore(records: records, hardware: madeHardware, legacy: legacy, session: BeamioPasscodeSession.shared)
		store = made
		BeamioNativeWallet.keyStore = made
		let entropy = Array(UUID().uuidString.utf8.prefix(16))
		guard let generated = BeamioNativeAccountCreate.phrase(entropy: entropy),
		      let derived = BeamioPwaWalletSync.derivedAccount(phrase: generated) else {
			XCTFail("synthetic BIP-39 fixture must derive")
			return
		}
		phrase = generated
		eoa = derived.eoa
		BeamioNativeAccountPointer.set(eoa)
	}

	override func tearDown() {
		if !eoa.isEmpty {
			_ = store?.deleteItem(.mnemonic, eoa: eoa)
			_ = store?.deleteItem(.intent, eoa: eoa)
			_ = store?.deleteItem(.commit, eoa: eoa)
			hardware?.deleteKey(eoa: eoa)
		}
		if !service.isEmpty {
			SecItemDelete(Self.itemQuery(service: service, account: eoa) as CFDictionary)
			SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: copyService] as CFDictionary)
			SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: legacyService] as CFDictionary)
		}
		BeamioPasscodeSession.shared.vault = savedVault
		BeamioNativeWallet.keyStore = savedStore
		BeamioNativeAccountPointer.set(savedPointer)
		super.tearDown()
	}

	func testPresetRecordBytesSurvivePhraseAndCipherSync() throws {
		let original = try JSONEncoder().encode(BeamioPasscodeRecord(mode: "passcode", salt: Data(repeating: 0x71, count: 16), blob: Data(repeating: 0x72, count: 48)))
		let added = Self.preset(service: service, account: eoa, bytes: original)
		XCTAssertEqual(added, errSecSuccess, "test-only SecItem preset, status \(added)")
		let before = try XCTUnwrap(Self.fingerprint(service: service, account: eoa))
		XCTAssertEqual(before, original)
		XCTAssertNil(BeamioPasscodeSession.shared.vault)
			// The premise of this case, pinned: with no vault the preset passcode record does not lock the account.
			// H38 §5: with no vault and no persisted standing the account is UNKNOWN (the old NO_PASSCODE default is abolished). The preset record neither locks it nor confirms no passcode.
			XCTAssertEqual(BeamioPasscodeSession.shared.appState(eoa: eoa), .unknown, "the preset record neither locks the account nor confirms no passcode (H38 §5)")

		let phraseAnswer = BeamioPwaWalletSync.answer(
			["type": "pwaWalletSync", "reqId": 7411, "seq": 1, "eoa": eoa, "phrase": phrase, "trustedOrigin": true],
			snapshotKnown: true, storageLocked: false)
		XCTAssertEqual(phraseAnswer["ok"] as? Bool, true, "plaintext sync: \(phraseAnswer)")

		let envelope = try XCTUnwrap(Self.seal(phrase: phrase, passcode: "135790", eoa: eoa))
		let opened = try XCTUnwrap(BeamioMnemonicCipherV3.parse(envelope))
		let cipherName = BeamioMnemonicSets.cipherItemName(opened, owner: eoa)
		let cipherAnswer = BeamioPwaWalletSync.answer(
			["type": "pwaWalletSync", "reqId": 7412, "seq": 2, "cipher": envelope, "passcode": "135790", "trustedOrigin": true],
			snapshotKnown: true, storageLocked: false)
		XCTAssertEqual(cipherAnswer["ok"] as? Bool, true, "v3 sync: \(cipherAnswer)")
		let result = cipherAnswer["result"] as? [String: Any]
		XCTAssertEqual(result?["sync"] as? String, "updated", "the cipher answer carries the sync word only")
		XCTAssertEqual(result?.keys.sorted(), ["sync"], "no code, stored, readback, decrypted or eoa in the answer")
		guard case .present(let keptCipher) = store?.rawRead(account: cipherName) else {
			XCTFail("the opened cipher item is missing")
			return
		}

		let wrong = try XCTUnwrap(Self.seal(phrase: phrase, passcode: "135790", eoa: eoa))
		let wrongAnswer = BeamioPwaWalletSync.answer(
			["type": "pwaWalletSync", "reqId": 7413, "seq": 3, "cipher": wrong, "passcode": "000000", "trustedOrigin": true],
			snapshotKnown: true, storageLocked: false)
		XCTAssertEqual(wrongAnswer["ok"] as? Bool, false, "a wrong passcode is refused: \(wrongAnswer)")
		XCTAssertEqual(wrongAnswer["error"] as? String, "unlock_failed")
		XCTAssertNil(wrongAnswer["result"], "no result is returned for a refused envelope")
		let wrongName = BeamioMnemonicSets.cipherItemName(try XCTUnwrap(BeamioMnemonicCipherV3.parse(wrong)), owner: eoa)
		if case .present = store?.rawRead(account: wrongName) {
			XCTFail("a refused envelope was stored")
		}
		guard case .present(let still) = store?.rawRead(account: cipherName) else {
			XCTFail("the earlier cipher item was replaced")
			return
		}
		XCTAssertEqual(still, keptCipher, "the earlier cipher item bytes stay")

		let after = try XCTUnwrap(Self.fingerprint(service: service, account: eoa))
		XCTAssertEqual(after, before, "the preset passcode record bytes are unchanged")
		XCTAssertEqual(Self.retainedAccounts(service: copyService), [], "no retained copy was written")
		XCTAssertEqual(SecurityFakeStore.genericItems(service: service).count, 1)
	}

	/// Test-only seal. The product does not encrypt a mnemonic.
	private static func seal(phrase: String, passcode: String, eoa: String) -> [String: Any]? {
		let saltBytes = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
		let ivBytes = Data((0..<12).map { _ in UInt8.random(in: 0...255) })
		let owner = eoa.lowercased()
		guard case .success(var key) = BeamioArgon2id.deriveV3Key(passcode: Array(passcode.utf8), salt: Array(saltBytes)) else { return nil }
		defer { BeamioNativeWallet.wipe(&key) }
		guard let nonce = try? AES.GCM.Nonce(data: ivBytes),
		      let box = try? AES.GCM.seal(BeamioPwaWalletSync.normalized(phrase), using: SymmetricKey(data: key), nonce: nonce,
		                                   authenticating: Data((BeamioMnemonicCipherV3.aadPrefix + owner).utf8))
		else { return nil }
		return [
			"v": BeamioMnemonicCipherV3.version,
			"mode": "passcode",
			"eoa": owner,
			"kdf": BeamioMnemonicCipherV3.kdfLabel,
			"salt": saltBytes.base64EncodedString(),
			"iv": ivBytes.base64EncodedString(),
			"alg": BeamioMnemonicCipherV3.algorithm,
			"ct": (box.ciphertext + box.tag).base64EncodedString(),
		]
	}

	private static func itemQuery(service: String, account: String) -> [String: Any] {
		[
			kSecClass as String: kSecClassGenericPassword,
			kSecAttrService as String: service,
			kSecAttrAccount as String: account.lowercased(),
		]
	}

	/// Tests-only write. Does not call `writeRecord` (that path sets the product write marker).
	private static func preset(service: String, account: String, bytes: Data) -> OSStatus {
		var add = itemQuery(service: service, account: account)
		SecItemDelete(add as CFDictionary)
		add[kSecValueData as String] = bytes
		add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
		add[kSecAttrSynchronizable as String] = kCFBooleanFalse as Any
		return SecItemAdd(add as CFDictionary, nil)
	}

	private static func fingerprint(service: String, account: String) -> Data? {
		var query = itemQuery(service: service, account: account)
		query[kSecReturnData as String] = true
		query[kSecMatchLimit as String] = kSecMatchLimitOne
		var item: CFTypeRef?
		guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess else { return nil }
		return item as? Data
	}

	private static func retainedAccounts(service: String) -> [String] {
		let query: [String: Any] = [
			kSecClass as String: kSecClassGenericPassword,
			kSecAttrService as String: service,
			kSecReturnAttributes as String: true,
			kSecMatchLimit as String: kSecMatchLimitAll,
		]
		var items: CFTypeRef?
		let status = SecItemCopyMatching(query as CFDictionary, &items)
		if status == errSecItemNotFound { return [] }
		guard status == errSecSuccess, let rows = items as? [[String: Any]] else { return ["lookup-failed"] }
		return rows.compactMap { $0[kSecAttrAccount as String] as? String }
	}
}
