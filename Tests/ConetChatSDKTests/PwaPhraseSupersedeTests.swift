import Security
import XCTest
@testable import ConetChatSDK

/// D74续6 c2: a plaintext mnemonic sync is accepted while an old passcode record is still present. The record bytes stay.
/// Synthetic accounts and task-unique Keychain namespaces only.
final class PwaPhraseSupersedeTests: XCTestCase {
	private var savedStore: BeamioChatWalletKeyStoring!
	private var savedPointer = ""
	private var legacy: BeamioChatWalletKeychainStore!
	private var records: BeamioPasscodeKeychainRecords!
	private var hardware: BeamioPasscodeKeychainHardware!
	private var session: BeamioPasscodeSession!
	private var savedVault: BeamioPasscodeVault?
	private var store: BeamioPasscodeWalletStore!
	private var eoa = ""
	private var copyService = ""
	private var phrase = ""

	override func setUp() {
		super.setUp()
		savedStore = BeamioNativeWallet.keyStore
		savedPointer = BeamioNativeAccountPointer.get()
		let suffix = UUID().uuidString.lowercased()
		legacy = BeamioChatWalletKeychainStore(service: "com.beamio.qa.j74-sync.\(suffix)")
		records = BeamioPasscodeKeychainRecords(service: "com.beamio.qa.j74-record.\(suffix)")
		copyService = "com.beamio.qa.j74-record.\(suffix).retained"
		hardware = BeamioPasscodeKeychainHardware(seTagPrefix: "com.beamio.qa.j74.h.\(suffix).",
		                                         fallbackService: "com.beamio.qa.j74.h-fallback.\(suffix)")
		// production wiring: the wallet store and the pwaWalletSync path share BeamioPasscodeSession.shared (its vault is restored in tearDown)
		session = BeamioPasscodeSession.shared
		savedVault = session.vault
		session.vault = BeamioPasscodeVault(records: records, hardware: hardware)
		store = BeamioPasscodeWalletStore(records: records, hardware: hardware, legacy: legacy, session: session)
		BeamioNativeWallet.keyStore = store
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
			_ = store?.deleteItem(.key, eoa: eoa)
			hardware?.deleteKey(eoa: eoa)
			_ = BeamioWalletCredentialBlob.delete(eoa: eoa)
		}
		session?.vault = savedVault
		BeamioNativeWallet.keyStore = savedStore
		BeamioNativeAccountPointer.set(savedPointer)
		super.tearDown()
	}

	func testPlaintextPhraseSyncSupersedesALockedPasscodeRecord() throws {
		let original = try JSONEncoder().encode(BeamioPasscodeRecord(mode: "passcode", salt: Data(repeating: 0x61, count: 16), blob: Data(repeating: 0x62, count: 48)))
		XCTAssertTrue(records.writeRecord(eoa: eoa, original))
		// Product path: the session does not open this record. The bytes are checked only by the test.
		session.vault = nil
		XCTAssertFalse(session.isLocked(eoa: eoa), "a nil vault does not lock on a leftover passcode record")

		let body: [String: Any] = ["type": "pwaWalletSync", "reqId": 7401, "seq": 1, "eoa": eoa, "phrase": phrase, "trustedOrigin": true]
		let answer = BeamioPwaWalletSync.answer(body, snapshotKnown: true, storageLocked: false)

		XCTAssertEqual(answer["ok"] as? Bool, true, "the plaintext sync is accepted without any passcode: \(answer)")
		let sync = (answer["result"] as? [String: Any])?["sync"] as? String
		XCTAssertTrue(sync == "updated" || sync == "idempotent", "the answer uses the existing closed set")
		XCTAssertEqual(records.readRecord(eoa: eoa), original, "the old passcode record bytes stay")
		XCTAssertEqual(retainedCopies(), [], "no retained copy is written")
		XCTAssertFalse(session.isLocked(eoa: eoa))
	}

	/// Retained-copy bytes for this owner, read by the test from the copy service. Product code is not called.
	private func retainedCopies() -> [Data] {
		let prefix = "wallet-retained-\(eoa.lowercased())-"
		let query: [String: Any] = [
			kSecClass as String: kSecClassGenericPassword,
			kSecAttrService as String: copyService,
			kSecMatchLimit as String: kSecMatchLimitAll,
			kSecReturnAttributes as String: true,
			kSecReturnData as String: true,
		]
		var result: CFTypeRef?
		let status = SecItemCopyMatching(query as CFDictionary, &result)
		if status == errSecItemNotFound { return [] }
		guard status == errSecSuccess, let rows = result as? [[String: Any]] else { return [Data([0xff])] }
		return rows.compactMap { row in
			guard let account = row[kSecAttrAccount as String] as? String, account.hasPrefix(prefix) else { return nil }
			return row[kSecValueData as String] as? Data
		}
	}

}

