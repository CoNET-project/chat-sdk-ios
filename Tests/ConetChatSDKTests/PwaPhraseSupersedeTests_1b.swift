import XCTest
@testable import ConetChatSDK

final class PwaPhraseSupersedeTestsIndependent: SecurityFakeTestCase {
	private var savedStore: BeamioChatWalletKeyStoring!
	private var savedPointer = ""
	private var legacy: BeamioChatWalletKeychainStore!
	private var records: BeamioPasscodeKeychainRecords!
	private var recordService = ""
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
		legacy = BeamioChatWalletKeychainStore(service: "com.beamio.qa.j74-sync.\(suffix)", mnemonicDirectory: ValidTestAccounts.makeTemporaryDirectory())
		recordService = "com.beamio.qa.j74-record.\(suffix)"
		records = BeamioPasscodeKeychainRecords(service: recordService)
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
			PasscodeLayerPreset.delete(service: recordService, account: eoa)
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

	/// The retained copies of `eoa` (their bytes), read from the copy service in the test store only.
	private func retainedCopies() -> [Data] {
		let prefix = "wallet-retained-\(eoa.lowercased())-"
		// Batch 3c: the test memory is gone; the retained copies are read from the Security fake (SecurityFakeStore.genericItems).
		return SecurityFakeStore.genericItems(service: copyService).filter { $0.key.hasPrefix(prefix) }.sorted { $0.key < $1.key }.map { $0.value }
	}

	private func passcodeBytes(_ tag: UInt8) throws -> Data {
		try JSONEncoder().encode(BeamioPasscodeRecord(mode: "passcode", salt: Data(repeating: tag, count: 16), blob: Data(repeating: tag &+ 1, count: 48)))
	}

	/// D74续6 c2: beginSupersede does not copy the passcode record. The original bytes stay.
	func testRetainedCopyEqualsTheOriginalBytes() throws {
		let original = try passcodeBytes(0x63)
		XCTAssertEqual(PasscodeLayerPreset.write(service: recordService, account: eoa, bytes: original), errSecSuccess, "test-only preset of the old item")
		XCTAssertTrue(session.beginSupersede(eoa: eoa))
		XCTAssertEqual(retainedCopies(), [], "no retained copy is written")
		XCTAssertEqual(records.readRecord(eoa: eoa), original, "beginning the supersede does not delete or change the old record")
		session.endSupersede(eoa: eoa, committed: false)
		XCTAssertEqual(records.readRecord(eoa: eoa), original)
	}

	/// D74续6 c2: repeated supersede marks still write no copy.
	func testIdenticalBytesReuseTheExistingCopy() throws {
		let original = try passcodeBytes(0x64)
		XCTAssertEqual(PasscodeLayerPreset.write(service: recordService, account: eoa, bytes: original), errSecSuccess, "test-only preset of the old item")
		XCTAssertTrue(session.beginSupersede(eoa: eoa))
		session.endSupersede(eoa: eoa, committed: false)
		XCTAssertTrue(session.beginSupersede(eoa: eoa))
		session.endSupersede(eoa: eoa, committed: false)
		XCTAssertEqual(retainedCopies(), [])
		XCTAssertEqual(records.readRecord(eoa: eoa), original)
	}

	/// D74续6 c2: a copy-refusing adapter is not consulted. The sync succeeds and the old bytes stay.
	func testFailedCopyWriteKeepsTheOldRecordAndRefusesTheSync() throws {
		let original = try passcodeBytes(0x65)
		XCTAssertEqual(PasscodeLayerPreset.write(service: recordService, account: eoa, bytes: original), errSecSuccess, "test-only preset of the old item")
		session.vault = nil
		XCTAssertTrue(session.beginSupersede(eoa: eoa))
		XCTAssertEqual(records.readRecord(eoa: eoa), original)

		let body: [String: Any] = ["type": "pwaWalletSync", "reqId": 7402, "seq": 2, "eoa": eoa, "phrase": phrase, "trustedOrigin": true]
		let answer = BeamioPwaWalletSync.answer(body, snapshotKnown: true, storageLocked: false)
		XCTAssertEqual(answer["ok"] as? Bool, true, "the sync is accepted: \(answer)")
		XCTAssertEqual(records.readRecord(eoa: eoa), original, "the old record bytes stay")
		XCTAssertEqual(retainedCopies(), [])
	}

	/// D74续6 c2: a committed sync leaves the old passcode record in place and writes no retained copy.
	func testRetainedCopySurvivesACommittedSync() throws {
		let original = try passcodeBytes(0x66)
		XCTAssertEqual(PasscodeLayerPreset.write(service: recordService, account: eoa, bytes: original), errSecSuccess, "test-only preset of the old item")
		session.vault = nil
		let body: [String: Any] = ["type": "pwaWalletSync", "reqId": 7403, "seq": 3, "eoa": eoa, "phrase": phrase, "trustedOrigin": true]
		let answer = BeamioPwaWalletSync.answer(body, snapshotKnown: true, storageLocked: false)
		XCTAssertEqual(answer["ok"] as? Bool, true, "\(answer)")
		XCTAssertEqual(records.readRecord(eoa: eoa), original, "the old record is not deleted")
		XCTAssertEqual(retainedCopies(), [])
	}
}
