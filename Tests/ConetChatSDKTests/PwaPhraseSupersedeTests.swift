import XCTest
@testable import ConetChatSDK

/// J74: a plaintext mnemonic sync (`pwaWalletSync` with `phrase`) for an account whose old passcode record is still present is accepted
/// unconditionally. The new set and pointer are written, the old passcode record is removed with it, and the account is no longer locked.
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
		let passcode = BeamioPasscodeRecord(mode: "passcode", salt: Data(repeating: 0x61, count: 16), blob: Data(repeating: 0x62, count: 48))
		XCTAssertTrue(records.writeRecord(eoa: eoa, try JSONEncoder().encode(passcode)))
		XCTAssertTrue(session.isLocked(eoa: eoa), "the old passcode state locks the account before the sync")
		var warmed: [String] = []
		BeamioPwaWalletSync.warmUpRecorderForTests = { warmed.append($0) }
		defer { BeamioPwaWalletSync.warmUpRecorderForTests = nil }

		let body: [String: Any] = ["type": "pwaWalletSync", "reqId": 7401, "seq": 1, "eoa": eoa, "phrase": phrase, "trustedOrigin": true]
		let answer = BeamioPwaWalletSync.answer(body, snapshotKnown: true, storageLocked: false)

		XCTAssertEqual(answer["ok"] as? Bool, true, "the plaintext sync is accepted without any passcode: \(answer)")
		let sync = (answer["result"] as? [String: Any])?["sync"] as? String
		XCTAssertTrue(sync == "updated" || sync == "idempotent", "the answer uses the existing closed set")
		XCTAssertNil(records.readRecord(eoa: eoa), "the superseded passcode record is removed with the replaced state")
		XCTAssertFalse(session.isLocked(eoa: eoa), "the account is no longer locked by the old passcode state")
		XCTAssertEqual(warmed, [eoa.lowercased()], "the warm-up follows the accepted sync")
	}

	/// The retained copies of `eoa` (their bytes), read from the copy service in the test store only.
	private func retainedCopies() -> [Data] {
		let prefix = "wallet-retained-\(eoa.lowercased())-"
		return BeamioChatWalletTestMemory.accounts(copyService).filter { $0.hasPrefix(prefix) }.compactMap { BeamioChatWalletTestMemory.get(copyService, $0) }
	}

	private func passcodeBytes(_ tag: UInt8) throws -> Data {
		try JSONEncoder().encode(BeamioPasscodeRecord(mode: "passcode", salt: Data(repeating: tag, count: 16), blob: Data(repeating: tag &+ 1, count: 48)))
	}

	/// J74 (F2): the retained copy holds the exact bytes of the old passcode record, written before the record is replaced.
	func testRetainedCopyEqualsTheOriginalBytes() throws {
		let original = try passcodeBytes(0x63)
		XCTAssertTrue(records.writeRecord(eoa: eoa, original))
		XCTAssertTrue(session.beginSupersede(eoa: eoa), "a copy that is stored lets the supersede begin")
		XCTAssertEqual(retainedCopies(), [original], "the copy is the exact raw bytes of the old record")
		XCTAssertEqual(records.readRecord(eoa: eoa), original, "beginning the supersede does not delete or change the old record")
		session.endSupersede(eoa: eoa, committed: false)
	}

	/// J74 (F2): identical bytes of the same owner reuse the existing copy; no second copy is written.
	func testIdenticalBytesReuseTheExistingCopy() throws {
		let original = try passcodeBytes(0x64)
		XCTAssertTrue(records.writeRecord(eoa: eoa, original))
		XCTAssertTrue(session.beginSupersede(eoa: eoa))
		session.endSupersede(eoa: eoa, committed: false)
		XCTAssertTrue(session.beginSupersede(eoa: eoa))
		session.endSupersede(eoa: eoa, committed: false)
		XCTAssertEqual(retainedCopies(), [original], "one copy after two supersedes of identical bytes")
	}

	/// J74 (F2): when the copy cannot be stored, the supersede is refused, the old record is kept, and a sync answers the existing storage error.
	func testFailedCopyWriteKeepsTheOldRecordAndRefusesTheSync() throws {
		let original = try passcodeBytes(0x65)
		XCTAssertTrue(records.writeRecord(eoa: eoa, original))
		session.vault = BeamioPasscodeVault(records: CopyRefusingRecords(inner: records), hardware: hardware)
		XCTAssertFalse(session.beginSupersede(eoa: eoa), "a failed copy refuses the supersede")
		XCTAssertTrue(session.isLocked(eoa: eoa), "the old passcode state still locks the account")
		XCTAssertEqual(records.readRecord(eoa: eoa), original, "the old record is not deleted when the copy fails")

		let body: [String: Any] = ["type": "pwaWalletSync", "reqId": 7402, "seq": 2, "eoa": eoa, "phrase": phrase, "trustedOrigin": true]
		let answer = BeamioPwaWalletSync.answer(body, snapshotKnown: true, storageLocked: false)
		XCTAssertEqual(answer["ok"] as? Bool, false, "the sync is refused: \(answer)")
		XCTAssertEqual(answer["error"] as? String, "write_failed")
		XCTAssertEqual(answer["reason"] as? String, "storage_write", "the reason is an existing closed value")
		XCTAssertEqual(records.readRecord(eoa: eoa), original, "after the refused sync the old record is still there")
	}

	/// J74 (F2): the copy is never read for use nor deleted: after a committed sync it is still there with the original bytes.
	func testRetainedCopySurvivesACommittedSync() throws {
		let original = try passcodeBytes(0x66)
		XCTAssertTrue(records.writeRecord(eoa: eoa, original))
		let body: [String: Any] = ["type": "pwaWalletSync", "reqId": 7403, "seq": 3, "eoa": eoa, "phrase": phrase, "trustedOrigin": true]
		let answer = BeamioPwaWalletSync.answer(body, snapshotKnown: true, storageLocked: false)
		XCTAssertEqual(answer["ok"] as? Bool, true, "\(answer)")
		XCTAssertNil(records.readRecord(eoa: eoa), "the old record is replaced")
		XCTAssertEqual(retainedCopies(), [original], "the retained copy outlives the delete and is not deleted by it")
	}
}

/// Test store: delegates everything, but a retained copy is always refused (a failed copy write).
private final class CopyRefusingRecords: BeamioPasscodeRecordStoring {
	let inner: BeamioPasscodeKeychainRecords
	init(inner: BeamioPasscodeKeychainRecords) { self.inner = inner }
	func readRecord(eoa: String) -> Data? { inner.readRecord(eoa: eoa) }
	func readRecordState(eoa: String) -> BeamioPasscodeRecordRead { inner.readRecordState(eoa: eoa) }
	func writeRecord(eoa: String, _ data: Data) -> Bool { inner.writeRecord(eoa: eoa, data) }
	func deleteRecord(eoa: String) { inner.deleteRecord(eoa: eoa) }
	func hasAnyRecord() -> Bool { inner.hasAnyRecord() }
	func enumerateRecordOwners() -> [String]? { inner.enumerateRecordOwners() }
	func enumerateRecordCreations() -> [BeamioChatKeyCreation]? { inner.enumerateRecordCreations() }
	func appendRetainedCopy(eoa: String, _ data: Data) -> Bool { false }
}
