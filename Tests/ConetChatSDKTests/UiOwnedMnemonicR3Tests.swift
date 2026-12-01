import XCTest
@testable import ConetChatSDK

/// r3 (2026-12-01): owner decisions 13 (a request with both plain and cipher takes only the cipher) and 16 (the preread does not branch on the
/// storage lock). Synthetic fixtures only.
final class UiOwnedMnemonicR3Tests: XCTestCase {
	private var store = MemoryNativeKeyStore()
	private var savedStore: BeamioChatWalletKeyStoring?
	private var nextSeq: Int64 = 12000
	private var fixture: [String: Any] = [:]

	private var syn: [String: Any] { (fixture["syntheticInputs"] as? [String: Any]) ?? [:] }
	private var phraseA: String { syn["phrase"] as? String ?? "" }
	private var eoaA: String { (syn["eoa"] as? String ?? "").lowercased() }
	/// A second synthetic account, whose plaintext must not be stored, used or echoed when it arrives beside the cipher of account A.
	private let phraseB = "legal winner thank year wave sausage worth useful legal winner thank yellow"
	private var eoaB: String { BeamioPwaWalletSync.derivedAccount(phrase: phraseB)?.eoa ?? "" }
	private let passcode = "482913"

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		resetStore()
		if let data = try? BundledVectorFile.data(resource: "mnemonic-cipher-format.v4"),
		   let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] { fixture = root }
	}

	private func resetStore() {
		store = MemoryNativeKeyStore()
		BeamioNativeWallet.keyStore = store
		BeamioNativeAccountPointer.clear()
		BeamioCipherUnlock.clear()
		BeamioNativeKeySnapshot.invalidate()
		BeamioPwaWalletSync.restartForTests()
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
	}

	override func tearDown() {
		BeamioNativeWallet.keyStore = savedStore ?? BeamioPasscodeWalletStore.standard
		BeamioCipherUnlock.clear()
		NativeAccountPointerIsolation.end()
		BeamioPwaWalletSync.restartForTests()
		super.tearDown()
	}

	private func envelopeA() throws -> [String: Any] {
		let cases = try XCTUnwrap(fixture["cases"] as? [[String: Any]])
		let c = try XCTUnwrap(cases.first { ($0["id"] as? String ?? "").hasPrefix("MCF3-01") })
		return try XCTUnwrap(c["envelope"] as? [String: Any])
	}

	@discardableResult
	private func sync(_ fields: [String: Any], storageLocked: Bool = false) -> [String: Any] {
		nextSeq += 1
		var body: [String: Any] = ["type": "pwaWalletSync", "reqId": 1, "seq": NSNumber(value: nextSeq), "trustedOrigin": true]
		for (k, v) in fields { body[k] = v }
		return BeamioPwaWalletSync.answer(body, snapshotKnown: true, storageLocked: storageLocked)
	}

	private func result(_ answer: [String: Any]) -> [String: Any] { answer["result"] as? [String: Any] ?? [:] }

	private func preread(storageLocked: Bool, snapshotKnown: Bool = true) -> [String: Any] {
		nextSeq += 1
		let body: [String: Any] = ["type": "nativeMnemonicPreread", "reqId": 2, "trustedOrigin": true, "seq": NSNumber(value: nextSeq)]
		BeamioPwaWalletSync.restartForTests()
		return result(BeamioPwaWalletSync.answer(body, snapshotKnown: snapshotKnown, storageLocked: storageLocked))
	}

	// MARK: decision 13: a request with a plaintext and a cipher takes only the cipher

	func testD13PlaintextBesideACipherIsNotSavedUsedOrEchoed() throws {
		let env = try envelopeA()
		let answer = sync(["phrase": phraseB, "cipher": env, "passcode": passcode])
		XCTAssertNil(answer["error"], "the request is handled as the cipher (decision 13): \(answer)")
		XCTAssertEqual(result(answer)["code"] as? String, "ok")
		// not saved: no plaintext set of the other account, and no pointer to it
		XCTAssertNil(store.rawAccounts[BeamioMnemonicSets.setName(eoaB)], "the plaintext is not saved (decision 13)")
		XCTAssertNotEqual(BeamioNativeAccountPointer.get(), eoaB, "the plaintext does not move the pointer (decision 13)")
		// not used: the key of the other account is not held
		XCTAssertFalse(BeamioCipherUnlock.isUnlocked(eoa: eoaB), "the plaintext's key is not used (decision 13)")
		// not echoed: the answer carries no word of the plaintext
		let text = String(describing: answer)
		for word in phraseB.split(separator: " ") where word.count > 4 {
			XCTAssertFalse(text.contains(String(word)), "the plaintext is not echoed (decision 13)")
		}
		// the cipher is the record
		XCTAssertEqual(BeamioNativeAccountPointer.get(), eoaA, "the cipher names its own account")
	}

	// MARK: decision 16: the preread does not branch on the storage lock

	func testD16APrereadReturnsTheCurrentRecordWhateverTheStorageLock() {
		XCTAssertNil(sync(["phrase": phraseA])["error"])
		let locked = preread(storageLocked: true)
		XCTAssertEqual(locked["code"] as? String, "ok", "the storage lock is not a branch of the preread (decision 16): \(locked)")
		XCTAssertEqual(locked["mnemonic"] as? String, phraseA, "the lock state does not enter the answer (decision 16)")
		XCTAssertEqual(preread(storageLocked: false)["mnemonic"] as? String, phraseA, "the same answer unlocked")
	}

	func testD16BASnapshotNotKnownStillAnswersUnknown() {
		// kept: the snapshot is a different question from the lock (Q-S)
		XCTAssertEqual(sync(["phrase": phraseA])["error"] as? String, nil)
		let unknown = preread(storageLocked: false, snapshotKnown: false)
		XCTAssertEqual(unknown["code"] as? String, "read_error")
		XCTAssertNil(unknown["mnemonic"])
	}
}
