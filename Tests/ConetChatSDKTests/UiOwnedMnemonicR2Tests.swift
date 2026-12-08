import XCTest
@testable import ConetChatSDK

/// r2 (2026-12-01): owner decisions 9 to 12 and the Q handling of the iOS reply. Each behaviour is pinned here as a test of the
/// pwaWalletSync write path, the preread, the empty signal, the warm-up, and the readers of the records they write. Synthetic fixtures only.
final class UiOwnedMnemonicR2Tests: XCTestCase {
	private var store = MemoryNativeKeyStore()
	private var savedStore: BeamioChatWalletKeyStoring?
	private var nextSeq: Int64 = 9000
	private var fixture: [String: Any] = [:]
	private var warmed: [String] = []

	private var syn: [String: Any] { (fixture["syntheticInputs"] as? [String: Any]) ?? [:] }
	private var phraseA: String { syn["phrase"] as? String ?? "" }
	private var eoaA: String { (syn["eoa"] as? String ?? "").lowercased() }
	private let phraseB = "legal winner thank year wave sausage worth useful legal winner thank yellow"
	/// Twelve words of the list with a wrong checksum (the last word of a valid phrase would be `about`).
	private let badChecksum = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
	/// Twelve words that are not in the list.
	private let notWords = "zyx qwv plk jhg fds asd lkj poi uyt rew mnb cvx"
	private let passcode = "482913"

	private var eoaB: String { BeamioPwaWalletSync.derivedAccount(phrase: phraseB)?.eoa ?? "" }
	private var eoaBad: String { BeamioPwaWalletSync.derivedAccountUnchecked(phrase: badChecksum)?.eoa ?? "" }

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
		warmed = []
		BeamioPwaWalletSync.warmUpRecorderForTests = { [weak self] in self?.warmed.append($0) }
	}

	override func tearDown() {
		BeamioPwaWalletSync.warmUpRecorderForTests = nil
		BeamioNativeWallet.keyStore = savedStore ?? BeamioPasscodeWalletStore.standard
		BeamioCipherUnlock.clear()
		NativeAccountPointerIsolation.end()
		BeamioPwaWalletSync.restartForTests()
		super.tearDown()
	}

	// MARK: helpers

	private func envelopeA() throws -> [String: Any] {
		let cases = try XCTUnwrap(fixture["cases"] as? [[String: Any]])
		let c = try XCTUnwrap(cases.first { ($0["id"] as? String ?? "").hasPrefix("MCF3-01") })
		return try XCTUnwrap(c["envelope"] as? [String: Any])
	}

	@discardableResult
	private func sync(_ fields: [String: Any], seq: Int64? = nil, omitSeq: Bool = false, storageLocked: Bool = false) -> [String: Any] {
		nextSeq += 1
		var body: [String: Any] = ["type": "pwaWalletSync", "reqId": 1, "trustedOrigin": true]
		if !omitSeq { body["seq"] = NSNumber(value: seq ?? nextSeq) }
		for (k, v) in fields { body[k] = v }
		return BeamioPwaWalletSync.answer(body, snapshotKnown: true, storageLocked: storageLocked)
	}

	private func result(_ answer: [String: Any]) -> [String: Any] { answer["result"] as? [String: Any] ?? [:] }

	private func errorOf(_ answer: [String: Any]) -> String? { answer["error"] as? String }

	private func currentRecord(storageLocked: Bool = false) -> [String: Any] {
		nextSeq += 1
		let body: [String: Any] = ["type": "nativeMnemonicPreread", "reqId": 2, "trustedOrigin": true, "seq": NSNumber(value: nextSeq)]
		BeamioPwaWalletSync.restartForTests()
		return result(BeamioPwaWalletSync.answer(body, snapshotKnown: true, storageLocked: storageLocked))
	}

	private func canonical(_ value: Any?) -> String {
		guard let value, let data = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]) else { return "nil" }
		return String(decoding: data, as: UTF8.self)
	}

	private func assertCurrentIsPlain(_ phrase: String, _ message: String) {
		let now = currentRecord()
		XCTAssertNil(now["cipher"], "\(message): no passcode state current")
		XCTAssertEqual(now["mnemonic"] as? String, phrase, message)
	}

	private func assertCurrentIsEnvelope(_ env: [String: Any], _ message: String) {
		let now = currentRecord()
		XCTAssertNil(now["mnemonic"], "\(message): no plaintext current")
		XCTAssertEqual(canonical(now["cipher"]), canonical(env), message)
	}

	// MARK: decision 9: input checks are cancelled (the source check stays)

	func testD9ABadChecksumPhraseIsSavedAndMadeCurrent() {
		let answer = sync(["phrase": badChecksum])
		XCTAssertNil(errorOf(answer), "a phrase of a wrong checksum is saved (decision 9): \(answer)")
		assertCurrentIsPlain(badChecksum, "the phrase is current")
	}

	func testD9BWordsOutsideTheListAreSavedAndMadeCurrent() {
		let answer = sync(["phrase": notWords])
		XCTAssertNil(errorOf(answer), "words outside the list are saved (decision 9): \(answer)")
		assertCurrentIsPlain(notWords, "the phrase is current")
	}

	func testD9CAnEmptyPhraseIsStillRefused() {
		// Kept as a question (Q): no word, so no account can be named. A guard, not a change.
		XCTAssertEqual(errorOf(sync(["phrase": "   "])), "bad_request")
	}

	func testD9DAnEoaClaimThatDiffersFromThePhraseIsIgnored() {
		let answer = sync(["phrase": phraseA, "eoa": eoaB])
		XCTAssertNil(errorOf(answer), "the claim is not judged (decision 9): \(answer)")
		XCTAssertEqual(result(answer)["eoa"] as? String, eoaA, "the record is named by the phrase's account")
	}

	func testD9EAnEnvelopeNamingAnotherAccountIsSavedForItsOwnAccount() throws {
		let answer = sync(["cipher": try envelopeA(), "eoa": eoaB, "passcode": passcode])
		XCTAssertNil(errorOf(answer), "the claim is not judged (decision 9): \(answer)")
		XCTAssertEqual(result(answer)["code"] as? String, "ok", "\(answer)")
		XCTAssertEqual(BeamioNativeAccountPointer.get(), eoaA, "the pointer names the envelope's account")
	}

	func testD9FAPhraseAndACipherTogetherSaveTheCipherOnly() throws {
		let env = try envelopeA()
		let answer = sync(["phrase": phraseA, "cipher": env, "passcode": passcode])
		XCTAssertNil(errorOf(answer), "both fields are not refused (decision 9): \(answer)")
		assertCurrentIsEnvelope(env, "the envelope is current; the phrase is not stored as the current record")
	}

	func testD9GAPasscodeThatIsNotAStringIsTreatedAsAbsent() throws {
		let answer = sync(["cipher": try envelopeA(), "passcode": NSNumber(value: 482913)])
		XCTAssertEqual(errorOf(answer), "bad_request", "a passcode of another type is absent, so the envelope is refused as bad_request (冷启动唯一变量, Peter 2026-12-06): \(answer)")
		XCTAssertNil(answer["result"], "it is treated as absent: nothing is opened")
		XCTAssertFalse(BeamioCipherUnlock.isUnlocked(eoa: eoaA))
	}

	func testD9HAnUnknownCredentialFieldIsNotRefused() {
		let answer = sync(["phrase": phraseA, "privateKeyArmor": "not judged"])
		XCTAssertNil(errorOf(answer), "a field of another key is not refused (decision 9): \(answer)")
	}

	func testD9IAMissingOrMalformedSeqIsNotRefused() {
		XCTAssertNil(errorOf(sync(["phrase": phraseA], omitSeq: true)), "a missing seq is not refused (decision 3, 9)")
		XCTAssertNil(errorOf(sync(["phrase": phraseA, "seq": "7"], omitSeq: true)), "a malformed seq is not refused (decision 3, 9)")
	}

	func testD9JThePrereadIsNotRefusedForAMalformedSeqOrACredentialField() {
		let malformed: [String: Any] = ["type": "nativeMnemonicPreread", "reqId": 3, "trustedOrigin": true, "seq": "x"]
		XCTAssertNil(errorOf(BeamioPwaWalletSync.answer(malformed, snapshotKnown: true, storageLocked: false)), "a malformed seq is not refused")
		let withField: [String: Any] = ["type": "nativeMnemonicPreread", "reqId": 4, "trustedOrigin": true, "seq": NSNumber(value: 1), "privateKeyArmor": "x"]
		XCTAssertNil(errorOf(BeamioPwaWalletSync.answer(withField, snapshotKnown: true, storageLocked: false)), "a field of another key is not refused")
	}

	func testD9KAnEnvelopeOfANonMnemonicPhraseOpensWithItsPasscode() throws {
		let env = try XCTUnwrap(BeamioMnemonicCipherV3.sealForTests(phrase: badChecksum, passcode: Array(passcode.utf8), eoa: eoaBad))
		let answer = sync(["cipher": env, "passcode": passcode])
		XCTAssertEqual(result(answer)["code"] as? String, "ok", "the envelope is saved (decision 9): \(answer)")
		XCTAssertEqual(result(answer)["decrypted"] as? Bool, true, "the passcode opens it: the phrase is not format-checked")
		XCTAssertTrue(BeamioCipherUnlock.isUnlocked(eoa: eoaBad))
	}

	// MARK: the readers of the records the write path saves read them back

	func testBAPrereadReturnsAPlaintextOfABadChecksumPhrase() {
		XCTAssertNil(errorOf(sync(["phrase": badChecksum])))
		XCTAssertEqual(currentRecord()["mnemonic"] as? String, badChecksum, "the reader accepts what the writer saved")
	}

	// MARK: decision 10: the warm-up runs after every successful sync

	func testD10WarmUpRunsAfterEverySavedFormAndNotOnlyWhenTheKeyIsHeld() throws {
		let env = try envelopeA()
		let cases: [(String, [String: Any])] = [
			("plain", ["phrase": phraseA]),
			("cipher with a wrong passcode", ["cipher": env, "passcode": "111111"]),
			("cipher with the passcode", ["cipher": env, "passcode": passcode]),
		]
		for (label, fields) in cases {
			resetStore()
			let answer = sync(fields)
			XCTAssertNil(errorOf(answer), "\(label): saved: \(answer)")
			XCTAssertEqual(warmed, [eoaA], "\(label): the warm-up runs after the successful sync")
		}
		// 冷启动唯一变量 (Peter 2026-12-06): a cipher without a passcode is refused as bad_request, and no warm-up runs.
		resetStore()
		XCTAssertEqual(errorOf(sync(["cipher": env])), "bad_request", "cipher without passcode: refused")
		XCTAssertEqual(warmed, [], "cipher without passcode: no warm-up")
	}

	// MARK: decision 11: identical bytes are not saved again

	func testD11AnIdenticalEnvelopeIsNotWrittenAgain() throws {
		let env = try envelopeA()
		XCTAssertNil(errorOf(sync(["cipher": env, "passcode": passcode])))
		let item = try XCTUnwrap(BeamioMnemonicCipherV3.parse(env))
		store.failWriteAccounts.insert(BeamioMnemonicSets.cipherItemName(item))
		XCTAssertNil(errorOf(sync(["cipher": env, "passcode": passcode])), "the same bytes are not written again, so the failing write is not reached")
	}

	func testD11AnIdenticalPlainPhraseIsNotWrittenAgain() {
		XCTAssertNil(errorOf(sync(["phrase": phraseA])))
		store.failWriteAccounts.insert(BeamioMnemonicSets.setName(eoaA))
		XCTAssertNil(errorOf(sync(["phrase": phraseA])), "the same phrase is not written again")
	}

	// MARK: Q-A: a same-name set that is damaged or unreadable is overwritten (decision 4)

	func testQADamagedSameNameSetIsOverwrittenAndItsBytesAreKept() {
		store.rawAccounts[BeamioMnemonicSets.setName(eoaA)] = Data("damaged".utf8)
		let answer = sync(["phrase": phraseA])
		XCTAssertNil(errorOf(answer), "a damaged set of the same name is overwritten (Q-A, decision 4): \(answer)")
		assertCurrentIsPlain(phraseA, "the phrase is current")
		// the copy is kept under its own prefix: a name under the set prefix would be read as an account
		let kept = store.rawAccounts.filter { $0.key.hasPrefix("mnemonic.kept.") }
		XCTAssertEqual(kept.values.first, Data("damaged".utf8), "the damaged bytes are kept beside the new set, never deleted")
	}

	func testQAUnreadableSameNameSetIsOverwritten() {
		let name = BeamioMnemonicSets.setName(eoaA)
		store.failRawReadAccounts.insert(name)
		store.healingReadFaults.insert(name)
		let answer = sync(["phrase": phraseA])
		XCTAssertNil(errorOf(answer), "an unreadable set of the same name is overwritten (Q-A): \(answer)")
		assertCurrentIsPlain(phraseA, "the phrase is current")
	}

	// MARK: Q-SL: a storage lock does not refuse (decision 4)

	func testSLAnEmptySignalUnderAStorageLockIsAccepted() {
		let body: [String: Any] = ["type": "pwaEmptySignal", "reqId": 5, "trustedOrigin": true, "seq": NSNumber(value: 1), "pwaState": "valid"]
		let answer = BeamioPwaWalletSync.answer(body, snapshotKnown: true, storageLocked: true)
		XCTAssertNil(errorOf(answer), "a storage lock does not refuse the signal (Q-SL): \(answer)")
		XCTAssertEqual(result(answer)["code"] as? String, "ok")
	}

	func testSLBThePrereadUnderAStorageLockReadsTheCurrentRecord() {
		XCTAssertNil(errorOf(sync(["phrase": phraseA])))
		// r3 (decision 16): the storage lock is not a branch of the preread; the answer is the current record. (r2 kept unknown; E9 is changed in r3.)
		let now = currentRecord(storageLocked: true)
		XCTAssertEqual(now["code"] as? String, "ok")
		XCTAssertEqual(now["mnemonic"] as? String, phraseA)
	}

	// MARK: Q-E: an older empty signal is not refused (decision 3)

	func testE1AnOlderEmptySignalAfterALaterOneIsAccepted() {
		BeamioPwaWalletSync.recordAccepted(5)
		let body: [String: Any] = ["type": "pwaEmptySignal", "reqId": 6, "trustedOrigin": true, "seq": NSNumber(value: 4), "pwaState": "valid"]
		let answer = BeamioPwaWalletSync.answer(body, snapshotKnown: true, storageLocked: false)
		XCTAssertEqual(result(answer)["code"] as? String, "ok", "an older signal is not stale (Q-E, decision 3): \(answer)")
	}

	// MARK: LC-03 is bound to its vector (decision 3)

	func testLC03OlderSeqIsWrittenAndAnsweredOkAsTheVectorSays() throws {
		let data = try BundledVectorFile.data(resource: "account-select-vectors.v2")
		let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
		let lc03 = try XCTUnwrap((root["cases"] as? [[String: Any]])?.first { $0["id"] as? String == "LC-03" })
		let expect = try XCTUnwrap(lc03["expect"] as? [String: Any])
		XCTAssertEqual(expect["code"] as? String, "ok")
		XCTAssertEqual(expect["written"] as? Bool, true)
		// the vector: the ledger has accepted seq 3, the native state is explicit_empty (no account), and a trusted pwaWalletSync with seq 2 arrives
		BeamioPwaWalletSync.recordAccepted(3)
		let answer = sync(["phrase": phraseA], seq: 2)
		XCTAssertNil(errorOf(answer), "the older seq is accepted (LC-03): \(answer)")
		XCTAssertTrue(store.rawAccounts[BeamioMnemonicSets.setName(eoaA)] != nil, "written (LC-03)")
	}

	// MARK: the account-level check of the derivation this round uses

	// MARK: the seq anchor only moves up: an older signal cannot become the latest for the discard guard

	func testE2AnOlderSignalDoesNotLowerTheAcceptedAnchor() {
		XCTAssertNil(errorOf(sync(["phrase": phraseA], seq: 10)))
		let body: [String: Any] = ["type": "pwaEmptySignal", "reqId": 7, "trustedOrigin": true, "seq": NSNumber(value: 5), "pwaState": "explicit_empty"]
		XCTAssertEqual(result(BeamioPwaWalletSync.answer(body, snapshotKnown: true, storageLocked: false))["code"] as? String, "ok")
		XCTAssertEqual(BeamioPwaWalletSync.latestAcceptedSeq(), Int64(10), "the older signal does not lower the anchor")
	}

	func testUncheckedDerivationMatchesTheCheckedOneForAValidPhrase() {
		XCTAssertEqual(BeamioPwaWalletSync.derivedAccountUnchecked(phrase: phraseB)?.eoa, BeamioPwaWalletSync.derivedAccount(phrase: phraseB)?.eoa)
		XCTAssertNil(BeamioPwaWalletSync.derivedAccountUnchecked(phrase: "   "), "a text with no word derives nothing")
	}
}
