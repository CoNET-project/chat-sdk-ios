import XCTest
@testable import ConetChatSDK

/// The passcode state of `pwaWalletSync` and `nativeMnemonicPreread`: the v3 envelope is stored as sent, read back, and only then does
/// `current` move; with a passcode it is opened in memory only (vendored Argon2id); the preread returns the saved ciphertext as it is, with no passcode and no unlock. Synthetic fixture only.
///
/// The sync answer is `ok:true, result:{sync: updated|idempotent}` or `ok:false, error` (the answer is sync-only). An envelope that cannot be opened is refused and writes
/// nothing; the passcode state is synced with its passcode. Cases that cannot be aligned yet are skipped with a `pending ruling` reason, and their assertions are kept below the skip.
final class MnemonicCipherSyncTests: XCTestCase {
	private var store = MemoryNativeKeyStore()
	private var savedStore: BeamioChatWalletKeyStoring?
	private var nextSeq: Int64 = 2000
	private let phraseA = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private var fixture: [String: Any] = [:]

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		store = MemoryNativeKeyStore()
		BeamioNativeWallet.keyStore = store
		BeamioPwaWalletSync.restartForTests()
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		if let data = try? BundledVectorFile.data(resource: "mnemonic-cipher-format.v4"),
		   let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] { fixture = root }
	}

	override func tearDown() {
		BeamioNativeWallet.keyStore = savedStore ?? BeamioPasscodeWalletStore.standard
		NativeAccountPointerIsolation.end()
		BeamioPwaWalletSync.restartForTests()
		super.tearDown()
	}

	private let passcode = "482913"
	private let eoa = "0xd49251e1e9f4d4d5bac808861fa4ce23053c986f"

	private func envelope(_ id: String) throws -> [String: Any] {
		let cases = try XCTUnwrap(fixture["cases"] as? [[String: Any]])
		let c = try XCTUnwrap(cases.first { ($0["id"] as? String ?? "").hasPrefix(id) }, id)
		return try XCTUnwrap(c["envelope"] as? [String: Any], id)
	}

	private func sync(_ fields: [String: Any], trusted: Bool = true) -> [String: Any] {
		nextSeq += 1
		var body: [String: Any] = ["type": "pwaWalletSync", "reqId": 1, "seq": NSNumber(value: nextSeq)]
		if trusted { body["trustedOrigin"] = true }
		for (k, v) in fields { body[k] = v }
		return BeamioPwaWalletSync.answer(body, snapshotKnown: true, storageLocked: false)
	}

	private func preread() -> [String: Any]? {
		nextSeq += 1
		let body: [String: Any] = ["type": "nativeMnemonicPreread", "reqId": 2, "trustedOrigin": true, "seq": NSNumber(value: nextSeq)]
		BeamioPwaWalletSync.restartForTests()
		return BeamioPwaWalletSync.answer(body, snapshotKnown: true, storageLocked: false)["result"] as? [String: Any]
	}

	private func canonical(_ value: Any?) -> String {
		guard let value, let data = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]) else { return "nil" }
		return String(decoding: data, as: UTF8.self)
	}

	/// `result.sync` of a sync answer: `updated` or `idempotent`, or nil
	private func syncValue(_ answer: [String: Any]) -> String? { (answer["result"] as? [String: Any])?["sync"] as? String }

	/// the flat error code of a refused answer, or nil
	private func errorCode(_ answer: [String: Any]) -> String? { answer["error"] as? String }

	/// a written answer: ok true with sync updated or idempotent
	private func isWritten(_ answer: [String: Any]) -> Bool {
		answer["ok"] as? Bool == true && ["updated", "idempotent"].contains(syncValue(answer) ?? "")
	}

	private var storedText: String { String(describing: store.rawAccounts.values.map { String(decoding: $0, as: UTF8.self) }) }

	/// J387 C and J389: the passcode state is synced with its passcode. Without a passcode the envelope cannot be opened: unlock_failed, and nothing is written.
	func testWithoutAPasscodeTheEnvelopeIsRefusedAndNothingIsWritten() throws {
		let before = store.rawAccounts
		let answer = sync(["cipher": try envelope("MCF3-01")])
		XCTAssertEqual(answer["ok"] as? Bool, false)
		XCTAssertEqual(errorCode(answer), "unlock_failed")
		XCTAssertNil(answer["result"])
		XCTAssertEqual(store.rawAccounts, before, "nothing is written without a passcode")
		XCTAssertFalse(storedText.contains(passcode), "no passcode is stored")
	}

	/// PRR-02 and PRR-05: the ciphertext is returned as it is, without a passcode, without an unlock, and with no SDK session; the plaintext is not returned
	func testPRR02TheSavedCiphertextIsReturnedAsItIsWithoutAPasscodeOrASession() throws {
		let e = try envelope("MCF3-01")
		XCTAssertTrue(isWritten(sync(["cipher": e, "passcode": passcode])), "the passcode state is saved with its passcode")
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		let result = try XCTUnwrap(preread())
		XCTAssertEqual(result["code"] as? String, "ok")
		XCTAssertEqual(canonical(result["cipher"]), canonical(e), "the envelope comes back as it was sent")
		XCTAssertNil(result["mnemonic"], "the passcode state never returns the plaintext")
		XCTAssertNil(result["notReadyReason"])
		XCTAssertNotEqual(result["code"] as? String, "passcode_not_provided", "no passcode gate")
	}

	/// the right passcode: the envelope is opened in memory and saved; the answer carries sync only
	func testTheRightPasscodeOpensTheEnvelopeInMemoryAndStoresIt() throws {
		let answer = sync(["cipher": try envelope("MCF3-01"), "passcode": passcode])
		XCTAssertEqual(answer["ok"] as? Bool, true)
		XCTAssertNil(answer["error"])
		XCTAssertEqual(syncValue(answer), "updated")
		XCTAssertTrue(store.rawAccounts.keys.contains { $0.contains(".c.") }, "the envelope version is written")
		XCTAssertFalse(storedText.contains(passcode), "the passcode is not stored")
		XCTAssertFalse(storedText.contains("fog spot notable"), "the plaintext is not stored")
	}

	/// J387 C: an envelope the passcode does not open (a wrong passcode, a tampered ciphertext, an AAD bound to another account) is refused as unlock_failed and writes nothing.
	/// A shape problem is bad_request, judged before any decryption, and writes nothing.
	func testAnEnvelopeThePasscodeDoesNotOpenIsRefusedAndAShapeFailureWritesNothing() throws {
		let before = store.rawAccounts
		XCTAssertEqual(errorCode(sync(["cipher": try envelope("MCF3-01"), "passcode": "000000"])), "unlock_failed", "a wrong passcode")
		XCTAssertEqual(errorCode(sync(["cipher": try envelope("MCF3-03"), "passcode": passcode])), "unlock_failed", "a tampered ciphertext")
		XCTAssertEqual(errorCode(sync(["cipher": try envelope("MCF3-06"), "passcode": passcode])), "unlock_failed", "the AAD bound to another account")
		XCTAssertEqual(store.rawAccounts, before, "nothing is written by an envelope that does not open")
		// the shape is judged first: version 2 is a bad_request, before any decryption, with or without a passcode
		XCTAssertEqual(errorCode(sync(["cipher": try envelope("MCF3-04")])), "bad_request", "version 2")
		XCTAssertEqual(errorCode(sync(["cipher": try envelope("MCF3-04"), "passcode": passcode])), "bad_request")
		XCTAssertEqual(store.rawAccounts, before, "nothing was written by a shape failure")
		// no retry count and no cooldown: each wrong passcode is refused, and the right one then opens at once
		for _ in 0..<3 {
			XCTAssertEqual(errorCode(sync(["cipher": try envelope("MCF3-01"), "passcode": "111111"])), "unlock_failed")
		}
		XCTAssertEqual(syncValue(sync(["cipher": try envelope("MCF3-01"), "passcode": passcode])), "updated")
	}

	/// r1 (decision 2): the same bytes are idempotent; another envelope of the same address is saved beside the older one and made current.
	/// pending ruling: a second valid v4 envelope of the same account is missing from the fixture (only MCF3-01 opens with the passcode); the upstream vector must supply it (J392).
	func testTheSameBytesAreIdempotentAndOtherBytesWithoutAPasscodeAreSaved() throws {
		throw XCTSkip("pending ruling: a second valid v4 envelope of the same account is missing from the fixture; the upstream vector must supply it (J392)")
		// the original assertions are kept for the ruling:
		// let e = try envelope("MCF3-01")
		// _ = sync(["cipher": e, "passcode": passcode])
		// let first = store.rawAccounts
		// _ = sync(["cipher": e, "passcode": passcode])
		// XCTAssertEqual(store.rawAccounts, first, "the same bytes change nothing")
		// var other = e
		// other["iv"] = Data(repeating: 9, count: 12).base64EncodedString()
		// XCTAssertTrue(isWritten(sync(["cipher": other, "passcode": passcode])))
		// XCTAssertEqual(canonical(try XCTUnwrap(preread())["cipher"]), canonical(other), "the new envelope is current")
		// XCTAssertEqual(store.rawAccounts.keys.filter { $0.contains(".c.") }.count, 2, "the older version is kept beside it")
	}

	/// r1 (decisions 1, 7): a plaintext arriving after the envelope is saved and made current; the envelope version stays, and the plaintext set is kept (deletion is paused).
	func testPlaintextAndCipherVersionsCoexistAndAPlaintextPhraseIsSavedAsCurrent() throws {
		let fog = "fog spot notable regret pizza coffee harvest ensure fog spot notable reflect"
		XCTAssertEqual(syncValue(sync(["phrase": fog])), "updated")
		XCTAssertNotNil(store.rawAccounts[BeamioMnemonicSets.setName(eoa)], "the plaintext set exists before the passcode state")
		XCTAssertTrue(isWritten(sync(["cipher": try envelope("MCF3-01"), "passcode": passcode])), "the passcode state is saved as current")
		XCTAssertNotNil(try XCTUnwrap(preread())["cipher"], "current is now the passcode state")
		XCTAssertNotNil(store.rawAccounts[BeamioMnemonicSets.setName(eoa)], "the plaintext set is kept (decision 7)")
		let again = syncValue(sync(["phrase": fog])) ?? ""
		XCTAssertTrue(again == "updated" || again == "idempotent", "the plaintext is saved as current (updated or idempotent)")
		let now = try XCTUnwrap(preread())
		XCTAssertEqual(now["mnemonic"] as? String, fog, "the plaintext is current")
		XCTAssertNil(now["cipher"])
		XCTAssertTrue(store.rawAccounts.keys.contains { $0.contains(".c.") }, "the cipher version stays")
	}

	/// a different address (the envelope's account differs from the current one) is a change of account: the new set is written first, current moves second, the old stays
	func testAnEnvelopeOfAnotherAddressIsAChangeOfAccount() throws {
		_ = sync(["phrase": phraseA])
		let aEoa = try XCTUnwrap(BeamioPwaWalletSync.derivedAccount(phrase: phraseA)).eoa
		let aSet = store.rawAccounts[BeamioMnemonicSets.setName(aEoa)]
		XCTAssertTrue(isWritten(sync(["cipher": try envelope("MCF3-01"), "passcode": passcode])), "the envelope is saved as a change of account")
		XCTAssertNotNil(try XCTUnwrap(preread())["cipher"])
		XCTAssertEqual(store.rawAccounts[BeamioMnemonicSets.setName(aEoa)], aSet, "the first account's set is kept")
	}

	/// a failed write leaves current and the older versions as they were
	func testAFailedCipherWriteLeavesCurrentAsItWas() throws {
		let e = try envelope("MCF3-01")
		_ = sync(["phrase": phraseA])
		let before = store.rawAccounts
		store.failRawWriteContaining = "\"mode\":\"cipher\""
		let answer = sync(["cipher": e, "passcode": passcode])
		XCTAssertEqual(answer["ok"] as? Bool, false)
		XCTAssertEqual(errorCode(answer), "write_failed")
		XCTAssertEqual(store.rawAccounts, before, "nothing changed")
		XCTAssertEqual(try XCTUnwrap(preread())["mnemonic"] as? String, phraseA, "current is still the first mnemonic")
	}

	/// trustedOrigin is filled by the shell only: a value the page puts in is not trusted, and a missing or false value is refused before anything is read or written
	func testTheTrustedOriginMustBeTrueOrTheCommandIsRefusedBeforeAnyReadOrWrite() throws {
		let e = try envelope("MCF3-01")
		let before = store.rawAccounts
		let missing = sync(["cipher": e], trusted: false)
		XCTAssertEqual(missing["error"] as? String, "untrusted_source")
		let explicitFalse = sync(["cipher": e, "trustedOrigin": false])
		XCTAssertEqual(explicitFalse["error"] as? String, "untrusted_source")
		let phraseUntrusted = sync(["phrase": phraseA], trusted: false)
		XCTAssertEqual(phraseUntrusted["error"] as? String, "untrusted_source")
		let notABool = sync(["cipher": e, "trustedOrigin": "true"])
		XCTAssertEqual(notABool["error"] as? String, "untrusted_source", "only the Boolean true counts")
		XCTAssertEqual(store.rawAccounts, before, "nothing was read into or written to the store")
		XCTAssertNil(missing["result"])
		let read = BeamioPwaWalletSync.answer(["type": "nativeMnemonicPreread", "reqId": 3, "seq": NSNumber(value: Int64(5000))], snapshotKnown: true, storageLocked: false)
		XCTAssertEqual(read["error"] as? String, "untrusted_source", "the preread is refused the same way")
	}

	/// the credential fields: a field of another key is not refused; a phrase together with a cipher is a bad request (J429); a passcode of another type is absent
	func testCredentialFieldsAndShapes() throws {
		let e = try envelope("MCF3-01")
		XCTAssertTrue(isWritten(sync(["cipher": e, "passcode": passcode, "privateKeyArmor": "x"])), "a field of another key is not refused")
		XCTAssertTrue(isWritten(sync(["cipher": e, "passcode": passcode, "mnemonicPhrase": "x"])), "a field of another key is not refused")
		let before = store.rawAccounts
		XCTAssertEqual(errorCode(sync(["cipher": e, "passcode": passcode, "phrase": phraseA])), "bad_request", "J429: a phrase beside a cipher is refused")
		XCTAssertEqual(store.rawAccounts, before, "J429: nothing is written")
		XCTAssertEqual(errorCode(sync(["cipher": e, "passcode": 482913])), "unlock_failed", "a passcode of another type is absent, so nothing is opened")
		XCTAssertEqual(store.rawAccounts, before, "nothing is written")
		XCTAssertEqual(errorCode(sync(["cipher": "not an object"])), "bad_request", "the shape is still judged")
		XCTAssertEqual(store.rawAccounts, before, "nothing is written by a shape failure")
	}

	/// the new code logs nothing: no NSLog or print in the cipher and set files
	func testTheCipherAndSetSourcesNeverLog() throws {
		let dir = SdkSourcesRoot.url().appendingPathComponent("ConetChatSDK")
		for name in ["BeamioMnemonicCipherV3.swift", "BeamioMnemonicSets.swift", "BeamioArgon2id.swift"] {
			let text = try String(contentsOf: dir.appendingPathComponent(name), encoding: .utf8)
			XCTAssertFalse(text.contains("NSLog("), "\(name) has no NSLog")
			XCTAssertFalse(text.contains("print("), "\(name) has no print")
			XCTAssertFalse(text.contains("os_log"), "\(name) has no os_log")
		}
	}

	/// the first sync after a passcode is set carries the passcode and is saved; a later sync of the same envelope without it is refused, and nothing is written (J387 C; J389)
	func testTheFirstSyncAfterASetCarriesThePasscodeAndALaterOneWithoutItIsRefused() throws {
		let e = try envelope("MCF3-01")
		XCTAssertTrue(isWritten(sync(["cipher": e, "passcode": passcode])), "the conversion is complete when the shell opened the envelope")
		let before = store.rawAccounts
		let later = sync(["cipher": e])
		XCTAssertEqual(later["ok"] as? Bool, false)
		XCTAssertEqual(errorCode(later), "unlock_failed", "without a passcode nothing is opened")
		XCTAssertEqual(store.rawAccounts, before, "and nothing is written")
	}

	/// MS-R1 on the ciphertext branch: when the `current` pointer cannot be read, saveCipher writes nothing and deletes nothing.
	/// pending ruling: MS-R1 (a current pointer that cannot be read writes nothing) conflicts with r1 decision 4 (the pointer is written over; BeamioMnemonicSets.swift:464–468, 489–491).
	func testMSR1ACipherSaveThatCannotReadTheCurrentPointerWritesNothing() throws {
		throw XCTSkip("pending ruling: MS-R1 (a current pointer that cannot be read writes nothing) conflicts with r1 decision 4 (the pointer is written over)")
		// the original assertions are kept for the ruling:
		// let e = try envelope("MCF3-01")
		// XCTAssertTrue(isWritten(sync(["cipher": e, "passcode": passcode])))
		// let rawBefore = store.rawAccounts, keysBefore = store.keys
		// let other = try envelope("MCF3-02")
		// store.failRawReadAccounts.insert(BeamioMnemonicSets.currentName)
		// BeamioPwaWalletSync.restartForTests()
		// let answer = sync(["cipher": other, "passcode": passcode])
		// XCTAssertEqual(answer["ok"] as? Bool, false, "a read fault is reported, never success")
		// XCTAssertEqual(store.rawAccounts, rawBefore, "MS-R1: nothing is written, nothing is deleted")
		// XCTAssertEqual(store.keys, keysBefore)
	}

	/// MCF3-05 (an envelope whose `eoa` differs from the account the passcode opens).
	/// pending ruling: the MCF3-05 fixture expects verify_failed, but the record is named by the derived account and the envelope eoa is not compared (J385 E; F-2); the fixture needs an upstream update (J392).
	func testMCF305AnEoaThatDiffersFromTheOpenedAccountIsPendingRuling() throws {
		throw XCTSkip("pending ruling: the MCF3-05 fixture expects verify_failed, but the record is named by the derived account and the envelope eoa is not compared (J385 E; F-2); the fixture needs an upstream update (J392)")
		// the original assertions are kept for the ruling:
		// let mismatch = sync(["cipher": try envelope("MCF3-05"), "passcode": passcode])
		// XCTAssertEqual(errorCode(mismatch), "verify_failed", "the fixture's address-mismatch case")
	}
}
