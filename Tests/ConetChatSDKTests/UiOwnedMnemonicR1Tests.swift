import XCTest
@testable import ConetChatSDK

/// r1 (2026-12-01): the native store follows the UI's form (DECISION-ui-owned-mnemonic and DECISIONS-owner-sdk, items 1 to 8). Plaintext, a v3 envelope,
/// and an envelope with its passcode are saved and made current in every state of the current record, of the storage and of the sequence. Synthetic fixture only.
final class UiOwnedMnemonicR1Tests: XCTestCase {
	private var store = MemoryNativeKeyStore()
	private var savedStore: BeamioChatWalletKeyStoring?
	private var nextSeq: Int64 = 5000
	/// Account A is the fixture account: its phrase and address come from the shared cipher vector (the envelope `MCF3-01` belongs to it).
	private var syn: [String: Any] { (fixture["syntheticInputs"] as? [String: Any]) ?? [:] }
	private var phraseA: String { syn["phrase"] as? String ?? "" }
	private var eoaA: String { (syn["eoa"] as? String ?? "").lowercased() }
	private let phraseB = "legal winner thank year wave sausage worth useful legal winner thank yellow"
	private let passcode = "482913"
	private let wrongPasscode = "111111"
	private var fixture: [String: Any] = [:]

	private var eoaB: String { BeamioPwaWalletSync.derivedAccount(phrase: phraseB)?.eoa ?? "" }

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		resetStore()
		if let data = try? BundledVectorFile.data(resource: "mnemonic-cipher-format.v4"),
		   let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] { fixture = root }
	}

	/// A fresh, empty native store and process state (used by the matrix to run each combination from nothing).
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

	// MARK: helpers

	/// The v3 envelope of account A from the shared fixture (`MCF3-01`: the passcode 482913 opens it).
	private func envelopeA() throws -> [String: Any] {
		let cases = try XCTUnwrap(fixture["cases"] as? [[String: Any]])
		let c = try XCTUnwrap(cases.first { ($0["id"] as? String ?? "").hasPrefix("MCF3-01") })
		return try XCTUnwrap(c["envelope"] as? [String: Any])
	}

	/// The same envelope with another iv: other bytes of the same account.
	private func otherEnvelopeA() throws -> [String: Any] {
		var e = try envelopeA()
		e["iv"] = Data(repeating: 9, count: 12).base64EncodedString()
		return e
	}

	@discardableResult
	private func sync(_ fields: [String: Any], seq: Int64? = nil, storageLocked: Bool = false) -> [String: Any] {
		nextSeq += 1
		var body: [String: Any] = ["type": "pwaWalletSync", "reqId": 1, "seq": NSNumber(value: seq ?? nextSeq), "trustedOrigin": true]
		for (k, v) in fields { body[k] = v }
		return BeamioPwaWalletSync.answer(body, snapshotKnown: true, storageLocked: storageLocked)
	}

	private func result(_ answer: [String: Any]) -> [String: Any] { answer["result"] as? [String: Any] ?? [:] }

	private func errorOf(_ answer: [String: Any]) -> String? { answer["error"] as? String }

	/// The current record as the preread reports it: `mnemonic` for a plaintext current, `cipher` for a passcode state.
	private func currentRecord() -> [String: Any] {
		nextSeq += 1
		let body: [String: Any] = ["type": "nativeMnemonicPreread", "reqId": 2, "trustedOrigin": true, "seq": NSNumber(value: nextSeq)]
		BeamioPwaWalletSync.restartForTests()
		return result(BeamioPwaWalletSync.answer(body, snapshotKnown: true, storageLocked: false))
	}

	private func cipherVersions(_ eoa: String) -> [String] {
		store.rawAccounts.keys.filter { $0.hasPrefix(BeamioMnemonicSets.setName(eoa) + ".c.") }
	}

	private func keysDump() -> String { store.rawAccounts.keys.sorted().joined(separator: ", ") }

	private func canonical(_ value: Any?) -> String {
		guard let value, let data = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]) else { return "nil" }
		return String(decoding: data, as: UTF8.self)
	}

	/// The stored envelope of A is the current record (the passcode state), with the given envelope bytes.
	private func assertCurrentIsEnvelope(_ env: [String: Any], _ message: String) {
		let now = currentRecord()
		XCTAssertNil(now["mnemonic"], "\(message): no plaintext current")
		XCTAssertEqual(canonical(now["cipher"]), canonical(env), "\(message); preread=\(canonical(now)) keys=\(keysDump())")
	}

	private func assertCurrentIsPlain(_ phrase: String, _ message: String) {
		let now = currentRecord()
		XCTAssertNil(now["cipher"], "\(message): no passcode state current")
		XCTAssertEqual(now["mnemonic"] as? String, phrase, message)
	}

	// MARK: decision 1: plaintext after a v3 record is saved and made current; the envelope stays

	func testD1PlaintextAfterAnEnvelopeIsSavedAsCurrentAndTheEnvelopeStays() throws {
		let env = try envelopeA()
		XCTAssertEqual(result(sync(["cipher": env, "passcode": passcode]))["decrypted"] as? Bool, true)
		let answer = sync(["phrase": phraseA, "eoa": eoaA])
		XCTAssertEqual(errorOf(answer), nil, "the plaintext is saved, not refused: \(answer)")
		XCTAssertEqual(result(answer)["sync"] as? String, "updated", "not `unchanged` (decision 1)")
		assertCurrentIsPlain(phraseA, "the plaintext is current")
		XCTAssertEqual(cipherVersions(eoaA).count, 1, "the envelope version is kept; keys: \(keysDump())")
	}

	// MARK: decision 2: the passcode is not checked; an envelope is saved and made current either way

	func testD2AWrongPasscodeEnvelopeIsSavedAndMadeCurrentWithoutAnUnlock() throws {
		let env = try envelopeA()
		let answer = sync(["cipher": env, "passcode": wrongPasscode])
		XCTAssertEqual(errorOf(answer), nil, "not unlock_failed (decision 2): \(answer)")
		XCTAssertEqual(result(answer)["stored"] as? Bool, true)
		XCTAssertEqual(result(answer)["decrypted"] as? Bool, false)
		XCTAssertFalse(BeamioCipherUnlock.isUnlocked(eoa: eoaA), "nothing is held when the passcode does not open it")
		assertCurrentIsEnvelope(env, "the envelope is current")
	}

	/// 冷启动唯一变量 (Peter 2026-12-06): an envelope without a passcode is refused as bad_request, whatever its bytes, and nothing is written.
	func testD2CipherWithoutPasscodeOtherBytesIsRefusedAndNothingIsWritten() throws {
		let other = try otherEnvelopeA()
		let answer = sync(["cipher": other])
		XCTAssertEqual(errorOf(answer), "bad_request", "other bytes without a passcode are refused: \(answer)")
		XCTAssertEqual(cipherVersions(eoaA).count, 0, "nothing is written without a passcode")
	}

	// MARK: decision 3: the sequence is information only, never a refusal

	func testD3AnOlderSeqIsAcceptedForEveryForm() throws {
		_ = sync(["phrase": phraseA, "eoa": eoaA], seq: 900)
		let older = sync(["phrase": phraseB, "eoa": eoaB], seq: 10)
		XCTAssertEqual(errorOf(older), nil, "plaintext with an older seq is accepted (decision 3): \(older)")
		assertCurrentIsPlain(phraseB, "B is current after the older seq")
		let env = try envelopeA()
		let olderCipher = sync(["cipher": env, "passcode": passcode], seq: 11)
		XCTAssertEqual(errorOf(olderCipher), nil, "envelope with an older seq is accepted: \(olderCipher)")
		assertCurrentIsEnvelope(env, "A's envelope is current after the older seq")
	}

	// MARK: decision 4: a current record that cannot be read, and a half-written storage, are written over

	func testD4AnUnreadableCurrentPointerStillSavesAndBecomesCurrent() {
		// the store cannot read the current pointer (a read fault, not merely bytes that are not a pointer); the save writes a new readable pointer over it
		store.failRawReadAccounts.insert(BeamioMnemonicSets.currentName)
		store.healingReadFaults.insert(BeamioMnemonicSets.currentName)
		let answer = sync(["phrase": phraseA, "eoa": eoaA])
		XCTAssertEqual(errorOf(answer), nil, "the unreadable current does not refuse the write (decision 4): \(answer)")
		assertCurrentIsPlain(phraseA, "the plaintext is current")
	}

	func testD4AGarbageCurrentPointerStillSavesAndBecomesCurrent() {
		// the pointer reads, but its bytes are not a pointer (a half-written record)
		store.rawAccounts[BeamioMnemonicSets.currentName] = Data("not a pointer".utf8)
		let answer = sync(["phrase": phraseA, "eoa": eoaA])
		XCTAssertEqual(errorOf(answer), nil, "the garbage current does not refuse the write (decision 4): \(answer)")
		assertCurrentIsPlain(phraseA, "the plaintext is current")
	}

	func testD4AStorageHalfWrittenStillSavesForAPlaintext() {
		let answer = sync(["phrase": phraseA, "eoa": eoaA], storageLocked: true)
		XCTAssertEqual(errorOf(answer), nil, "a half-written storage does not refuse the write (decision 4): \(answer)")
		assertCurrentIsPlain(phraseA, "the plaintext is current")
	}

	func testD4AStorageHalfWrittenStillSavesForAnEnvelope() throws {
		let env = try envelopeA()
		let answer = sync(["cipher": env, "passcode": passcode], storageLocked: true)
		XCTAssertEqual(errorOf(answer), nil, "a half-written storage does not refuse an envelope (decision 4): \(answer)")
		assertCurrentIsEnvelope(env, "the envelope is current")
	}

	// MARK: task: an import of another account moves the device account pointer to it

	func testImportOfAnotherPlaintextAccountMovesTheDevicePointer() {
		BeamioNativeAccountPointer.set(eoaA)
		let answer = sync(["phrase": phraseB, "eoa": eoaB])
		XCTAssertEqual(errorOf(answer), nil, "\(answer)")
		XCTAssertEqual(BeamioNativeAccountPointer.get(), eoaB, "the device pointer follows the imported account")
	}

	func testSavingTheSameAccountKeepsThePointerOnIt() {
		BeamioNativeAccountPointer.set(eoaA)
		_ = sync(["phrase": phraseA, "eoa": eoaA])
		XCTAssertEqual(BeamioNativeAccountPointer.get(), eoaA)
	}

	// MARK: decision 6: the passcode is never stored

	func testD6ThePasscodeIsNotStoredInAnyItem() throws {
		_ = sync(["cipher": try envelopeA(), "passcode": passcode])
		_ = sync(["phrase": phraseA, "eoa": eoaA])
		for (name, bytes) in store.rawAccounts {
			XCTAssertFalse(String(decoding: bytes, as: UTF8.self).contains(passcode), "no item holds the passcode: \(name)")
			XCTAssertFalse(name.contains(passcode), "no name holds the passcode")
		}
	}

	// MARK: decision 7: saving does not delete the old copies

	func testD7ThePlaintextSetIsNotDeletedWhenTheEnvelopeIsSaved() throws {
		_ = sync(["phrase": phraseA, "eoa": eoaA])
		let plainSet = store.rawAccounts[BeamioMnemonicSets.setName(eoaA)]
		XCTAssertNotNil(plainSet)
		let answer = sync(["cipher": try envelopeA(), "passcode": passcode])
		XCTAssertEqual(errorOf(answer), nil, "\(answer)")
		XCTAssertEqual(store.rawAccounts[BeamioMnemonicSets.setName(eoaA)], plainSet, "the old plaintext set is kept (decision 7)")
	}

	func testD7TheLegacyCopiesAreNotDeletedAfterTheUnlock() throws {
		// the older device copy lives in the wallet items: write it through the store, as the product does
		let legacy = Data("legacy copy".utf8)
		XCTAssertTrue(store.rawWrite(account: "mnemonic:" + eoaA, bytes: legacy))
		_ = sync(["cipher": try envelopeA(), "passcode": passcode])
		guard case .present(let now) = store.rawRead(account: "mnemonic:" + eoaA) else {
			return XCTFail("the older device copy is kept (decision 7): it was deleted")
		}
		XCTAssertEqual(now, legacy, "the older device copy is kept (decision 7)")
	}

	func testD7ReselectingMarksTheRetirementRecordInsteadOfDeletingIt() throws {
		// a cleanup record of the account exists (written by an earlier product that paused nothing); the plaintext save that names the set again marks it
		let record = Data("pending-record".utf8)
		XCTAssertTrue(store.rawWrite(account: BeamioMnemonicSets.retireName(eoaA), bytes: record))
		_ = sync(["phrase": phraseA, "eoa": eoaA])
		guard case .present(let now) = store.rawRead(account: BeamioMnemonicSets.retireName(eoaA)) else {
			return XCTFail("the record is marked, not deleted (decision 7)")
		}
		XCTAssertNotEqual(now, record, "the record is marked as reselected")
	}

	// MARK: decision 8: with a passcode the preread returns the envelope only

	func testD8WithAPasscodeTheCurrentRecordIsTheEnvelopeOnly() throws {
		let env = try envelopeA()
		_ = sync(["cipher": env, "passcode": passcode])
		let now = currentRecord()
		XCTAssertNil(now["mnemonic"], "the phrase is never returned with a passcode")
		XCTAssertEqual(canonical(now["cipher"]), canonical(env))
	}

	// MARK: the three forms in the four states of the current record, the storage and the sequence

	private enum Form: CaseIterable { case plain, cipherWithoutPasscode, cipherWithPasscode, cipherWrongPasscode }
	private enum State: CaseIterable { case clean, unreadableCurrent, garbageCurrent, halfWritten, olderSeq, envelopeAlreadyCurrent }

	func testEveryFormSavesAndBecomesCurrentInEveryState() throws {
		let env = try envelopeA()
		for state in State.allCases {
			for form in Form.allCases {
				resetStore()
				let label = "\(form) in \(state)"
				if state == .unreadableCurrent {
					store.failRawReadAccounts.insert(BeamioMnemonicSets.currentName)
					store.healingReadFaults.insert(BeamioMnemonicSets.currentName)
				}
				if state == .garbageCurrent { store.rawAccounts[BeamioMnemonicSets.currentName] = Data("garbage".utf8) }
				if state == .olderSeq { _ = sync(["phrase": phraseB, "eoa": eoaB], seq: 5000) }
				if state == .envelopeAlreadyCurrent { _ = sync(["cipher": env, "passcode": passcode]) }
				let storageLocked = state == .halfWritten
				let seq: Int64? = state == .olderSeq ? 3 : nil
				var fields: [String: Any]
				switch form {
				case .plain: fields = ["phrase": phraseA, "eoa": eoaA]
				case .cipherWithoutPasscode: fields = ["cipher": env]
				case .cipherWithPasscode: fields = ["cipher": env, "passcode": passcode]
				case .cipherWrongPasscode: fields = ["cipher": env, "passcode": wrongPasscode]
				}
				let answer = sync(fields, seq: seq, storageLocked: storageLocked)
				if form == .cipherWithoutPasscode {
					// 冷启动唯一变量 (Peter 2026-12-06): without a passcode the envelope is refused as bad_request in every state, and nothing changes.
					XCTAssertEqual(errorOf(answer), "bad_request", "\(label): refused: \(answer)")
					continue
				}
				XCTAssertNil(errorOf(answer), "\(label): saved, not refused: \(answer)")
				XCTAssertEqual(BeamioNativeAccountPointer.get(), eoaA, "\(label): the device pointer names A")
				switch form {
				case .plain: assertCurrentIsPlain(phraseA, "\(label): plaintext is current")
				case .cipherWithoutPasscode, .cipherWithPasscode, .cipherWrongPasscode:
					assertCurrentIsEnvelope(env, "\(label): envelope is current")
				}
				// a key held by the state's own setup stays; the form itself holds none without a correct passcode
				if (form == .cipherWrongPasscode || form == .cipherWithoutPasscode) && state != .envelopeAlreadyCurrent {
					XCTAssertFalse(BeamioCipherUnlock.isUnlocked(eoa: eoaA), "\(label): no key held without a correct passcode")
				}
			}
		}
	}

	// MARK: the warm-up after a successful sync (test seam)

	func testTheWarmUpRunsAfterEverySuccessfulSync() throws {
		var warmed: [String] = []
		BeamioPwaWalletSync.warmUpRecorderForTests = { warmed.append($0) }
		defer { BeamioPwaWalletSync.warmUpRecorderForTests = nil }
		let env = try envelopeA()
		_ = sync(["phrase": phraseA, "eoa": eoaA])
		XCTAssertEqual(warmed, [eoaA], "a plaintext: warm up")
		// r2 (decision 10): the warm-up runs after every successful sync, whether or not the SDK holds the key
		_ = sync(["cipher": env])
		XCTAssertEqual(warmed, [eoaA], "a refused envelope without a passcode (冷启动唯一变量, Peter 2026-12-06): no warm-up")
		_ = sync(["cipher": env, "passcode": wrongPasscode])
		XCTAssertEqual(warmed.count, 3, "a wrong passcode is saved: warm up")
		_ = sync(["cipher": env, "passcode": passcode])
		XCTAssertEqual(warmed.count, 4, "a correct passcode: warm up")
	}

	func testASyncOfAnotherEnvelopeMovesThePointerAfterTheUnlock() throws {
		let sealed = try XCTUnwrap(BeamioMnemonicCipherV3.sealForTests(phrase: phraseB, passcode: Array(passcode.utf8), eoa: eoaB))
		BeamioNativeAccountPointer.set(eoaA)
		let answer = sync(["cipher": sealed, "passcode": passcode])
		XCTAssertEqual(errorOf(answer), nil, "\(answer)")
		XCTAssertEqual(BeamioNativeAccountPointer.get(), eoaB, "the pointer follows the envelope account (task)")
	}
}
