import XCTest
@testable import ConetChatSDK

/// The PWA sync commands (25.52Y.163 r2.4 to r2.5.17, 第 46、49、53、56、58 项): the seq ledger, the trusted origin, the closed answers,
/// and the three-value preread. Synthetic values only; no key material.
final class PwaWalletSyncTests: XCTestCase {
	private var savedKeyStore: BeamioChatWalletKeyStoring!

	override func setUp() {
		super.setUp()
		// The sync writes the native store. The test host has no Keychain entitlement, so the cases use a memory store (test build only).
		savedKeyStore = BeamioNativeWallet.keyStore
		BeamioNativeWallet.keyStore = MemoryNativeKeyStore()
		BeamioPwaWalletSync.restartForTests()
	}

	override func tearDown() {
		BeamioPwaWalletSync.restartForTests()
		if let savedKeyStore { BeamioNativeWallet.keyStore = savedKeyStore }
		super.tearDown()
	}

	private func code(_ answer: [String: Any]) -> String? {
		(answer["result"] as? [String: Any])?["code"] as? String
	}

	private func error(_ answer: [String: Any]) -> String? {
		answer["error"] as? String
	}

	private func sync(seq: Any?, trusted: Bool = true, snapshotKnown: Bool = true, locked: Bool = false) -> [String: Any] {
		var body: [String: Any] = ["type": "pwaWalletSync", "reqId": 1,
		                           "phrase": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"]
		if let seq { body["seq"] = seq }
		if trusted { body["trustedOrigin"] = true }
		return BeamioPwaWalletSync.answer(body, snapshotKnown: snapshotKnown, storageLocked: locked)
	}

	// SQ-05 (r1, decision 3): a pwaWalletSync with an older seq than the accepted one is not refused. The pwaEmptySignal keeps its ledger check (open question).
	func testAnEarlierSeqAfterALaterOneIsAcceptedForPwaWalletSync() {
		BeamioPwaWalletSync.recordAccepted(5)
		XCTAssertFalse(BeamioPwaWalletSync.isCurrent(4), "the ledger still reads seq 4 after 5 as older (pwaEmptySignal)")
		XCTAssertNil(error(sync(seq: 4)), "SQ-05 (r1, decision 3): the sync is accepted")
	}

	// SQ-07: an equal seq is current.
	func testAnEqualSeqIsCurrent() {
		BeamioPwaWalletSync.recordAccepted(5)
		XCTAssertTrue(BeamioPwaWalletSync.isCurrent(5), "SQ-07")
	}

	// SQ-08: a restart clears the in-process ledger; the PWA's persisted seq keeps rising, so nothing rolls back.
	func testARestartClearsTheLedger() {
		BeamioPwaWalletSync.recordAccepted(5)
		BeamioPwaWalletSync.restartForTests()
		XCTAssertTrue(BeamioPwaWalletSync.isCurrent(6), "SQ-08: a later seq is accepted after the restart")
	}

	// Seq range (25.52Y.163 r2.5.6, BeamioPwaSeq): 0, 1.8e12 and 2^53−1 are valid; 1.0, a negative, 2^53 and a missing value are not.
	// A valid seq reaches the write (covered by PwaPhraseOverwriteTests); the parse is checked here without touching the store.
	func testTheSeqRangeIsParsedAndAnInvalidSeqIsNotRefused() {
		for seq: Any in [NSNumber(value: Int64(0)), NSNumber(value: Int64(1_800_000_000_000)), NSNumber(value: Int64(9_007_199_254_740_991))] {
			XCTAssertNotNil(BeamioPwaSeq.parse(seq), "a valid seq")
		}
		for seq: Any? in [NSNumber(value: 1.0), NSNumber(value: Int64(-1)), NSNumber(value: Int64(9_007_199_254_740_992)), nil] {
			XCTAssertNil(BeamioPwaSeq.parse(seq), "an invalid seq")
			XCTAssertNil(error(sync(seq: seq)), "r2 (decision 3, 9): an invalid seq is not refused")
		}
	}

	// 第 46(5)(6) 项: without the shell's trustedOrigin, the answer is untrusted_source for both sync and the empty signal.
	func testAnUntrustedRequestIsRefused() {
		XCTAssertEqual(error(sync(seq: 3, trusted: false)), "untrusted_source")
		let emptySignal = BeamioPwaWalletSync.answer(
			["type": "pwaEmptySignal", "reqId": 2, "seq": 3, "pwaState": "explicit_empty"], snapshotKnown: true, storageLocked: false)
		XCTAssertEqual(error(emptySignal), "untrusted_source")
	}

	// The phrase path does not judge the snapshot. With the snapshot unknown,
	// the phrase is accepted and stored. The empty-signal path keeps its 第 49(1) 项 internal_state answer (an inventory item; not changed or tested here).
	func testAPhraseWithAnUnknownSnapshotIsAcceptedAndStored() throws {
		let answer = sync(seq: 7, snapshotKnown: false)
		XCTAssertEqual(answer["ok"] as? Bool, true, "\(answer)")
		XCTAssertNil(error(answer), "\(answer)")
		XCTAssertEqual((answer["result"] as? [String: Any])?["sync"] as? String, "updated")
		let account = try XCTUnwrap(BeamioPwaWalletSync.derivedAccount(phrase: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"))
		let store = try XCTUnwrap(BeamioNativeWallet.keyStore as? MemoryNativeKeyStore)
		XCTAssertNotNil(store.rawAccounts[BeamioMnemonicSets.setName(account.eoa)], "the phrase set of the account is written")
	}

	// 第 46(7) 项: an untrusted preread is ok false with untrusted_source, and never a state.
	func testAnUntrustedPrereadGivesNoState() {
		let answer = BeamioPwaWalletSync.answer(["type": "nativeMnemonicPreread", "reqId": 4], snapshotKnown: true, storageLocked: false)
		XCTAssertEqual(error(answer), "untrusted_source")
		XCTAssertNil(answer["result"])
	}

	// 第 31(3) 项 (r2.5.17): a readable store with no mnemonic is absent; an unknown snapshot is unknown and reads nothing.
	func testThePrereadIsAbsentOnAReadableEmptyStore() {
		let store = MemoryNativeKeyStore()
		XCTAssertEqual(BeamioPwaWalletSync.preread(snapshotKnown: true, storageLocked: false, store: store), .absent)
	}

	func testThePrereadIsUnknownWhileTheSnapshotIsUnknown() {
		let store = MemoryNativeKeyStore()
		XCTAssertEqual(BeamioPwaWalletSync.preread(snapshotKnown: false, storageLocked: false, store: store), .unknown)
		// r3 (decision 16): the storage lock does not decide the preread; an empty store is confirmed absent
		XCTAssertEqual(BeamioPwaWalletSync.preread(snapshotKnown: true, storageLocked: true, store: store), .absent)
	}

	/// 第 59(2)(a) 项: the preread answers `result.state`; an unknown native state is `unknown`, with no phrase.
	func testThePrereadAnswerIsTheStateOfTheReading() {
		let answer = BeamioPwaWalletSync.answer(
			["type": "nativeMnemonicPreread", "reqId": 5, "trustedOrigin": true, "seq": NSNumber(value: Int64(1))],
			snapshotKnown: false, storageLocked: false)
		XCTAssertEqual(answer["ok"] as? Bool, true)
		XCTAssertEqual((answer["result"] as? [String: Any])?["code"] as? String, "read_error")
		XCTAssertNil((answer["result"] as? [String: Any])?["phrase"])
	}

	private static let samplePhrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

	private func syncPhrase(_ phrase: String, seq: Int) -> [String: Any] {
		BeamioPwaWalletSync.answer(["type": "pwaWalletSync", "reqId": 1, "phrase": phrase, "seq": seq, "trustedOrigin": true],
		                           snapshotKnown: true, storageLocked: false)
	}

	private func prereadAnswer(reqId: Int) -> [String: Any] {
		BeamioPwaWalletSync.answer(["type": "nativeMnemonicPreread", "reqId": reqId, "trustedOrigin": true],
		                           snapshotKnown: true, storageLocked: false)
	}

	private func freshPhrase() throws -> String {
		let entropy = Array(UUID().uuidString.utf8.prefix(16))
		return try XCTUnwrap(BeamioNativeAccountCreate.phrase(entropy: entropy))
	}

	/// ro35 row 36 (25.52Y.75): a write is seen by the next command. The preread changes from absent to the written set at once.
	func testAWriteIsSeenByTheNextCommand() {
		XCTAssertEqual(code(prereadAnswer(reqId: 21)), "confirmed_missing", "before the write the store is empty")
		XCTAssertNil(error(syncPhrase(Self.samplePhrase, seq: 1)))
		let after = prereadAnswer(reqId: 22)
		XCTAssertEqual(code(after), "ok", "the next command sees the written set")
		XCTAssertEqual((after["result"] as? [String: Any])?["mnemonic"] as? String, Self.samplePhrase)
	}

	/// ro35 row 40: a recovery in the same process (a second phrase is written over the first). The preread reads the new state.
	func testPrereadAfterARecoveryInTheSameProcessIsTheNewState() throws {
		XCTAssertNil(error(syncPhrase(Self.samplePhrase, seq: 1)))
		let recovered = try freshPhrase()
		XCTAssertNil(error(syncPhrase(recovered, seq: 2)))
		let after = prereadAnswer(reqId: 23)
		XCTAssertEqual(code(after), "ok")
		XCTAssertEqual((after["result"] as? [String: Any])?["mnemonic"] as? String, recovered, "the preread gives the recovered set, not the first")
	}

	/// ro35 row 41: a creation in the same process (a newly generated phrase is written). The preread reads the new state.
	func testPrereadAfterACreationInTheSameProcessIsTheNewState() throws {
		XCTAssertEqual(code(prereadAnswer(reqId: 24)), "confirmed_missing", "before the creation the store is empty")
		let created = try freshPhrase()
		XCTAssertNil(error(syncPhrase(created, seq: 1)))
		let after = prereadAnswer(reqId: 25)
		XCTAssertEqual(code(after), "ok")
		XCTAssertEqual((after["result"] as? [String: Any])?["mnemonic"] as? String, created)
	}
}
