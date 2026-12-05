import XCTest
@testable import ConetChatSDK

/// Peter's ruling (cold start): a local wallet that is temporarily unreadable enters the existing PWA onboarding, and the real reason is kept.
/// The walletStatus G1 answer is `not_ready` / `unreadable` with a `reason` when the wallet cannot be read: the snapshot, the record or the markers
/// judge the storage unreadable, or the phrase is not verified readable (then the live key check's reason, when that check is unknown). A readable
/// phrase keeps `g1_uninitialized` when the key record is absent (a passcode-locked key restores through init); an unreadable key record is
/// `record_unreadable` whatever the phrase says. A mismatch keeps its own path. The check only reads: nothing is
/// written, deleted or changed. Synthetic keys only; no chain is reached.
final class ColdStartLocalWalletUnreadableTests: XCTestCase {
	/// The account that the test key 0x11…11 derives (the same fixture as KeyAccountLevelCheckTests), so a matching key is a real match.
	private let account = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
	private let other = "0x0000000000000000000000000000000000000abc"
	private var store: KeyAccountLevelCheckTests.OwnerStore!
	private var savedStore: BeamioChatWalletKeyStoring!
	private var events: [[String: Any]] = []

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		store = KeyAccountLevelCheckTests.OwnerStore()
		BeamioNativeWallet.keyStore = store
		BeamioNativeAccountPointer.set(account)
		events = []
		BeamioConetChatModule.nativeObserver = { out in self.events.append(out) }
	}

	override func tearDown() {
		BeamioConetChatModule.nativeObserver = nil
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		BeamioNativeWallet.keyStore = savedStore
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	private func keyBytes(_ hex: String) -> Data {
		var out = Data()
		var i = hex.startIndex
		while i < hex.endIndex {
			let j = hex.index(i, offsetBy: 2)
			out.append(UInt8(hex[i ..< j], radix: 16)!)
			i = j
		}
		return out
	}

	/// The answers to one walletStatus call: every ack for `reqId`, once the main queue has drained. One call gives one answer.
	private func walletStatusAnswers(_ reqId: Int) -> [[String: Any]] {
		BeamioConetChatModule.handleCommand(["type": "walletStatus", "reqId": reqId], emit: { _ in })
		let drained = expectation(description: "main queue drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 2)
		return events.compactMap { $0["event"] as? [String: Any] }
			.filter { $0["reqId"] as? Int == reqId && $0["type"] as? String == "ack" }
			.compactMap { $0["result"] as? [String: Any] }
	}

	/// The state that the store holds, as far as the tests can compare it without reading key material into the output.
	private struct StoreState: Equatable {
		let keys: [String: Data]
		let owners: [String]?
		let pointer: String
	}

	private func storeState() -> StoreState {
		StoreState(keys: store.keys, owners: store.owners, pointer: BeamioNativeAccountPointer.get())
	}

	/// The pointer account has a record that the listing names (G1), but the other owner's key cannot be read, and the account's own phrase cannot be read
	/// either: the check is unknown (`key_read_failed`), and the snapshot judges the storage unreadable, so the wallet is unreadable. The session start is `not_ready`;
	/// the G1 answer must say the same: unreadable, with its reason, and never `g1_uninitialized`.
	func testAnUnreadableOwnerInG1IsUnreadable() {
		store.keys[account] = keyBytes(String(repeating: "11", count: 32))
		store.keys[other] = keyBytes(String(repeating: "22", count: 32))
		store.mnemonicStates[other] = .unreadable
		store.mnemonicStates[account] = .unreadable
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: false)
		XCTAssertEqual(BeamioNativeWallet.sessionStartRefusal(eoa: account, place: "test"), "not_ready")
		let before = storeState()
		let answers = walletStatusAnswers(9501)
		XCTAssertEqual(answers.count, 1, "one answer for one call: no intermediate g1_uninitialized is sent first")
		XCTAssertEqual(answers.first?["status"] as? String, "not_ready")
		XCTAssertEqual(answers.first?["notReadyReason"] as? String, "unreadable", "a temporarily unreadable local wallet enters onboarding, never g1_uninitialized")
		XCTAssertEqual(answers.first?["reason"] as? String, "snapshot_unreadable", "the snapshot judged the storage unreadable (a damaged record is listed): its reason is kept")
		XCTAssertNil(answers.first?["accountKey"], "no key material in the answer")
		XCTAssertEqual(storeState(), before, "the check writes and deletes nothing: keys, owners and pointer are unchanged")
	}

	/// The pointer account has a readable mnemonic but no key record: the check is unknown (`key_read_nil`). This is the residue of 25.52Y.117,
	/// which init rebuilds from the mnemonic, so it keeps `g1_uninitialized` (the existing ruling; not an unreadable wallet).
	func testAMissingKeyWithAReadableMnemonicKeepsG1Uninitialized() {
		store.owners = [account]
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: false)
		XCTAssertEqual(BeamioNativeWallet.sessionStartRefusal(eoa: account, place: "test"), "not_ready")
		let before = storeState()
		let answers = walletStatusAnswers(9502)
		XCTAssertEqual(answers.count, 1)
		XCTAssertEqual(answers.first?["notReadyReason"] as? String, "g1_uninitialized")
		XCTAssertEqual(storeState(), before)
	}

	/// The keychain cannot name its accounts: the listing cannot be completed, so the snapshot judges the storage unreadable (`snapshot_unreadable`).
	func testAnUnnamedKeychainInG1IsUnreadable() {
		store.keys[account] = keyBytes(String(repeating: "11", count: 32))
		store.unnamed = true
		store.mnemonicStates[account] = .unreadable
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: false)
		XCTAssertEqual(BeamioNativeWallet.sessionStartRefusal(eoa: account, place: "test"), "not_ready")
		let answers = walletStatusAnswers(9503)
		XCTAssertEqual(answers.count, 1)
		XCTAssertEqual(answers.first?["notReadyReason"] as? String, "unreadable")
		XCTAssertEqual(answers.first?["reason"] as? String, "snapshot_unreadable")
	}

	/// A readable wallet of the pointer account, with no other owner: the check matches, so the G1 answer keeps `g1_uninitialized` (init is still to come).
	func testAReadableWalletInG1KeepsG1UninitializedWithoutAReason() {
		store.keys[account] = keyBytes(String(repeating: "11", count: 32))
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: false)
		XCTAssertNil(BeamioNativeWallet.sessionStartRefusal(eoa: account, place: "test"), "the check passes for a readable wallet")
		let answers = walletStatusAnswers(9504)
		XCTAssertEqual(answers.count, 1)
		XCTAssertEqual(answers.first?["notReadyReason"] as? String, "g1_uninitialized")
		XCTAssertNil(answers.first?["reason"], "no reason is added to a readable wallet")
	}

	/// A key that names another account keeps its own path (`needs_native_recovery` at the session start). The G1 answer is unchanged: g1_uninitialized.
	func testAMismatchInG1KeepsItsOwnPath() {
		store.keys[other] = keyBytes(String(repeating: "22", count: 32))
		store.owners = [other]
		store.mnemonicStates[account] = .valid
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: false)
		XCTAssertEqual(BeamioNativeWallet.sessionStartRefusal(eoa: account, place: "test"), "needs_native_recovery")
		let answers = walletStatusAnswers(9505)
		XCTAssertEqual(answers.first?["notReadyReason"] as? String, "g1_uninitialized", "the mismatch path is not changed by this ruling")
	}

	/// Warm-up after Home: the session is ready for the account. The G1 check is not applied, so the same unreadable other owner does not turn the
	/// answer into onboarding. Route, PGP and history warm-up are not inputs of walletStatus at all.
	func testAReadySessionIsNotSentToOnboardingByAnUnreadableOwner() {
		store.keys[account] = keyBytes(String(repeating: "11", count: 32))
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: true)
		let readable = walletStatusAnswers(9506).first
		store.keys[other] = keyBytes(String(repeating: "22", count: 32))
		store.mnemonicStates[other] = .unreadable
		let withUnreadableOwner = walletStatusAnswers(9507).first
		XCTAssertNotEqual(withUnreadableOwner?["notReadyReason"] as? String, "unreadable", "a ready session is not sent to onboarding by the G1 check")
		XCTAssertEqual(withUnreadableOwner?["status"] as? String, readable?["status"] as? String)
		XCTAssertEqual(withUnreadableOwner?["reason"] == nil, true)
	}

}
