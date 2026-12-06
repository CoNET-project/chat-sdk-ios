import XCTest
@testable import ConetChatSDK

/// Pin (project 2026-12-04, option B): a readable phrase does not override an unreadable key record. walletStatus G1 answers `not_ready` / `unreadable`
/// for an account whose phrase is valid and whose key record the store reports unreadable. This pins the answer on the base tree (23e64ff8) too,
/// which has no `reason` field: `reason` is asserted only when the reply carries it. Synthetic state only; nothing is written.
final class G1RecordUnreadablePinTests: XCTestCase {
	private let account = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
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

	/// The answers to one walletStatus call, once the main queue has drained.
	private func walletStatusAnswers(_ reqId: Int) -> [[String: Any]] {
		BeamioConetChatModule.handleCommand(["type": "walletStatus", "reqId": reqId], emit: { _ in })
		let drained = expectation(description: "main queue drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 2)
		return events.compactMap { $0["event"] as? [String: Any] }
			.filter { $0["reqId"] as? Int == reqId && $0["type"] as? String == "ack" }
			.compactMap { $0["result"] as? [String: Any] }
	}

	/// Phrase valid, key record unreadable: the G1 answer is `not_ready` / `unreadable`, never `g1_uninitialized`.
	func testAReadablePhraseDoesNotOverrideAnUnreadableKeyRecord() {
		store.mnemonicStates[account] = .valid
		store.unreadable.insert(account)
		let answers = walletStatusAnswers(1)
		XCTAssertEqual(answers.count, 1, "one walletStatus call gives one answer")
		let result = answers.first ?? [:]
		XCTAssertEqual(result["status"] as? String, "not_ready")
		XCTAssertEqual(result["notReadyReason"] as? String, "unreadable")
		if let reason = result["reason"] as? String {
			XCTAssertEqual(reason, "record_unreadable")
		}
	}
}
