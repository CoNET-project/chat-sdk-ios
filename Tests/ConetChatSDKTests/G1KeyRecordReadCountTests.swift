import XCTest
@testable import ConetChatSDK

/// Frequency of the G1 key-record read (project 2026-12-04, commit 2): one walletStatus G1 answer calls keyRecordState exactly once. The answers themselves
/// are pinned by ColdStartLocalWalletUnreadableTests and G1RecordUnreadablePinTests; this file only counts the calls. Synthetic state only.
final class G1KeyRecordReadCountTests: XCTestCase {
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

	/// Readable phrase, key record present: G1 answers g1_uninitialized and reads the record once.
	func testAPresentRecordWithAReadableMnemonicIsReadOnce() {
		store.keys[account] = Data(repeating: 0x11, count: 32)
		store.mnemonicStates[account] = .valid
		let answers = walletStatusAnswers(1)
		XCTAssertEqual(answers.first?["notReadyReason"] as? String, "g1_uninitialized")
		XCTAssertEqual(store.keyRecordStateCalls, 1, "G1 reads the key record once")
	}

	/// Readable phrase, key record absent: G1 answers g1_uninitialized and reads the record once.
	func testAnAbsentRecordWithAReadableMnemonicIsReadOnce() {
		store.mnemonicStates[account] = .valid
		let answers = walletStatusAnswers(2)
		XCTAssertEqual(answers.first?["notReadyReason"] as? String, "g1_uninitialized")
		XCTAssertEqual(store.keyRecordStateCalls, 1, "G1 reads the key record once")
	}
}
