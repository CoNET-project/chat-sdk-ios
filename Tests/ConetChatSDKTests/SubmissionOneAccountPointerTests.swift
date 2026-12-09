import XCTest
@testable import ConetChatSDK

/// The run account and the persistent pointer (the history-read case, the startup settlement case, and the before ordering of the account switch). Each test sets its own
/// memory store and defaults, and restores them at the end.
final class SubmissionOneAccountPointerTests: XCTestCase {
	private let phraseA = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private let phraseB = "legal winner thank year wave sausage worth useful legal winner thank yellow"
	private let pointerKey = "beamio.native.account.v1"
	private var store = MemoryNativeKeyStore()
	private var savedStore: BeamioChatWalletKeyStoring?
	private var savedMarks: BeamioNativeMarkReading?

	/// Mark items that are all absent. The default mark store is the device Keychain, which keeps records across runs; these cases have no marks.
	private struct NoMarks: BeamioNativeMarkReading {
		func itemState(_ kind: BeamioChatWalletItemKind, eoa: String) -> BeamioChatItemState { .absent }
	}

	/// Defaults whose writes of the pointer key are dropped: the checked write reads back nothing, so the pointer does not persist.
	private final class RefusingDefaults: BeamioDefaultsStoring {
		private var values: [String: Any] = [:]
		var refusedKey: String?
		func object(forKey key: String) -> Any? { values[key] }
		func string(forKey key: String) -> String? { values[key] as? String }
		func dictionary(forKey key: String) -> [String: Any]? { values[key] as? [String: Any] }
		func integer(forKey key: String) -> Int { (values[key] as? NSNumber)?.intValue ?? 0 }
		func double(forKey key: String) -> Double { (values[key] as? NSNumber)?.doubleValue ?? 0 }
		func bool(forKey key: String) -> Bool { (values[key] as? NSNumber)?.boolValue ?? false }
		func set(_ value: Any?, forKey key: String) {
			if key == refusedKey { return }
			values[key] = value
		}
		func removeObject(forKey key: String) { values.removeValue(forKey: key) }
	}

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		BeamioPwaWalletSync.restartForTests()
		savedStore = BeamioNativeWallet.keyStore
		store = MemoryNativeKeyStore()
		BeamioNativeWallet.keyStore = store
		savedMarks = BeamioNativeKeySnapshot.markStore
		BeamioNativeKeySnapshot.markStore = NoMarks()
		BeamioNativeKeySnapshot.invalidate()
	}

	override func tearDown() {
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		BeamioNativeWallet.keyStore = savedStore ?? BeamioPasscodeWalletStore.standard
		BeamioNativeKeySnapshot.markStore = savedMarks ?? BeamioNativeKeySnapshot.markStore
		BeamioNativeKeySnapshot.invalidate()
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	private func derived(_ phrase: String) -> String {
		BeamioPwaWalletSync.derivedAccount(phrase: phrase)?.eoa ?? ""
	}

	/// One `pwaWalletSync` at `seq`, the way the page sends it. The session start is injected as a start that builds nothing, so these cases
	/// keep their timing and do not run the production session (the same as before the production start was the default).
	private func sync(_ phrase: String, seq: Int) -> [String: Any] {
		BeamioPwaWalletSync.answer(["type": "pwaWalletSync", "reqId": seq, "trustedOrigin": true,
		                            "seq": NSNumber(value: seq), "phrase": phrase],
		                           snapshotKnown: true, storageLocked: false, openSession: { _, _ in true })
	}

	/// An accepted sync writes the persistent pointer (the run account is set first, so the write may not be skipped on that ground).
	func testAcceptedSyncWritesThePersistentPointer() {
		let a = derived(phraseA)
		XCTAssertFalse(a.isEmpty)
		_ = sync(phraseA, seq: 1)
		XCTAssertEqual(BeamioNativeAccountPointer.persisted(), a, "an accepted sync persists its account")
		XCTAssertEqual(BeamioNativeAccountPointer.runAccount(), a)
	}

	/// before ordering: sync A does not persist, then sync B (the run changes from A to B); the account switch locks once for B.
	/// The mutation that takes `before` after `acceptRun` sees no change and locks zero times.
	func testFailedPersistThenASecondSyncLocksOnceForTheSwitch() {
		let defaults = RefusingDefaults()
		defaults.refusedKey = pointerKey
		BeamioNativeAccountPointer.defaults = defaults
		let b = derived(phraseB)
		_ = sync(phraseA, seq: 1)
		RunLoop.main.run(until: Date().addingTimeInterval(0.05))
		var accountSwitchEvents = 0
		BeamioConetChatModule.nativeObserver = { out in
			guard let event = out["event"] as? [String: Any], event["type"] as? String == "passcodeState",
			      event["reason"] as? String == "account_switch" else { return }
			accountSwitchEvents += 1
		}
		defer { BeamioConetChatModule.nativeObserver = nil }
		_ = sync(phraseB, seq: 2)
		RunLoop.main.run(until: Date().addingTimeInterval(0.05))
		XCTAssertEqual(accountSwitchEvents, 1, "the switch to B sends one account-switch passcodeState event")
		XCTAssertEqual(BeamioNativeAccountPointer.runAccount(), b, "this run is on B")
		XCTAssertEqual(BeamioNativeAccountPointer.persisted(), "", "nothing persisted when the write does not read back")
	}

	/// Before the sync, the four history reads neither answer data from the persistent account nor answer not_ready; they wait for the session.
	/// The mutation that drops the history exemption of the pre-gate answers not_ready and goes red.
	func testHistoryReadsBeforeTheSyncNeitherAnswerNorSayNotReady() {
		let a = derived(phraseA)
		XCTAssertTrue(store.writeItem(.key, eoa: a, value: BeamioPwaWalletSync.derivedAccount(phrase: phraseA)!.key))
		XCTAssertTrue(store.writeItem(.mnemonic, eoa: a, value: BeamioPwaWalletSync.normalized(phraseA)))
		BeamioNativeAccountPointer.set(a)
		XCTAssertEqual(BeamioNativeAccountPointer.runAccount(), "", "this run has not synced")
		for (index, command) in ["historyRead", "historyLoad", "historyLoadOlder", "historyOpenConversation"].enumerated() {
			var replies: [[String: Any]] = []
			BeamioConetChatModule.handleCommand(["type": command, "reqId": 100 + index], emit: { event in
				replies.append((event["event"] as? [String: Any]) ?? event)
			})
			// replies reach the page on the main queue: let them arrive before judging
			let delivered = Date().addingTimeInterval(0.3)
			while Date() < delivered { RunLoop.main.run(until: Date().addingTimeInterval(0.02)) }
			XCTAssertFalse(replies.contains { ($0["ok"] as? Bool) == true }, "\(command) answers no data before the sync")
			XCTAssertFalse(replies.contains { ($0["error"] as? String) == "not_ready" }, "\(command) does not say not_ready before the sync")
		}
	}

	/// The startup settlement of a committed overwrite writes only the address recorded in its marker (the one the sync derived).
	/// The mutation that writes another source address goes red.
	func testStartupSettlementWritesOnlyTheRecordedAddress() {
		let a = BeamioPwaWalletSync.derivedAccount(phrase: phraseA)!
		XCTAssertTrue(store.writeItem(.key, eoa: a.eoa, value: a.key))
		XCTAssertTrue(store.writeItem(.mnemonic, eoa: a.eoa, value: BeamioPwaWalletSync.normalized(phraseA)))
		let marker: [String: Any] = ["v": 1, "phase": "committed", "eoa": a.eoa, "tag": "s17-d1", "source": "pwaWalletSync",
		                             "utc": "2026-12-07T00:00:00Z", "owners": [a.eoa], "moves": [], "partials": []]
		store.rawAccounts[BeamioPwaPhraseOverwrite.markerAccount] = (try? JSONSerialization.data(withJSONObject: marker, options: [.sortedKeys])) ?? Data()
		XCTAssertTrue(BeamioPwaPhraseOverwrite.recoverAtStart(store: store))
		XCTAssertEqual(BeamioNativeAccountPointer.persisted(), a.eoa, "the settlement writes the recorded address only")
	}
}
