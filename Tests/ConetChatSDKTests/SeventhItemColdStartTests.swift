import XCTest
@testable import ConetChatSDK

/// Seventh item (PM 2026-12-04, Peter's ruling): a local wallet that cannot be read at cold start goes to the existing onboarding. The init ack carries the
/// real read category in `reason` (a code only), and walletStatus answers `not_ready` / `unreadable`. Entering the onboarding path writes and deletes nothing:
/// the protected categories are compared before and after, and the store counts every write. Synthetic keys only; no chain is reached.
final class SeventhItemColdStartTests: XCTestCase {
	private let account = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
	private let other = "0x0000000000000000000000000000000000000abc"
	private var store: CountingWalletStore!
	private var savedStore: BeamioChatWalletKeyStoring!
	private var events: [[String: Any]] = []

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		store = CountingWalletStore()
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

	private func drain() {
		let drained = expectation(description: "main queue drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 2)
	}

	/// The ack of one command (its top-level fields, as the page reads an init refusal). Empty when no ack came.
	private func ack(_ type: String, _ reqId: Int, _ extra: [String: Any] = [:]) -> [String: Any] {
		var body: [String: Any] = ["type": type, "reqId": reqId]
		for (key, value) in extra { body[key] = value }
		BeamioConetChatModule.handleCommand(body, emit: { _ in })
		drain()
		return events.compactMap { $0["event"] as? [String: Any] }
			.filter { $0["reqId"] as? Int == reqId && $0["type"] as? String == "ack" }
			.last ?? [:]
	}

	private var initPayload: [String: Any] { ["payload": ["identity": ["eoa": account]]] }

	/// What the protected categories hold, as far as these tests compare it: the mnemonic states, the key records, the pointer, and the PGP record and
	/// pending identity of the account. Key material is compared, never printed.
	private struct ProtectedState: Equatable {
		let keys: [String: Data]
		let owners: [String]?
		let mnemonicStates: [String: BeamioMnemonicAccountState]
		let pointer: String
		let pgpRecord: BeamioChatPgpKeychain.Secrets?
		let pgpPending: BeamioChatPgpKeychain.PendingIdentity?
	}

	private func protectedState() -> ProtectedState {
		ProtectedState(keys: store.inner.keys, owners: store.inner.owners, mnemonicStates: store.inner.mnemonicStates,
		               pointer: BeamioNativeAccountPointer.get(), pgpRecord: BeamioChatPgpKeychain.load(eoa: account),
		               pgpPending: BeamioChatPgpKeychain.loadPending(eoa: account))
	}

	/// The mnemonic of the account is unreadable and its key record is present: silentSelect names the pointer's account as unreadable, and walletStatus
	/// answers unreadable with the mnemonic's category. Init refuses with the same category; nothing is written.
	func testAnUnreadableMnemonicIsUnreadableInInitAndWalletStatus() {
		store.inner.keys[account] = keyBytes(String(repeating: "11", count: 32))
		store.inner.mnemonicStates[account] = .unreadable
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: false)
		let before = protectedState()

		let initAck = ack("init", 9701, initPayload)
		XCTAssertEqual(initAck["error"] as? String, "not_ready")
		// The mnemonic listing is not read (the inventory's read failed), so silentSelect's first category is the listing's, not the pointer's.
		XCTAssertEqual(initAck["reason"] as? String, "enumerate_read_failed", "the init ack names the category, a code only")

		let status = ack("walletStatus", 9702)["result"] as? [String: Any]
		XCTAssertEqual(status?["status"] as? String, "not_ready")
		XCTAssertEqual(status?["notReadyReason"] as? String, "unreadable", "the page navigates by walletStatus: unreadable, never g1_uninitialized or no_key")
		// The snapshot judges the storage unreadable before the identity is judged, so its category is the one named (the order of G1 is kept).
		XCTAssertEqual(status?["reason"] as? String, "snapshot_unreadable")
		XCTAssertNil(status?["accountKey"], "no key material in the answer")

		XCTAssertEqual(store.mutations, [], "the onboarding path writes, deletes and sets no marker")
		XCTAssertEqual(protectedState(), before, "the protected categories are unchanged")
	}

	/// The positive control of the no-write proof: a deliberate delete is counted and changes the compared state. Without this, the zero count above
	/// could come from a counter that never counts.
	func testTheNoWriteProofSeesAWrite() {
		store.inner.keys[account] = keyBytes(String(repeating: "11", count: 32))
		let before = protectedState()
		store.delete(eoa: account)
		XCTAssertEqual(store.mutations, ["delete"], "the counter sees a delete")
		XCTAssertNotEqual(protectedState(), before, "the comparison sees the delete")
	}

	/// A valid mnemonic with no key record (the 25.52Y.117 residue): walletStatus keeps g1_uninitialized (the residue is not an unreadable wallet), and
	/// init's refusal names its category `record_absent`.
	func testAResidueKeepsG1AndInitNamesItsCategory() {
		store.inner.owners = [account]
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: false)
		let before = protectedState()

		let status = ack("walletStatus", 9711)["result"] as? [String: Any]
		XCTAssertEqual(status?["notReadyReason"] as? String, "g1_uninitialized")

		let initAck = ack("init", 9712, initPayload)
		XCTAssertEqual(initAck["error"] as? String, "not_ready")
		XCTAssertEqual(initAck["reason"] as? String, "record_absent")
		XCTAssertEqual(store.mutations, [])
		XCTAssertEqual(protectedState(), before)
	}

	/// A readable wallet is not changed by the new categories: walletStatus keeps g1_uninitialized without a reason, and init passes the key stage
	/// (it is refused later, at the node stage, as before).
	func testAReadableWalletIsNotChangedByTheCategories() {
		store.inner.keys[account] = keyBytes(String(repeating: "11", count: 32))
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: false)

		let status = ack("walletStatus", 9721)["result"] as? [String: Any]
		XCTAssertEqual(status?["notReadyReason"] as? String, "g1_uninitialized")
		XCTAssertNil(status?["reason"])

		let initAck = ack("init", 9722, initPayload)
		XCTAssertNotEqual(initAck["error"] as? String, "not_ready", "a readable wallet passes the key stage")
		XCTAssertNil(initAck["reason"], "no category is named for a readable wallet")
		XCTAssertEqual(store.mutations, [])
	}
}

/// The account double of KeyAccountLevelCheckTests with its writes counted. A read is not counted. Every write the wallet store can take goes through
/// `write`, `delete` or `setMigrationMarker`, so the count covers the onboarding path.
final class CountingWalletStore: BeamioChatWalletKeyStoring {
	let inner = KeyAccountLevelCheckTests.OwnerStore()
	private(set) var mutations: [String] = []

	func write(eoa: String, key: Data) -> Bool { mutations.append("write"); return inner.write(eoa: eoa, key: key) }
	func read(eoa: String) -> Data? { inner.read(eoa: eoa) }
	func delete(eoa: String) { mutations.append("delete"); inner.delete(eoa: eoa) }
	func enumerateMnemonicCreations() -> [BeamioChatKeyCreation]? { inner.enumerateMnemonicCreations() }
	func mnemonicAccountState(owner: String) -> BeamioMnemonicAccountState { inner.mnemonicAccountState(owner: owner) }
	func migrationMarkerExists(eoa: String) -> Bool { inner.migrationMarkerExists(eoa: eoa) }
	func setMigrationMarker(eoa: String) -> Bool { mutations.append("marker"); return inner.setMigrationMarker(eoa: eoa) }
	func enumerateKeyOwners() -> [String]? { inner.enumerateKeyOwners() }
	func keyRecordState(eoa: String) -> BeamioChatWalletKeyRecordState { inner.keyRecordState(eoa: eoa) }
}
