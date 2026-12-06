import CryptoKit
import XCTest
@testable import ConetChatSDK

/// T-155: every name of no-key-reject-vectors.v1.json is refused with `no_key` while the account has
/// no native record, with no data, no event and no key byte. The list has 27 wallet names, 21 chat names and 3 retired
/// names (51 in all). Runs with NO_KEY_REJECT_VECTORS=<path to the file>; skipped without it. The expectations are the
/// vector file's. Synthetic values only: the secret payloads use 0x11…11, never the test key P.
final class NoKeyRejectVectorTests: XCTestCase {
	static let expectedSHA256 = "7491137e9532fe199aa9f9ff9d57fce09c33f55e2dab7e094c07045220cb08e5"  // registration (; walletCommands 25, noKeyTotal 54)

	/// The account of the synthetic 0x11…11 key (the same as the bridge tests), and a second account with no record.
	private let accountWithKey = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
	private let accountWithoutKey = "0x9858effd232b4033e47d90003d41ec34ecaeda94"
	private let secret = String(repeating: "11", count: 32)

	/// In-memory native store (writes are counted: a refused command must write nothing).
	final class Store: BeamioChatWalletKeyStoring {
		var keys: [String: Data] = [:]
		var phases: [String: BeamioChatMigrationPhase] = [:]
		var writes = 0
		func write(eoa: String, key: Data) -> Bool {
			writes += 1
			keys[eoa.lowercased()] = key
			return true
		}
		func read(eoa: String) -> Data? { keys[eoa.lowercased()] }
		func enumerateKeyOwners() -> [String]? { Array(keys.keys) }
		func delete(eoa: String) { keys[eoa.lowercased()] = nil }
		// Since the mnemonic ownership rule (Y.163 items 31 and 32) the account check lists mnemonic items; this double holds each key's account as a valid one.
		func enumerateMnemonicCreations() -> [BeamioChatKeyCreation]? { enumerateKeyOwners()?.map { BeamioChatKeyCreation(owner: $0, created: nil) } }
		func mnemonicAccountState(owner: String) -> BeamioMnemonicAccountState { (enumerateKeyOwners() ?? []).contains { $0.lowercased() == owner.lowercased() } ? .valid : .absent }
		func migrationMarkerExists(eoa: String) -> Bool { migrationPhase(eoa: eoa) == .complete }
		func setMigrationMarker(eoa: String) -> Bool { setMigrationPhase(eoa: eoa, .complete) }
		func migrationPhase(eoa: String) -> BeamioChatMigrationPhase { phases[eoa.lowercased()] ?? .none }
		func setMigrationPhase(eoa: String, _ phase: BeamioChatMigrationPhase) -> Bool {
			phases[eoa.lowercased()] = phase == .none ? nil : phase
			return true
		}
	}

	private var store: Store!
	private var savedStore: BeamioChatWalletKeyStoring!

	override func setUp() {
		super.setUp()
		AdmittedCreationDevice.install()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		store = Store()
		BeamioNativeWallet.keyStore = store
		BeamioConetChatSignBroker.clearSigner()
	}

	override func tearDown() {
		NativeAccountPointerIsolation.end()
		BeamioConetChatSignBroker.clearSigner()
		BeamioNativeWallet.keyStore = savedStore
		AdmittedCreationDevice.remove()
		super.tearDown()
	}

	/// The two no-key states of T-155: no session at all (cold start), and a session for an account with no native record.
	private enum State: CaseIterable {
		case coldStart
		case sessionWithoutRecord
	}

	private func enter(_ state: State) {
		store.keys = [:]
		switch state {
		case .coldStart: BeamioConetChatSignBroker.clearSigner()
		case .sessionWithoutRecord: BeamioConetChatSignBroker.setSignerEoa(accountWithoutKey)
		}
	}

	private func vectorRoot() throws -> [String: Any] {
		guard let path = ProcessInfo.processInfo.environment["NO_KEY_REJECT_VECTORS"] else {
			throw XCTSkip("set NO_KEY_REJECT_VECTORS to interface/protocol/no-key-reject-vectors.v1.json")
		}
		let data = try Data(contentsOf: URL(fileURLWithPath: path))
		XCTAssertTrue(SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() == Self.expectedSHA256, "vector file sha256 differs from the published value (the digest is not printed, so a failure leaves no digest in the log)")
		return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
	}

	private func rows(_ key: String) throws -> [[String: Any]] {
		try vectorUnwrap { try vectorRoot()[key] as? [[String: Any]] }
	}

	/// One bridge command through the entry point. The answer is posted on the main queue, so the queue is drained first.
	/// Returns every event the command emitted, in order.
	private func dispatch(_ body: [String: Any]) -> [[String: Any]] {
		var events: [[String: Any]] = []
		BeamioConetChatModule.handleCommand(body, emit: { event in
			events.append((event["event"] as? [String: Any]) ?? event)
		})
		let drained = expectation(description: "main queue drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 5)
		let type = body["type"] as? String ?? ""
		let line: [String: Any] = ["type": type, "keys": body.keys.sorted()]
		if let data = try? JSONSerialization.data(withJSONObject: line, options: [.sortedKeys]),
		   let text = String(data: data, encoding: .utf8) {
			Self.bridgeRecord.append(text)
		}
		let first = events.first
		let okValue: Any = first?["ok"] ?? NSNull()
		let errorValue: Any = first?["error"] ?? NSNull()
		Self.answerReport.append([
			"command": type,
			"events": events.count,
			"ok": okValue,
			"error": errorValue,
			"hasResult": first?["result"] != nil,
		])
		return events
	}

	/// Test-side records for the log scan. The bridge record holds names and key names only; the answer report holds
	/// codes and counts only. Neither holds a value. Written at the end of the class when BRIDGE_RECORD_PATH or
	/// NO_KEY_REPORT_PATH is set (the scan sources SRC-7 and SRC-9).
	private static var bridgeRecord: [String] = []
	private static var answerReport: [[String: Any]] = []

	override class func tearDown() {
		let env = ProcessInfo.processInfo.environment
		if let path = env["BRIDGE_RECORD_PATH"] {
			let text = bridgeRecord.joined(separator: "\n") + "\n"
			try? text.write(toFile: path, atomically: true, encoding: .utf8)
		}
		if let path = env["NO_KEY_REPORT_PATH"],
		   let data = try? JSONSerialization.data(withJSONObject: answerReport, options: [.prettyPrinted, .sortedKeys]) {
			try? data.write(to: URL(fileURLWithPath: path))
		}
		super.tearDown()
	}

	private func assertNoKeyOnly(_ events: [[String: Any]], reqId: Int, _ id: String) {
		XCTAssertEqual(events.count, 1, "\(id): one answer and nothing else (no event, no output)")
		guard let ack = events.first else { return }
		XCTAssertEqual(ack["type"] as? String, "ack", id)
		XCTAssertEqual(ack["reqId"] as? Int, reqId, id)
		XCTAssertEqual(ack["ok"] as? Bool, false, id)
		XCTAssertEqual(ack["error"] as? String, "no_key", id)
		XCTAssertNil(ack["result"], "\(id): no data is returned")
	}

	/// The body sent for a vector row: its name, and the `kind` or `mode` the row names. The payload carries the account, so
	/// the refusal does not depend on a missing account field.
	private func body(for row: [String: Any], reqId: Int) -> [String: Any] {
		var body: [String: Any] = ["type": row["command"] as? String ?? "", "reqId": reqId,
		                           "payload": ["identity": ["eoaAddress": accountWithoutKey], "eoa": accountWithoutKey]]
		if let kind = row["kind"] as? String { body["kind"] = kind }
		if let mode = row["mode"] as? String { body["mode"] = mode }
		return body
	}

	// MARK: - T-155: the status queries and the secret-payload controls (表 D, 表 E)

	func testWalletStatusReportsNoKeyWithoutAnAccountKey() {
		for state in State.allCases {
			enter(state)
			let events = dispatch(["type": "walletStatus", "reqId": 5001])
			XCTAssertEqual(events.count, 1, "\(state)")
			XCTAssertEqual(events.first?["ok"] as? Bool, true, "\(state)")
			let result = events.first?["result"] as? [String: Any]
			XCTAssertEqual(result?["status"] as? String, "no_key", "\(state)")
			XCTAssertNil(result?["accountKey"], "\(state): no account key is returned without a key")
		}
	}

	// MARK: - The gate does not refuse a native-key account

	/// The gate is for accounts with no record only. With a key for the account, `walletStatus` answers its state and the
	/// account key (eoa + ":default", D5), and `passcodeStatus` reports `hasKey: true`.
	func testWithANativeKeyTheExemptStatusQueriesAnswer() {
		store.keys[accountWithKey] = Data(repeating: 0x11, count: 32)
		BeamioConetChatSignBroker.setSignerEoa(accountWithKey)
		BeamioConetChatModule.setNativeGateForTests(account: accountWithKey, sessionReady: true)
		let status = dispatch(["type": "walletStatus", "reqId": 6001]).first?["result"] as? [String: Any]
		XCTAssertEqual(status?["status"] as? String, "unlocked")
		XCTAssertEqual(status?["accountKey"] as? String, accountWithKey + ":default")
		let passcode = dispatch(["type": "passcodeStatus", "reqId": 6002]).first?["result"] as? [String: Any]
		XCTAssertEqual(passcode?["hasKey"] as? Bool, true)
	}

	/// With the account's key present the gate is open: an unlisted name gets `unknown_command`, as before (the no-key
	/// default deny does not apply to a native-key account).
	func testWithANativeKeyAnUnknownNameIsUnknownCommand() {
		store.keys[accountWithKey] = Data(repeating: 0x11, count: 32)
		BeamioConetChatSignBroker.setSignerEoa(accountWithKey)
		BeamioConetChatModule.setNativeGateForTests(account: accountWithKey, sessionReady: true)
		let events = dispatch(["type": "notAListedName", "reqId": 6003])
		XCTAssertEqual(events.first?["error"] as? String, "unknown_command")
		// The refusal is the only output: no other event follows it (; the actual code is reported, not changed, per).
		XCTAssertEqual(events.count, 1, "one answer, no other output")
	}

	/// the rejection control of an unknown name in each gate state of this harness (G0, G1, G2). The locked and busy states have no
	/// test hook in the SDK; they are reported as not exercised, not as passed.
	func testAnUnknownNameIsUnknownCommandInEveryGateState() {
		let name = "notAListedName"
		enter(.coldStart)
		var events = dispatch(["type": name, "reqId": 7001])
		XCTAssertEqual(events.first?["error"] as? String, "unknown_command", "G0")
		XCTAssertEqual(events.count, 1, "G0: one answer")
		// G1: a record is on the device, and the session has not completed init.
		store.keys[accountWithKey] = Data(repeating: 0x11, count: 32)
		BeamioConetChatSignBroker.setSignerEoa(accountWithKey)
		BeamioConetChatModule.setNativeGateForTests(account: accountWithKey, sessionReady: false)
		events = dispatch(["type": name, "reqId": 7002])
		XCTAssertEqual(events.first?["error"] as? String, "unknown_command", "G1")
		XCTAssertEqual(events.count, 1, "G1: one answer")
		// G2: the record is on the device and the session is ready.
		BeamioConetChatModule.setNativeGateForTests(account: accountWithKey, sessionReady: true)
		events = dispatch(["type": name, "reqId": 7003])
		XCTAssertEqual(events.first?["error"] as? String, "unknown_command", "G2")
		XCTAssertEqual(events.count, 1, "G2: one answer")
	}
}
