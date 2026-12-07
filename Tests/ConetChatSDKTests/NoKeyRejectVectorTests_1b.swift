import CryptoKit
import XCTest
@testable import ConetChatSDK

final class NoKeyRejectVectorTestsIndependent: SecurityFakeTestCase {
	static let expectedSHA256 = "08d6285683c692638729bc042e9b7af3e13c15625d543e7b338831d3e850b3ac"  // registration (; walletCommands 25, noKeyTotal 54)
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
		// D74c13: a session start in the no-key states starts the first-identity schedule of the account; reset it before and after the class,
		// so no running entry reaches a later class of the same process (PGPRestoreChainTestsIndependent saw busy from it).
		BeamioFirstIdentityScheduler.resetForTests()
		AdmittedCreationDevice.install()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		store = Store()
		BeamioNativeWallet.keyStore = store
		BeamioConetChatSignBroker.clearSigner()
	}

	override func tearDown() {
		BeamioFirstIdentityScheduler.resetForTests()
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

	/// The code a state answers for a vector code. A device that never synced (cold start) answers not_ready where the vector says no_key, for the
	/// commands the gate judges before dispatch. The exempt commands, the status read and the history reads keep the vector code: they answer by their own path.
	private func expectedCode(_ state: State, _ command: String, _ vector: String) -> String {
		let answersByOwnPath = BeamioConetChatModule.retiredCommands.contains(command) || BeamioConetChatModule.gateExemptCommands.contains(command)
			|| BeamioConetChatModule.statusCommands.contains(command) || BeamioConetChatModule.historyParkCommands.contains(command)
		return state == .coldStart && vector == "no_key" && !answersByOwnPath ? "not_ready" : vector
	}

	private func enter(_ state: State) {
		store.keys = [:]
		switch state {
		case .coldStart:
			BeamioConetChatSignBroker.clearSigner()
			BeamioNativeAccountPointer.setRunAccountForTests(nil)   // a device that never synced has no run account
		case .sessionWithoutRecord:
			BeamioConetChatSignBroker.setSignerEoa(accountWithoutKey)
			BeamioNativeAccountPointer.setRunAccountForTests(accountWithoutKey)   // the device has synced to this account; it has no record
		}
	}

	private func vectorRoot() throws -> [String: Any] {
		guard let path = try VectorFileResolver.path("NO_KEY_REJECT_VECTORS") else {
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

	private func assertNoKeyOnly(_ events: [[String: Any]], reqId: Int, _ id: String, expected: String = "no_key") {
		XCTAssertEqual(events.count, 1, "\(id): one answer and nothing else (no event, no output)")
		guard let ack = events.first else { return }
		XCTAssertEqual(ack["type"] as? String, "ack", id)
		XCTAssertEqual(ack["reqId"] as? Int, reqId, id)
		XCTAssertEqual(ack["ok"] as? Bool, false, id)
		XCTAssertEqual(ack["error"] as? String, expected, id)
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

	// MARK: - Counts (the list as published)

	func testTheListHasTheCountsOfTheSpec() throws {
		// The rows are loaded first, so a vector file that is not set skips the test instead of failing each assertion.
		let wallet = try rows("walletCommands").count
		let chat = try rows("chatCommands").count
		let retired = try rows("retiredCommands").count
		let secret = try rows("secretPayloadControls").count
		XCTAssertEqual(wallet, 25, "wallet layer: 25 names")
		XCTAssertEqual(chat, 29, "chat layer: 29 names")
		XCTAssertEqual(retired, 3, "retired: 3 names")
		XCTAssertEqual(wallet + chat, 54, "no-key list: 54 names")
		XCTAssertEqual(secret, 3, "NK-P1 to NK-P3")
	}

	// MARK: - T-155: the 48 no-key names

	/// D74续6 retired rows (see the comment in the loop): NK-PC1 to NK-PC4 answer unknown_command on iOS.
	static let retiredPasscodeRunRows: Set<String> = ["NK-PC1", "NK-PC2", "NK-PC3", "NK-PC4"]

	/// Every name of the no-key list (54 rows) is answered with the code of its own vector row, in every state: `no_key` for the names of the command
	/// table, `unknown_command` for the names outside it (,). The W2 to W4 and signMessage rows are not excluded.
	func testEveryWalletAndChatNameAnswersItsVectorCodeInEveryState() throws {
		let names = try rows("walletCommands") + rows("chatCommands")
		XCTAssertEqual(names.count, 54, "the no-key list has 54 rows")
		for state in State.allCases {
			enter(state)
			for (index, row) in names.enumerated() {
				let id = row["id"] as? String ?? "?"
				let reqId = 1000 + index
				// D74续6: the four `passcodeRun` rows (NK-PC1 to NK-PC4) are retired with the passcode layer (Peter J240/J246; 口令协议 §1). The shared
				// vector still says no_key, and its bytes stay unchanged here. On iOS these names answer unknown_command, once, before the gate.
				let expected = Self.retiredPasscodeRunRows.contains(id) ? "unknown_command" : (row["expectCode"] as? String ?? "")
				XCTAssertTrue(expected == "no_key" || expected == "unknown_command", "\(id): the vector code is a bridge code")
				let events = dispatch(body(for: row, reqId: reqId))
				XCTAssertEqual(events.count, 1, "\(id) (\(state)): one answer and nothing else")
				XCTAssertEqual(events.first?["type"] as? String, "ack", "\(id) (\(state))")
				XCTAssertEqual(events.first?["reqId"] as? Int, reqId, "\(id) (\(state)): reqId echoed")
				XCTAssertEqual(events.first?["ok"] as? Bool, false, "\(id) (\(state))")
				XCTAssertEqual(events.first?["error"] as? String, expectedCode(state, row["command"] as? String ?? "", expected), "\(id) (\(state)): the vector code")
				XCTAssertNil(events.first?["result"], "\(id) (\(state)): no data is returned")
			}
			XCTAssertEqual(store.writes, 0, "nothing is written in \(state)")
			XCTAssertTrue(store.keys.isEmpty, "no record is created in \(state)")
		}
	}

	/// NK-W2 to NK-W4 are bridge rows now. The vector expects `unknown_command`, once, in every state, before the gate. The
	/// wallet functions behind them answer `no_key` and `not_ready` natively (WalletLayerGateTests), not through the bridge.
	func testW2ToW4AreUnknownCommandAsBridgeRowsInEveryState() throws {
		let names: Set<String> = ["deriveLocalKeys", "protocolKeys", "fragmentKeys"]
		let rowsOfThree = try (rows("walletCommands") + rows("chatCommands")).filter { names.contains($0["command"] as? String ?? "") }
		XCTAssertEqual(rowsOfThree.count, 3, "NK-W2 to NK-W4")
		for row in rowsOfThree {
			XCTAssertEqual(row["expectCode"] as? String, "unknown_command", "\(row["id"] ?? "?"): the bridge answer")
		}
		for state in State.allCases {
			enter(state)
			for (index, row) in rowsOfThree.enumerated() {
				let reqId = 3000 + index
				let events = dispatch(body(for: row, reqId: reqId))
				let id = row["id"] as? String ?? "?"
				XCTAssertEqual(events.count, 1, "\(id) (\(state)): one answer")
				XCTAssertEqual(events.first?["error"] as? String, "unknown_command", "\(id) (\(state))")
				XCTAssertEqual(events.first?["reqId"] as? Int, reqId, "\(id) (\(state)): reqId echoed")
			}
		}
	}

	/// The `signMessage` rows differ only by `kind`; a refused kind is refused the same way (kind is checked after no_key).
	func testTheSevenSignMessageKindsAreNotDispatchedInside() throws {
		// the seven `signMessage` kinds are not dispatched by the SDK. Each is `unknown_command`, exactly once, in every state. The outer
		// shell answers `no_key` for them, and that layer is not run here.
		let kinds = try rows("walletCommands").filter { $0["command"] as? String == "signMessage" }
		XCTAssertEqual(kinds.count, 7)
		enter(.sessionWithoutRecord)
		for (index, row) in kinds.enumerated() {
			let reqId = 2000 + index
			let events = dispatch(body(for: row, reqId: reqId))
			XCTAssertEqual(events.count, 1, "\(row["id"] ?? "?"): one answer")
			XCTAssertEqual(events.first?["error"] as? String, "unknown_command", "\(row["id"] ?? "?")")
			XCTAssertEqual(events.first?["reqId"] as? Int, reqId, "\(row["id"] ?? "?"): reqId echoed")
		}
	}

	/// A name in the command table is refused with `no_key` (the gate). A name outside the table is `unknown_command` in every state, judged before
	/// the gate (,): not `no_key`. Neither stores anything.
	func testUnlistedNamesAreUnknownCommandInEveryStateAndTableNamesAreNoKey() {
		for state in State.allCases {
			enter(state)
			for (index, name) in ["notAListedName", "historyFutureCommand"].enumerated() {
				let reqId = 3000 + index
				let events = dispatch(["type": name, "reqId": reqId])
				XCTAssertEqual(events.count, 1, "\(name) (\(state)): one answer")
				XCTAssertEqual(events.first?["error"] as? String, "unknown_command", "\(name) (\(state))")
				XCTAssertEqual(events.first?["reqId"] as? Int, reqId, "\(name) (\(state)): reqId echoed")
			}
		}
		enter(.coldStart)
		// The history read answers no_key by its own G0 path; clearIdentity is judged by the gate, which has never synced, so not_ready.
		let expectations = [("historyOpenConversation", "no_key"), ("clearIdentity", "not_ready")]
		for (index, (name, code)) in expectations.enumerated() {
			let reqId = 3010 + index
			assertNoKeyOnly(dispatch(["type": name, "reqId": reqId]), reqId: reqId, name, expected: code)
		}
		XCTAssertTrue(store.keys.isEmpty)
	}

	// MARK: - T-155: the retired names answer not_supported first (表 C)

	func testTheRetiredNamesAreNotSupportedNotNoKey() throws {
		for state in State.allCases {
			enter(state)
			for (index, row) in try rows("retiredCommands").enumerated() {
				let id = row["id"] as? String ?? "?"
				let reqId = 4000 + index
				let events = dispatch(["type": row["command"] as? String ?? "", "reqId": reqId, "payload": ["eoa": accountWithoutKey]])
				XCTAssertEqual(events.count, 1, "\(id) (\(state))")
				XCTAssertEqual(events.first?["error"] as? String, row["expectCode"] as? String, "\(id) (\(state))")
				XCTAssertNotEqual(events.first?["error"] as? String, "no_key", id)
				XCTAssertNil(events.first?["result"], id)
			}
		}
		XCTAssertEqual(store.writes, 0)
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

	func testPasscodeStatusReportsNoRecordAsAllFalse() {
		enter(.coldStart)
		let ack = dispatch(["type": "passcodeStatus", "reqId": 5002]).first
		XCTAssertEqual(ack?["ok"] as? Bool, false)
		XCTAssertEqual(ack?["error"] as? String, "unknown_command")
	}

	/// A private key in an identity command is refused as `key_over_bridge_refused` before the gate, in every state (step 2). `send` is not
	/// such a command: it keeps its gate and answers `no_key`. None of them is echoed or stored.
	func testSecretPayloadsAreRefusedAndNeverEchoed() {
		let pgp = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsynthetic\n-----END PGP PRIVATE KEY BLOCK-----"
		let controls: [(String, [String: Any], String)] = [
			("init", ["identity": ["eoaAddress": accountWithoutKey, "privateKeyHex": secret]], "key_over_bridge_refused"),
			("identity.provision", ["eoa": accountWithoutKey, "pgpPrivateKeyArmored": pgp], "key_over_bridge_refused"),
			("send", ["eoa": accountWithoutKey, "walletPrivateKey": secret], "no_key"),
		]
		for state in State.allCases {
			enter(state)
			for (index, control) in controls.enumerated() {
				let reqId = 5100 + index
				let events = dispatch(["type": control.0, "reqId": reqId, "payload": control.1])
				XCTAssertEqual(events.count, 1, "\(control.0) (\(state)): one answer")
				XCTAssertEqual(events.first?["error"] as? String, expectedCode(state, control.0, control.2), "\(control.0) (\(state))")
				XCTAssertEqual(events.first?["reqId"] as? Int, reqId, "\(control.0) (\(state)): reqId echoed")
				let seen = String(describing: events)
				XCTAssertFalse(seen.contains(secret), "\(control.0): the private key value is not echoed")
				XCTAssertFalse(seen.contains("PRIVATE KEY BLOCK"), "\(control.0): the armor is not echoed")
			}
			XCTAssertTrue(store.keys.isEmpty, "no key is stored from a payload in \(state)")
		}
	}
	/// The envelope first (step 1,): a missing, non-integer, negative, or oversized reqId is `bad_request` with reqId null, for any
	/// name, unknown or not. The integer 0 is valid and echoed (T-179). Nothing is stored.
	func testAnInvalidReqIdIsBadRequestWithNullAndZeroIsValid() {
		enter(.coldStart)
		let invalid: [(String, [String: Any])] = [
			("notAListedName", ["type": "notAListedName"]),
			("hello", ["type": "hello"]),
			("hello", ["type": "hello", "reqId": -1]),
			("hello", ["type": "hello", "reqId": 1.5]),
			("hello", ["type": "hello", "reqId": ""]),
			("send", ["type": "send", "reqId": 9_007_199_254_740_992]),
		]
		for (name, body) in invalid {
			let events = dispatch(body)
			XCTAssertEqual(events.count, 1, "\(name): one answer")
			XCTAssertEqual(events.first?["error"] as? String, "bad_request", name)
			XCTAssertTrue(events.first?["reqId"] is NSNull, "\(name): reqId is null")
		}
		let zero = dispatch(["type": "hello", "reqId": 0])
		XCTAssertEqual(zero.first?["reqId"] as? Int, 0, "the integer 0 is echoed")
		XCTAssertEqual(zero.first?["ok"] as? Bool, true, "hello answers ok with reqId 0")
		XCTAssertTrue(store.keys.isEmpty)
	}

	/// The names answered without `no_key` in the no-key state, at runtime (D74c13 item 2): nine names, `accountCreateRegister` included.
	/// Not read from the vector: its allowedUnderNoKey is the older list (with passcodeStatus, without accountCreateRegister). Each name is exempt
	/// from the gate at runtime (BeamioConetChatModule.swift:290–300 gateExemptCommands, :314 statusCommands, BeamioPwaWalletSync.swift:21 commands).
	static let allowedUnderNoKeyRuntime: Set<String> = [
		"accountCreateRegister", "destroy", "hello", "nativeAccountCreateOpen", "nativeMnemonicPreread", "nativeRecoveryOpen", "pause", "resume", "walletStatus",
	]

	/// The allowed names of the runtime are not gated in the no-key state: no `no_key` answer.
	func testTheAllowedNamesAreNotGatedInTheNoKeyState() throws {
		let allowed = Self.allowedUnderNoKeyRuntime
		XCTAssertEqual(allowed.count, 9, "the runtime allowed list has nine names")
		for name in allowed {
			let exempt = BeamioConetChatModule.gateExemptCommands.contains(name)
				|| BeamioConetChatModule.statusCommands.contains(name)
				|| BeamioPwaWalletSync.commands.contains(name)
			XCTAssertTrue(exempt, "\(name) is exempt from the gate at runtime")
		}
		// The recovery page is registered: without a host, nativeRecoveryOpen answers not_supported.
		BeamioNativeRecovery.onRecoveryRequired = { _ in true }
		defer { BeamioNativeRecovery.onRecoveryRequired = nil }
		enter(.coldStart)
		for (index, name) in allowed.sorted().enumerated() {
			let events = dispatch(["type": name, "reqId": 8000 + index])
			XCTAssertFalse(events.contains { ($0["error"] as? String) == "no_key" }, "\(name): an allowed name is not refused with no_key")
			XCTAssertFalse(events.contains { ($0["error"] as? String) == "unknown_command" }, "\(name) is still a command")
		}
		let retired = dispatch(["type": "passcodeStatus", "reqId": 8099]).first
		XCTAssertEqual(retired?["ok"] as? Bool, false)
		XCTAssertEqual(retired?["error"] as? String, "unknown_command")
		// The loop above opened the page once; close it first, since a second open while one is pending is not_available.
		BeamioNativeRecovery.finish(.cancelled)
		// nativeRecoveryOpen acknowledges (.2) and carries no data.
		// The cancelled result of the page closed above may reach this sink first; the ack is the answer to this command.
		let open = dispatch(["type": "nativeRecoveryOpen", "reqId": 8100]).first { ($0["type"] as? String) == "ack" }
		XCTAssertEqual(open?["ok"] as? Bool, true)
		XCTAssertNil(open?["result"])
		// G0 (no record): accountCreateRegister is a bridge command answered by its own handler, not refused by the gate. The request carries the
		// four fields the handler accepts (type, reqId, tag, password); with no record account it answers not_ready at once, nothing is made.
		enter(.coldStart)
		let registered = dispatch(["type": "accountCreateRegister", "reqId": 8150, "tag": "d74c13probe", "password": "synthetic-password-1"])
		XCTAssertEqual(registered.count, 1, "one answer and nothing else")
		XCTAssertNotEqual(registered.first?["error"] as? String, "no_key", "accountCreateRegister is not refused by the gate")
		XCTAssertNotEqual(registered.first?["error"] as? String, "unknown_command", "accountCreateRegister is a bridge command")
		XCTAssertEqual(registered.first?["error"] as? String, "not_ready", "measured at G0 with no record: not_ready")
		XCTAssertTrue(store.keys.isEmpty, "no record is created")
	}

	// MARK: - the known differences from Android pub9 (D74c13 item 2): exactly six names

	/// The no-key differences from Android pub9 (6b1d7af, spec/no-key-reject-vectors.v1.pub9.json, sha256 304c0e57…) are exactly these six:
	/// NK-N1, NK-N2, NK-N3, NK-N3b, NK-N4 (wallet names) and NK-K16 (historyListConversations). pub9 expects unknown_command for them; iOS answers no_key.
	static let knownNoKeyDifferences: Set<String> = ["NK-N1", "NK-N2", "NK-N3", "NK-N3b", "NK-N4", "NK-K16"]

	/// The pub9 expectation of every row that pub9 changes from the embedded copy (provenance 6012a48). The four NK-PC rows are unknown_command in
	/// pub9 and in iOS (passcodeRun is retired; see retiredPasscodeRunRows), so they agree and are not in the known list.
	static let pub9Expectations: [String: String] = [
		"NK-PC1": "unknown_command", "NK-PC2": "unknown_command", "NK-PC3": "unknown_command", "NK-PC4": "unknown_command",
		"NK-N1": "unknown_command", "NK-N2": "unknown_command", "NK-N3": "unknown_command", "NK-N3b": "unknown_command", "NK-N4": "unknown_command",
		"NK-K16": "unknown_command",
	]

	/// Every row of the no-key list, in both states: a row differs from pub9 exactly when it is in the known list, and the known rows answer no_key.
	func testKnownNoKeyDifferencesAreExactlyTheSixNames() throws {
		let names = try rows("walletCommands") + rows("chatCommands")
		XCTAssertEqual(names.count, 54)
		var differing = Set<String>()
		for state in State.allCases {
			enter(state)
			for (index, row) in names.enumerated() {
				let id = row["id"] as? String ?? "?"
				let expected = Self.pub9Expectations[id] ?? (row["expectCode"] as? String ?? "")
				let events = dispatch(body(for: row, reqId: 9000 + index))
				let answer = events.first?["error"] as? String ?? "?"
				if answer != expectedCode(state, row["command"] as? String ?? "", expected) { differing.insert(id) }
				if Self.knownNoKeyDifferences.contains(id) {
					XCTAssertEqual(answer, expectedCode(state, row["command"] as? String ?? "", "no_key"), "\(id) (\(state)): the known difference, iOS answers no_key (not_ready when it never synced)")
				}
			}
		}
		XCTAssertEqual(
			differing, Self.knownNoKeyDifferences,
			"exactly the six listed names differ from pub9 (a listed name that agrees is a stale list; any other difference is new)"
		)
	}
}
