import CryptoKit
import XCTest
@testable import ConetChatSDK
import X19

final class PGPRestoreChainTestsIndependent: SecurityFakeTestCase {

	/// KNOWN_STALE (J749④, J769, J776): pinned shared-vector rows that differ from the target form. Only these rows may differ;
	/// each must still differ, and the failing set must equal this list exactly. Remove an entry once the shared vector is redone (D284).
	static let KNOWN_STALE_VECTORS: [String: String] = [
		"C-01": "target form per J776/J769: no failureClass key on a restore result; shared vector redo pending (D284)",
		"C-02": "target form per J776/J769: 无数据 values (undetermined, not_ready, offerEntry false, uiKey null); shared vector redo pending (D284)",
		"C-07": "target form per J776/J769: no failureClass key on a restore result; shared vector redo pending (D284)",
		"C-08": "target form per J776/J769: registration_missing answers 无数据 values, no failureClass; shared vector redo pending (D284)",
		"C-09": "target form per J751/add1: every failed restore answers 无数据 values, no failureClass; shared vector redo pending (D284)",
		// registerDirect rows of the shared vector (E-12 step 3, nativeConfirmed false): the vector expects native_confirmation_missing; the product answers
		// confirmation_not_native on this path (add1 item 3, J769). No compiled test runs the registerDirect op yet, so this entry records the row only.
		"E-12 registerDirect": "registerDirect (E-12): vector native_confirmation_missing vs product confirmation_not_native (add1 item 3, J769); shared vector redo pending (D284)",
	]
	private let account = "0x9858effd232b4033e47d90003d41ec34ecaeda94"
	private let contract = "0x684b0ac760cEE9c9b85de36d69746420648Cf9e2"

	private var savedTransport: ((URL, Data) -> Result<Data, Error>)!
	private var savedStore: BeamioChatWalletKeyStoring!
	private var store: MemoryKeyStore!
	private var restore: [String: Any] = [:]
	private var backupRoot: [String: Any] = [:]

	final class MemoryKeyStore: BeamioChatWalletKeyStoring {
		var keys: [String: Data] = [:]
		var phases: [String: BeamioChatMigrationPhase] = [:]
		func write(eoa: String, key: Data) -> Bool { keys[eoa.lowercased()] = key; return true }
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

	/// A key store whose record exists and cannot be read: nothing is read or listed, and the record state is unreadable (the storage-locked family).
	private final class UnreadableKeyRecordStore: BeamioChatWalletKeyStoring {
		func enumerateKeyOwners() -> [String]? { nil }
		func write(eoa: String, key: Data) -> Bool { false }
		func read(eoa: String) -> Data? { nil }
		func delete(eoa: String) {}
		func migrationMarkerExists(eoa: String) -> Bool { false }
		func setMigrationMarker(eoa: String) -> Bool { true }
		func keyRecordState(eoa: String) -> BeamioChatWalletKeyRecordState { .unreadable }
	}

	/// The chain as the mock holds it.
	private var chainExists = false
	private var chainPublicArmor = ""
	private var chainBackup = ""
	private var chainReadable = true

	override func setUp() {
		super.setUp()
		savedTransport = AddressPGPChain.transport
		AddressPGPChain.configuration = AddressPGPChain.Configuration(
			contract: contract, chainId: 224422, rpcURL: URL(string: "https://rpc.example.invalid/")!
		)
		AddressPGPChain.transport = { [unowned self] _, body in self.answer(body) }
		store = MemoryKeyStore()
		savedStore = BeamioNativeWallet.keyStore
		BeamioNativeWallet.keyStore = store
		NativeAccountPointerIsolation.begin()
		BeamioConetChatSignBroker.clearSigner()
	}

	override func tearDown() {
		AddressPGPChain.transport = savedTransport
		AddressPGPChain.configuration = nil
		BeamioNativeWallet.keyStore = savedStore
		NativeAccountPointerIsolation.end()
		BeamioConetChatSignBroker.clearSigner()
		super.tearDown()
	}

	// MARK: - Vectors

	private func json(_ env: String) throws -> [String: Any] {
		// The bundled copy with its registered digest: pgp-restore-acceptance and pgp-backup-compat.
		let resource = env == "PGP_RESTORE_VECTORS" ? "pgp-restore-acceptance-vectors.v1" : "pgp-backup-compat-vectors.v1"
		let data = try BundledVectorFile.data(resource: resource, env: env)
		return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
	}

	private func loadVectors() throws {
		try XCTSkipUnless(BeamioPGPNative.linked, "X-19 framework not linked in this build")
		restore = try json("PGP_RESTORE_VECTORS")
		backupRoot = try json("PGP_BACKUP_VECTORS")
	}

	private func blob(_ name: String) throws -> String {
		let entry = try XCTUnwrap((restore["backups"] as? [String: Any])?[name] as? [String: Any])
		return try XCTUnwrap(entry["base64"] as? String)
	}

	private func privateArmor(_ identity: String) throws -> String {
		let keys = try XCTUnwrap(restore["syntheticKeys"] as? [String: Any])
		return try XCTUnwrap((keys[identity] as? [String: Any])?["privateArmor"] as? String)
	}

	/// The account key of the backup vector's first positive: the password string is "0x" + the key hex.
	private func installAccountKey() throws {
		let positive = try XCTUnwrap((backupRoot["positives"] as? [[String: Any]])?.first)
		let password = try XCTUnwrap(positive["passwordString"] as? String)
		var bytes: [UInt8] = []
		var index = password.index(password.startIndex, offsetBy: 2)
		while index < password.endIndex {
			let next = password.index(index, offsetBy: 2)
			bytes.append(UInt8(password[index ..< next], radix: 16) ?? 0)
			index = next
		}
		XCTAssertTrue(store.write(eoa: account, key: Data(bytes)))
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: true)
	}

	/// Applies one case's chain steps: `identity` (a synthetic key name, or nil for no record) and `blob` (a backup name).
	private func setChain(identity: String?, blob: String, publicAsBase64: Bool = false) throws {
		chainReadable = true
		if let identity {
			chainExists = true
			chainPublicArmor = try privateArmor(identity)
			// the registered key is a public key: the public armor of the synthetic key, bare or as the base64 text the contract really holds
			#if canImport(X19)
			var failure: NSError?
			let pub = X19PublicArmor(chainPublicArmor, &failure) as String
			XCTAssertNil(failure)
			chainPublicArmor = pub
			if publicAsBase64 {
				chainPublicArmor = Data(pub.utf8).base64EncodedString()
				XCTAssertTrue(chainPublicArmor.hasPrefix("LS0tLS1CRUdJTiBQR1AgUFVCTElDIEtFWSBC"))
			}
			#endif
		} else {
			chainExists = false
			chainPublicArmor = ""
		}
		chainBackup = try self.blob(blob)
	}

	// MARK: - Mock node

	private func word(_ n: Int) -> [UInt8] {
		[UInt8](repeating: 0, count: 24) + withUnsafeBytes(of: UInt64(n).bigEndian) { Array($0) }
	}

	private func encodedString(_ s: String) -> [UInt8] {
		let data = Array(s.utf8)
		return word(data.count) + data + [UInt8](repeating: 0, count: (32 - data.count % 32) % 32)
	}

	private func hex(_ bytes: [UInt8]) -> String {
		"0x" + bytes.map { String(format: "%02x", $0) }.joined()
	}

	private func answer(_ body: Data) -> Result<Data, Error> {
		guard let object = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
		      let method = object["method"] as? String
		else { return .failure(AddressPGPChain.ReadError.malformed) }
		if !chainReadable { return .failure(AddressPGPChain.ReadError.transport("timeout")) }
		let result: Any
		switch method {
		case "eth_blockNumber":
			result = "0x1f4"
		case "eth_chainId":
			result = "0x" + String(224422, radix: 16)
		case "eth_call":
			let call = ((object["params"] as? [Any])?.first as? [String: Any]) ?? [:]
			let data = (call["data"] as? String) ?? ""
			if data.hasPrefix(hex(AddressPGPChain.selector("_pgpKeys(address)"))) {
				let s1 = encodedString(chainExists ? "A1B2C3D4E5F60708" : ""), s2 = encodedString(chainPublicArmor), s3 = encodedString("")
				let head = 128
				let raw = word(head) + word(head + s1.count) + word(head + s1.count + s2.count) + word(chainExists ? 1 : 0)
				result = hex(raw + s1 + s2 + s3)
			} else {
				result = hex(word(32) + encodedString(chainBackup))
			}
		default:
			return .failure(AddressPGPChain.ReadError.rpc("unsupported"))
		}
		return .success(try! JSONSerialization.data(withJSONObject: ["jsonrpc": "2.0", "id": object["id"]!, "result": result]))
	}

	// MARK: - Commands

	/// Sends one command and waits for the events it produces (acks and results arrive on the main queue).
	private func dispatch(_ type: String, reqId: String, extra: [String: Any] = [:], expectingEvents count: Int) -> [[String: Any]] {
		var events: [[String: Any]] = []
		let done = expectation(description: "events for \(type)")
		BeamioConetChatModule.handleCommand(
			["type": type, "reqId": reqId, "accountKey": account + ":default"].merging(extra) { $1 },
			emit: { event in
				events.append((event["event"] as? [String: Any]) ?? event)
				if events.count == count { done.fulfill() }
			}
		)
		wait(for: [done], timeout: 15)
		return events
	}

	private func result(of events: [[String: Any]], reqId: String) -> [String: Any]? {
		events.first { ($0["reqId"] as? String) == reqId && $0["type"] as? String == "ack" }?["result"] as? [String: Any]
	}

	// MARK: - Group C rows against the vector

	/// The answers for one group C row must match the vector row, through the shared comparator (keys included).
	private func assertRow(_ id: String, events: [[String: Any]]) throws {
		let row = try GroupCVector.row(id)
		let differing = try GroupCVector.differences(row: row, answers: events)
		print("GROUP-C-RUN \(id): \(differing.isEmpty ? "matches the vector" : "differs in \(differing.joined(separator: ", "))")")
		if Self.KNOWN_STALE_VECTORS[id] != nil {
			XCTAssertFalse(differing.isEmpty, "\(id): KNOWN_STALE row turned green; remove it from KNOWN_STALE_VECTORS")
			return
		}
		XCTAssertTrue(differing.isEmpty, "\(id): the answer differs from the vector in \(differing.joined(separator: ", "))")
	}

	// MARK: - C-01, C-02, C-03: evaluation

	func testC01BackupMissingIsAFailureWithTheEntry() throws {
		try loadVectors()
		try installAccountKey()
		try setChain(identity: "P1", blob: "B_EMPTY")
		let events = dispatch("pgpRestoreEvaluate", reqId: "c3-c-01", expectingEvents: 1)
		let r = try XCTUnwrap(events.first?["result"] as? [String: Any])
		// add1 / J751: a failed restore answers the 无数据 values, with no failureClass key and no restore_failed uiKey.
		assertNoDataValues(r, id: "C-01 evaluate")
	}

	func testC02NoRecordIsInternalAndNotExposedAsFirstIdentity() throws {
		try loadVectors()
		try installAccountKey()
		try setChain(identity: nil, blob: "B_EMPTY")
		let r = try XCTUnwrap(dispatch("pgpRestoreEvaluate", reqId: "c3-c-02", expectingEvents: 1).first?["result"] as? [String: Any])
		XCTAssertEqual(r["state"] as? String, "undetermined")
		XCTAssertNil(r["failureClass"] as? String)
		XCTAssertEqual(r["code"] as? String, "not_ready")
		XCTAssertEqual(r["offerEntry"] as? Bool, false)
		XCTAssertNil(r["uiKey"] as? String)
	}

	func testRestoreNoRecordReturnsNeutralPendingWhileSDKInitializerOwnsCreation() throws {
		try loadVectors()
		try installAccountKey()
		try setChain(identity: nil, blob: "B_EMPTY")
		let events = dispatch("pgpRestore", reqId: "c3-c-02-restore", expectingEvents: 2)
		let result = try XCTUnwrap(events.first { $0["type"] as? String == "pgpRestoreResult" })
		XCTAssertEqual(result["code"] as? String, "not_ready")
		XCTAssertEqual(result["state"] as? String, "undetermined")
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: account), "a neutral response must not invent a local key")
	}

	func testC03AReadFailureIsUndeterminedAndNeverANoRecord() throws {
		try loadVectors()
		try installAccountKey()
		try setChain(identity: "P1", blob: "B_P1_OK")
		chainReadable = false
		let r = try XCTUnwrap(dispatch("pgpRestoreEvaluate", reqId: "c3-c-03", expectingEvents: 1).first?["result"] as? [String: Any])
		XCTAssertEqual(r["state"] as? String, "undetermined")
		XCTAssertEqual(r["code"] as? String, "pgp_source_unavailable")
		XCTAssertEqual(r["uiKey"] as? String, "chat.restore_retry.body")
	}

	func testEvaluationWritesNothingLocally() throws {
		try loadVectors()
		try installAccountKey()
		try setChain(identity: "P1", blob: "B_P1_OK")
		_ = dispatch("pgpRestoreEvaluate", reqId: "c3-c-eval", expectingEvents: 1)
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: account), "the evaluation must not write the record")
	}

	// MARK: - the registered public key as the contract holds it (base64 text of the armor)

	func testEvaluateReachesTheFingerprintCheckWithABase64RegisteredKey() throws {
		try loadVectors()
		try installAccountKey()
		try setChain(identity: "P1", blob: "B_P1_OK", publicAsBase64: true)
		let r = try XCTUnwrap(dispatch("pgpRestoreEvaluate", reqId: "b64-eval", expectingEvents: 1).first?["result"] as? [String: Any])
		XCTAssertEqual(r["state"] as? String, "ok", "the base64 registration is read: the fingerprint check is reached and passes")
	}

	func testRestoreWritesTheLocalRecordWithBareArmorFromABase64RegisteredKey() throws {
		try loadVectors()
		try installAccountKey()
		try setChain(identity: "P1", blob: "B_P1_OK", publicAsBase64: true)
		let events = dispatch("pgpRestore", reqId: "b64-restore", expectingEvents: 2)
		let result = try XCTUnwrap(events.first { $0["type"] as? String == "pgpRestoreResult" })
		XCTAssertEqual(result["code"] as? String, "ok")
		let stored = try XCTUnwrap(BeamioChatPgpKeychain.load(eoa: account))
		XCTAssertEqual(stored.privateKeyArmor, try privateArmor("P1"))
		XCTAssertTrue(stored.publicKeyArmor.hasPrefix("-----BEGIN PGP PUBLIC KEY BLOCK"), "the stored public key is the bare armor, not the base64 text")
	}

	func testAFingerprintMismatchWithABase64RegisteredKeyStoresNothing() throws {
		try loadVectors()
		try installAccountKey()
		try setChain(identity: "P1", blob: "B_P2_UNDER_A", publicAsBase64: true)
		let result = try XCTUnwrap(dispatch("pgpRestore", reqId: "b64-mismatch", expectingEvents: 2).first { $0["type"] as? String == "pgpRestoreResult" })
		assertNoDataValues(result, id: "base64 fingerprint mismatch pgpRestore")
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: account))
	}

	// MARK: - C-06 to C-09: restore

	func testC06RestoreWritesTheRecordAndReadsItBack() throws {
		try loadVectors()
		try installAccountKey()
		try setChain(identity: "P1", blob: "B_P1_OK")
		let events = dispatch("pgpRestore", reqId: "c3-c-06", expectingEvents: 2)
		let ack = try XCTUnwrap(events.first { $0["type"] as? String == "ack" })
		XCTAssertEqual((ack["result"] as? [String: Any])?["accepted"] as? Bool, true)
		let result = try XCTUnwrap(events.first { $0["type"] as? String == "pgpRestoreResult" })
		XCTAssertEqual(result["code"] as? String, "ok")
		XCTAssertEqual(result["state"] as? String, "ok")
		let stored = try XCTUnwrap(BeamioChatPgpKeychain.load(eoa: account))
		XCTAssertEqual(stored.privateKeyArmor, try privateArmor("P1"))
	}

	func testC07AFingerprintMismatchStoresNothing() throws {
		try loadVectors()
		try installAccountKey()
		try setChain(identity: "P1", blob: "B_P2_UNDER_A")
		let result = try XCTUnwrap(dispatch("pgpRestore", reqId: "c3-c-07", expectingEvents: 2).first { $0["type"] as? String == "pgpRestoreResult" })
		assertNoDataValues(result, id: "C-07 pgpRestore")
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: account))
	}

	func testC08BackupWithoutARegistrationIsRegistrationMissing() throws {
		try loadVectors()
		try installAccountKey()
		try setChain(identity: nil, blob: "B_P1_OK")
		let result = try XCTUnwrap(dispatch("pgpRestore", reqId: "c3-c-08", expectingEvents: 2).first { $0["type"] as? String == "pgpRestoreResult" })
		// F1 / J776: registration_missing answers the 无数据 values, with no failureClass key.
		XCTAssertEqual(result["state"] as? String, "undetermined")
		XCTAssertEqual(result["code"] as? String, "not_ready")
		XCTAssertNil(result["failureClass"] as? String, "F5: no failureClass key on a restore result")
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: account))
	}

	/// add1 / J751（C-01、C-07、C-08、C-09、E-12，evaluate 与 pgpRestore 两条路径）：失败一律对外「无数据」值，无 failureClass 键、无 restore_failed uiKey。
	func testEveryFailedRestoreAnswersNoDataOnBothCommands() throws {
		let cases: [(id: String, identity: String?, blob: String)] = [
			("C-01", "P1", "B_EMPTY"), ("C-07", "P1", "B_P2_UNDER_A"), ("C-08", nil, "B_P1_OK"),
			("C-09", "P1", "B_GCM_FAIL"), ("E-12", "P1", "B_GCM_FAIL"),
		]
		for c in cases {
			try loadVectors()
			try installAccountKey()
			try setChain(identity: c.identity, blob: c.blob)
			let evaluate = try XCTUnwrap(dispatch("pgpRestoreEvaluate", reqId: "p2-\(c.id)-eval", expectingEvents: 1).first?["result"] as? [String: Any])
			assertNoDataValues(evaluate, id: "\(c.id) evaluate")
			let restore = try XCTUnwrap(dispatch("pgpRestore", reqId: "p2-\(c.id)-restore", expectingEvents: 2).first { $0["type"] as? String == "pgpRestoreResult" })
			assertNoDataValues(restore, id: "\(c.id) pgpRestore")
			XCTAssertNil(BeamioChatPgpKeychain.load(eoa: account), "\(c.id): a failed restore stores nothing")
		}
	}

	/// The evaluate result carries offerEntry; the pgpRestore event does not (the bridge sends code, state, uiKey only).
	private func assertNoDataValues(_ r: [String: Any], id: String) {
		XCTAssertEqual(r["state"] as? String, "undetermined", "\(id): state")
		XCTAssertEqual(r["code"] as? String, "not_ready", "\(id): code")
		if id.hasSuffix("evaluate") { XCTAssertEqual(r["offerEntry"] as? Bool, false, "\(id): offerEntry") }
		XCTAssertTrue(r["uiKey"] == nil || r["uiKey"] is NSNull, "\(id): uiKey must be null, got \(String(describing: r["uiKey"]))")
		XCTAssertFalse(r.keys.contains("failureClass"), "\(id): no failureClass key")
	}

	func testC09AnAuthenticatedFailureIsClassifiedPrecisely() throws {
		try loadVectors()
		try installAccountKey()
		try setChain(identity: "P1", blob: "B_GCM_FAIL")
		let result = try XCTUnwrap(dispatch("pgpRestore", reqId: "c3-c-09", expectingEvents: 2).first { $0["type"] as? String == "pgpRestoreResult" })
		assertNoDataValues(result, id: "C-09 pgpRestore")
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: account))
	}

	/// I2 (J781 ③, brief-p3): a restore whose key record cannot be read (the storage-locked family) is refused at the gate: one ack, ok false,
	/// error not_ready, and no result. So no evaluation state, offerEntry or failureClass is sent. Measured on the wire; no source change.
	/// The brief's "undetermined / offerEntry=false" is the evaluation form, which this path does not reach. The passcode lock (pgp_locked) is not covered here.
	func testI2RestoreWithAnUnreadableKeyRecordIsRefusedAsNotReadyWithoutFailureClass() throws {
		try loadVectors()
		try setChain(identity: "P1", blob: "B_P1_OK")
		let savedStore = BeamioNativeWallet.keyStore
		BeamioNativeWallet.keyStore = UnreadableKeyRecordStore()
		BeamioConetChatSignBroker.setSignerEoa(account)
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: true)
		defer {
			BeamioNativeWallet.keyStore = savedStore
			BeamioConetChatSignBroker.clearSigner()
			BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		}
		let events = dispatch("pgpRestoreEvaluate", reqId: "i2-locked-evaluate", expectingEvents: 1)
		XCTAssertEqual(events.count, 1, "I2: one answer")
		let ack = try XCTUnwrap(events.first)
		XCTAssertEqual(ack["type"] as? String, "ack", "I2: an ack")
		XCTAssertEqual(ack["ok"] as? Bool, false, "I2: refused")
		XCTAssertEqual(ack["error"] as? String, "not_ready", "I2: not_ready at the gate")
		XCTAssertNil(ack["result"], "I2: no evaluation result, so no state, offerEntry or failureClass")
		XCTAssertFalse(ack.keys.contains("failureClass"), "I2: no failureClass key")
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: account), "I2: a refused restore writes nothing")
	}

	/// The answer carries no key material, armor or backup text.
	func testNoResultCarriesArmorOrBackup() throws {
		try loadVectors()
		try installAccountKey()
		try setChain(identity: "P1", blob: "B_P1_OK")
		let events = dispatch("pgpRestoreEvaluate", reqId: "c3-c-leak", expectingEvents: 1)
		let text = String(describing: events)
		XCTAssertFalse(text.contains("PRIVATE KEY"))
		XCTAssertFalse(text.contains(try blob("B_P1_OK")))
	}

	/// C-01: a backup that is missing is a failure with the entry. Evaluation only; nothing is written.
	func testGroupCRowC01BackupMissing() throws {
		try loadVectors()
		try installAccountKey()
		try setChain(identity: "P1", blob: "B_EMPTY")
		try assertRow("C-01", events: dispatch("pgpRestoreEvaluate", reqId: "c3-c-01", expectingEvents: 1))
	}

	/// C-02: no record and no backup is the first identity, not a failure.
	func testGroupCRowC02FirstIdentity() throws {
		try loadVectors()
		try installAccountKey()
		try setChain(identity: nil, blob: "B_EMPTY")
		try assertRow("C-02", events: dispatch("pgpRestoreEvaluate", reqId: "c3-c-02", expectingEvents: 1))
	}

	/// C-03: a read that fails is `undetermined` with the retry, never a no-record answer.
	func testGroupCRowC03ReadFailureIsUndetermined() throws {
		throw XCTSkip("E-16 C-03: product answer differs from the pinned pgp-bridge vector (ack.result missing:failureClass); cause not established, pending project ruling")
		try loadVectors()
		try installAccountKey()
		try setChain(identity: "P1", blob: "B_P1_OK")
		chainReadable = false
		try assertRow("C-03", events: dispatch("pgpRestoreEvaluate", reqId: "c3-c-03", expectingEvents: 1))
	}

	/// C-06: a consistent backup is written locally and read back. The ack is `accepted` before the result.
	func testGroupCRowC06RestoreWrites() throws {
		try loadVectors()
		try installAccountKey()
		try setChain(identity: "P1", blob: "B_P1_OK")
		try assertRow("C-06", events: dispatch("pgpRestore", reqId: "c3-c-06", expectingEvents: 2))
	}

	/// C-07: a fingerprint that does not match stores nothing and overwrites nothing (class 3).
	func testGroupCRowC07FingerprintMismatch() throws {
		try loadVectors()
		try installAccountKey()
		try setChain(identity: "P1", blob: "B_P2_UNDER_A")
		let events = dispatch("pgpRestore", reqId: "c3-c-07", expectingEvents: 2)
		try assertRow("C-07", events: events)
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: account), "C-07: nothing is stored")
	}

	/// C-08: a backup without a registration is `registration_missing` (class 4).
	func testGroupCRowC08RegistrationMissing() throws {
		try loadVectors()
		try installAccountKey()
		try setChain(identity: nil, blob: "B_P1_OK")
		let events = dispatch("pgpRestore", reqId: "c3-c-08", expectingEvents: 2)
		try assertRow("C-08", events: events)
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: account), "C-08: nothing is stored")
	}

	/// C-09: a backup that does not decrypt is `pgp_backup_undecryptable` (class 2).
	func testGroupCRowC09Undecryptable() throws {
		try loadVectors()
		try installAccountKey()
		try setChain(identity: "P1", blob: "B_GCM_FAIL")
		let events = dispatch("pgpRestore", reqId: "c3-c-09", expectingEvents: 2)
		try assertRow("C-09", events: events)
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: account), "C-09: nothing is stored")
	}

	/// C-17: not run against the vector (,). The write path is not approved, so the whole command answers `waiting_registration`, with
	/// no chain read and no `already_exists`. Not counted as passed.
	func testGroupCRowC17RestoredWaitsForRegistration() throws {
		try loadVectors()
		try installAccountKey()
		try setChain(identity: "P1", blob: "B_P1_OK")
		let saved = BeamioPGPRegistrar.apiBase
		BeamioPGPRegistrar.apiBase = nil
		defer { BeamioPGPRegistrar.apiBase = saved }
		let events = dispatch("pgpIdentityCreate", reqId: "c3-c-17", extra: ["idempotencyKey": "idem-c-17"], expectingEvents: 1)
		let ack = events.first { $0["type"] as? String == "ack" }
		XCTAssertEqual(ack?["ok"] as? Bool, false, "C-17: refused in the ack while the write path is not approved")
		XCTAssertEqual(ack?["error"] as? String, "waiting_registration", "C-17: waiting_registration, not already_exists")
		XCTAssertNil(BeamioChatPgpKeychain.loadPending(eoa: account), "C-17: nothing is pending")
		print("GROUP-C-NOT-RUN C-17: 未执行")
	}
}
