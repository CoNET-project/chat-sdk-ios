import CryptoKit
import XCTest
@testable import ConetChatSDK

final class ImportUpgradeVectorTestsIndependent: XCTestCase {
	static let expectedSHA256 = "0e0a5c88657f1a519254aae8ef9b0218614430d006fd84e58c3415493a5e928b"

	/// J395（不再支持仅密钥账户；只给私钥时不导入）。以下向量的期望都依赖私钥导入的写入、读回或已存在应答，逐个退役。
	/// 向量文件是生成文件，不手改；其余用例照常断言。
	static let retiredByJ395: [String: String] = [
		"I-1": "J395: 只给私钥时不导入；写入并读回 ok 的期望退役（小写、带 0x）",
		"I-2": "J395: 只给私钥时不导入；写入并读回 ok 的期望退役（无 0x 前缀）",
		"I-3": "J395: 只给私钥时不导入；写入并读回 ok 的期望退役（大写、首尾空白）",
		"F-7": "J395: 已存在应答只经由私钥导入得到，导入路径退役",
		"F-8": "J395: 写入失败应答只经由私钥导入的写入得到，导入路径退役",
		"F-9": "J395: 读回失败应答只经由私钥导入的写入得到，导入路径退役",
	]

	/// In-memory native store with the failure injections of the vectors (writeFail, readbackFail).
	final class Store: BeamioChatWalletKeyStoring {
		func enumerateKeyOwners() -> [String]? { Array(keys.keys) }
		var keys: [String: Data] = [:]
		var phases: [String: BeamioChatMigrationPhase] = [:]
		var failWrite = false
		var corruptReadBack = false
		var writes = 0
		func write(eoa: String, key: Data) -> Bool {
			writes += 1
			if failWrite { return false }
			keys[eoa.lowercased()] = key
			return true
		}
		func read(eoa: String) -> Data? {
			guard let k = keys[eoa.lowercased()] else { return nil }
			return corruptReadBack ? Data(repeating: 0xEE, count: k.count) : k
		}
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

	private let eoa = "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
	private let keyHex = "78c08ce2d2b3fcc5674235d61587b11daebeb0bd4b44a263b827f0ba7743b0bd"
	private let otherRecord = Data(repeating: 0x22, count: 32)
	private var store: Store!
	private var savedStore: BeamioChatWalletKeyStoring!

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		store = Store()
		BeamioNativeWallet.keyStore = store
		BeamioConetChatSignBroker.setSignerEoa(eoa)
	}

	override func tearDown() {
		NativeAccountPointerIsolation.end()
		BeamioConetChatSignBroker.clearSigner()
		BeamioNativeWallet.keyStore = savedStore
		super.tearDown()
	}

	private func cases() throws -> [[String: Any]] {
		guard let path = try VectorFileResolver.path("IMPORT_UPGRADE_VECTORS") else {
			throw XCTSkip("set IMPORT_UPGRADE_VECTORS to interface/protocol/import-upgrade-vectors.v1.json")
		}
		let data = try Data(contentsOf: URL(fileURLWithPath: path))
		XCTAssertTrue(SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() == Self.expectedSHA256, "vector file sha256 differs from the published value (the digest is not printed, so a failure leaves no digest in the log)")
		let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
		return try XCTUnwrap(root["cases"] as? [[String: Any]])
	}

	private func keyData() -> Data {
		var out: [UInt8] = []
		var i = keyHex.startIndex
		while i < keyHex.endIndex {
			let j = keyHex.index(i, offsetBy: 2)
			out.append(UInt8(keyHex[i ..< j], radix: 16) ?? 0)
			i = j
		}
		return Data(out)
	}

	/// One bridge command and its ack (the same entry point the page uses).
	private func send(_ body: [String: Any]) -> [String: Any]? {
		var ack: [String: Any]?
		let done = expectation(description: "ack")
		BeamioConetChatModule.handleCommand(body, emit: { event in
			let inner = (event["event"] as? [String: Any]) ?? event
			if inner["type"] as? String == "ack" {
				ack = inner
				done.fulfill()
			}
		})
		wait(for: [done], timeout: 5)
		return ack
	}

	/// The retired list names only cases that the vector file contains, so a retirement cannot silently point at nothing.
	func testTheRetiredByJ395CasesExistInTheVectorFile() throws {
		let ids = Set(try cases().compactMap { $0["id"] as? String })
		XCTAssertTrue(Set(Self.retiredByJ395.keys).isSubset(of: ids), "every retired id is a case of the vector file")
	}

	/// Every case not retired by J395 answers the vector's code (the retired ones are listed in retiredByJ395).
	func testTheCasesNotRetiredByJ395MatchTheVectors() throws {
		for c in try cases() {
			let id = c["id"] as? String ?? "?"
			if Self.retiredByJ395[id] != nil { continue }
			let expect = c["expect"] as? [String: Any] ?? [:]
			let code = expect["code"] as? String ?? ""
			store = Store()
			BeamioNativeWallet.keyStore = store
			BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
			if let action = c["action"] as? String {
				let state = c["state"] as? [String: Any] ?? [:]
				if state["native"] as? String == "present" {
					store.keys[eoa] = keyData()
					// U-3 expects the wallet answer, which the gate gives in G2 (the vector does not name a session state).
					BeamioConetChatModule.setNativeGateForTests(account: eoa, sessionReady: true)
				}
				let ack = send(["type": action, "reqId": 1, "payload": ["eoa": eoa], "requestId": "any", "kind": "eoaKey",
				                "bytes": [Int](repeating: 0x11, count: 32)])
				XCTAssertEqual(ack?["ok"] as? Bool, code == "ok", id)
				if code == "ok" {
					XCTAssertEqual((ack?["result"] as? [String: Any])?["address"] as? String, expect["address"] as? String, id)
				} else {
					// a device that never synced answers not_ready where the vector says no_key
					XCTAssertEqual(ack?["error"] as? String, code == "no_key" ? "not_ready" : code, id)
					XCTAssertNil(ack?["result"], "\(id): no data is returned")
				}
				if let after = expect["nativeRecordAfter"] as? String {
					XCTAssertEqual(store.keys[eoa] != nil, after == "present", id)
				}
				XCTAssertEqual(store.writes, 0, "\(id): nothing is written by a bridge command")
				continue
			}
			// Import cases: the input text against the account context.
			let ctx = c["ctx"] as? [String: Any] ?? [:]
			let input = c["input"] as? String ?? ""
			if ctx["nativeRecord"] as? Bool == true { store.keys[eoa] = otherRecord }
			store.failWrite = ctx["writeFail"] as? Bool ?? false
			store.corruptReadBack = ctx["readbackFail"] as? Bool ?? false
			let outcome: BeamioNativeKeyImport.Outcome = (ctx["cancelled"] as? Bool == true)
				? .cancelled
				: BeamioNativeKeyImport.importPrivateKey(text: input, expectedEoa: ctx["expectedEoa"] as? String ?? "", store: store)
			XCTAssertEqual(outcome.code, code, id)
			if code == "ok" {
				XCTAssertEqual(expect["eoa"] as? String, eoa, id)
				XCTAssertEqual(store.keys[eoa], keyData(), "\(id): the record is written and read back")
			} else if ctx["nativeRecord"] as? Bool == true {
				XCTAssertEqual(store.keys[eoa], otherRecord, "\(id): an existing record is not overwritten")
			} else {
				XCTAssertNil(store.keys[eoa], "\(id): no record is left behind")
			}
		}
	}
}
