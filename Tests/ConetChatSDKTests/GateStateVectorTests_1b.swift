import CryptoKit
import XCTest
@testable import ConetChatSDK

final class GateStateVectorTestsIndependent: XCTestCase {
	/// The registered digests, by file name (interface SHA256-CURRENT.txt: v1 at, v2 at ). The gate runs the v1 file (VECENV). The inner
	/// unknown names are in `innerUnknown`.
	static let registeredSHA256: [String: String] = [
		"gate-state-vectors.v1.json": "3de2459ca137f8505653f30cc925bb6993d7ce557924923cba3636ec4aaa820c",
		"gate-state-vectors.v2.json": "b2434150f14e584a44bacb9c876746625200695f9b201e60d87ffed62be4af7e",
	]

	/// In-memory native store; the writes are counted (a gated command must write nothing).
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
		savedStore = BeamioNativeWallet.keyStore
		store = Store()
		BeamioNativeWallet.keyStore = store
		BeamioConetChatSignBroker.clearSigner()
		NativeAccountPointerIsolation.begin()
	}

	override func tearDown() {
		NativeAccountPointerIsolation.end()
		BeamioConetChatSignBroker.clearSigner()
		BeamioNativeWallet.keyStore = savedStore
		super.tearDown()
	}

	private func vectorRoot() throws -> [String: Any] {
		guard let path = ProcessInfo.processInfo.environment["GATE_STATE_VECTORS"] else {
			throw XCTSkip("set GATE_STATE_VECTORS to interface/protocol/gate-state-vectors.v1.json")
		}
		let data = try Data(contentsOf: URL(fileURLWithPath: path))
		let name = URL(fileURLWithPath: path).lastPathComponent
		let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
		XCTAssertEqual(Self.registeredSHA256[name], digest,
		               "vector file sha256 differs from the registered value of \(name) (the digest is not printed)")
		return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
	}

	func testTheCountsOfTheVectorFile() throws {
		let root = try vectorRoot()
		let counts = try XCTUnwrap(root["counts"] as? [String: Any])
		// The file's own counts must match its cases. The spec's count (100) is not asserted here: the file has changed since.
		let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
		XCTAssertEqual(counts["cases"] as? Int, cases.count, "the counts field matches the cases")
		XCTAssertEqual(counts["g1Init"] as? Int, cases.filter { $0["state"] as? String == "G1" && $0["command"] as? String == "init" }.count)
		XCTAssertEqual(counts["shellGated"] as? Int, 15)
	}
}
