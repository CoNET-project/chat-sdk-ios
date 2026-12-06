import CryptoKit
import XCTest
@testable import ConetChatSDK

final class GossipSignVectorTestsIndependent: XCTestCase {
	static let expectedSHA256 = "4a0df29611af09eb27a10b2cefbdcda9df65335bf9c432ea85c1cf2a281f570a"

	/// In-memory native store holding the synthetic account.
	final class Store: BeamioChatWalletKeyStoring {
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

	private let eoa = "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
	private let keyHex = "78c08ce2d2b3fcc5674235d61587b11daebeb0bd4b44a263b827f0ba7743b0bd"
	private var store: Store!
	private var savedStore: BeamioChatWalletKeyStoring!

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		store = Store()
		store.keys[eoa] = keyData()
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
		guard let path = ProcessInfo.processInfo.environment["GOSSIP_SIGN_VECTORS"] else {
			throw XCTSkip("set GOSSIP_SIGN_VECTORS to interface/protocol/gossip-sign-vectors.v1.json")
		}
		let data = try Data(contentsOf: URL(fileURLWithPath: path))
		XCTAssertTrue(SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() == Self.expectedSHA256, "vector file sha256 differs from the published value (the digest is not printed, so a failure leaves no digest in the log)")
		let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
		return try XCTUnwrap(root["cases"] as? [[String: Any]])
	}

	private func keyData() -> Data { Data(hexBytes(keyHex)) }

	private func hexBytes(_ hex: String) -> [UInt8] {
		var out: [UInt8] = []
		var i = hex.startIndex
		while i < hex.endIndex {
			let j = hex.index(i, offsetBy: 2)
			out.append(UInt8(hex[i ..< j], radix: 16) ?? 0)
			i = j
		}
		return out
	}

	func testTheDirectCasesMatchTheVectors() throws {
		let restoreG2 = WalletG2Gate.enter(account: eoa)
		defer { restoreG2() }
		for c in try cases() where c["request"] == nil {
			let id = c["id"] as? String ?? "?"
			let kind = c["kind"] as? String ?? ""
			let bytes = hexBytes(c["messageUtf8Hex"] as? String ?? "")
			XCTAssertEqual(c["messageBytes"] as? Int, bytes.count, id)
			let message = String(decoding: bytes, as: UTF8.self)
			XCTAssertEqual(Array(message.utf8), bytes, "\(id): the vector bytes are valid UTF-8 and survive the round trip")
			let result = BeamioGossipSign.sign(kind: kind, message: message, eoa: eoa)
			if c["expect"] as? String == "ok" {
				guard case .success(let signature) = result else {
					XCTFail("\(id): expected a signature, got \(result)")
					continue
				}
				XCTAssertEqual(signature.lowercased(), (c["signature"] as? String ?? "").lowercased(), "\(id): byte-exact signature")
				XCTAssertEqual(c["recoveredAddress"] as? String, eoa, id)
			} else {
				guard case .failure(let refusal) = result else {
					XCTFail("\(id): expected a refusal, got \(result)")
					continue
				}
				XCTAssertEqual(refusal.rawValue, c["code"] as? String, id)
			}
		}
	}
}
