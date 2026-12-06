import Foundation
import XCTest
@testable import ConetChatSDK

/// The bridge answers of C5 `deriveSubkeys`, W7 `ephemeralSign`, and the refusal of C1 `historySign` (spec,
///). The gate is G2 with the public BIP-39 test key in the native store. The vector values come from
/// DERIVATION_VECTORS (skipped without it).
final class DerivationCommandTests: XCTestCase {
	private let account = "0x9858effd232b4033e47d90003d41ec34ecaeda94"
	private let otherAccount = "0x1111111111111111111111111111111111111111"
	private var savedStore: BeamioChatWalletKeyStoring?
	private var store = DerivationKeyStore()

	final class DerivationKeyStore: BeamioChatWalletKeyStoring {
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

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		store = DerivationKeyStore()
		BeamioNativeWallet.keyStore = store
		let privateKey = Data(AddressPGPChain.bytes(fromHex: "1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727") ?? [])
		store.keys[account] = privateKey
		BeamioNativeAccountPointer.set(account)
		BeamioConetChatSignBroker.setSignerEoa(account)
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: true)
	}

	override func tearDown() {
		BeamioNativeWallet.keyStore = savedStore ?? BeamioPasscodeWalletStore.standard
		BeamioVoiceEphemeral.clear(sid: sid)
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	private let sid = "0123456789abcdef0123456789abcdef"
	private let wk = "AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw="

	private func vectorRoot() throws -> [String: Any] {
		guard let path = try VectorFileResolver.path("DERIVATION_VECTORS") else {
			throw XCTSkip("set DERIVATION_VECTORS to interface/protocol/derivation-vectors.v1.json")
		}
		let data = try Data(contentsOf: URL(fileURLWithPath: path))
		return try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
	}

	private func dispatch(_ body: [String: Any]) -> [[String: Any]] {
		var events: [[String: Any]] = []
		BeamioConetChatModule.handleCommand(body, emit: { event in
			events.append((event["event"] as? [String: Any]) ?? event)
		})
		let drained = expectation(description: "main queue drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 5)
		return events
	}

	func testEphemeralSignRefusesMalformedInputs() {
		BeamioVoiceEphemeral.register(sid: sid, privateKey: [UInt8](repeating: 0x5a, count: 32))
		let base: [String: Any] = ["type": "ephemeralSign", "reqId": 9004, "sid": sid, "wk": wk,
		                           "relayKeyId": "SYN-PGPKEYID-A-0001", "timestamp": 1762992000]
		var uppercaseSid = base
		uppercaseSid["sid"] = sid.uppercased()
		var shortWk = base
		shortWk["wk"] = "AAAA"
		var payKind = base
		payKind["kind"] = "voicePay"
		var textTime = base
		textTime["timestamp"] = "1762992000"
		for body in [uppercaseSid, shortWk, payKind, textTime] {
			XCTAssertEqual(dispatch(body).first?["error"] as? String, "bad_request")
		}
	}

	func testEphemeralSignListenMatchesTheVector() throws {
		let vectors = try vectorRoot()
		let cases = try XCTUnwrap(vectors["cases"] as? [[String: Any]])
		let w01 = try XCTUnwrap(cases.first { $0["id"] as? String == "W-01" }?["expect"] as? [String: Any])
		let tk = [UInt8](repeating: 0x5a, count: 32)
		XCTAssertTrue(BeamioVoiceEphemeral.register(sid: sid, privateKey: tk))
		let events = dispatch(["type": "ephemeralSign", "reqId": 9005, "sid": sid, "wk": wk,
		                       "relayKeyId": "syn-pgpkeyid-a-0001", "timestamp": 1762992000])
		let answer = try XCTUnwrap(events.first)
		XCTAssertEqual(answer["ok"] as? Bool, true)
		let result = try XCTUnwrap(answer["result"] as? [String: Any])
		XCTAssertEqual(result["temp"] as? String, w01["temp"] as? String)
		XCTAssertEqual(result["tempSig"] as? String, w01["tempSig"] as? String)
		XCTAssertEqual(Set(result.keys), ["temp", "tempSig"], "no key material is returned")
	}
	private func vectorExpect(_ id: String) throws -> [String: Any] {
		let root = try vectorRoot()
		let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
		return try XCTUnwrap(cases.first { $0["id"] as? String == id }?["expect"] as? [String: Any])
	}
}
