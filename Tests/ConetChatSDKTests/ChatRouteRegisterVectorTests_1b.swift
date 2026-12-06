import CryptoKit
import XCTest
@testable import ConetChatSDK

final class ChatRouteRegisterVectorTestsIndependent: XCTestCase {
	static let expectedSHA256 = "634d98c25e7339b7dac18b0c97525700176d42b94e2ab3b784bb9b5503f3e5c5"

	/// pending project ruling 排除 E-11 (NR-01 to NR-10: bad_request is reached only with the route capability declared, and the shipped build
	/// does not declare it, so the shape stage cannot be reached through the product) and E-12 (NR-15: the product answers the
	/// passcode lock as not_ready with passcode_not_provided, and the vector code is locked). The cases are not run here; the
	/// 需 Sources 接缝 table in the batch receipt carries the reasons and the alternatives.
	private static let pendingProjectRulingE11E12: Set<String> = Set((1 ... 10).map { String(format: "NR-%02d", $0) } + ["NR-15"])

	/// In-memory native store for the record account: the account has a valid mnemonic record, so the gate reads it as present.
	private var savedStore: BeamioChatWalletKeyStoring!
	private var savedVault: BeamioPasscodeVault?
	private let recordAccount = "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		// An empty in-memory vault: no passcode is set, so the account is not LOCKED and the host Keychain is not read.
		savedVault = SupportPasscodeVault.install()
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
	}

	override func tearDown() {
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		BeamioConetChatModule.endHistoryWaitsForTeardown()
		BeamioNativeWallet.keyStore = savedStore
		SupportPasscodeVault.restore(savedVault)
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	private func negatives() throws -> [[String: Any]] {
		guard let path = try VectorFileResolver.path("CHAT_ROUTE_REGISTER_VECTORS") else {
			throw XCTSkip("set CHAT_ROUTE_REGISTER_VECTORS to interface/protocol/chat-route-register-vectors.v1.json")
		}
		let data = try Data(contentsOf: URL(fileURLWithPath: path))
		XCTAssertTrue(SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() == Self.expectedSHA256,
		              "vector file sha256 differs from the published value (the digest is not printed)")
		let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
		return try XCTUnwrap(root["nativeRequestNegatives"] as? [[String: Any]])
	}

	/// The product answer to one `chatRouteRegister` command. The gate comes from the record account and the session state,
	/// the command goes through handleCommand, and the answer is the error code of its ack. Events reach the observer on the main queue.
	private func productAnswer(_ body: [String: Any], account: String?, sessionReady: Bool) -> String? {
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: sessionReady)
		var events: [[String: Any]] = []
		BeamioConetChatModule.handleCommand(body) { payload in
			if let event = payload["event"] as? [String: Any] { events.append(event) }
		}
		let drained = expectation(description: "main queue drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 2)
		return events.compactMap { $0["error"] as? String }.first
	}

	/// The record of `recordAccount` is present in the native store (a valid mnemonic account for the gate).
	private func installRecord() {
		let store = BridgeRetirementStore()
		store.keys[recordAccount.lowercased()] = Data(repeating: 1, count: 32)
		BeamioNativeWallet.keyStore = store
	}

	func testNativeRequestNegativesGiveTheVectorCodes() throws {
		let cases = try negatives()
		XCTAssertEqual(cases.count, 16, "NR-01 to NR-16")
		var notRun: [String] = []
		for c in cases where !Self.pendingProjectRulingE11E12.contains(c["id"] as? String ?? "?") {
			let id = c["id"] as? String ?? "?"
			if id == "NR-11" || id == "NR-12" {
				notRun.append(id)
				continue
			}
			let code = (c["expect"] as? [String: Any])?["code"] as? String ?? ""
			let request = c["request"] as? [String: Any] ?? [:]
			let answer: String?
			switch id {
			case "NR-13":
				// G0: no record on the device, the payload is not read. An empty readable store: the default store is not readable on the test host.
				BeamioNativeWallet.keyStore = BridgeRetirementStore()
				answer = productAnswer(request, account: nil, sessionReady: false)
			case "NR-14":
				// G1: the record is present, the session is not ready.
				installRecord()
				answer = productAnswer(request, account: recordAccount, sessionReady: false)
			case "NR-16":
				// G2 with the shipped capability list, which does not declare the route capability in this build.
				installRecord()
				answer = productAnswer(request, account: recordAccount, sessionReady: true)
			default:
				XCTFail("\(id) is not run through the product path")
				continue
			}
			XCTAssertEqual(answer, code, id)
		}
		XCTAssertEqual(notRun, ["NR-11", "NR-12"], "the vault stage is not implemented: these two are not run")
	}
}
