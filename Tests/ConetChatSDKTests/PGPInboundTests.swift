import XCTest
@testable import ConetChatSDK

/// `pgpDecryptInbound` (spec): the order of checks and the answers, with the native decrypt injected, so it runs
/// without the X-19 framework. Packets are built by hand (synthetic). The full decrypt with a real key is in
/// PGPInboundVectorTests (needs the framework and the vector file).
final class PGPInboundTests: XCTestCase {
	private let account = "0x9858effd232b4033e47d90003d41ec34ecaeda94"
	private let subkey = "6629DED57B806861"
	private let otherKey = "F0AE129663D80FC9"

	private func keyBytes(_ hex: String) -> [UInt8] {
		stride(from: 0, to: hex.count, by: 2).map { i in
			let s = hex.index(hex.startIndex, offsetBy: i)
			return UInt8(hex[s ..< hex.index(s, offsetBy: 2)], radix: 16) ?? 0
		}
	}

	/// PKESK v3 (new format, tag 1) for `keyID` (16 hex digits; zeros are anonymous).
	private func pkesk(_ keyID: String) -> [UInt8] {
		let body: [UInt8] = [3] + keyBytes(keyID) + [1, 0x00, 0x01, 0x02]
		return [0xC1, UInt8(body.count)] + body
	}

	/// SEIPD (new format, tag 18), version 1, with a dummy body.
	private func seipd() -> [UInt8] {
		let body: [UInt8] = [1] + Array(repeating: 0xAB, count: 8)
		return [0xD2, UInt8(body.count)] + body
	}

	private func armor(_ packets: [[UInt8]]) -> String {
		"-----BEGIN PGP MESSAGE-----\n\n" + Data(packets.flatMap { $0 }).base64EncodedString() + "\n-----END PGP MESSAGE-----\n"
	}

	private func encrypted(to keyID: String) -> String { armor([pkesk(keyID), seipd()]) }

	private func request(_ armored: String, extra: [String: Any] = [:]) -> [String: Any] {
		var body: [String: Any] = [
			"type": "pgpDecryptInbound", "reqId": "t-1", "accountKey": account + ":default", "armoredMessage": armored,
		]
		for (k, v) in extra { body[k] = v }
		return body
	}

	private func context(
		locked: Bool = false, native: Bool = true, decrypt: @escaping (Data) -> Result<Data, BeamioNativeWallet.Failure> = { _ in
			.success(Data("{\"type\":\"voice_call_offer_v1\",\"callId\":\"c-1\",\"sessionId\":\"s-1\",\"proto\":3}".utf8))
		}
	) -> BeamioPGPInbound.Context {
		BeamioPGPInbound.Context(
			unlockedAccountKey: account + ":default", locked: locked, subkeyKeyID: subkey, nativeAvailable: native, decrypt: decrypt
		)
	}

	private func error(_ answer: BeamioPGPInbound.Answer) -> String? {
		if case .error(let code) = answer { return code }
		return nil
	}

	func testALockedAccountIsRefusedBeforeTheArmorIsRead() {
		XCTAssertEqual(error(BeamioPGPInbound.run(request("not armor at all"), context: context(locked: true))), "locked")
	}
}

/// The bridge command through the module entry point: string reqIds are echoed on the gate answers.
final class PGPInboundCommandTests: XCTestCase {
	private let account = "0x9858effd232b4033e47d90003d41ec34ecaeda94"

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

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		BeamioConetChatModule.dropSessionForTests()
		// events that an earlier test queued on the main queue are drained here, before this class sends its own command
		let drained = expectation(description: "earlier queued events drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 5)
	}

	override func tearDown() {
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	func testWithoutAKeyTheStringReqIdIsEchoedWithNoKey() {
		let events = dispatch(["type": "pgpDecryptInbound", "reqId": "a1-06", "accountKey": account + ":default", "armoredMessage": "x"])
		XCTAssertEqual(events.count, 1)
		XCTAssertEqual(events.first?["reqId"] as? String, "a1-06")
		XCTAssertEqual(events.first?["error"] as? String, "no_key")
		XCTAssertNil(events.first?["result"])
	}

	/// Without a record the gate answers first; an invalid reqId cannot be echoed there, so nothing is answered (as before).
	func testWithoutAKeyAnInvalidReqIdIsBadRequestWithNull() {
		let events = dispatch(["type": "pgpDecryptInbound", "reqId": ["x": 1], "accountKey": account + ":default", "armoredMessage": "x"])
		XCTAssertEqual(events.count, 1, "one answer")
		XCTAssertEqual(events.first?["error"] as? String, "bad_request")
		XCTAssertTrue(events.first?["reqId"] is NSNull, "reqId is null")
	}
}
