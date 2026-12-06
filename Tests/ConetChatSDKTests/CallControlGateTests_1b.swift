import CryptoKit
import XCTest
@testable import ConetChatSDK

final class CallControlGateTestsIndependent: XCTestCase {
	private let peer = "0x00000000000000000000000000000000000000aa"
	private let other = "0x00000000000000000000000000000000000000bb"

	private func envelope(type: String = "voice_end_v1", inner: [String: Any]? = nil, outerFrom: String? = nil, signMessage: String? = "0x00") -> String {
		var signal: [String: Any] = inner ?? ["type": type, "callId": "call-gate-01", "sessionId": "sess-gate-01", "from": peer]
		if inner == nil { signal["type"] = type }
		let text = String(data: try! JSONSerialization.data(withJSONObject: signal, options: [.sortedKeys]), encoding: .utf8)!
		var outer: [String: Any] = ["timestamp": 1, "text": text]
		if let outerFrom { outer["from"] = outerFrom }
		if let signMessage { outer["signMessage"] = signMessage }
		return String(data: try! JSONSerialization.data(withJSONObject: outer, options: [.sortedKeys]), encoding: .utf8)!
	}

	func testAnEnvelopeWhoseThreeAddressesAgreeIsDeliveredWithTheVerifiedFrom() {
		let line = envelope(outerFrom: peer.uppercased().replacingOccurrences(of: "0X", with: "0x"))
		XCTAssertEqual(BeamioConetChatCallControl.admit(plaintext: line, signer: peer),
		               .deliver(type: "voice_end_v1", callId: "call-gate-01", sessionId: "sess-gate-01", from: peer))
		// the timeout signal too
		XCTAssertEqual(BeamioConetChatCallControl.admit(plaintext: envelope(type: "voice_call_timeout_v1", outerFrom: peer), signer: peer),
		               .deliver(type: "voice_call_timeout_v1", callId: "call-gate-01", sessionId: "sess-gate-01", from: peer))
	}

	func testEveryOtherShapeIsDropped() {
		let gate = BeamioConetChatCallControl.admit
		// a bare signal (history, cache): not an envelope
		XCTAssertEqual(gate(#"{"type":"voice_end_v1","callId":"call-gate-01","sessionId":"sess-gate-01","from":"\#(peer)"}"#, peer), .drop("not_envelope"))
		XCTAssertEqual(gate(envelope(outerFrom: peer, signMessage: nil), peer), .drop("not_envelope"))
		XCTAssertEqual(gate("not json", peer), .drop("not_envelope"))
		// no envelope from, or one that is not an address
		XCTAssertEqual(gate(envelope(outerFrom: nil), peer), .drop("no_envelope_from"))
		XCTAssertEqual(gate(envelope(outerFrom: "0x12"), peer), .drop("no_envelope_from"))
		// unverified, or another signer
		XCTAssertEqual(gate(envelope(outerFrom: peer), nil), .drop("unverified"))
		XCTAssertEqual(gate(envelope(outerFrom: peer), ""), .drop("unverified"))
		XCTAssertEqual(gate(envelope(outerFrom: peer), other), .drop("signer_mismatch"))
		XCTAssertEqual(gate(envelope(outerFrom: other), peer), .drop("signer_mismatch"), "a claimed from that is not the signer")
		// inner from missing, empty, or another address
		XCTAssertEqual(gate(envelope(inner: ["type": "voice_end_v1", "callId": "call-gate-01", "sessionId": "sess-gate-01"], outerFrom: peer), peer), .drop("no_inner_from"))
		XCTAssertEqual(gate(envelope(inner: ["type": "voice_end_v1", "callId": "call-gate-01", "sessionId": "sess-gate-01", "from": ""], outerFrom: peer), peer), .drop("no_inner_from"))
		XCTAssertEqual(gate(envelope(inner: ["type": "voice_end_v1", "callId": "call-gate-01", "sessionId": "sess-gate-01", "from": other], outerFrom: peer), peer), .drop("inner_from_mismatch"))
		// not a control kind: an offer, a chat line, an empty call
		XCTAssertEqual(gate(envelope(type: "voice_call_offer_v1", outerFrom: peer), peer), .drop("not_control"))
		XCTAssertEqual(gate(envelope(inner: ["hello": "world", "from": peer], outerFrom: peer), peer), .drop("not_control"))
		XCTAssertEqual(gate(envelope(inner: ["type": "voice_end_v1", "from": peer], outerFrom: peer), peer), .drop("not_control"), "no callId and no sessionId")
	}
}
