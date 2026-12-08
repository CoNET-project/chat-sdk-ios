import Foundation
import XCTest
@testable import ConetChatSDK

/// The call-signal path keeps a leading U+FEFF of every string (value and key), as the Android reference does. Foundation's JSON parse drops that
/// BOM, so a signed text that opens with a BOM read as its BOM-less twin: a frame that Android keeps as an ordinary line was handed over on iOS.
/// Each BOM-led form is pinned as not a call signal, and the plain forms are pinned as still handed over. Synthetic values only; the end comes from
/// the shared non-offer admission vector.
final class VoiceV4CallSignalBomStrictTests: XCTestCase {
	private struct Shared {
		let localEoa: String
		let nowMs: Int64
		let end: [String: Any]
		let offer: [String: Any]
	}

	private var shared: Shared!
	private let bom = "\u{FEFF}"

	override func setUp() {
		super.setUp()
		BeamioVoiceV4CallStage.clear()
		shared = try! loadShared()
	}

	override func tearDown() {
		BeamioVoiceV4CallStage.clear()
		super.tearDown()
	}

	private func loadShared() throws -> Shared {
		let url = try XCTUnwrap(
			Bundle.module.url(forResource: "non-offer-admission-shared", withExtension: "json", subdirectory: "voice-v4/vectors/wire"),
			"bundled voice-v4/vectors/wire/non-offer-admission-shared.json"
		)
		let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
		let rows = try XCTUnwrap(root["cases"] as? [[String: Any]])
		let row = try XCTUnwrap(rows.first { ($0["id"] as? String) == "positive_end_preconnect" }, "positive_end_preconnect")
		return Shared(
			localEoa: try XCTUnwrap(root["localEoa"] as? String),
			nowMs: try XCTUnwrap((root["nowMs"] as? NSNumber)?.int64Value),
			end: try XCTUnwrap(row["signal"] as? [String: Any], "signal"),
			offer: try XCTUnwrap(row["offer"] as? [String: Any], "offer")
		)
	}

	private var peer: String {
		(shared.end["from"] as? String) ?? ""
	}

	private var endCallId: String {
		(shared.end["callId"] as? String) ?? ""
	}

	private var endSessionId: String {
		(shared.end["sessionId"] as? String) ?? ""
	}

	private func compact(_ value: Any) -> String {
		String(decoding: try! JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]), as: UTF8.self)
	}

	private func base64(_ text: String) -> String {
		Data(text.utf8).base64EncodedString()
	}

	/// The retained preconnect offer of the shared row: the end of this call is admitted for it.
	private func retainCall() throws {
		BeamioVoiceV4CallStage.retain(
			callId: try XCTUnwrap(shared.offer["callId"] as? String),
			sessionId: try XCTUnwrap(shared.offer["sessionId"] as? String),
			expiresAt: try XCTUnwrap((shared.offer["expiresAt"] as? NSNumber)?.int64Value),
			owner: shared.localEoa
		)
	}

	/// A signed envelope: the outer `from` is the signer of `text`.
	private func envelope(text: String, extra: [String: Any] = [:]) -> String {
		var outer: [String: Any] = ["timestamp": 1, "text": text, "from": peer, "signMessage": "0x00"]
		for (key, value) in extra { outer[key] = value }
		return compact(outer)
	}

	/// The gate over the call signal the module finds in the signed text of `plaintext`, as the module runs it.
	private func verdict(_ plaintext: String) -> BeamioConetChatCallControl.Verdict {
		BeamioConetChatCallControl.judge(
			plaintext: plaintext, signer: peer, hit: BeamioConetChatModule.signedCallSignalHit(plaintext: plaintext)
		)
	}

	// MARK: - BOM-led forms are not call signals

	/// Vector case `ordinary_bom_prefixed_base64` (inbound-pipeline-shared.json): a BOM followed by the base64 of a retained end, written as the raw character.
	func testALeadingBomBeforeABase64EndIsNotAControl() throws {
		try retainCall()
		let text = bom + base64(compact(shared.end))
		XCTAssertNil(BeamioConetChatCallSignal.hit(in: text), "a BOM in front of the base64 is not a call signal")
		XCTAssertEqual(verdict(envelope(text: text)), .drop("not_control"))
	}

	/// The same text with the BOM written as the JSON escape of the envelope `text` value.
	func testAnEscapedLeadingBomBeforeABase64EndIsNotAControl() throws {
		try retainCall()
		let plaintext = "{\"from\":\"\(peer)\",\"signMessage\":\"0x00\",\"text\":\"\\ufeff\(base64(compact(shared.end)))\"}"
		XCTAssertEqual(verdict(plaintext), .drop("not_control"))
	}

	/// The nested form: a JSON text inside the signed text whose own `text` opens with a BOM.
	func testALeadingBomOfAnInnerJsonTextIsNotAControl() throws {
		try retainCall()
		let text = compact(["text": bom + compact(shared.end)])
		XCTAssertNil(BeamioConetChatCallSignal.hit(in: text))
		XCTAssertEqual(verdict(envelope(text: text)), .drop("not_control"))
	}

	/// The base64 of a payload that opens with a BOM: the decoded text is not a JSON object, as on Android.
	func testADecodedBase64PayloadWithALeadingBomIsNotAControl() throws {
		try retainCall()
		let text = base64(bom + compact(shared.end))
		XCTAssertNil(BeamioConetChatCallSignal.hit(in: text))
		XCTAssertEqual(verdict(envelope(text: text)), .drop("not_control"))
	}

	/// A BOM-led key is not the `type` key.
	func testABomLeadingKeyIsNotTheTypeKey() throws {
		try retainCall()
		var obj = shared.end
		let typeValue = obj.removeValue(forKey: "type")
		obj[bom + "type"] = typeValue
		let text = compact(obj)
		XCTAssertNil(BeamioConetChatCallSignal.hit(in: text))
		XCTAssertEqual(verdict(envelope(text: text)), .drop("not_control"))
	}

	/// A BOM-led `type` value is not an end.
	func testABomLeadingTypeValueIsNotAControl() throws {
		try retainCall()
		var obj = shared.end
		obj["type"] = bom + "voice_end_v1"
		XCTAssertNil(BeamioConetChatCallSignal.hit(in: compact(obj)))
	}

	/// A BOM-led callId is kept, so it is not the retained call: admission refuses it.
	func testABomLeadingCallIdIsKeptAndIsNotTheRetainedCall() throws {
		try retainCall()
		var obj = shared.end
		obj["callId"] = bom + endCallId
		let hit = try XCTUnwrap(BeamioConetChatCallSignal.hit(in: compact(obj)), "the signal still classifies")
		XCTAssertEqual(hit.signal.callId, bom + endCallId, "the callId keeps its BOM")
		XCTAssertFalse(
			BeamioConetChatModule.admitsVerifiedVoiceInbound(
				hit: hit, recoveredFrom: peer, recipientEoa: shared.localEoa, nowMs: shared.nowMs
			),
			"a callId with a BOM does not match the retained call"
		)
	}

	/// A BOM in front of the envelope `from` is not the signer's address.
	func testABomInTheEnvelopeFromIsNotAnAddress() throws {
		try retainCall()
		let plaintext = compact(["timestamp": 1, "text": compact(shared.end), "from": bom + peer, "signMessage": "0x00"])
		XCTAssertEqual(verdict(plaintext), .drop("no_envelope_from"))
	}

	// MARK: - the text must be the string `text`

	/// A `text` that is an object is not read, and neither is its `message`: the Android gate reads `text` only.
	func testATextThatIsNotAStringIsNotReadFromMessage() throws {
		try retainCall()
		let plaintext = compact([
			"timestamp": 1, "text": ["x": 1], "message": compact(shared.end), "from": peer, "signMessage": "0x00",
		] as [String: Any])
		XCTAssertNil(BeamioConetChatModule.signedCallSignalHit(plaintext: plaintext))
		XCTAssertEqual(verdict(plaintext), .drop("not_envelope"))
	}

	/// No `text` at all: the `message` is not read.
	func testAMissingTextIsNotReadFromMessage() throws {
		try retainCall()
		let plaintext = compact(["timestamp": 1, "message": compact(shared.end), "from": peer, "signMessage": "0x00"])
		XCTAssertNil(BeamioConetChatModule.signedCallSignalHit(plaintext: plaintext))
		XCTAssertEqual(verdict(plaintext), .drop("not_envelope"))
	}

	// MARK: - the decoded bytes of a base64 end must be UTF-8

	/// The base64 of the end with its `note` string holding `bytes` in place of the marker.
	private func base64End(noteBytes bytes: [UInt8]) -> String {
		var obj = shared.end
		obj["note"] = "MARK"
		var data = Data(compact(obj).utf8)
		guard let range = data.range(of: Data("MARK".utf8)) else { preconditionFailure("the marker is in the JSON") }
		data.replaceSubrange(range, with: bytes)
		return data.base64EncodedString()
	}

	/// The decoded bytes are not UTF-8 (0xFF inside a string value): the text is not a call signal, so the end is not handed over.
	func testABase64EndWithInvalidUtf8IsNotDelivered() throws {
		try retainCall()
		let text = base64End(noteBytes: [0x4D, 0xFF, 0x4B])
		XCTAssertNil(BeamioConetChatCallSignal.hit(in: text), "decoded bytes that are not UTF-8 are not a call signal")
		XCTAssertEqual(verdict(envelope(text: text)), .drop("not_control"))
	}

	/// The same end with a valid two-byte character in the same place is still handed over.
	func testAValidUtf8Base64EndWithANonAsciiCharacterIsStillHandedOver() throws {
		try retainCall()
		let text = base64End(noteBytes: [0x4D, 0xC3, 0xA9, 0x4B])
		guard case .deliver(let type, let callId, _, _) = verdict(envelope(text: text)) else {
			XCTFail("the valid UTF-8 end is handed over")
			return
		}
		XCTAssertEqual(type, "voice_end_v1")
		XCTAssertEqual(callId, endCallId)
	}

	// MARK: - no over-rejection

	/// A BOM inside an unread string of the envelope does not hide the control: the signed text holds the end, and it is handed over.
	func testABomInsideAnUnreadSiblingStringDoesNotHideTheControl() throws {
		try retainCall()
		let plaintext = envelope(text: compact(shared.end), extra: ["meta": bom + "note"])
		let hit = BeamioConetChatModule.signedCallSignalHit(plaintext: plaintext)
		XCTAssertTrue(BeamioConetChatModule.admitsVerifiedVoiceInbound(
			hit: hit, recoveredFrom: peer, recipientEoa: shared.localEoa, nowMs: shared.nowMs
		))
		guard case .deliver(let type, let callId, _, _) = verdict(plaintext) else {
			XCTFail("the end is handed over")
			return
		}
		XCTAssertEqual(type, "voice_end_v1")
		XCTAssertEqual(callId, endCallId)
	}

	/// A BOM in the middle of a string is an ordinary character: the value keeps it.
	func testABomInTheMiddleOfAStringIsKept() throws {
		var obj = shared.end
		let sid = endSessionId
		let middle = String(sid.prefix(2)) + bom + String(sid.dropFirst(2))
		obj["sessionId"] = middle
		let hit = try XCTUnwrap(BeamioConetChatCallSignal.hit(in: compact(obj)))
		XCTAssertEqual(hit.signal.sessionId, middle)
	}

	/// The plain signed end is still handed over, so the BOM-led cases above are not a rejection of every end.
	func testAPlainSignedEndIsStillHandedOver() throws {
		try retainCall()
		guard case .deliver(let type, let callId, _, _) = verdict(envelope(text: compact(shared.end))) else {
			XCTFail("the plain end is handed over")
			return
		}
		XCTAssertEqual(type, "voice_end_v1")
		XCTAssertEqual(callId, endCallId)
	}

	/// The plain base64 signed end is still handed over.
	func testAPlainBase64SignedEndIsStillHandedOver() throws {
		try retainCall()
		guard case .deliver(let type, _, _, _) = verdict(envelope(text: base64(compact(shared.end)))) else {
			XCTFail("the plain base64 end is handed over")
			return
		}
		XCTAssertEqual(type, "voice_end_v1")
	}
}
