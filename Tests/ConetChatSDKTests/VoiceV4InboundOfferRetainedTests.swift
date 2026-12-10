import Foundation
import XCTest
@testable import ConetChatSDK

/// A valid offer inside the signed text of an inbound frame is admitted and retains its call, and it is not delivered as call control.
/// The offer is the frozen offer of the wire vectors (offer-accept.json, byte-identical to the Android file). The frame's signer is the
/// offer's sender, as the verified envelope gives it. Synthetic values only.
final class VoiceV4InboundOfferRetainedTests: XCTestCase {
	/// The clock of the frozen offer: it is inside the offer's validity window.
	private let nowMs: Int64 = 1796256001000

	override func setUp() {
		super.setUp()
		VoiceV4R7RelayFixture.install((try? VoiceV4R7RelayFixture.infrastructureNodes()) ?? [])
		BeamioVoiceV4CallStage.clear()
	}

	override func tearDown() {
		BeamioVoiceV4CallStage.clear()
		VoiceV4R7RelayFixture.uninstall()
		super.tearDown()
	}

	private func loadOffer() throws -> [String: Any] {
		let url = try XCTUnwrap(
			Bundle.module.url(forResource: "offer-accept", withExtension: "json", subdirectory: "voice-v4/vectors/wire"),
			"bundled voice-v4/vectors/wire/offer-accept.json"
		)
		let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
		return try XCTUnwrap(root["offer"] as? [String: Any], "the offer object of the frozen vector")
	}

	private func compact(_ value: Any) throws -> String {
		String(decoding: try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]), as: UTF8.self)
	}

	func testAValidOfferInsideTheSignedTextIsRetainedAndNotDelivered() throws {
		let offer = try loadOffer()
		let caller = try XCTUnwrap(offer["from"] as? String)
		let recipient = try XCTUnwrap(offer["to"] as? String)
		let callId = try XCTUnwrap(offer["callId"] as? String)
		let sessionId = try XCTUnwrap(offer["sessionId"] as? String)
		let plaintext = try compact([
			"signMessage": "0x00",
			"from": caller,
			"text": try compact(offer),
			"timestamp": 1,
		] as [String: Any])

		// the call signal of the signed text: the offer is a call signal of kind offer
		let hit = try XCTUnwrap(BeamioConetChatModule.signedCallSignalHit(plaintext: plaintext), "the signed text holds the offer")
		XCTAssertEqual(hit.signal.kind, "offer")

		// admission: the voice admission of the offer passes, and it retains the call
		XCTAssertTrue(
			BeamioConetChatModule.admitsVerifiedVoiceInbound(hit: hit, recoveredFrom: caller, recipientEoa: recipient, nowMs: nowMs),
			"the valid offer is admitted"
		)
		XCTAssertTrue(
			BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: nowMs),
			"the admitted offer retains its call"
		)

		// the gate: an offer is not a call control, so nothing is handed over to the call layer
		switch BeamioConetChatCallControl.judge(plaintext: plaintext, signer: caller, hit: hit) {
		case .deliver(let type, _, _, _):
			XCTFail("the offer is not delivered as call control, got \(type)")
		case .drop:
			break
		}
	}
}
