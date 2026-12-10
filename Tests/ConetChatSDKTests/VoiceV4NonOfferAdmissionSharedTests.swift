import CryptoKit
import Foundation
import XCTest
@testable import ConetChatSDK

/// (item 1): the shared non-offer admission vector (Android 6b1d7af, byte copy under Resources/voice-v4/vectors/wire), read case by case
/// against the iOS gates. The bytes and the sha256 are not changed here.
///
/// The known differences are listed exactly. Each listed case must still disagree, with the listed iOS result, and no other case may disagree:
/// a listed case that agrees with the vector turns this test red (the list is stale), and an unlisted disagreement turns it red too.
/// The host_accept layer compares the verdict only: `BeamioVoiceV4.verifyAccept` returns Bool, so the vector's failureCode is not compared.
final class VoiceV4NonOfferAdmissionSharedTests: XCTestCase {
	static let expectedSHA256 = "642ab5175b27fdcaaa8b360a97acd4c4fc6c2a98bbf769692a58493f743b5536"

	/// The exact list of known differences: case id → the iOS result (as this test prints it) and one reason line.
	static let knownDifferences: [String: (ios: String, reason: String)] = [
		"accept_bom_before_std_b64_text_not_decoded": (
			ios: "discard=true",
			reason: "iOS strips a leading BOM before the base64 decode and drops the decoded unknown voice name (BeamioVoiceMailboxGuard.swift:68, :74); Android keeps the BOM and does not decode. iOS is stricter; the next version aligns Android and PWA."
		),
		"accept_bom_known_signal_control": (
			ios: "discard=true",
			reason: "the iOS guard applies validChatShape to the minimal voice_call_offer_v1 object (BeamioVoiceMailboxGuard.swift:117); Android keeps it. Compliant signals are not affected."
		),
		"reject_chat_end_after_active": (
			ios: "accept",
			reason: "stale row, pending the r3 vector split: since Peter 2026-12-09 (protocol 5A F7) a voice_end_v1 of an active call is handed over when the sender is the other party, the ids match, to is this account and the window holds. This row meets all four, so iOS accepts it. Remove this line when the row is split."
		),
	]

	override func setUp() {
		super.setUp()
		BeamioVoiceV4CallStage.clear()
	}

	override func tearDown() {
		BeamioVoiceV4CallStage.clear()
		super.tearDown()
	}

	private func load() throws -> (Data, [String: Any]) {
		let url = try XCTUnwrap(
			Bundle.module.url(forResource: "non-offer-admission-shared", withExtension: "json", subdirectory: "voice-v4/vectors/wire"),
			"bundled voice-v4/vectors/wire/non-offer-admission-shared.json"
		)
		let data = try Data(contentsOf: url)
		let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
		return (data, root)
	}

	private func int64Value(_ value: Any?) -> Int64? {
		(value as? NSNumber)?.int64Value
	}

	private func digest(_ data: Data) -> String {
		SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
	}

	func testTheBundledVectorIsTheAndroidBytes() throws {
		let (data, root) = try load()
		XCTAssertEqual(digest(data), Self.expectedSHA256, "the bundled copy is the Android 6b1d7af file, byte for byte")
		let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
		XCTAssertEqual(cases.count, 32)
	}

	/// The whole layer walk. Disagreements are collected by case id; the set must equal the listed differences exactly.
	func testEveryCaseAgreesExceptTheListedDifferences() throws {
		let (_, root) = try load()
		let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
		let localEoa = try XCTUnwrap(root["localEoa"] as? String)
		let nowMs = try XCTUnwrap(int64Value(root["nowMs"]))
		var disagreeing: [String: String] = [:]
		for row in cases {
			let id = try XCTUnwrap(row["id"] as? String)
			let layer = try XCTUnwrap(row["layer"] as? String)
			switch layer {
			case "sdk_inbound_discard":
				// the discard boolean of the vector, against the chat-line guard (the same function the module applies to inbound lines)
				let plaintext = try XCTUnwrap(row["plaintext"] as? String, id)
				let expectDiscard = try XCTUnwrap((row["discard"] as? NSNumber)?.boolValue, id)
				let discard = BeamioVoiceMailboxGuard.refusesChatText(plaintext)
				if discard != expectDiscard {
					disagreeing[id] = discard ? "discard=true" : "discard=false"
				}
			case "host_accept":
				// verdict only (accept or reject); the failure code is not compared
				let expect = try XCTUnwrap(row["expect"] as? String, id)
				let offer = try XCTUnwrap(row["offer"] as? [String: Any], id)
				let accept = try XCTUnwrap(row["accept"] as? [String: Any], id)
				let accepted = BeamioVoiceV4.verifyAccept(accept, offer: offer, recipient: localEoa, nowMs: nowMs)
				if accepted != (expect == "accept") {
					disagreeing[id] = accepted ? "accept" : "reject"
				}
			case "sdk_inbound":
				// the admission gate, with the call stage that the Android test sets up before each case
				let expect = try XCTUnwrap(row["expect"] as? String, id)
				let inner = (row["accept"] as? [String: Any]) ?? (row["signal"] as? [String: Any]) ?? [:]
				XCTAssertFalse(inner.isEmpty, "\(id): an accept or a signal body")
				let offer = row["offer"] as? [String: Any]
				let outerFrom = (row["outerFrom"] as? String) ?? (inner["from"] as? String) ?? ""
				BeamioVoiceV4CallStage.clear()
				let innerType = inner["type"] as? String ?? ""
				if let offer, !innerType.hasPrefix("voice_call_accept"),
				   let callId = offer["callId"] as? String, let sessionId = offer["sessionId"] as? String,
				   let expiresAt = int64Value(offer["expiresAt"]) {
					// the other party of the call: the offer's sender when this account is the callee, else its recipient (F7 sender check)
					let offerFrom = (offer["from"] as? String) ?? ""
					let peer = offerFrom.lowercased() == localEoa.lowercased() ? ((offer["to"] as? String) ?? "") : offerFrom
					BeamioVoiceV4CallStage.retain(callId: callId, sessionId: sessionId, expiresAt: expiresAt, owner: localEoa, peer: peer)
				}
				if (row["callStageActive"] as? NSNumber)?.boolValue == true, let offer,
				   let callId = offer["callId"] as? String, let sessionId = offer["sessionId"] as? String {
					BeamioVoiceV4CallStage.markActive(callId: callId, sessionId: sessionId)
				}
				let code = BeamioVoiceV4InboundAdmission.admit(inner, outerFrom: outerFrom, localEoa: localEoa, nowMs: nowMs)
				let iosText = code.map { "reject(\($0))" } ?? "accept"
				let vectorText = expect == "accept" ? "accept" : "reject(\(row["failureCode"] as? String ?? "?"))"
				if iosText != vectorText {
					disagreeing[id] = iosText
				}
			default:
				XCTFail("\(id): an unknown layer \(layer)")
			}
		}
		let listed = Self.knownDifferences.mapValues { $0.ios }
		XCTAssertEqual(
			disagreeing, listed,
			"the disagreements must be exactly the listed ones (a listed case that agrees is a stale list; any other disagreement is new)"
		)
	}

	/// The reason of the known signal control: the shape rule refuses the incomplete object only. Compliant V4 signals of the vector are kept.
	func testCompliantSignalsOfTheVectorAreKeptByTheDiscardGuard() throws {
		let (_, root) = try load()
		let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
		var checked = 0
		for row in cases where (row["layer"] as? String) == "sdk_inbound" && (row["expect"] as? String) == "accept" {
			let id = try XCTUnwrap(row["id"] as? String)
			let inner = (row["accept"] as? [String: Any]) ?? (row["signal"] as? [String: Any]) ?? [:]
			let text = String(decoding: try JSONSerialization.data(withJSONObject: inner, options: [.sortedKeys]), as: UTF8.self)
			XCTAssertFalse(BeamioVoiceMailboxGuard.refusesChatText(text), "\(id): a compliant signal is kept by the discard guard")
			checked += 1
		}
		XCTAssertEqual(checked, 6, "the six accepted sdk_inbound cases of the vector")
	}
}
