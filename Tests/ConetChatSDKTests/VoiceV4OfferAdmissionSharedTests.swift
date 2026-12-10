import CryptoKit
import Foundation
import XCTest
@testable import ConetChatSDK

/// Shared offer-admission vectors from Android (`offer-admission-shared.json`).
/// Bytes must stay identical (sha256 `a31a96a0…26bf985`). Assert accept/reject, and when
/// `failureCode` is present assert the same early code as Android (/).
final class VoiceV4OfferAdmissionSharedTests: XCTestCase {
	private var nodeWatch: BeamioGuardianNodeWatch!
	static let expectedSHA256 =
		"a31a96a0692434dd02d9731ebbf2efbeaa2243be96a88b13c4d1379aa26bf985"

	override func setUp() {
		super.setUp()
		// Shared positive offers carry cv/cV.relayArmor; seed the infra table like Android VoiceV4RelayTestFixtures.
		nodeWatch = VoiceV4R7RelayFixture.install((try? VoiceV4R7RelayFixture.infrastructureNodes()) ?? [])
	}

	override func tearDown() {
		nodeWatch = nil
		super.tearDown()
	}

	private func sharedRoot() throws -> (url: URL, data: Data, json: [String: Any]) {
		// Load from the SPM test-bundle copy (sim host cannot read ~/Downloads via #filePath).
		let url = try XCTUnwrap(
			Bundle.module.url(
				forResource: "offer-admission-shared",
				withExtension: "json",
				subdirectory: "voice-v4/vectors/wire"
			),
			"bundled voice-v4/vectors/wire/offer-admission-shared.json"
		)
		let data = try Data(contentsOf: url)
		let json = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
		return (url, data, json)
	}

	func testSharedVectorBytesMatchAndroid() throws {
		let (_, data, _) = try sharedRoot()
		XCTAssertEqual(data.count, 33_699)
		let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
		XCTAssertEqual(digest, Self.expectedSHA256)
	}

	private func nowMs(from root: [String: Any]) throws -> Int64 {
		if let n = root["nowMs"] as? Int64 { return n }
		if let n = root["nowMs"] as? Int { return Int64(n) }
		if let n = root["nowMs"] as? NSNumber { return n.int64Value }
		throw XCTSkip("nowMs missing")
	}

	func testSharedOfferAdmissionVectorsMatchExpectedAcceptOrReject() throws {
		let (_, _, root) = try sharedRoot()
		let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
		let localEoa = try XCTUnwrap(root["localEoa"] as? String)
		let nowMs = try nowMs(from: root)
		XCTAssertEqual(cases.count, 6)
		for caseRow in cases {
			let id = try XCTUnwrap(caseRow["id"] as? String)
			let expect = try XCTUnwrap(caseRow["expect"] as? String)
			let offer = try XCTUnwrap(caseRow["offer"] as? [String: Any])
			let code = VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOfferFailureCode(offer, recipient: localEoa, nowMs: nowMs)
			let ok = code == nil
			switch expect {
			case "accept":
				XCTAssertTrue(ok, "\(id) should accept, got \(code ?? "nil")")
			case "reject":
				XCTAssertFalse(ok, "\(id) should reject")
				if let expectedCode = caseRow["failureCode"] as? String {
					XCTAssertEqual(code, expectedCode, "\(id) failureCode")
				}
			default:
				XCTFail("unknown expect \(expect) in \(id)")
			}
		}
	}

	func testCodecLineBreakRejects() throws {
		let (_, _, root) = try sharedRoot()
		let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
		let acceptCase = try XCTUnwrap(cases.first { ($0["id"] as? String) == "positive_v4_offer" })
		var offer = try XCTUnwrap(acceptCase["offer"] as? [String: Any])
		let localEoa = try XCTUnwrap(root["localEoa"] as? String)
		let nowMs = try nowMs(from: root)
		offer["codec"] = "opus\n"
		XCTAssertEqual(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOfferFailureCode(offer, recipient: localEoa, nowMs: nowMs), "codec")
		offer["codec"] = "opus\r"
		XCTAssertEqual(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOfferFailureCode(offer, recipient: localEoa, nowMs: nowMs), "codec")
		offer["codec"] = "opus"
		XCTAssertNil(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOfferFailureCode(offer, recipient: localEoa, nowMs: nowMs))
	}

	/// Envelope wrapper around an offer body so `admitsVerifiedVoiceInbound` / CallSignal can classify it.
	private func envelopePlaintext(offer: [String: Any], recoveredFrom: String) throws -> String {
		let offerData = try JSONSerialization.data(withJSONObject: offer)
		let offerText = String(decoding: offerData, as: UTF8.self)
		let envelope: [String: Any] = [
			"from": recoveredFrom,
			"text": offerText,
			"signMessage": "0x" + String(repeating: "ab", count: 65),
			"timestamp": 1,
		]
		let data = try JSONSerialization.data(withJSONObject: envelope)
		return String(decoding: data, as: UTF8.self)
	}

	func testHandleInboundOfferGateRejectsForgedInnerSig() throws {
		let (_, _, root) = try sharedRoot()
		let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
		let forged = try XCTUnwrap(cases.first { ($0["id"] as? String) == "reject_sig_not_from" })
		let offer = try XCTUnwrap(forged["offer"] as? [String: Any])
		let localEoa = try XCTUnwrap(root["localEoa"] as? String)
		let nowMs = try nowMs(from: root)
		let claimedFrom = try XCTUnwrap(offer["from"] as? String)
		XCTAssertEqual(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOfferFailureCode(offer, recipient: localEoa, nowMs: nowMs), "signature")
		let line = try envelopePlaintext(offer: offer, recoveredFrom: claimedFrom)
		XCTAssertFalse(
			BeamioConetChatModule.admitsVerifiedVoiceInbound(
				plaintext: line, recoveredFrom: claimedFrom, recipientEoa: localEoa, nowMs: nowMs
			),
			"forged inner offer sig must be dropped by handleInbound gate"
		)
	}

	func testHandleInboundOfferGateAcceptsPositiveSharedCase() throws {
		let (_, _, root) = try sharedRoot()
		let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
		let positive = try XCTUnwrap(cases.first { ($0["id"] as? String) == "positive_v4_offer" })
		let offer = try XCTUnwrap(positive["offer"] as? [String: Any])
		let localEoa = try XCTUnwrap(root["localEoa"] as? String)
		let nowMs = try nowMs(from: root)
		let claimedFrom = try XCTUnwrap(offer["from"] as? String)
		XCTAssertNil(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOfferFailureCode(offer, recipient: localEoa, nowMs: nowMs))
		let line = try envelopePlaintext(offer: offer, recoveredFrom: claimedFrom)
		XCTAssertTrue(
			BeamioConetChatModule.admitsVerifiedVoiceInbound(
				plaintext: line, recoveredFrom: claimedFrom, recipientEoa: localEoa, nowMs: nowMs
			)
		)
	}

	func testCallIdEqualsSessionIdRejectsWithIdentityCode() throws {
		let (_, _, root) = try sharedRoot()
		let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
		let row = try XCTUnwrap(cases.first { ($0["id"] as? String) == "reject_callId_eq_sessionId" })
		let offer = try XCTUnwrap(row["offer"] as? [String: Any])
		let localEoa = try XCTUnwrap(root["localEoa"] as? String)
		let nowMs = try nowMs(from: root)
		XCTAssertEqual(offer["callId"] as? String, offer["sessionId"] as? String)
		// Must fail as identity *before* signature — shared vector keeps a positive sig.
		XCTAssertEqual(
			VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOfferFailureCode(offer, recipient: localEoa, nowMs: nowMs),
			"identity"
		)
	}
}
