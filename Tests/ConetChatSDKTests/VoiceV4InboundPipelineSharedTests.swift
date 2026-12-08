import CryptoKit
import Foundation
import XCTest
@testable import ConetChatSDK

/// The shared inbound pipeline vector (Android 594f5ca, byte copy under Resources/voice-v4/vectors/wire), read case by case through the iOS
/// routing of a verified frame. Each case states admitted, deliver and diagnostic, and every case must agree; there is no list of known
/// differences. The iOS routing has no single decision function, so this test composes the steps the module runs, in the module's order:
/// the whole-line guard, the call signal of the signed text, the voice admission, and the call-control gate. Synthetic values only.
final class VoiceV4InboundPipelineSharedTests: XCTestCase {
	static let expectedSHA256 = "78abdf810fcfb44b3e84b8308a89c6781b20b5ad082a8c9e1fb03b13e87acae9"

	private struct Outcome {
		var admitted: Bool
		/// type, callId, sessionId, from, when the control is delivered
		var deliver: [String]?
		var diagnostic: String
	}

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
			Bundle.module.url(forResource: "inbound-pipeline-shared", withExtension: "json", subdirectory: "voice-v4/vectors/wire"),
			"bundled voice-v4/vectors/wire/inbound-pipeline-shared.json"
		)
		let data = try Data(contentsOf: url)
		let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
		return (data, root)
	}

	private func digest(_ data: Data) -> String {
		SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
	}

	/// One frame through the routing, in the module's order.
	private func decide(plaintext: String, signer: String, localEoa: String, nowMs: Int64) -> Outcome {
		if BeamioVoiceMailboxGuard.refusesChatText(plaintext) {
			return Outcome(admitted: false, deliver: nil, diagnostic: "discard")
		}
		let hit = BeamioConetChatModule.signedCallSignalHit(plaintext: plaintext)
		if let hit, !BeamioConetChatModule.admitsVerifiedVoiceInbound(
			hit: hit, recoveredFrom: signer, recipientEoa: localEoa, nowMs: nowMs
		) {
			let code = BeamioVoiceV4InboundAdmission.admit(hit.object, outerFrom: signer, localEoa: localEoa, nowMs: nowMs) ?? "refused"
			return Outcome(admitted: false, deliver: nil, diagnostic: code)
		}
		switch BeamioConetChatCallControl.judge(plaintext: plaintext, signer: signer, hit: hit) {
		case .deliver(let type, let callId, let sessionId, let from):
			return Outcome(admitted: true, deliver: [type, callId, sessionId, from], diagnostic: "deliver")
		case .drop(let reason):
			return Outcome(admitted: true, deliver: nil, diagnostic: reason)
		}
	}

	func testTheBundledVectorIsTheAndroidBytes() throws {
		let (data, root) = try load()
		XCTAssertEqual(digest(data), Self.expectedSHA256, "the bundled copy is the Android 594f5ca file, byte for byte")
		XCTAssertEqual((root["cases"] as? [[String: Any]])?.count, 18)
	}

	func testEveryCaseAgreesWithTheVector() throws {
		let (_, root) = try load()
		let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
		var mismatches: [String] = []
		for row in cases {
			let id = try XCTUnwrap(row["id"] as? String)
			let plaintext = try XCTUnwrap(row["plaintext"] as? String, id)
			let signer = try XCTUnwrap(row["recoveredSigner"] as? String, id)
			let localEoa = try XCTUnwrap(row["localEoa"] as? String, id)
			let nowMs = try XCTUnwrap((row["nowMs"] as? NSNumber)?.int64Value, id)
			BeamioVoiceV4CallStage.clear()
			if let retain = row["retain"] as? [String: Any] {
				BeamioVoiceV4CallStage.retain(
					callId: try XCTUnwrap(retain["callId"] as? String, id),
					sessionId: try XCTUnwrap(retain["sessionId"] as? String, id),
					expiresAt: try XCTUnwrap((retain["expiresAt"] as? NSNumber)?.int64Value, id),
					owner: localEoa
				)
			}
			let expect = try XCTUnwrap(row["expect"] as? [String: Any], id)
			let wantAdmitted = try XCTUnwrap((expect["admitted"] as? NSNumber)?.boolValue, id)
			let wantDiagnostic = try XCTUnwrap(expect["diagnostic"] as? String, id)
			var wantDeliver: [String]?
			if let d = expect["deliver"] as? [String: Any] {
				wantDeliver = [
					try XCTUnwrap(d["type"] as? String, id),
					try XCTUnwrap(d["callId"] as? String, id),
					try XCTUnwrap(d["sessionId"] as? String, id),
					try XCTUnwrap(d["from"] as? String, id),
				]
			}
			let got = decide(plaintext: plaintext, signer: signer, localEoa: localEoa, nowMs: nowMs)
			if got.admitted != wantAdmitted || got.deliver != wantDeliver || got.diagnostic != wantDiagnostic {
				mismatches.append(
					"\(id): ios admitted=\(got.admitted) deliver=\(got.deliver ?? []) diagnostic=\(got.diagnostic); " +
					"vector admitted=\(wantAdmitted) deliver=\(wantDeliver ?? []) diagnostic=\(wantDiagnostic)"
				)
			}
		}
		XCTAssertEqual(mismatches, [], "every case agrees with the vector")
	}
}
