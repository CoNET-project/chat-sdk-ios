import Foundation
import XCTest
@testable import ConetChatSDK

// A single audio file picked from the files and uploaded as kind "voice" is still a plain file message (file_message_v1, no mediaKind).
// These cases pin that both guards let it through (direct chat line and signed envelope), that history files it as a file, and that the
// guards still refuse the same line once a media field is added. Synthetic data only.
final class VoiceAudioFileMessageTests: XCTestCase {
	private typealias Guard = BeamioVoiceMailboxGuard

	private let sendId = "5f0c6a52-2b8e-4d1a-9c3e-7a1b2c3d4e5f"
	private let me = "0x" + String(repeating: "a", count: 40)
	private let peer = "0x" + String(repeating: "b", count: 40)

	/// The file message the PWA builds for one picked audio file: no mediaKind, the one-file manifest.
	private func audioFileMessage(extra: [String: Any] = [:]) -> [String: Any] {
		var fm: [String: Any] = [
			"type": "file_message_v1", "mime": "audio/mp4",
			"key": Data(repeating: 1, count: 32).base64EncodedString(),
			"iv": Data(repeating: 2, count: 12).base64EncodedString(),
			"fragmentHash": "0x" + String(repeating: "ab", count: 32),
			"count": 1, "sizeBytes": 4096, "name": "a.m4a",
			"files": [["name": "a.m4a", "sizeBytes": 4096]],
		]
		for (key, value) in extra { fm[key] = value }
		return fm
	}

	private func chatLine(_ fm: [String: Any]) -> String {
		json(["sendId": sendId, "from": "me", "text": "", "createdAt": 1_796_256_001_000, "fileMessage": fm])
	}

	/// The signed envelope the page sends around a chat line: the line is the JSON string in `text`.
	private func envelope(_ line: String) -> String {
		json(["timestamp": 1_796_256_001_000, "from": me, "signMessage": "0x" + String(repeating: "c", count: 130), "text": line])
	}

	private func json(_ object: [String: Any]) -> String {
		String(data: try! JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]), encoding: .utf8)!
	}

	func testTheDirectAudioFileLineIsLetThroughByTheMailboxGuard() {
		XCTAssertFalse(Guard.refusesChatText(chatLine(audioFileMessage())), "a plain single audio file, no mediaKind")
	}

	func testTheSignedEnvelopeOfTheAudioFileLineIsLetThroughByTheMailboxGuard() {
		XCTAssertFalse(Guard.refusesChatText(envelope(chatLine(audioFileMessage()))), "the same file inside the signed envelope")
	}

	func testTheSameAudioFileWithAMediaFieldIsStillRefused() {
		// Negative control: the guard is not loosened; a media field beside the file keeps the line refused, in both forms.
		XCTAssertTrue(Guard.refusesChatText(chatLine(audioFileMessage(extra: ["mediaKind": "audio"]))), "a mediaKind outside image, video and pdf")
		XCTAssertTrue(Guard.refusesChatText(chatLine(audioFileMessage(extra: ["frameId": "f1"]))), "a frame id inside the file")
		XCTAssertTrue(Guard.refusesChatText(envelope(chatLine(audioFileMessage(extra: ["blob": "x"])))), "a blob inside the envelope form")
	}

	func testTheOutgoingGuardAllowsTheAudioFileLine() {
		let payload = chatLine(audioFileMessage())
		XCTAssertNil(BeamioVoiceV4OutgoingGuard.live.check(payload: payload, localEoa: me, targetEoa: peer, nowMs: 1_796_256_001_000),
		             "a file message is not a voice signal and passes the outgoing guard")
		XCTAssertNil(BeamioVoiceV4OutgoingGuard.live.check(payload: envelope(payload), localEoa: me, targetEoa: peer, nowMs: 1_796_256_001_000),
		             "the signed envelope form passes the outgoing guard")
	}

	func testHistoryFilesTheAudioFileAsAFile() {
		let parsed = BeamioChatMediaBody.classify(Data(chatLine(audioFileMessage()).utf8))
		XCTAssertEqual(parsed.kind, .file, "without mediaKind the history class is file, never voice")
		XCTAssertEqual(parsed.manifest?.name, "a.m4a")
	}
}
