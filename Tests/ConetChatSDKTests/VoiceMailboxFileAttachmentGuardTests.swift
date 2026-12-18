import XCTest
@testable import ConetChatSDK

/// Mailbox guard (v109 section 122): the mailbox guard lets one legal chat file attachment through (a picture, a video or a pdf, exactly one file),
/// still refuses live media and call signals, and logs a refused inbound line by its type name only. Synthetic data only.
final class VoiceMailboxFileAttachmentGuardTests: XCTestCase {
	private typealias Guard = BeamioVoiceMailboxGuard

	private let sendId = "5f0c6a52-2b8e-4d1a-9c3e-7a1b2c3d4e5f"

	/// The file message the PWA builds for one file (src/utils/chatFileMessage.ts, encryptChatFiles).
	private func fileMessage(kind: String, mime: String, name: String = "clip.mp4", extra: [String: Any] = [:]) -> [String: Any] {
		var fm: [String: Any] = [
			"type": "file_message_v1", "mediaKind": kind, "mime": mime,
			"key": Data(repeating: 1, count: 32).base64EncodedString(),
			"iv": Data(repeating: 2, count: 12).base64EncodedString(),
			"fragmentHash": "0x" + String(repeating: "ab", count: 32),
			"count": 1, "sizeBytes": 4096, "name": name,
			"files": [["name": name, "sizeBytes": 4096]],
		]
		for (key, value) in extra { fm[key] = value }
		return fm
	}

	/// The chat line of the PWA: sendId, from me, empty text, createdAt and the fileMessage.
	private func chatLine(_ fm: [String: Any]) -> String {
		json(["sendId": sendId, "from": "me", "text": "", "createdAt": 1_796_256_001_000, "fileMessage": fm])
	}

	private func json(_ object: [String: Any]) -> String {
		String(data: try! JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]), encoding: .utf8)!
	}

	func testASingleVideoAttachmentIsLetThrough() {
		XCTAssertFalse(Guard.refusesChatText(chatLine(fileMessage(kind: "video", mime: "video/mp4"))))
		XCTAssertFalse(Guard.refusesChatText(chatLine(fileMessage(kind: "video", mime: "video/quicktime; codecs=avc1",
		                                                          extra: ["width": 1280, "height": 720]))))
		XCTAssertFalse(Guard.refusesChatText(chatLine(fileMessage(kind: "video", mime: "video/mp4",
		                                                          extra: ["previewName": ".clip.mp4.preview.jpg"]))))
	}

	func testASinglePdfAttachmentIsLetThrough() {
		XCTAssertFalse(Guard.refusesChatText(chatLine(fileMessage(kind: "pdf", mime: "application/pdf", name: "contract.pdf"))))
		XCTAssertFalse(Guard.refusesChatText(chatLine(fileMessage(kind: "pdf", mime: "application/octet-stream", name: "contract.PDF"))))
	}

	func testTheSingleImageStillGoesThrough() {
		XCTAssertFalse(Guard.refusesChatText(chatLine(fileMessage(kind: "image", mime: "image/png", name: "photo.png"))))
	}

	func testMoreThanOneAttachmentIsRefused() {
		var video = fileMessage(kind: "video", mime: "video/mp4")
		video["count"] = 2
		video["files"] = [["name": "clip.mp4", "sizeBytes": 4096], ["name": "b.mp4", "sizeBytes": 10]]
		XCTAssertTrue(Guard.refusesChatText(chatLine(video)), "two videos")
		var pdf = fileMessage(kind: "pdf", mime: "application/pdf", name: "a.pdf")
		pdf["count"] = 2
		pdf["files"] = [["name": "a.pdf", "sizeBytes": 4096], ["name": "b.pdf", "sizeBytes": 10]]
		XCTAssertTrue(Guard.refusesChatText(chatLine(pdf)), "two pdfs")
	}

	func testIllegalFormatsAreRefused() {
		let cases: [(String, [String: Any])] = [
			("video with a text mime", fileMessage(kind: "video", mime: "text/plain")),
			("pdf with a video mime", fileMessage(kind: "pdf", mime: "video/mp4", name: "clip.mp4")),
			("pdf octet-stream on a non-pdf name", fileMessage(kind: "pdf", mime: "application/octet-stream", name: "contract.bin")),
			("unknown kind", fileMessage(kind: "audio", mime: "audio/mp4")),
			("zero size", fileMessage(kind: "video", mime: "video/mp4", extra: ["sizeBytes": 0])),
			("file name differs from the entry", fileMessage(kind: "video", mime: "video/mp4", extra: ["files": [["name": "other.mp4", "sizeBytes": 4096]]])),
			("short fragment hash", fileMessage(kind: "video", mime: "video/mp4", extra: ["fragmentHash": "abcd"])),
			("a media field beside the manifest", fileMessage(kind: "video", mime: "video/mp4", extra: ["frameId": "f1"])),
		]
		for (label, fm) in cases {
			XCTAssertTrue(Guard.refusesChatText(chatLine(fm)), label)
		}
		let badId = json(["sendId": "not-a-uuid", "from": "me", "text": "", "createdAt": 1_796_256_001_000,
		                  "fileMessage": fileMessage(kind: "video", mime: "video/mp4")])
		XCTAssertTrue(Guard.refusesChatText(badId), "sendId is not a UUID")
	}

	func testLiveMediaAndCallSignalsAreStillRefused() {
		// a live frame: media fields beside the chat keys are not a chat attachment
		let frame = json(["sendId": sendId, "from": "me", "text": "", "createdAt": 1_796_256_001_000,
		                  "fileMessage": fileMessage(kind: "video", mime: "video/mp4"), "frame": "AAAA"])
		XCTAssertTrue(Guard.refusesChatText(frame), "chat line with a frame")
		XCTAssertTrue(Guard.refusesChatText(json(["type": "voice_video_frame", "mediaKind": "video", "frameId": "f1", "frame": "AAAA"])), "live frame")
		XCTAssertTrue(Guard.refusesChatText(json(["type": "voice_call_offer_v1", "mediaKind": "video", "callId": "c"])), "call offer")
		XCTAssertTrue(Guard.refusesCommand(["command": "voice_media_frame", "mediaKind": "video"]), "router command")
	}

	func testTheRefusalLogNamesTheTypeOnly() {
		let secret = "SECRET-BODY-0x1234"
		let frame = json(["type": "voice_video_frame", "mediaKind": "video", "frame": secret])
		XCTAssertEqual(Guard.refusedTypeName(frame), "voice_video_frame")
		let envelope = json(["timestamp": 1, "from": "0x" + String(repeating: "a", count: 40),
		                     "signMessage": "0x" + String(repeating: "b", count: 130),
		                     "text": json(["type": "voice_offer_store", "callId": secret])])
		XCTAssertEqual(Guard.refusedTypeName(envelope), "voice_offer_store")
		XCTAssertEqual(Guard.refusedTypeName(json(["type": "voice bad \(secret)"])), "unnamed")
		XCTAssertEqual(Guard.refusedTypeName("not json \(secret)"), "unparsed")
		XCTAssertFalse(Guard.refusedTypeName(frame).contains(secret))
	}

	/// MIME rule, limited to what the PWA producer can emit: the PWA marks video by the prefix `video/` on the raw type (chatFileMessage.ts), so any such type is a video.
	func testAVideoTypeWithThePrefixIsLetThroughAsThePwaProducesIt() {
		XCTAssertFalse(Guard.refusesChatText(chatLine(fileMessage(kind: "video", mime: "video/x-unknown"))))
		XCTAssertFalse(Guard.refusesChatText(chatLine(fileMessage(kind: "video", mime: "video/x-foo-bar", name: "clip.bin"))))
	}

	/// The PWA marks pdf by `application/pdf` or by a `.pdf` name, and keeps the raw type. So a `.pdf` name with any non-empty type is producible.
	func testAPdfNameWithAnyTypeIsLetThroughAsThePwaProducesIt() {
		XCTAssertFalse(Guard.refusesChatText(chatLine(fileMessage(kind: "pdf", mime: "text/plain", name: "report.pdf"))))
		XCTAssertFalse(Guard.refusesChatText(chatLine(fileMessage(kind: "pdf", mime: "application/octet-stream", name: "report.pdf"))))
		XCTAssertFalse(Guard.refusesChatText(chatLine(fileMessage(kind: "pdf", mime: "application/pdf", name: "report.bin"))))
	}

	/// What the PWA cannot produce is refused: an upper-case prefix (its check is case sensitive), an empty pdf type on a non-pdf name.
	func testAMimeThePwaCannotProduceIsRefused() {
		XCTAssertTrue(Guard.refusesChatText(chatLine(fileMessage(kind: "video", mime: "Video/MP4"))), "upper case prefix")
		XCTAssertTrue(Guard.refusesChatText(chatLine(fileMessage(kind: "pdf", mime: "", name: "report.pdf"))), "empty type")
		XCTAssertTrue(Guard.refusesChatText(chatLine(fileMessage(kind: "pdf", mime: "text/plain", name: "report.txt"))), "pdf kind without a pdf name")
	}
}
