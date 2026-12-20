import Foundation
import XCTest
@testable import ConetChatSDK

// chatFileUpload lanes: the voice lane and the pdf and video lane of one ChatFileDocument. Synthetic bytes only; no body reaches
// the finish step, so no upload request is built, and the module's own lane choice (ChatFileDocument.lane(for:)) is the one under test.
final class ChatVoiceLaneTests: XCTestCase {
	private let owner = "0x" + String(repeating: "a", count: 40)
	private let peer = "0x" + String(repeating: "b", count: 40)
	private let head = "data:application/octet-stream;base64,"
	private let chunkSize = 32768

	private func makePayload(minBytes: Int, seed: UInt8) -> Data {
		var n = minBytes
		while true {
			let bytes = (0..<n).map { UInt8(truncatingIfNeeded: Int(seed) &+ $0 &* 31) }
			let text = Data((head + Data(bytes).base64EncodedString()).utf8)
			if text.count % 3 == 1 { return text }
			n += 1
		}
	}

	private func digest(_ data: Data) -> String {
		"0x" + BeamioNativeEthSigner.keccak256(Array(data)).map { String(format: "%02x", $0) }.joined()
	}

	private func chunksOf(_ payload: Data) -> [(offset: Int, data: String)] {
		var out: [(offset: Int, data: String)] = []
		var off = 0
		while off < payload.count {
			let end = min(payload.count, off + chunkSize)
			out.append((off, payload.subdata(in: off..<end).base64EncodedString()))
			off = end
		}
		return out
	}

	private func body(_ op: String, kind: String? = "voice", total: Int, digest: String, reqId: Int,
	                  uploadId: String, offset: Int? = nil, data: String? = nil) -> [String: Any] {
		var b: [String: Any] = [
			"type": ChatFileUpload.name, "op": op, "uploadId": uploadId, "owner": owner, "peer": peer,
			"total": total, "digest": digest, "reqId": reqId,
		]
		if let kind { b["kind"] = kind }
		if let offset { b["offset"] = offset }
		if let data { b["data"] = data }
		return b
	}

	/// Sends one body to a lane the way the module does, and waits for its answer. A refusal answers nil.
	private func send(_ doc: ChatImageDocument, _ b: [String: Any]) -> [String: Any]? {
		let sem = DispatchSemaphore(value: 0)
		var got: [String: Any]?
		var replied = false
		doc.process(b, account: owner, current: { true }, sign: { "0x" + String(repeating: "1", count: 130) }) { r in
			got = r
			replied = true
			sem.signal()
		}
		_ = sem.wait(timeout: .now() + 5)
		return replied ? got : nil
	}

	private func sendVia(_ file: ChatFileDocument, _ b: [String: Any]) -> [String: Any]? {
		send(file.lane(for: b), b)
	}

	// MARK: routing

	func testOnlyTheExactVoiceStringTakesTheVoiceLane() {
		let file = ChatFileDocument()
		XCTAssertTrue(file.lane(for: ["kind": "voice"]) === file.voiceDocument)
		XCTAssertFalse(file.lane(for: ["kind": "voice"]) === file.document)
		let others: [Any] = ["pdf", "video", "Voice", "VOICE", "audio", "voice ", ""]
		for other in others {
			XCTAssertTrue(file.lane(for: ["kind": other]) === file.document, "\(other) takes the pdf and video lane, which refuses it")
		}
		XCTAssertTrue(file.lane(for: [:]) === file.document, "a missing kind takes the pdf and video lane")
		XCTAssertTrue(file.lane(for: ["kind": 5]) === file.document, "a non-string kind takes the pdf and video lane")
		XCTAssertTrue(file.lane(for: ["kind": NSNull()]) === file.document, "a null kind takes the pdf and video lane")
	}

	func testAVoiceBodyOnThePdfLaneIsRefusedAndAPdfBodyOnTheVoiceLaneIsRefused() {
		let file = ChatFileDocument()
		let d = digest(Data("x".utf8))
		XCTAssertNil(send(file.document, body("begin", kind: "voice", total: 1, digest: d, reqId: 1, uploadId: String(repeating: "1", count: 32))))
		XCTAssertNil(send(file.voiceDocument, body("begin", kind: "pdf", total: 1, digest: d, reqId: 2, uploadId: String(repeating: "2", count: 32))))
	}

	// MARK: the two lanes run side by side

	func testVoiceAndPdfInterleavedBothAcceptTheirOwnSlices() {
		let file = ChatFileDocument()
		let pdf = makePayload(minBytes: 40000, seed: 41)
		let voice = makePayload(minBytes: 40000, seed: 42)
		let pd = digest(pdf), vd = digest(voice)
		let pdfId = String(repeating: "3", count: 32), voiceId = String(repeating: "4", count: 32)
		let pc = chunksOf(pdf), vc = chunksOf(voice)
		XCTAssertEqual(sendVia(file, body("begin", kind: "pdf", total: pdf.count, digest: pd, reqId: 1, uploadId: pdfId))?["received"] as? Int, 0)
		XCTAssertEqual(sendVia(file, body("begin", kind: "voice", total: voice.count, digest: vd, reqId: 2, uploadId: voiceId))?["received"] as? Int, 0)
		XCTAssertEqual(sendVia(file, body("chunk", kind: "pdf", total: pdf.count, digest: pd, reqId: 3, uploadId: pdfId, offset: pc[0].offset, data: pc[0].data))?["received"] as? Int, 32768)
		XCTAssertEqual(sendVia(file, body("chunk", kind: "voice", total: voice.count, digest: vd, reqId: 4, uploadId: voiceId, offset: vc[0].offset, data: vc[0].data))?["received"] as? Int, 32768)
		XCTAssertEqual(sendVia(file, body("chunk", kind: "pdf", total: pdf.count, digest: pd, reqId: 5, uploadId: pdfId, offset: pc[1].offset, data: pc[1].data))?["received"] as? Int, pdf.count)
		XCTAssertEqual(sendVia(file, body("chunk", kind: "voice", total: voice.count, digest: vd, reqId: 6, uploadId: voiceId, offset: vc[1].offset, data: vc[1].data))?["received"] as? Int, voice.count)
	}

	func testASecondVoiceBeginOnTheLaneIsRefused() {
		let file = ChatFileDocument()
		let d = digest(Data("x".utf8))
		XCTAssertEqual(sendVia(file, body("begin", kind: "voice", total: 1, digest: d, reqId: 10, uploadId: String(repeating: "5", count: 32)))?["received"] as? Int, 0)
		XCTAssertNil(sendVia(file, body("begin", kind: "voice", total: 1, digest: d, reqId: 11, uploadId: String(repeating: "6", count: 32))))
	}

	func testVoiceCancelLeavesAPdfInFlight() {
		let file = ChatFileDocument()
		let pdf = makePayload(minBytes: 40000, seed: 43)
		let pd = digest(pdf)
		let pc = chunksOf(pdf)
		let pdfId = String(repeating: "7", count: 32), voiceId = String(repeating: "8", count: 32)
		_ = sendVia(file, body("begin", kind: "pdf", total: pdf.count, digest: pd, reqId: 20, uploadId: pdfId))
		_ = sendVia(file, body("chunk", kind: "pdf", total: pdf.count, digest: pd, reqId: 21, uploadId: pdfId, offset: pc[0].offset, data: pc[0].data))
		XCTAssertEqual(sendVia(file, body("begin", kind: "voice", total: 1, digest: pd, reqId: 22, uploadId: voiceId))?["received"] as? Int, 0)
		XCTAssertEqual(sendVia(file, body("cancel", kind: "voice", total: 1, digest: pd, reqId: 23, uploadId: voiceId))?["received"] as? Int, 0)
		XCTAssertNotNil(sendVia(file, body("chunk", kind: "pdf", total: pdf.count, digest: pd, reqId: 24, uploadId: pdfId, offset: pc[1].offset, data: pc[1].data)),
		                "the pdf in flight still takes its second slice after the voice cancel")
	}

	func testPdfCancelLeavesAVoiceInFlight() {
		let file = ChatFileDocument()
		let voice = makePayload(minBytes: 40000, seed: 44)
		let vd = digest(voice)
		let vc = chunksOf(voice)
		let voiceId = String(repeating: "9", count: 32), pdfId = String(repeating: "a", count: 32)
		_ = sendVia(file, body("begin", kind: "voice", total: voice.count, digest: vd, reqId: 30, uploadId: voiceId))
		_ = sendVia(file, body("chunk", kind: "voice", total: voice.count, digest: vd, reqId: 31, uploadId: voiceId, offset: vc[0].offset, data: vc[0].data))
		XCTAssertEqual(sendVia(file, body("begin", kind: "pdf", total: 1, digest: vd, reqId: 32, uploadId: pdfId))?["received"] as? Int, 0)
		XCTAssertEqual(sendVia(file, body("cancel", kind: "pdf", total: 1, digest: vd, reqId: 33, uploadId: pdfId))?["received"] as? Int, 0)
		XCTAssertNotNil(sendVia(file, body("chunk", kind: "voice", total: voice.count, digest: vd, reqId: 34, uploadId: voiceId, offset: vc[1].offset, data: vc[1].data)),
		                "the voice in flight still takes its second slice after the pdf cancel")
	}

	func testReqIdDedupeIsPerLane() {
		let file = ChatFileDocument()
		let d = digest(Data("x".utf8))
		XCTAssertEqual(sendVia(file, body("begin", kind: "voice", total: 1, digest: d, reqId: 50, uploadId: String(repeating: "b", count: 32)))?["received"] as? Int, 0)
		XCTAssertEqual(sendVia(file, body("cancel", kind: "voice", total: 1, digest: d, reqId: 51, uploadId: String(repeating: "b", count: 32)))?["received"] as? Int, 0)
		XCTAssertNil(sendVia(file, body("begin", kind: "voice", total: 1, digest: d, reqId: 50, uploadId: String(repeating: "c", count: 32))),
		             "a reqId already used on the voice lane is refused there")
		XCTAssertEqual(sendVia(file, body("begin", kind: "pdf", total: 1, digest: d, reqId: 50, uploadId: String(repeating: "d", count: 32)))?["received"] as? Int, 0,
		               "the same reqId on the pdf lane is a separate set")
	}

	func testInvalidateSilencesBothLanesWithoutLateAnswers() {
		let file = ChatFileDocument()
		let voice = makePayload(minBytes: 40000, seed: 45)
		let pdf = makePayload(minBytes: 40000, seed: 46)
		let vd = digest(voice), pd = digest(pdf)
		let vc = chunksOf(voice), pc = chunksOf(pdf)
		let voiceId = String(repeating: "e", count: 32), pdfId = String(repeating: "f", count: 32)
		_ = sendVia(file, body("begin", kind: "voice", total: voice.count, digest: vd, reqId: 60, uploadId: voiceId))
		_ = sendVia(file, body("begin", kind: "pdf", total: pdf.count, digest: pd, reqId: 61, uploadId: pdfId))
		file.invalidate()
		XCTAssertNil(sendVia(file, body("chunk", kind: "voice", total: voice.count, digest: vd, reqId: 62, uploadId: voiceId, offset: vc[0].offset, data: vc[0].data)))
		XCTAssertNil(sendVia(file, body("chunk", kind: "pdf", total: pdf.count, digest: pd, reqId: 63, uploadId: pdfId, offset: pc[0].offset, data: pc[0].data)))
	}
}
