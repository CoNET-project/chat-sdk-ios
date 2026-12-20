import Foundation
import XCTest
@testable import ConetChatSDK

// chatFileUpload with kind "voice", at the engine level (file wire). Synthetic bytes only: every payload is generated here,
// nothing is read from disk, and the upload step is a stub closure or an exchange stub, so no request leaves the test process.
// The lane routing itself is covered in ChatVoiceLaneTests.swift. The voice lane uses Wire.voiceFile (kind "voice" only).
final class ChatVoiceUploadEngineTests: XCTestCase {
	private let owner = "0x" + String(repeating: "a", count: 40)
	private let peer = "0x" + String(repeating: "b", count: 40)
	private let head = "data:application/octet-stream;base64,"
	private let chunkSize = 32768

	/// A synthetic ciphertext data URL whose length is 1 modulo 3, so its transport base64 ends in "==".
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

	private func body(_ op: String, kind: String? = "voice", total: Int, digest: String, reqId: Int = 1,
	                  uploadId: String = String(repeating: "d", count: 32), owner: String? = nil, peer: String? = nil,
	                  offset: Int? = nil, data: String? = nil, extra: [String: Any] = [:]) -> [String: Any] {
		var b: [String: Any] = [
			"type": ChatFileUpload.name, "op": op, "uploadId": uploadId, "owner": owner ?? self.owner, "peer": peer ?? self.peer,
			"total": total, "digest": digest, "reqId": reqId,
		]
		if let kind { b["kind"] = kind }
		if let offset { b["offset"] = offset }
		if let data { b["data"] = data }
		for (k, v) in extra { b[k] = v }
		return b
	}

	private func engine() -> ChatImageUpload { ChatImageUpload(wire: .voiceFile) }

	private func run(_ e: ChatImageUpload, _ b: [String: Any], current: @escaping () -> Bool = { true },
	                 upload: @escaping (ImageSpool, String) throws -> String = { _, h in h }) throws -> [String: Any] {
		try e.handle(b, owner: owner, current: current, upload: upload)
	}

	private func expectFailure(_ expected: ChatImageUpload.Failure, _ line: UInt = #line, _ block: () throws -> Any) {
		do {
			_ = try block()
			XCTFail("expected \(expected)", line: line)
		} catch let failure as ChatImageUpload.Failure {
			XCTAssertEqual(failure, expected, line: line)
		} catch {
			XCTFail("unexpected error \(error)", line: line)
		}
	}

	// MARK: positive case

	/// About 160 KB of synthetic ciphertext in several slices: begin, every chunk, finish. The stand-in receives the bytes and returns the digest.
	func testVoiceMultiChunkSucceedsAndTheStandInReceivesTheBytes() throws {
		let e = engine()
		let payload = makePayload(minBytes: 160 * 1024, seed: 21)
		let d = digest(payload)
		XCTAssertGreaterThan(chunksOf(payload).count, 4, "precondition: the payload spans several slices")
		XCTAssertEqual(try run(e, body("begin", total: payload.count, digest: d))["received"] as? Int, 0)
		var last = -1
		for c in chunksOf(payload) {
			last = try run(e, body("chunk", total: payload.count, digest: d, offset: c.offset, data: c.data))["received"] as? Int ?? -1
		}
		XCTAssertEqual(last, payload.count)
		var stored = Data()
		let finish = try run(e, body("finish", total: payload.count, digest: d), upload: { spool, hash in
			stored = try spool.read(0, spool.count)
			return hash
		})
		XCTAssertEqual(finish["fragmentHash"] as? String, d)
		XCTAssertEqual(finish["received"] as? Int, payload.count)
		XCTAssertEqual(stored, payload, "the stand-in receives the synthetic ciphertext byte for byte")
	}

	// MARK: kind refusals

	func testVoiceKindSpellingsOtherThanTheExactStringAreRefused() {
		let d = digest(Data("x".utf8))
		expectFailure(.invalid) { try run(engine(), body("begin", kind: "Voice", total: 1, digest: d)) }
		expectFailure(.invalid) { try run(engine(), body("begin", kind: "VOICE", total: 1, digest: d)) }
		expectFailure(.invalid) { try run(engine(), body("begin", kind: "audio", total: 1, digest: d)) }
		expectFailure(.invalid) { try run(engine(), body("begin", kind: "voice ", total: 1, digest: d)) }
	}

	func testPdfKindIsRefusedByTheVoiceWire() {
		let d = digest(Data("x".utf8))
		expectFailure(.invalid) { try run(engine(), body("begin", kind: "pdf", total: 1, digest: d)) }
		expectFailure(.invalid) { try run(engine(), body("begin", kind: "video", total: 1, digest: d)) }
	}

	func testVoiceKindMissingOrNotAStringIsRefused() {
		let d = digest(Data("x".utf8))
		expectFailure(.invalid) { try run(engine(), body("begin", kind: nil, total: 1, digest: d)) }
		expectFailure(.invalid) { try run(engine(), body("begin", kind: nil, total: 1, digest: d, extra: ["kind": 5])) }
	}

	func testVoiceKindChangedMidTransferIsRefused() {
		let payload = makePayload(minBytes: 100, seed: 22)
		let d = digest(payload)
		let c = chunksOf(payload)[0]
		let e = engine()
		_ = try? run(e, body("begin", kind: "voice", total: payload.count, digest: d))
		expectFailure(.invalid) {
			try run(e, body("chunk", kind: "pdf", total: payload.count, digest: d, offset: c.offset, data: c.data))
		}
	}

	// MARK: identity, order, encoding and digest refusals

	func testVoiceOwnerOrPeerNotMatchingIsRefused() {
		let d = digest(Data("x".utf8))
		expectFailure(.invalid) { try run(engine(), body("begin", total: 1, digest: d, owner: peer)) }
		expectFailure(.invalid) { try run(engine(), body("begin", total: 1, digest: d, peer: "not-an-address")) }
	}

	func testVoiceCorruptBase64ChunkIsRefused() {
		let payload = makePayload(minBytes: 100, seed: 23)
		let d = digest(payload)
		let e = engine()
		_ = try? run(e, body("begin", total: payload.count, digest: d))
		expectFailure(.invalid) {
			try run(e, body("chunk", total: payload.count, digest: d, offset: 0, data: "!!!!"))
		}
	}

	func testVoiceOutOfOrderOffsetIsRefused() {
		let payload = makePayload(minBytes: 80000, seed: 24)
		let d = digest(payload)
		let second = chunksOf(payload)[1]
		XCTAssertEqual(second.offset, 32768)
		let e = engine()
		_ = try? run(e, body("begin", total: payload.count, digest: d))
		expectFailure(.invalid) {
			try run(e, body("chunk", total: payload.count, digest: d, offset: second.offset, data: second.data))
		}
	}

	func testVoiceDigestMismatchFailsAndIsNotRetried() {
		let payload = makePayload(minBytes: 100, seed: 25)
		let wrong = digest(Data("other".utf8))
		let c = chunksOf(payload)[0]
		let e = engine()
		_ = try? run(e, body("begin", total: payload.count, digest: wrong))
		_ = try? run(e, body("chunk", total: payload.count, digest: wrong, offset: c.offset, data: c.data))
		expectFailure(.failed) { try run(e, body("finish", total: payload.count, digest: wrong)) }
		expectFailure(.invalid) { try run(e, body("finish", total: payload.count, digest: wrong)) }
	}

	func testVoiceFragmentHashMismatchFails() {
		let payload = makePayload(minBytes: 100, seed: 26)
		let d = digest(payload)
		let c = chunksOf(payload)[0]
		let e = engine()
		_ = try? run(e, body("begin", total: payload.count, digest: d))
		_ = try? run(e, body("chunk", total: payload.count, digest: d, offset: c.offset, data: c.data))
		expectFailure(.failed) {
			try run(e, body("finish", total: payload.count, digest: d), upload: { _, _ in "0x" + String(repeating: "0", count: 64) })
		}
	}

	// MARK: cancel, reuse, session

	func testVoiceFinishAfterCancelIsRefused() throws {
		let payload = makePayload(minBytes: 100, seed: 27)
		let d = digest(payload)
		let c = chunksOf(payload)[0]
		let e = engine()
		_ = try run(e, body("begin", total: payload.count, digest: d))
		_ = try run(e, body("chunk", total: payload.count, digest: d, offset: c.offset, data: c.data))
		_ = try run(e, body("cancel", total: payload.count, digest: d))
		expectFailure(.invalid) { try run(e, body("finish", total: payload.count, digest: d)) }
	}

	func testVoiceUploadIdReusedAfterCancelIsRefused() throws {
		let d = digest(Data("x".utf8))
		let e = engine()
		_ = try run(e, body("begin", total: 1, digest: d))
		_ = try run(e, body("cancel", total: 1, digest: d))
		expectFailure(.invalid) { try run(e, body("begin", total: 1, digest: d)) }
	}

	func testVoiceStaleSessionIsRefused() {
		let d = digest(Data("x".utf8))
		expectFailure(.stale) { try run(engine(), body("begin", total: 1, digest: d), current: { false }) }
	}

	// MARK: the transport stand-in (exchange): a finished upload answers its hash from status, and an open one sends its slices

	private func ticket(_ total: Int, _ d: String) -> ImageTicket {
		ImageTicket(body("begin", total: total, digest: d), owner, { true }, keys: ChatImageUpload.Wire.voiceFile.ticketKeys)
	}

	func testVoiceCompletedUploadAnswersTheSameHashWithoutSendingSlices() throws {
		let payload = makePayload(minBytes: 1000, seed: 28)
		let d = digest(payload)
		let spool = try ImageSpool()
		try spool.append(payload)
		var requests: [URLRequest] = []
		var signs = 0
		let result = try ImageWire(ticket(payload.count, d)).upload(spool, d, signSelf: {
			signs += 1
			return "0x" + String(repeating: "5", count: 130)
		}, exchange: { req in
			requests.append(req)
			return ["ok": true, "complete": true, "received": payload.count, "totalSize": payload.count]
		})
		XCTAssertEqual(result, d, "the completed upload answers the same hash")
		XCTAssertEqual(signs, 1, "the stand-in signs once, for the status query")
		XCTAssertEqual(requests.count, 1, "only the status query is sent; no slice")
		XCTAssertNotEqual(requests.first?.httpMethod, "POST")
	}

	func testVoiceOpenUploadSendsStatusThenOneSliceAndSignsOnlyTheOwnAddress() throws {
		let payload = makePayload(minBytes: 40000, seed: 29)
		let d = digest(payload)
		let spool = try ImageSpool()
		try spool.append(payload)
		let auth = "0x" + String(repeating: "6", count: 130)
		var requests: [URLRequest] = []
		var replies: [[String: Any]] = [
			["ok": true, "complete": false, "received": 0, "totalSize": payload.count],
			["ok": true, "complete": true, "received": payload.count, "totalSize": payload.count],
		]
		let result = try ImageWire(ticket(payload.count, d)).upload(spool, d, signSelf: { auth }, exchange: { req in
			requests.append(req)
			return replies.removeFirst()
		})
		XCTAssertEqual(result, d)
		XCTAssertEqual(requests.count, 2, "one status query, then one slice")
		XCTAssertNotEqual(requests.first?.httpMethod, "POST")
		XCTAssertEqual(requests.last?.httpMethod, "POST")
		let query = URLComponents(url: requests[0].url!, resolvingAgainstBaseURL: false)?.queryItems ?? []
		XCTAssertEqual(query.first { $0.name == "wallet" }?.value, owner, "the stand-in is told the own account address only")
		XCTAssertEqual(query.first { $0.name == "signMessage" }?.value, auth)
		XCTAssertNotNil(requests.last?.httpBody)
	}

	func testVoiceStatusRefusedByTheStandInFails() throws {
		let payload = makePayload(minBytes: 1000, seed: 30)
		let d = digest(payload)
		let spool = try ImageSpool()
		try spool.append(payload)
		XCTAssertThrowsError(try ImageWire(ticket(payload.count, d)).upload(spool, d, signSelf: { "0x" + String(repeating: "7", count: 130) }, exchange: { _ in
			["ok": false, "complete": false, "received": 0]
		})) { error in
			XCTAssertEqual(error as? ChatImageUpload.Failure, .failed)
		}
	}
}
