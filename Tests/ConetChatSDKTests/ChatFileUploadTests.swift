import Foundation
import XCTest
@testable import ConetChatSDK

// chat.fileUpload.v1 / chatFileUpload. Synthetic data only: every payload is generated here, nothing is read from disk,
// and the upload step is a stub closure, so no request leaves the test process.
final class ChatFileUploadTests: XCTestCase {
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

	private func body(_ op: String, type: String = ChatFileUpload.name, kind: String? = "pdf",
	                  total: Int, digest: String, reqId: Int = 1,
	                  uploadId: String = String(repeating: "c", count: 32), owner: String? = nil, peer: String? = nil,
	                  offset: Int? = nil, data: String? = nil, extra: [String: Any] = [:]) -> [String: Any] {
		var b: [String: Any] = [
			"type": type, "op": op, "uploadId": uploadId, "owner": owner ?? self.owner, "peer": peer ?? self.peer,
			"total": total, "digest": digest, "reqId": reqId,
		]
		if let kind { b["kind"] = kind }
		if let offset { b["offset"] = offset }
		if let data { b["data"] = data }
		for (k, v) in extra { b[k] = v }
		return b
	}

	private func engine(_ wire: ChatImageUpload.Wire = .file) -> ChatImageUpload { ChatImageUpload(wire: wire) }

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

	/// Replaces the last character of a non-canonical quartet: the low bits of the second character of "XY==" carry no data.
	private func nonCanonical(_ encoded: String) -> String {
		let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
		var chars = Array(encoded)
		let i = chars.count - 3
		let index = alphabet.firstIndex(of: chars[i])!
		chars[i] = alphabet[index ^ 1]
		return String(chars)
	}

	// MARK: positive cases

	func testPdfSingleChunkIsAcceptedAndDigestMatches() throws {
		let e = engine()
		let payload = makePayload(minBytes: 300, seed: 1)
		let d = digest(payload)
		var stored = Data()
		let begin = try run(e, body("begin", total: payload.count, digest: d))
		XCTAssertEqual(begin["received"] as? Int, 0)
		let chunk = chunksOf(payload)[0]
		let step = try run(e, body("chunk", total: payload.count, digest: d, offset: chunk.offset, data: chunk.data))
		XCTAssertEqual(step["received"] as? Int, payload.count)
		let finish = try run(e, body("finish", total: payload.count, digest: d), upload: { spool, hash in
			stored = try spool.read(0, spool.count)
			return hash
		})
		XCTAssertEqual(finish["fragmentHash"] as? String, d)
		XCTAssertEqual(stored, payload, "the stored ciphertext is the synthetic payload byte for byte")
	}

	func testVideoMultiChunkIsAcceptedAndCountsEachSlice() throws {
		let e = engine()
		let payload = makePayload(minBytes: 40000, seed: 7)
		let d = digest(payload)
		_ = try run(e, body("begin", kind: "video", total: payload.count, digest: d))
		var received = 0
		for c in chunksOf(payload) {
			let step = try run(e, body("chunk", kind: "video", total: payload.count, digest: d, offset: c.offset, data: c.data))
			received = step["received"] as? Int ?? -1
		}
		XCTAssertEqual(received, payload.count)
		let finish = try run(e, body("finish", kind: "video", total: payload.count, digest: d))
		XCTAssertEqual(finish["fragmentHash"] as? String, d)
	}

	func testImageEngineStillAcceptsItsOwnWireWithoutKind() throws {
		let e = engine(.image)
		let payload = makePayload(minBytes: 200, seed: 3)
		let d = digest(payload)
		let c = chunksOf(payload)[0]
		_ = try run(e, body("begin", type: ChatImageUpload.name, kind: nil, total: payload.count, digest: d))
		_ = try run(e, body("chunk", type: ChatImageUpload.name, kind: nil, total: payload.count, digest: d, offset: c.offset, data: c.data))
		let finish = try run(e, body("finish", type: ChatImageUpload.name, kind: nil, total: payload.count, digest: d))
		XCTAssertEqual(finish["fragmentHash"] as? String, d)
	}

	// MARK: reverse cases on the engine (each has a negative control in the report)

	func testKindMissingOnBeginIsRefused() {
		expectFailure(.invalid) { try run(engine(), body("begin", kind: nil, total: 300, digest: digest(Data(count: 0)))) }
	}

	func testKindOutsideTheTwoAcceptedValuesIsRefused() {
		let d = digest(Data("x".utf8))
		expectFailure(.invalid) { try run(engine(), body("begin", kind: "image", total: 1, digest: d)) }
		expectFailure(.invalid) { try run(engine(), body("begin", kind: "PDF", total: 1, digest: d)) }
		expectFailure(.invalid) { try run(engine(), body("begin", kind: "", total: 1, digest: d)) }
	}

	func testAnExtraFieldIsRefused() {
		let d = digest(Data("x".utf8))
		expectFailure(.invalid) { try run(engine(), body("begin", total: 1, digest: d, extra: ["extra": 1])) }
	}

	func testKindMissingOnChunkIsRefused() {
		let payload = makePayload(minBytes: 100, seed: 4)
		let d = digest(payload)
		let c = chunksOf(payload)[0]
		let e = engine()
		_ = try? run(e, body("begin", total: payload.count, digest: d))
		expectFailure(.invalid) {
			try run(e, body("chunk", kind: nil, total: payload.count, digest: d, offset: c.offset, data: c.data))
		}
	}

	func testKindChangedBetweenBeginAndChunkIsRefused() {
		let payload = makePayload(minBytes: 100, seed: 5)
		let d = digest(payload)
		let c = chunksOf(payload)[0]
		let e = engine()
		_ = try? run(e, body("begin", kind: "pdf", total: payload.count, digest: d))
		expectFailure(.invalid) {
			try run(e, body("chunk", kind: "video", total: payload.count, digest: d, offset: c.offset, data: c.data))
		}
	}

	func testOwnerNotTheAccountIsRefused() {
		let d = digest(Data("x".utf8))
		expectFailure(.invalid) { try run(engine(), body("begin", total: 1, digest: d, owner: peer)) }
	}

	func testNonCanonicalBase64ChunkIsRefused() throws {
		let payload = makePayload(minBytes: 100, seed: 6)
		let d = digest(payload)
		let c = chunksOf(payload)[0]
		let bent = nonCanonical(c.data)
		XCTAssertNotNil(Data(base64Encoded: bent), "precondition: the altered text still decodes")
		let e = engine()
		_ = try run(e, body("begin", total: payload.count, digest: d))
		expectFailure(.invalid) {
			try run(e, body("chunk", total: payload.count, digest: d, offset: c.offset, data: bent))
		}
	}

	func testOutOfOrderOffsetIsRefused() {
		// The second full slice (offset 32768), sent first. Its bytes and length are right for that offset, so only the offset check refuses it.
		let payload = makePayload(minBytes: 80000, seed: 8)
		let d = digest(payload)
		let second = chunksOf(payload)[1]
		XCTAssertEqual(second.offset, 32768)
		let e = engine()
		_ = try? run(e, body("begin", total: payload.count, digest: d))
		expectFailure(.invalid) {
			try run(e, body("chunk", total: payload.count, digest: d, offset: second.offset, data: second.data))
		}
	}

	func testOffsetNotZeroOnFirstChunkIsRefused() {
		let payload = makePayload(minBytes: 100, seed: 8)
		let d = digest(payload)
		let c = chunksOf(payload)[0]
		let e = engine()
		_ = try? run(e, body("begin", total: payload.count, digest: d))
		expectFailure(.invalid) {
			try run(e, body("chunk", total: payload.count, digest: d, offset: 5, data: c.data))
		}
	}

	func testDigestMismatchFailsAndIsNotRetried() {
		let payload = makePayload(minBytes: 100, seed: 9)
		let wrong = digest(Data("other".utf8))
		let c = chunksOf(payload)[0]
		let e = engine()
		_ = try? run(e, body("begin", total: payload.count, digest: wrong))
		_ = try? run(e, body("chunk", total: payload.count, digest: wrong, offset: c.offset, data: c.data))
		expectFailure(.failed) { try run(e, body("finish", total: payload.count, digest: wrong)) }
		expectFailure(.invalid) { try run(e, body("finish", total: payload.count, digest: wrong)) }
	}

	func testChunkLengthNotMatchingTotalIsRefused() {
		let payload = makePayload(minBytes: 100, seed: 10)
		let d = digest(payload)
		let short = Data(payload.dropLast()).base64EncodedString()
		let e = engine()
		_ = try? run(e, body("begin", total: payload.count, digest: d))
		expectFailure(.invalid) {
			try run(e, body("chunk", total: payload.count, digest: d, offset: 0, data: short))
		}
	}

	func testReusedUploadIdAfterCancelIsRefused() throws {
		let d = digest(Data("x".utf8))
		let e = engine()
		_ = try run(e, body("begin", total: 1, digest: d))
		_ = try run(e, body("cancel", total: 1, digest: d))
		expectFailure(.invalid) { try run(e, body("begin", total: 1, digest: d)) }
	}

	func testFinishAfterCancelIsRefused() throws {
		let payload = makePayload(minBytes: 100, seed: 11)
		let d = digest(payload)
		let c = chunksOf(payload)[0]
		let e = engine()
		_ = try run(e, body("begin", total: payload.count, digest: d))
		_ = try run(e, body("chunk", total: payload.count, digest: d, offset: c.offset, data: c.data))
		_ = try run(e, body("cancel", total: payload.count, digest: d))
		expectFailure(.invalid) { try run(e, body("finish", total: payload.count, digest: d)) }
	}

	func testStaleSessionIsRefused() {
		let d = digest(Data("x".utf8))
		expectFailure(.stale) { try run(engine(), body("begin", total: 1, digest: d), current: { false }) }
	}

	func testWireNamesDoNotCrossBetweenImageAndFile() {
		let d = digest(Data("x".utf8))
		// A file-shaped body with the image type is refused by the file wire.
		expectFailure(.invalid) { try run(engine(.file), body("begin", type: ChatImageUpload.name, total: 1, digest: d)) }
		// An image body carries no kind, so the file wire refuses it on its key set.
		expectFailure(.invalid) { try run(engine(.file), body("begin", type: ChatImageUpload.name, kind: nil, total: 1, digest: d)) }
		// A file body is refused by the image wire on its key set (kind is not an image field).
		expectFailure(.invalid) { try run(engine(.image), body("begin", total: 1, digest: d)) }
	}

	func testFragmentHashMismatchFails() throws {
		let payload = makePayload(minBytes: 100, seed: 12)
		let d = digest(payload)
		let c = chunksOf(payload)[0]
		let e = engine()
		_ = try run(e, body("begin", total: payload.count, digest: d))
		_ = try run(e, body("chunk", total: payload.count, digest: d, offset: c.offset, data: c.data))
		expectFailure(.failed) {
			try run(e, body("finish", total: payload.count, digest: d), upload: { _, _ in "0x" + String(repeating: "0", count: 64) })
		}
	}

	// MARK: document level (own tickets, reqId dedupe, no cross-command state)

	private func send(_ doc: ChatImageDocument, _ b: [String: Any], account: String? = nil) -> [String: Any]? {
		let sem = DispatchSemaphore(value: 0)
		var got: [String: Any]?
		var replied = false
		doc.process(b, account: account ?? owner, current: { true }, sign: { "0x" + String(repeating: "1", count: 130) }) { r in
			got = r
			replied = true
			sem.signal()
		}
		_ = sem.wait(timeout: .now() + 5)
		return replied ? got : nil
	}

	func testDocumentBeginThenChunkAcceptsAndReqIdIsDeduped() {
		let doc = ChatImageDocument(wire: .file)
		let payload = makePayload(minBytes: 100, seed: 13)
		let d = digest(payload)
		let c = chunksOf(payload)[0]
		XCTAssertEqual(send(doc, body("begin", total: payload.count, digest: d, reqId: 1))?["received"] as? Int, 0)
		XCTAssertEqual(send(doc, body("chunk", total: payload.count, digest: d, reqId: 2, offset: c.offset, data: c.data))?["received"] as? Int, payload.count)
		XCTAssertNil(send(doc, body("begin", total: payload.count, digest: d, reqId: 1)), "a repeated reqId is refused")
	}

	func testFileDocumentRefusesAnImageBody() {
		let doc = ChatImageDocument(wire: .file)
		let d = digest(Data("x".utf8))
		let imageShaped = body("begin", type: ChatImageUpload.name, kind: nil, total: 1, digest: d, reqId: 30)
		XCTAssertNil(send(doc, imageShaped))
	}

	func testCancelClosesTheTicketAndLaterChunksAreRefused() {
		let doc = ChatImageDocument(wire: .file)
		let payload = makePayload(minBytes: 100, seed: 14)
		let d = digest(payload)
		let c = chunksOf(payload)[0]
		_ = send(doc, body("begin", total: payload.count, digest: d, reqId: 40))
		XCTAssertEqual(send(doc, body("cancel", total: payload.count, digest: d, reqId: 41))?["received"] as? Int, 0)
		XCTAssertNil(send(doc, body("chunk", total: payload.count, digest: d, reqId: 42, offset: c.offset, data: c.data)))
		XCTAssertNil(send(doc, body("begin", total: payload.count, digest: d, reqId: 40)), "a used reqId stays refused after cancel")
	}

	func testFileAndImageDocumentsKeepSeparateTickets() {
		let fileDoc = ChatImageDocument(wire: .file)
		let imageDoc = ChatImageDocument(wire: .image)
		let payload = makePayload(minBytes: 100, seed: 15)
		let d = digest(payload)
		let c = chunksOf(payload)[0]
		_ = send(fileDoc, body("begin", total: payload.count, digest: d, reqId: 50))
		// The image document has no ticket for the file upload, so the file upload id is not accepted there.
		XCTAssertNil(send(imageDoc, body("chunk", type: ChatImageUpload.name, kind: nil, total: payload.count, digest: d, reqId: 51, offset: c.offset, data: c.data)))
		// And the image document can open its own ticket while the file ticket is live.
		XCTAssertEqual(send(imageDoc, body("begin", type: ChatImageUpload.name, kind: nil, total: payload.count, digest: d, reqId: 52))?["received"] as? Int, 0)
	}
}
