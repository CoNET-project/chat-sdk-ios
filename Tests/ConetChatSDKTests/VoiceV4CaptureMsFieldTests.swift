import XCTest
@testable import ConetChatSDK

/// The decoded CVC2 frame exposes the authenticated audio time (plaintext header bytes 8-15, big-endian).
/// The vectors below are the same frames used by VoiceV4ContractTests (lifecycle/cvc2-bytes.json).
final class VoiceV4CaptureMsFieldTests: XCTestCase {

    /// captureMs written into every vector frame (wall-clock Unix ms magnitude).
    private let vectorCaptureMs: UInt64 = 1_796_256_000_000

    private func bytes(_ hex: String) -> Data? {
        guard hex.count.isMultiple(of: 2) else { return nil }
        var result = Data()
        for index in stride(from: 0, to: hex.count, by: 2) {
            let start = hex.index(hex.startIndex, offsetBy: index)
            guard let byte = UInt8(hex[start..<hex.index(start, offsetBy: 2)], radix: 16) else { return nil }
            result.append(byte)
        }
        return result
    }

    private func fixture(_ name: String) throws -> [String: Any] {
        let parts = name.split(separator: "/").map(String.init)
        let url = try XCTUnwrap(Bundle.module.url(forResource: (parts.last! as NSString).deletingPathExtension,
            withExtension: "json", subdirectory: "voice-v4/vectors/" + parts.dropLast().joined(separator: "/")))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    func testVectorFramesDecodeTheAuthenticatedCaptureMs() throws {
        let wire = try fixture("wire/offer-accept.json")
        let offer = try XCTUnwrap(wire["offer"] as? [String: Any])
        let accept = try XCTUnwrap(wire["accept"] as? [String: Any])
        let vector = try fixture("lifecycle/cvc2-bytes.json")
        let cases = try XCTUnwrap(vector["cases"] as? [[String: Any]])
        XCTAssertEqual(cases.count, 7)
        for item in cases {
            let id = item["id"] as? String ?? ""
            let role = try XCTUnwrap(item["channel"] as? String)
            let channel = try XCTUnwrap((role.hasPrefix("c") ? offer : accept)[role] as? [String: Any])
            let literal = try XCTUnwrap(bytes(try XCTUnwrap(item["literalHex"] as? String)))
            let plaintext = try XCTUnwrap(bytes(try XCTUnwrap(item["plaintextHex"] as? String)))
            let headerCaptureMs = plaintext[8..<16].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
            let decoded = try XCTUnwrap(BeamioVoiceV4.decodeCVC2(literal: literal,
                sid: channel["sid"] as! String, keyBase64: channel["key"] as! String,
                wkBase64: channel["wk"] as! String, channel: role), id)
            XCTAssertEqual(decoded.captureMs, vectorCaptureMs, "captureMs of \(id)")
            XCTAssertEqual(decoded.captureMs, headerCaptureMs, "header bytes 8-15 of \(id)")
            XCTAssertEqual(decoded.sequence, UInt32(item["seq"] as! Int), id)
        }
    }

    func testCaptureMsIsCoveredByTheGcmTag() throws {
        let wire = try fixture("wire/offer-accept.json")
        let accept = try XCTUnwrap(wire["accept"] as? [String: Any])
        let vector = try fixture("lifecycle/cvc2-bytes.json")
        let cases = try XCTUnwrap(vector["cases"] as? [[String: Any]])
        let item = try XCTUnwrap(cases.first { $0["id"] as? String == "caller-audio-to-ev" })
        let channel = try XCTUnwrap(accept["ev"] as? [String: Any])
        let literal = try XCTUnwrap(bytes(try XCTUnwrap(item["literalHex"] as? String)))
        let blob = literal.subdata(in: 36..<literal.count)
        let sid = try XCTUnwrap(channel["sid"] as? String)
        let key = try XCTUnwrap(channel["key"] as? String)
        XCTAssertEqual(BeamioVoiceV4.decodeRelayBlob(blob: blob, sid: sid, keyBase64: key, channel: "ev")?.captureMs,
                       vectorCaptureMs)
        // Ciphertext byte b (blob offset 12 + b) maps to plaintext byte b: GCM is counter mode over the plaintext.
        for b in 8..<16 {
            var tampered = blob
            tampered[12 + b] ^= 0x01
            XCTAssertNil(BeamioVoiceV4.decodeRelayBlob(blob: tampered, sid: sid, keyBase64: key, channel: "ev"),
                         "captureMs byte \(b) is not authenticated")
        }
    }
}
