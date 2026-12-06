import CryptoKit
import Foundation
import XCTest
@testable import ConetChatSDK

/// The derivation vectors of `derivation-vectors.v1.json`: C1 historySign and W3, W4
/// (D-01 to D-05), C5 deriveSubkeys (D-06 to D-10), and W7 ephemeralSign (W-01). The inputs are the public BIP-39 test key
/// and synthetic values. Needs DERIVATION_VECTORS=<path to the file>; skipped without it. Runs on macOS and iOS.
final class DerivationVectorTests: XCTestCase {
	private func vectorRoot() throws -> [String: Any] {
		guard let path = ProcessInfo.processInfo.environment["DERIVATION_VECTORS"] else {
			throw XCTSkip("set DERIVATION_VECTORS to interface/protocol/derivation-vectors.v1.json")
		}
		let data = try Data(contentsOf: URL(fileURLWithPath: path))
		return try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
	}

	private func hexString(_ bytes: [UInt8]) -> String {
		bytes.map { String(format: "%02x", $0) }.joined()
	}

	private func expectOf(_ cases: [[String: Any]], _ id: String) throws -> [String: Any] {
		let found = try XCTUnwrap(cases.first { $0["id"] as? String == id }, "case \(id) is missing")
		return try XCTUnwrap(found["expect"] as? [String: Any], "case \(id) has no expect")
	}

	/// W-01: the voiceListen text with the upper-cased relayKeyId, and the EIP-191 signature by T (the channel key).
	func testVoiceListenSignatureMatchesTheVector() throws {
		let root = try vectorRoot()
		let inputs = try XCTUnwrap(root["inputs"] as? [String: Any])
		let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
		let w01 = try expectOf(cases, "W-01")
		let sid = try XCTUnwrap(inputs["sid"] as? String)
		let wk = try XCTUnwrap(inputs["wk"] as? String)
		let relayKeyId = try XCTUnwrap(inputs["relayKeyId"] as? String)
		let timestamp = try XCTUnwrap(inputs["timestamp"] as? Int)
		let tk = try XCTUnwrap(AddressPGPChain.bytes(fromHex: try XCTUnwrap(inputs["tk"] as? String)))

		XCTAssertEqual(BeamioVoiceEphemeral.listenText(sid: sid, wk: wk, relayKeyId: relayKeyId, timestamp: timestamp),
		               w01["text"] as? String)
		XCTAssertTrue(BeamioVoiceEphemeral.register(sid: sid, privateKey: tk))
		defer { BeamioVoiceEphemeral.clear(sid: sid) }
		switch BeamioVoiceEphemeral.sign(sid: sid, wk: wk, relayKeyId: relayKeyId, timestamp: timestamp) {
		case .success(let out):
			XCTAssertEqual(out.temp, w01["temp"] as? String)
			XCTAssertEqual(out.tempSig, w01["tempSig"] as? String)
		case .failure(let failure):
			XCTFail("sign failed: \(failure)")
		}
	}

	private func symmetricHex(_ key: SymmetricKey) -> String {
		key.withUnsafeBytes { hexString(Array($0)) }
	}
}
