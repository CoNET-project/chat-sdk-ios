import Foundation
import XCTest
@testable import ConetChatSDK

/// Store gate (store rule 2): the ciphertext the file store writes is `BeamioMnemonicCipherV3.Envelope.canonical` byte for byte. Checked on the shared mnemonic
/// cipher vector `mnemonic-cipher-format.v4.json`, which is read and not edited. Test only; no product code is added for the test.
final class MnemonicFileStoreCipherVectorTests: XCTestCase {
	private func vectorEnvelopes() throws -> [(id: String, object: [String: Any])] {
		let data = try BundledVectorFile.data(resource: "mnemonic-cipher-format.v4")
		let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
		let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
		return cases.compactMap { item -> (id: String, object: [String: Any])? in
			guard let id = item["id"] as? String, let object = item["envelope"] as? [String: Any] else { return nil }
			return (id, object)
		}
	}

	/// Every envelope of the vector either fails the shape checks (MCF3-04, version 2, refused before any file is written) or is stored as its canonical bytes.
	/// The pass count equals the total number of envelope cases.
	func testEveryVectorEnvelopeIsStoredAsItsCanonicalBytes() throws {
		let list = try vectorEnvelopes()
		XCTAssertEqual(list.count, 6, "the vector carries six envelope cases (MCF3-01 to MCF3-06)")
		var passed = 0
		for (id, object) in list {
			guard let envelope = BeamioMnemonicCipherV3.parse(object) else {
				if id.hasPrefix("MCF3-04") { passed += 1 } else { XCTFail("\(id) should pass the shape checks") }
				continue
			}
			let dir = ValidTestAccounts.makeTemporaryDirectory()
			let store = BeamioMnemonicFileStore(dir: dir)
			guard let eoa = envelope.eoa else { XCTFail("\(id) names an account"); continue }
			let written = store.writeCipher(eoa: eoa, canonical: envelope.canonical)
			let stored = try? Data(contentsOf: dir.appendingPathComponent("set.\(eoa).v3.1.v1"))
			if written == .stored(eoa: eoa, kind: .v3, version: 1), stored == envelope.canonical {
				passed += 1
			} else {
				XCTFail("\(id): the file must hold the canonical bytes, got \(written)")
			}
		}
		XCTAssertEqual(passed, list.count, "the pass count equals the total")
	}

	/// The canonical text of MCF3-01 as a literal: sorted keys, no white space, and the slashes escaped as the standard JSON text escapes them.
	func testTheCanonicalTextOfMCF301IsTheLiteralText() throws {
		let list = try vectorEnvelopes()
		let object = try XCTUnwrap(list.first { $0.id.hasPrefix("MCF3-01") }?.object)
		let envelope = try XCTUnwrap(BeamioMnemonicCipherV3.parse(object))
		let expected = #"{"alg":"AES-256-GCM","ct":"diJrzOt3Kj4OV+2RgkYviy\/MVT7Zv9\/sEdeDl58hRg1GChr8OLJv\/xs5AEXM9cvzWIZVCHKjDsW1UB8AqBKhqhVUpOImaTLkmq816W0abAHJvt5SzkAnyYQEys0=","eoa":"0xd49251e1e9f4d4d5bac808861fa4ce23053c986f","iv":"AAECAwQFBgcICQoL","kdf":"argon2id\/m=32768\/t=3\/p=1\/dkLen=32","mode":"passcode","salt":"AAECAwQFBgcICQoLDA0ODw==","v":3}"#
		XCTAssertEqual(String(decoding: envelope.canonical, as: UTF8.self), expected)
	}

	/// The entry refuses bytes that are not UTF-8 text, and nothing is written for them.
	func testBytesThatAreNotTextAreRefusedAndNothingIsWritten() throws {
		let dir = ValidTestAccounts.makeTemporaryDirectory()
		let store = BeamioMnemonicFileStore(dir: dir)
		let eoa = "0xd49251e1e9f4d4d5bac808861fa4ce23053c986f"
		XCTAssertEqual(store.writeCipher(eoa: eoa, canonical: Data([0xff, 0xfe, 0x00])), .failed("internal_state"))
		XCTAssertEqual(store.current(), .absent)
	}
}
