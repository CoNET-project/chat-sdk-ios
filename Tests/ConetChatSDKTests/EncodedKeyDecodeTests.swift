import CryptoKit
import XCTest
@testable import ConetChatSDK

/// CONTRACT-V4 encodedKeyDecode / infrastructure node-key decoding rules: GuardianNodesInfoV6 `PGP` field → OpenPGP armor.
final class EncodedKeyDecodeTests: XCTestCase {
	private func liveEncodedKey() throws -> (encoded: String, domain: String) {
		let url = try XCTUnwrap(Bundle.module.url(forResource: "live-bb64e2db230f4ea3-encoded-key", withExtension: "json",
		                                          subdirectory: "voice-v4/fixtures"))
		let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
		let encoded = try XCTUnwrap(object["encodedKey"] as? String)
		let domain = try XCTUnwrap(object["domain"] as? String)
		return (encoded, domain)
	}

	func testLiveBb64Mod4Equals1DecodesAfterDroppingLast() throws {
		let live = try liveEncodedKey()
		let watch = VoiceV4R7RelayFixture.install([])
		XCTAssertEqual(live.encoded.count % 4, 1)
		let armor = BeamioGuardianNodeWatch.decodeEncodedKey(live.encoded)
		XCTAssertFalse(armor.isEmpty, "strict Foundation base64 would nil on mod4=1; A3-15 must drop the last char")
		XCTAssertTrue(armor.contains("BEGIN PGP PUBLIC KEY"))
		XCTAssertEqual(watch.keyIDHex(armor: armor)?.uppercased(), live.domain.uppercased())
		XCTAssertTrue(watch.rowQualifies(domain: live.domain, armor: armor))
	}

	func testIllegalMidCharacterRejectsRowOnly() throws {
		let live = try liveEncodedKey().encoded
		var chars = Array(live)
		let idx = min(432, chars.count - 1)
		chars.insert("*", at: idx)
		let bad = String(chars)
		XCTAssertTrue(BeamioGuardianNodeWatch.decodeEncodedKey(bad).isEmpty)
		// The live key still decodes on its own (row-only reject).
		XCTAssertFalse(BeamioGuardianNodeWatch.decodeEncodedKey(live).isEmpty)
	}

	func testWhitespaceStrippedStillDecodes() throws {
		let live = try liveEncodedKey().encoded
		// Clean length-864 form (drop orphan first), then insert LF every 64 chars.
		let clean = String(live.dropLast())
		XCTAssertEqual(clean.count % 4, 0)
		var spaced = ""
		for (i, ch) in clean.enumerated() {
			if i > 0, i % 64 == 0 { spaced += "\n" }
			spaced.append(ch)
		}
		let armor = BeamioGuardianNodeWatch.decodeEncodedKey(spaced)
		XCTAssertFalse(armor.isEmpty)
		XCTAssertEqual(BeamioGuardianNodeWatch.decodeEncodedKey(clean), armor)
	}

	func testUrlSafeAlphabetIsRejected() throws {
		let live = try liveEncodedKey().encoded
		let clean = String(live.dropLast())
		var chars = Array(clean)
		guard chars.count > 10 else { return XCTFail("fixture too short") }
		chars[8] = "-"
		chars[9] = "_"
		XCTAssertTrue(BeamioGuardianNodeWatch.decodeEncodedKey(String(chars)).isEmpty)
	}

	func testOldStrictPathWouldRejectLiveKey() throws {
		// Documents the bug: Foundation strict decode of the chain form returns nil.
		let live = try liveEncodedKey().encoded
		XCTAssertNil(Data(base64Encoded: live), "precondition: live encodedKey is the chain form that strict base64 rejects")
		XCTAssertFalse(BeamioGuardianNodeWatch.decodeEncodedKey(live).isEmpty)
	}
}
