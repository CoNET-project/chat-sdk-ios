#if BEAMIO_TEST_HOOKS
import Foundation
import XCTest
@testable import ConetChatSDK

/// The route armor of the mailbox route read: `BeamioMailboxRouteReadiness.read` → `decode` → `publicArmor`, through a fake node.
/// Synthetic, non-secret fixtures only: the armor bodies are marker text; the PGP identity and the encryption recipient come from the test hooks.
/// So no real key, account or node record is used. The base64 layer and the armor checks are the real code.
/// Missing `=` padding is restored for the route armor only (`publicArmor(_:allowMissingPadding:)`). Excess padding is rejected (D3, approved by Peter 2026-12-04);
/// every other rejection stays as it was.
final class MailboxRouteArmorPaddingTests: XCTestCase {
	private let eoa = "0x3333333333333333333333333333333333333333"
	private let routeID = "B6FF020087998A06"
	private let userID = "F7FD9A642E5B8E42"
	private let routeMarker = "synthetic-route-fixture"
	private let userMarker = "synthetic-user-fixture"
	private var savedTransport: ((URL, Data) -> Result<Data, Error>)!
	private var currentAnswer = "0x"
	/// Test switches: the route armor has no parsed identity; the route subkey differs from the route id; the user subkey differs from the user id.
	private var routeIdentityMissing = false
	private var routeSubkeyID: String?
	private var userSubkeyID: String?

	override func setUp() {
		super.setUp()
		savedTransport = AddressPGPChain.transport
		AddressPGPChain.transport = { [unowned self] _, body in self.fakeNode(body) }
		BeamioMailboxRouteReadiness.testKeyIdentity = { [unowned self] armor in
			if armor.contains(self.routeMarker) {
				if self.routeIdentityMissing { return nil }
				return (String(repeating: "B", count: 40), self.routeSubkeyID ?? self.routeID)
			}
			if armor.contains(self.userMarker) {
				return (String(repeating: "A", count: 40), self.userSubkeyID ?? self.userID)
			}
			return nil
		}
		BeamioMailboxRouteReadiness.testEncryptionRecipient = { [unowned self] _ in self.routeID }
	}

	override func tearDown() {
		AddressPGPChain.transport = savedTransport
		BeamioMailboxRouteReadiness.testKeyIdentity = nil
		BeamioMailboxRouteReadiness.testEncryptionRecipient = nil
		super.tearDown()
	}

	// MARK: - Fixtures

	/// The fake node: the configured chain, a latest block, and the `searchKey` answer of this test.
	private func fakeNode(_ body: Data) -> Result<Data, Error> {
		guard let request = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
		      let id = request["id"] as? String, let method = request["method"] as? String
		else { return .failure(AddressPGPChain.ReadError.malformed) }
		let result: Any
		switch method {
		case "eth_chainId": result = "0x36ca6"
		case "eth_blockNumber": result = "0x1f4"
		case "eth_call": result = currentAnswer
		default: return .failure(AddressPGPChain.ReadError.transport("unexpected method"))
		}
		let reply: [String: Any] = ["jsonrpc": "2.0", "id": id, "result": result]
		return .success((try? JSONSerialization.data(withJSONObject: reply)) ?? Data())
	}

	private func armor(_ marker: String) -> String {
		"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\(marker)\n-----END PGP PUBLIC KEY BLOCK-----"
	}

	private func word(_ n: Int) -> [UInt8] {
		[UInt8](repeating: 0, count: 24) + withUnsafeBytes(of: UInt64(n).bigEndian) { Array($0) }
	}

	/// The `searchKey` answer for four strings (user id, user armor, route id, route armor) and the online flag = 1, laid out as the decoder reads it.
	private func answer(_ fields: [String]) -> String {
		var head: [UInt8] = []
		var tail: [UInt8] = []
		var offset = 160
		for field in fields {
			head += word(offset)
			let bytes = Array(field.utf8)
			let encoded = word(bytes.count) + bytes + [UInt8](repeating: 0, count: (32 - bytes.count % 32) % 32)
			tail += encoded
			offset += encoded.count
		}
		let bytes = head + word(1) + tail
		return "0x" + bytes.map { String(format: "%02x", $0) }.joined()
	}

	/// The route field as the chain holds it: standard base64 of the armor text, with `extraSpaces` trailing spaces (the decoded text trims them).
	private func base64(_ text: String, extraSpaces: Int) -> (padded: String, unpadded: String) {
		let padded = Data((text + String(repeating: " ", count: extraSpaces)).utf8).base64EncodedString()
		return (padded, padded.trimmingCharacters(in: CharacterSet(charactersIn: "=")))
	}

	/// A variant whose unpadded length is `remainder` modulo 4: 2 and 3 need padding, 0 needs none.
	private func variant(of text: String, remainder: Int) -> (padded: String, unpadded: String) {
		for extra in 0 ..< 3 {
			let candidate = base64(text, extraSpaces: extra)
			if candidate.unpadded.count % 4 == remainder { return candidate }
		}
		XCTFail("no variant with remainder \(remainder)")
		return base64(text, extraSpaces: 0)
	}

	private func read(routeField: String, userField: String? = nil) -> Result<BeamioMailboxRouteReadiness.VerifiedRoute?, Error> {
		currentAnswer = answer([userID, userField ?? armor(userMarker), routeID, routeField])
		return BeamioMailboxRouteReadiness.read(eoa: eoa)
	}

	private func acceptedRouteArmor(_ result: Result<BeamioMailboxRouteReadiness.VerifiedRoute?, Error>) -> String? {
		guard case .success(let route) = result else { return nil }
		return route?.routeArmor
	}

	/// Rejected as malformed: the one error the decoder gives for a route field or a user field it refuses.
	private func isMalformedRejection(_ result: Result<BeamioMailboxRouteReadiness.VerifiedRoute?, Error>) -> Bool {
		guard case .failure(let error) = result, let readError = error as? AddressPGPChain.ReadError else { return false }
		return readError == .malformed
	}

	private func replacing(_ text: String, at index: Int, with character: Character) -> String {
		var chars = Array(text)
		chars[index] = character
		return String(chars)
	}

	private func inserting(_ text: String, at index: Int, _ insert: String) -> String {
		var chars = Array(text)
		chars.insert(contentsOf: insert, at: index)
		return String(chars)
	}

	// MARK: - Complete input is read as before (control)

	func testCompleteRouteArmorIsAcceptedWithTheSameArmorAsBefore() {
		for extra in 0 ..< 3 {
			let v = base64(armor(routeMarker), extraSpaces: extra)
			let result = read(routeField: v.padded)
			XCTAssertEqual(acceptedRouteArmor(result), armor(routeMarker), "a complete route armor, extra spaces \(extra)")
		}
	}

	func testCompleteRouteArmorWithoutPaddingNeedIsAccepted() {
		let v = variant(of: armor(routeMarker), remainder: 0)
		XCTAssertFalse(v.padded.contains("="), "the fixture has no padding")
		XCTAssertEqual(acceptedRouteArmor(read(routeField: v.padded)), armor(routeMarker))
	}

	// MARK: - Missing trailing padding is restored (red before the change)

	func testRouteArmorMissingPaddingWithLengthRemainderTwoIsAccepted() {
		let v = variant(of: armor(routeMarker), remainder: 2)
		XCTAssertEqual(v.unpadded.count % 4, 2, "the fixture is the chain form (len mod 4 = 2)")
		XCTAssertEqual(acceptedRouteArmor(read(routeField: v.unpadded)), armor(routeMarker))
	}

	func testRouteArmorMissingPaddingWithLengthRemainderThreeIsAccepted() {
		let v = variant(of: armor(routeMarker), remainder: 3)
		XCTAssertEqual(v.unpadded.count % 4, 3, "the fixture is the chain form (len mod 4 = 3)")
		XCTAssertEqual(acceptedRouteArmor(read(routeField: v.unpadded)), armor(routeMarker))
	}

	func testRestoredPaddingGivesTheSameResultAsTheCompletePadding() {
		for remainder in [2, 3] {
			let v = variant(of: armor(routeMarker), remainder: remainder)
			let complete = acceptedRouteArmor(read(routeField: v.padded))
			let restored = acceptedRouteArmor(read(routeField: v.unpadded))
			XCTAssertEqual(restored, complete, "remainder \(remainder): the restored input equals the complete one")
			XCTAssertEqual(restored, armor(routeMarker))
		}
	}

	// MARK: - Rejections that stay (green on the base and with the change)

	func testUnrestorableRouteFieldsAreRejected() {
		let base = variant(of: armor(routeMarker), remainder: 2).unpadded
		let cases: [(String, String)] = [
			("length remainder one", String(base.dropLast())),
			("non-base64 character", replacing(base, at: 4, with: "*")),
			("embedded equals sign", inserting(base, at: 4, "=")),
			("one pad on remainder two", base + "="),
			("leading equals sign", "=" + base),
		]
		for (label, field) in cases {
			XCTAssertTrue(isMalformedRejection(read(routeField: field)), "rejected: \(label)")
		}
	}

	// MARK: - Behaviour tightening (D3, approved by Peter 2026-12-04): excess padding is rejected

	/// D3: the base accepted some route armor with excess padding; the change rejects it. Every case is a real armor with a wrong padding count.
	/// Red on the base where the base accepts the case, green with the change. A bare fragment such as "ABCD=" or "====" is not armor and is
	/// rejected by the armor check on every tree, so the cases below are built from the real armor instead.
	func testExcessPaddingOnTheRouteArmorIsRejected() {
		let complete = variant(of: armor(routeMarker), remainder: 0).padded
		let remainderTwo = variant(of: armor(routeMarker), remainder: 2).unpadded
		let remainderThree = variant(of: armor(routeMarker), remainder: 3).unpadded
		let cases: [(String, String)] = [
			("complete length, one extra pad", complete + "="),
			("complete length, two extra pads", complete + "=="),
			("complete length, four pads", complete + "===="),
			("remainder two, three pads", remainderTwo + "==="),
			("remainder three, two pads", remainderThree + "=="),
		]
		for (label, field) in cases {
			XCTAssertTrue(isMalformedRejection(read(routeField: field)), "D3 tightening, rejected: \(label)")
		}
	}

	func testBrokenOrPrivateRouteArmorIsRejected() {
		let noEnd = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\(routeMarker)"
		let noBegin = "\(routeMarker)\n-----END PGP PUBLIC KEY BLOCK-----"
		let privateBlock = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\(routeMarker)\n-----END PGP PRIVATE KEY BLOCK-----"
		let privateInPublic = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\(routeMarker)\nPRIVATE KEY BLOCK\n-----END PGP PUBLIC KEY BLOCK-----"
		for (label, text) in [("no END line", noEnd), ("no BEGIN line", noBegin), ("private key block", privateBlock), ("private key text in a public block", privateInPublic)] {
			for remainder in [0, 2, 3] {
				let v = variant(of: text, remainder: remainder)
				XCTAssertTrue(isMalformedRejection(read(routeField: v.unpadded)), "rejected unpadded (remainder \(remainder)): \(label)")
				XCTAssertTrue(isMalformedRejection(read(routeField: v.padded)), "rejected padded: \(label)")
			}
		}
	}

	func testRouteArmorWithoutParsedIdentityIsRejected() {
		routeIdentityMissing = true
		let v = variant(of: armor(routeMarker), remainder: 2)
		XCTAssertTrue(isMalformedRejection(read(routeField: v.unpadded)), "no key identity")
		XCTAssertTrue(isMalformedRejection(read(routeField: v.padded)), "no key identity, complete")
	}

	func testRouteIDDifferentFromTheFirstSubkeyIsRejected() {
		routeSubkeyID = "A1B2C3D4E5F60718"
		let v = variant(of: armor(routeMarker), remainder: 2)
		XCTAssertTrue(isMalformedRejection(read(routeField: v.unpadded)), "route id differs from the subkey")
		XCTAssertTrue(isMalformedRejection(read(routeField: v.padded)), "route id differs from the subkey, complete")
	}

	func testUserSegmentIdentityMismatchIsRejected() {
		userSubkeyID = "0000000000000001"
		let route = variant(of: armor(routeMarker), remainder: 2)
		let userArmor = armor(userMarker)
		XCTAssertTrue(isMalformedRejection(read(routeField: route.padded, userField: userArmor)), "user subkey differs from the user id")
	}

	/// S3 positive control: a user segment with complete padding is accepted. So the rejection of an unpadded user segment (below) comes from the
	/// padding rule, not from the user field being unreadable.
	func testUserSegmentWithCompletePaddingIsAccepted() {
		let route = variant(of: armor(routeMarker), remainder: 2)
		let userPadded = variant(of: armor(userMarker), remainder: 2).padded
		XCTAssertEqual(acceptedRouteArmor(read(routeField: route.padded, userField: userPadded)), armor(routeMarker), "user segment with complete padding is accepted")
	}

	/// Only the route segment is restored. A user segment with missing padding stays rejected (not relaxed by this change).
	func testUserSegmentWithMissingPaddingStaysRejected() {
		let route = variant(of: armor(routeMarker), remainder: 2)
		let userUnpadded = variant(of: armor(userMarker), remainder: 2).unpadded
		XCTAssertTrue(isMalformedRejection(read(routeField: route.unpadded, userField: userUnpadded)), "user segment is not restored")
	}
}
#endif
