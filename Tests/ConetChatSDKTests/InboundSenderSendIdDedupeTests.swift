import XCTest
@testable import ConetChatSDK

/// Inbound inbox dedupe: the inbox keeps one record per (verified sender, sendId). A second arrival of the same pair with another armor
/// is not shown, not stored and not notified again; it is acked as a copy. Synthetic data only.
final class InboundSenderSendIdDedupeTests: XCTestCase {
	private let alice = "0xAAAA000000000000000000000000000000000001"
	private let bob = "0xBBBB000000000000000000000000000000000002"
	private let sendA = "5f0c6a52-2b8e-4d1a-9c3e-7a1b2c3d4e5f"
	private let sendB = "7a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"

	override func setUp() {
		super.setUp()
		_ = BeamioConetChatInboxStore.clear()
	}

	override func tearDown() {
		_ = BeamioConetChatInboxStore.clear()
		super.tearDown()
	}

	private func line(_ sendId: String?) -> String {
		var object: [String: Any] = ["from": "them", "text": "hello", "createdAt": 1_796_256_001_000]
		if let sendId { object["sendId"] = sendId }
		return String(data: try! JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]), encoding: .utf8)!
	}

	private func admit(_ hash: String, key: String?) -> BeamioConetChatInboxStore.Admission {
		BeamioConetChatInboxStore.admit(armorHash: hash, armor: "-----BEGIN PGP MESSAGE-----\(hash)", viaDomain: "", senderKey: key)
	}

	/// (1) the same sender and sendId arriving twice with two armors: stored and shown once; the second is a known copy.
	func testTheSameSenderAndSendIdIsStoredOnce() {
		let key = BeamioConetChatInboxStore.senderSendKey(from: alice, plaintext: line(sendA))
		XCTAssertNotNil(key)
		XCTAssertTrue(admit("0x01", key: key).stored)
		let second = admit("0x02", key: key)
		XCTAssertTrue(second.known, "a re-encrypted copy of the same sendId from the same sender is known")
		XCTAssertFalse(second.stored, "and is not stored again")
		var input = InboundFrameRule.Input()
		input.dedupeKnown = second.known
		let outcome = InboundFrameRule.decide(armorHash: "0x02", input)
		XCTAssertEqual(outcome.displayed, 0, "not shown or notified again")
		XCTAssertEqual(outcome.ackSent, ["0x02"], "acked as a copy, so the mailbox stops redelivering")
	}

	/// (2) the record is read from the file on every call (nothing is cached), so a later arrival after a restart is still known.
	func testTheRecordSurvivesARestart() {
		let key = BeamioConetChatInboxStore.senderSendKey(from: alice, plaintext: line(sendA))
		XCTAssertTrue(admit("0x11", key: key).stored)
		let afterRestart = admit("0x12", key: key)
		XCTAssertTrue(afterRestart.known, "the dedupe record is on disk, not in memory")
		XCTAssertFalse(afterRestart.stored)
	}

	/// (3) another sender with the same sendId is a different message: not swallowed.
	func testADifferentSenderWithTheSameSendIdIsNotDeduped() {
		let keyAlice = BeamioConetChatInboxStore.senderSendKey(from: alice, plaintext: line(sendA))
		let keyBob = BeamioConetChatInboxStore.senderSendKey(from: bob, plaintext: line(sendA))
		XCTAssertTrue(admit("0x21", key: keyAlice).stored)
		let bobCopy = admit("0x22", key: keyBob)
		XCTAssertFalse(bobCopy.known)
		XCTAssertTrue(bobCopy.stored, "bob's frame with alice's sendId is stored")
	}

	/// (4) the same sender with another sendId is another message: both delivered.
	func testTheSameSenderWithAnotherSendIdIsNotDeduped() {
		XCTAssertTrue(admit("0x31", key: BeamioConetChatInboxStore.senderSendKey(from: alice, plaintext: line(sendA))).stored)
		let other = admit("0x32", key: BeamioConetChatInboxStore.senderSendKey(from: alice, plaintext: line(sendB)))
		XCTAssertFalse(other.known)
		XCTAssertTrue(other.stored)
	}

	/// (5) a line without a sendId is not deduped: each arrival is handled as before.
	func testALineWithoutASendIdIsNotDeduped() {
		let key = BeamioConetChatInboxStore.senderSendKey(from: alice, plaintext: line(nil))
		XCTAssertNil(key)
		XCTAssertTrue(admit("0x41", key: key).stored)
		XCTAssertTrue(admit("0x42", key: key).stored)
	}

	/// The key is the verified sender in lower case and the sendId. A direct chat line and a signed envelope carry the same key; a control
	/// line with a `type` has none.
	func testTheSenderSendKeyFormat() {
		XCTAssertEqual(BeamioConetChatInboxStore.senderSendKey(from: alice, plaintext: line(sendA)), alice.lowercased() + "|" + sendA)
		let inner = line(sendA)
		let envelope = String(data: try! JSONSerialization.data(withJSONObject: [
			"timestamp": 1, "from": alice, "signMessage": "0x" + String(repeating: "b", count: 130), "text": inner,
		]), encoding: .utf8)!
		XCTAssertEqual(BeamioConetChatInboxStore.senderSendKey(from: alice, plaintext: envelope), alice.lowercased() + "|" + sendA)
		let control = String(data: try! JSONSerialization.data(withJSONObject: ["type": "voice_offer_store", "sendId": sendA]), encoding: .utf8)!
		XCTAssertNil(BeamioConetChatInboxStore.senderSendKey(from: alice, plaintext: control))
		XCTAssertNil(BeamioConetChatInboxStore.senderSendKey(from: alice, plaintext: line("")))
	}
}
