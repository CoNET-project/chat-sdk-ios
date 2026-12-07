import Foundation
import XCTest
@testable import ConetChatSDK

/// The verdict of a read that finds no usable encryption key is `deny_mismatch`: no record, a key that cannot be read, several or no usable
/// encryption subkeys, a primary key alone, a revoked or expired subkey. A read that fails (network, chain id) stays `unconfirmed`.
/// The front check is the first test: a normal account key (an Ed25519 primary and a Curve25519 subkey) must still pass.
/// The keys are the temporary fixture keys and synthetic shapes. The chain is a mock transport; synthetic addresses only.
/// 临时夹具，三端共用向量 v3 落地后替换。
final class CallKeyDenyMappingTests: XCTestCase {
	private let local = "0x2222222222222222222222222222222222222222"
	private let caller = "0x1111111111111111111111111111111111111111"
	private let now = Date(timeIntervalSince1970: 1_800_000_000)
	private let chain = CallKeyChainMock()
	private var savedTransport: (URL, Data) -> Result<Data, Error> = { _, _ in .failure(AddressPGPChain.ReadError.unconfigured) }

	override func setUp() {
		super.setUp()
		savedTransport = AddressPGPChain.transport
		chain.install()
		chain.exists = false
		chain.readable = true
		chain.chainIdHex = "0x36ca6"
		BeamioCallerKeyJudge.forgetVerdicts()
		_ = BeamioCallKeyStore.remove(eoa: local)
	}

	override func tearDown() {
		AddressPGPChain.transport = savedTransport
		_ = BeamioCallKeyStore.remove(eoa: local)
		BeamioCallerKeyJudge.forgetVerdicts()
		super.tearDown()
	}

	// MARK: - helpers

	private func judge() -> BeamioCallerKeyJudge.Verdict {
		BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: UUID().uuidString, sessionId: "s1", now: now)
	}

	/// The chain record names `keyId` and carries `armor`.
	private func recordArmor(_ armor: String, keyId: String) {
		chain.exists = true
		chain.armor = armor
		chain.keyID = keyId
	}

	/// The 16-hex key ID (the suffix of the fingerprint) of the encryption subkey of `armor`, or nil when the subkey is not unambiguous.
	private func subkeyKeyId(_ armor: String) -> String? {
		BeamioPGPFingerprint.encryptionSubkeyFingerprint(armor: armor, now: now).map { String($0.suffix(16)).uppercased() }
	}

	/// The number of history notes waiting in the account's file once `verdict` is acted on. With no history target, a deny waits there.
	private func pendingNotesAfter(_ verdict: BeamioCallerKeyJudge.Verdict) -> Int {
		BeamioCallKeyNotes.noteVerdict(verdict, localEoa: local, peer: caller, callId: "c1", sessionId: "s1", createdAt: 1, target: nil)
		guard case .loaded(let doc) = BeamioCallKeyStore.load(eoa: local) else { return 0 }
		return doc.pendingNotes.count
	}

	private func packet(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] {
		CallKeySynthetic.packet(tag, body)
	}

	private func primaryBody() -> [UInt8] {
		CallKeySynthetic.keyBody(creation: 1_700_000_000, material: 3)
	}

	private func subkeyBody(creation: UInt32 = 1_700_000_000, material: UInt8 = 9) -> [UInt8] {
		CallKeySynthetic.keyBody(creation: creation, material: material)
	}

	private func armorText(_ packets: [UInt8]) -> String {
		"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + Data(packets).base64EncodedString() + "\n=AAAA\n-----END PGP PUBLIC KEY BLOCK-----\n"
	}

	/// The primary key and its user ID, with a self signature that carries no key flags. No subkey.
	private func primaryOnly() -> [UInt8] {
		packet(6, primaryBody()) + packet(13, Array("alice".utf8)) + packet(2, CallKeySynthetic.bindingSignature(flags: 0x03))
	}

	/// A v4 signature body with the given hashed subpackets. Type 0x18 is a subkey binding, 0x28 a subkey revocation. Placeholder MPIs:
	/// these cases are decided before any signature is verified.
	private func signature(_ hashed: [UInt8], type: UInt8 = 0x18) -> [UInt8] {
		[4, type, 22, 8, UInt8(hashed.count >> 8), UInt8(hashed.count & 0xFF)] + hashed + [0, 0, 0, 0]
	}

	private func flagsSubpacket(_ flags: UInt8) -> [UInt8] {
		[2, 27, flags]
	}

	private func expirySubpacket(_ seconds: UInt32) -> [UInt8] {
		[5, 9] + CallKeySynthetic.be32(seconds)
	}

	// MARK: - front check

	/// 本端夹具，非共享向量
	func testTheFrontCheckNormalAccountKeysStillPassFirstContact() throws {
		for role in ["cv", "cV", "ev", "eV"] {
			_ = BeamioCallKeyStore.remove(eoa: local)
			let armor = try CallKeyRealFixtures.publicArmor(role: role)
			let keyId = try XCTUnwrap(subkeyKeyId(armor), "\(role): one usable encryption subkey")
			recordArmor(armor, keyId: keyId)
			XCTAssertEqual(judge(), .passFirstContact, "\(role): a normal account key passes the first contact")
		}
	}

	// MARK: - reads that find no usable key: deny_mismatch

	func testNoRecordIsDenyMismatchAndWaitsAsANote() {
		chain.exists = false
		let verdict = judge()
		XCTAssertEqual(verdict, .denyMismatch)
		XCTAssertEqual(pendingNotesAfter(verdict), 1)
	}

	func testAKeyThatCannotBeReadIsDenyMismatchAndWaitsAsANote() {
		// The armor header is there, but the packets hold no key: the key cannot be read.
		recordArmor("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----\n", keyId: "0000000000000001")
		let verdict = judge()
		XCTAssertEqual(verdict, .denyMismatch)
		XCTAssertEqual(pendingNotesAfter(verdict), 1)
	}

	/// The chain answered and decoded, but the stored value is not a readable armor: the answer is final, a key that cannot be read (FC-43, rule (c)).
	func testAStoredValueThatIsNotAnArmorIsDenyMismatchAndWaitsAsANote() {
		recordArmor("not armor", keyId: "0000000000000001")
		let verdict = judge()
		XCTAssertEqual(verdict, .denyMismatch)
		XCTAssertEqual(pendingNotesAfter(verdict), 1)
	}

	/// The node answered, but the answer does not decode as the `_pgpKeys` result: no answer was read, so `unconfirmed` and nothing is written.
	func testAnAnswerThatDoesNotDecodeIsUnconfirmedAndWritesNothing() {
		chain.keysAnswer = "0x1234"
		let verdict = judge()
		XCTAssertEqual(verdict, .unconfirmed)
		XCTAssertEqual(pendingNotesAfter(verdict), 0)
	}

	func testSeveralEncryptionSubkeysAreDenyMismatch() {
		let text = armorText(primaryOnly()
			+ packet(14, subkeyBody(material: 9)) + packet(2, signature(flagsSubpacket(0x0C)))
			+ packet(14, subkeyBody(creation: 1_700_000_100, material: 10)) + packet(2, signature(flagsSubpacket(0x0C))))
		recordArmor(text, keyId: "0000000000000001")
		let verdict = judge()
		XCTAssertEqual(verdict, .denyMismatch)
		XCTAssertEqual(pendingNotesAfter(verdict), 1)
	}

	func testASignOnlySubkeyIsDenyMismatch() {
		let text = armorText(primaryOnly() + packet(14, subkeyBody()) + packet(2, signature(flagsSubpacket(0x02))))
		recordArmor(text, keyId: "0000000000000001")
		let verdict = judge()
		XCTAssertEqual(verdict, .denyMismatch)
		XCTAssertEqual(pendingNotesAfter(verdict), 1)
	}

	func testASubkeyWithoutKeyFlagsIsDenyMismatch() {
		let text = armorText(primaryOnly() + packet(14, subkeyBody()) + packet(2, signature([])))
		recordArmor(text, keyId: "0000000000000001")
		let verdict = judge()
		XCTAssertEqual(verdict, .denyMismatch)
		XCTAssertEqual(pendingNotesAfter(verdict), 1)
	}

	func testAPrimaryKeyAloneIsDenyMismatch() {
		recordArmor(armorText(primaryOnly()), keyId: "0000000000000001")
		let verdict = judge()
		XCTAssertEqual(verdict, .denyMismatch)
		XCTAssertEqual(pendingNotesAfter(verdict), 1)
	}

	func testARevokedSubkeyIsDenyMismatch() {
		let text = armorText(primaryOnly() + packet(14, subkeyBody()) + packet(2, signature(flagsSubpacket(0x0C)))
			+ packet(2, signature([], type: 0x28)))
		recordArmor(text, keyId: "0000000000000001")
		let verdict = judge()
		XCTAssertEqual(verdict, .denyMismatch)
		XCTAssertEqual(pendingNotesAfter(verdict), 1)
	}

	func testAnExpiredSubkeyIsDenyMismatch() {
		let text = armorText(primaryOnly() + packet(14, subkeyBody())
			+ packet(2, signature(flagsSubpacket(0x0C) + expirySubpacket(3600))))
		recordArmor(text, keyId: "0000000000000001")
		let verdict = judge()
		XCTAssertEqual(verdict, .denyMismatch)
		XCTAssertEqual(pendingNotesAfter(verdict), 1)
	}

	// MARK: - reads that fail: unconfirmed, nothing written

	/// 本端夹具，非共享向量
	func testAChainIdOtherThanTheWhitelistedOneIsUnconfirmedAndWritesNothing() throws {
		let armor = try CallKeyRealFixtures.publicArmor(role: "cv")
		recordArmor(armor, keyId: try XCTUnwrap(subkeyKeyId(armor)))
		chain.chainIdHex = "0x1"
		let verdict = judge()
		XCTAssertEqual(verdict, .unconfirmed)
		XCTAssertEqual(pendingNotesAfter(verdict), 0)
	}

	/// 本端夹具，非共享向量
	func testAReadFailureIsUnconfirmedAndWritesNothing() throws {
		let armor = try CallKeyRealFixtures.publicArmor(role: "cv")
		recordArmor(armor, keyId: try XCTUnwrap(subkeyKeyId(armor)))
		chain.readable = false
		let verdict = judge()
		XCTAssertEqual(verdict, .unconfirmed)
		XCTAssertEqual(pendingNotesAfter(verdict), 0)
	}
}
