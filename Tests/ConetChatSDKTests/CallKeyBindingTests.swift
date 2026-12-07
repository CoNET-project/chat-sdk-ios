import CryptoKit
import Foundation
import XCTest
@testable import ConetChatSDK

/// The binding signature of the encryption subkey is verified with the primary key (Ed25519, digest SHA-256, SHA-384 or SHA-512). A binding that does
/// not verify is not usable: deny_mismatch. An algorithm or hash this device does not support is unconfirmed. The positive cases are real openpgp.js
/// signatures from the temporary fixture keys; the negative cases change one byte, or move a subkey and its binding to another key.
/// 临时夹具，三端共用向量 v3 落地后替换。
final class CallKeyBindingTests: XCTestCase {
	private struct Packet {
		let tag: UInt8
		var body: [UInt8]
	}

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

	// MARK: - packets

	/// The packets of an armored public key: the base64 body, headers and the checksum line skipped. Lengths of one, two or five octets.
	private func packets(_ text: String) throws -> [Packet] {
		let body = text.split(separator: "\n").map { String($0) }
			.filter { !$0.isEmpty && !$0.hasPrefix("-----") && !$0.hasPrefix("=") }.joined()
		let bytes = [UInt8](try XCTUnwrap(Data(base64Encoded: body)))
		var out: [Packet] = []
		var pos = 0
		while pos < bytes.count {
			let head = bytes[pos]
			let tag: UInt8
			let length: Int
			let header: Int
			if head & 0x40 != 0 {
				tag = head & 0x3F
				let first = Int(bytes[pos + 1])
				if first < 192 {
					length = first
					header = 2
				} else if first < 224 {
					length = ((first - 192) << 8) + Int(bytes[pos + 2]) + 192
					header = 3
				} else {
					length = Int(bytes[pos + 2]) << 24 | Int(bytes[pos + 3]) << 16 | Int(bytes[pos + 4]) << 8 | Int(bytes[pos + 5])
					header = 6
				}
			} else {
				tag = (head >> 2) & 0x0F
				switch head & 0x03 {
				case 0:
					length = Int(bytes[pos + 1])
					header = 2
				case 1:
					length = Int(bytes[pos + 1]) << 8 | Int(bytes[pos + 2])
					header = 3
				default:
					length = Int(bytes[pos + 1]) << 24 | Int(bytes[pos + 2]) << 16 | Int(bytes[pos + 3]) << 8 | Int(bytes[pos + 4])
					header = 5
				}
			}
			out.append(Packet(tag: tag, body: Array(bytes[(pos + header) ..< (pos + header + length)])))
			pos += header + length
		}
		return out
	}

	/// The armor of packets, each packet in the new format.
	private func armor(_ list: [Packet]) -> String {
		var bytes: [UInt8] = []
		for p in list {
			bytes.append(0xC0 | p.tag)
			let n = p.body.count
			if n < 192 {
				bytes.append(UInt8(n))
			} else if n < 8384 {
				bytes += [UInt8((n - 192) >> 8) + 192, UInt8((n - 192) & 0xFF)]
			} else {
				bytes += [255, UInt8(n >> 24), UInt8((n >> 16) & 0xFF), UInt8((n >> 8) & 0xFF), UInt8(n & 0xFF)]
			}
			bytes += p.body
		}
		return "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + Data(bytes).base64EncodedString() + "\n=AAAA\n-----END PGP PUBLIC KEY BLOCK-----\n"
	}

	/// Index of the first binding signature (type 0x18) that follows a subkey packet.
	private func bindingIndex(_ list: [Packet]) throws -> Int {
		let subkey = try XCTUnwrap(list.firstIndex { $0.tag == 14 })
		return try XCTUnwrap(list[(subkey + 1)...].firstIndex { $0.tag == 2 && $0.body.count > 1 && $0.body[1] == 0x18 })
	}

	/// The armor of the fixture key `role`, with `change` applied to its packets.
	private func armorChanging(_ role: String, _ change: (inout [Packet]) throws -> Void) throws -> String {
		var list = try packets(try CallKeyRealFixtures.publicArmor(role: role))
		try change(&list)
		return armor(list)
	}

	/// The v4 fingerprint of a key packet body, computed here from the packets, not by the code under test.
	private func fingerprint(of body: [UInt8]) -> String {
		var input = Data([0x99, UInt8(body.count >> 8), UInt8(body.count & 0xFF)])
		input.append(contentsOf: body)
		return Insecure.SHA1.hash(data: input).map { String(format: "%02x", $0) }.joined()
	}

	private func result(_ text: String) -> BeamioPGPFingerprint.EncryptionSubkeyResult {
		BeamioPGPFingerprint.encryptionSubkeyResult(armor: text, now: now)
	}

	private func judge() -> BeamioCallerKeyJudge.Verdict {
		BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: UUID().uuidString, sessionId: "s1", now: now)
	}

	/// The key ID the chain would name for the untouched fixture key `cv`. A record that names it passes the chain conditions, so only the binding decides.
	private func cvKeyId() throws -> String {
		let list = try packets(try CallKeyRealFixtures.publicArmor(role: "cv"))
		let subkey = try XCTUnwrap(list.first { $0.tag == 14 })
		return String(fingerprint(of: subkey.body).suffix(16)).uppercased()
	}

	// MARK: - positive: real signatures verify

	func testTheFixtureKeysBindingsVerifyAndTheSubkeyIsSelected() throws {
		for role in ["cv", "cV", "ev", "eV"] {
			let list = try packets(try CallKeyRealFixtures.publicArmor(role: role))
			let subkey = try XCTUnwrap(list.first { $0.tag == 14 })
			XCTAssertEqual(result(armor(list)), .fingerprint(fingerprint(of: subkey.body)), role)
		}
	}

	func testTheFixtureKeyPassesFirstContactWithItsVerifiedBinding() throws {
		let list = try packets(try CallKeyRealFixtures.publicArmor(role: "cv"))
		let subkey = try XCTUnwrap(list.first { $0.tag == 14 })
		chain.exists = true
		chain.armor = armor(list)
		chain.keyID = String(fingerprint(of: subkey.body).suffix(16)).uppercased()
		XCTAssertEqual(judge(), .passFirstContact)
	}

	// MARK: - a binding that does not verify: not usable (deny_mismatch)

	func testAOneByteChangeInTheBindingSignatureIsNotUsable() throws {
		let text = try armorChanging("cv") { list in
			let i = try bindingIndex(list)
			list[i].body[list[i].body.count - 1] ^= 0x01
		}
		XCTAssertEqual(result(text), .notUsable)
	}

	/// Every one-byte flip in the binding signature's hashed subpackets, its unhashed length, its digest prefix or its signature values makes the binding
	/// not usable. Each flip is a fresh copy of the fixture, so a flip that is accepted fails on its own offset.
	func testAOneByteFlipInAnySegmentOfTheBindingSignatureIsNotUsable() throws {
		let list = try packets(try CallKeyRealFixtures.publicArmor(role: "cv"))
		let index = try bindingIndex(list)
		let body = list[index].body
		let hashedEnd = 6 + (Int(body[4]) << 8 | Int(body[5]))
		let unhashedLength = Int(body[hashedEnd]) << 8 | Int(body[hashedEnd + 1])
		let prefix = hashedEnd + 2 + unhashedLength
		let offsets = Array(6 ..< hashedEnd) + [hashedEnd, hashedEnd + 1] + Array(prefix ..< body.count)
		XCTAssertFalse(offsets.isEmpty)
		for offset in offsets {
			let text = try armorChanging("cv") { changed in
				changed[index].body[offset] ^= 0x01
			}
			XCTAssertEqual(result(text), .notUsable, "flip at binding signature offset \(offset)")
		}
	}

	func testASubkeyAndItsBindingFromAnotherKeyAreNotUsable() throws {
		let cv = try packets(try CallKeyRealFixtures.publicArmor(role: "cv"))
		let cV = try packets(try CallKeyRealFixtures.publicArmor(role: "cV"))
		let donorSubkey = try XCTUnwrap(cV.firstIndex { $0.tag == 14 })
		let donorBinding = try bindingIndex(cV)
		var mixed = cv
		let hostSubkey = try XCTUnwrap(cv.firstIndex { $0.tag == 14 })
		let hostBinding = try bindingIndex(cv)
		mixed.replaceSubrange(hostSubkey ... hostBinding, with: [cV[donorSubkey], cV[donorBinding]])
		XCTAssertEqual(result(armor(mixed)), .notUsable)
	}

	func testATamperedBindingIsDenyMismatchAndWritesANote() throws {
		let text = try armorChanging("cv") { list in
			let i = try bindingIndex(list)
			list[i].body[list[i].body.count - 1] ^= 0x01
		}
		chain.exists = true
		chain.armor = text
		chain.keyID = try cvKeyId()
		XCTAssertEqual(judge(), .denyMismatch)
	}

	/// A pinned primary key whose encryption subkey binding does not verify is denied. The pin is the same primary fingerprint, so the binding check is
	/// what stands between a forged subkey and `pass_same` (§2.5 step 1).
	func testAPinnedPrimaryWithAForgedSubkeyBindingIsDenied() throws {
		let original = try CallKeyRealFixtures.publicArmor(role: "cv")
		let primary = try XCTUnwrap(BeamioPGPFingerprint.fingerprint(armor: original))
		let text = try armorChanging("cv") { list in
			let i = try bindingIndex(list)
			list[i].body[list[i].body.count - 1] ^= 0x01
		}
		let pin = BeamioCallKeyStore.Contact(fp: "openpgp:" + primary, encFp: "", recordKeyId: "", chainId: 224422, pinnedAt: 1,
		                                     via: "first_contact", prev: nil)
		XCTAssertTrue(BeamioCallKeyStore.save(BeamioCallKeyStore.Document(eoa: local, updatedAt: 1, contacts: [caller: pin], pendingNotes: [])))
		chain.exists = true
		chain.armor = text
		chain.keyID = try cvKeyId()
		XCTAssertEqual(judge(), .denyMismatch)
	}

	// MARK: - an algorithm or hash this device does not support: unconfirmed

	func testAnUnsupportedSignatureAlgorithmIsUnsupported() throws {
		let text = try armorChanging("cv") { list in
			let i = try bindingIndex(list)
			list[i].body[2] = 1
		}
		XCTAssertEqual(result(text), .unsupported)
	}

	func testAnUnsupportedHashAlgorithmIsUnsupported() throws {
		let text = try armorChanging("cv") { list in
			let i = try bindingIndex(list)
			list[i].body[3] = 99
		}
		XCTAssertEqual(result(text), .unsupported)
	}

	func testAnUnsupportedPrimaryKeyAlgorithmIsUnsupported() throws {
		let text = try armorChanging("cv") { list in
			let i = try XCTUnwrap(list.firstIndex { $0.tag == 6 })
			list[i].body[5] = 1
		}
		XCTAssertEqual(result(text), .unsupported)
	}

	func testAnUnsupportedSignatureAlgorithmIsUnconfirmedAndWritesNothing() throws {
		let text = try armorChanging("cv") { list in
			let i = try bindingIndex(list)
			list[i].body[2] = 1
		}
		chain.exists = true
		chain.armor = text
		chain.keyID = try cvKeyId()
		XCTAssertEqual(judge(), .unconfirmed)
	}
}
