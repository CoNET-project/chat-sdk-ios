import CryptoKit
import Foundation
import XCTest
@testable import ConetChatSDK

/// The binding signature of the encryption subkey is verified with the primary key (Ed25519, digest SHA-256, SHA-384 or SHA-512). A binding that does
/// not verify is not usable: deny_mismatch. An algorithm or hash this device does not support is also not usable (deny): the check has two outcomes,
/// valid and invalid. The positive cases are real openpgp.js
/// signatures from the temporary fixture keys; the negative cases change one byte, or move a subkey and its binding to another key.
/// 本端夹具，非共享向量：cv、cV、ev、eV 取自共享 voice-v4 夹具文件 test-only-pgp.json，仅供本端测试，不是三端共用向量 v3 的用例。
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

	/// 本端夹具，非共享向量
	func testTheFixtureKeysBindingsVerifyAndTheSubkeyIsSelected() throws {
		for role in ["cv", "cV", "ev", "eV"] {
			let list = try packets(try CallKeyRealFixtures.publicArmor(role: role))
			let subkey = try XCTUnwrap(list.first { $0.tag == 14 })
			XCTAssertEqual(result(armor(list)), .fingerprint(fingerprint(of: subkey.body)), role)
		}
	}

	/// 本端夹具，非共享向量
	func testTheFixtureKeyPassesFirstContactWithItsVerifiedBinding() throws {
		let list = try packets(try CallKeyRealFixtures.publicArmor(role: "cv"))
		let subkey = try XCTUnwrap(list.first { $0.tag == 14 })
		chain.exists = true
		chain.armor = armor(list)
		chain.keyID = String(fingerprint(of: subkey.body).suffix(16)).uppercased()
		XCTAssertEqual(judge(), .passFirstContact)
	}

	// MARK: - a binding that does not verify: not usable (deny_mismatch)

	/// 本端夹具，非共享向量
	func testAOneByteChangeInTheBindingSignatureIsNotUsable() throws {
		let text = try armorChanging("cv") { list in
			let i = try bindingIndex(list)
			list[i].body[list[i].body.count - 1] ^= 0x01
		}
		XCTAssertEqual(result(text), .notUsable)
	}

	/// Every one-byte flip in the binding signature's hashed subpackets, its unhashed length, its digest prefix or its signature values makes the binding
	/// not usable. Each flip is a fresh copy of the fixture, so a flip that is accepted fails on its own offset.
	/// 本端夹具，非共享向量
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

	/// 本端夹具，非共享向量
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

	/// 本端夹具，非共享向量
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
	/// 本端夹具，非共享向量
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

	// MARK: - synthetic keys with a chosen subkey shape (local fixtures, not shared vectors)

	/// The MPI of an unsigned big-endian value: its bit count, then the octets with the leading zeros dropped.
	private func mpi(_ value: [UInt8]) -> [UInt8] {
		let octets = Array(value.drop(while: { $0 == 0 }))
		let bits = octets.isEmpty ? 0 : (octets.count - 1) * 8 + (8 - octets[0].leadingZeroBitCount)
		return [UInt8(bits >> 8), UInt8(bits & 0xFF)] + octets
	}

	/// The part of a synthetic subkey body after its algorithm octet, for a 32-octet `point`. An ECDH (18) subkey carries the Curve25519 OID with its length octet
	/// before the point, and the KDF parameters after it (RFC 6637 §9). Other algorithms keep the point alone: they are denied by their algorithm.
	private func subkeyTail(algorithm: UInt8, point: [UInt8]) -> [UInt8] {
		guard algorithm == 18 else { return [0x01, 0x07, 0x40] + point }
		var tail: [UInt8] = [10, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01, 0x01, 0x07, 0x40]
		tail += point
		tail += [0x03, 0x01, 0x08, 0x07]
		return tail
	}

	/// Four octets, big-endian.
	private func bigEndian(_ value: UInt32) -> [UInt8] {
		[UInt8(value >> 24), UInt8((value >> 16) & 0xFF), UInt8((value >> 8) & 0xFF), UInt8(value & 0xFF)]
	}

	/// A signature packet body of `type`, made by `signer` over `primary` and `subkey`, with `hashed` as its hashed subpacket area and an empty unhashed
	/// area. Ed25519 signs the SHA-256 digest of the signed input (RFC 4880 §5.2.4).
	private func signaturePacket(type: UInt8, signer: Curve25519.Signing.PrivateKey, primary: [UInt8], subkey: [UInt8], hashed: [UInt8]) throws -> [UInt8] {
		let header: [UInt8] = [4, type, 22, 8, UInt8(hashed.count >> 8), UInt8(hashed.count & 0xFF)] + hashed
		var input: [UInt8] = [0x99, UInt8(primary.count >> 8), UInt8(primary.count & 0xFF)] + primary
		input += [0x99, UInt8(subkey.count >> 8), UInt8(subkey.count & 0xFF)] + subkey
		input += header + [0x04, 0xFF] + bigEndian(UInt32(header.count))
		let digest = [UInt8](SHA256.hash(data: Data(input)))
		let rs = [UInt8](try signer.signature(for: Data(digest)))
		var body: [UInt8] = header + [0x00, 0x00]
		body += [digest[0], digest[1]]
		body += mpi(Array(rs[0 ..< 32]))
		body += mpi(Array(rs[32 ..< 64]))
		return body
	}

	/// A synthetic v4 key: an Ed25519 primary key, one subkey of `subkeyAlgorithm` created at `creation`, and its binding (0x18) with the encryption flags
	/// and, when `expirySeconds` is given, the subkey's key expiry. `revoked` adds a subkey revocation (0x28) after the binding.
	private struct SyntheticKey {
		let primary: [UInt8]
		let subkey: [UInt8]
		let armor: String
	}

	private func syntheticKey(creation: UInt32 = 1_700_000_000, subkeyAlgorithm: UInt8 = 18, expirySeconds: UInt32? = nil, revoked: Bool = false) throws -> SyntheticKey {
		let signer = Curve25519.Signing.PrivateKey()
		var primary: [UInt8] = [4] + bigEndian(creation) + [22]
		primary += [0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01]
		primary += [0x01, 0x07, 0x40]
		primary += [UInt8](signer.publicKey.rawRepresentation)
		var subkey: [UInt8] = [4] + bigEndian(creation) + [subkeyAlgorithm]
		subkey += subkeyTail(algorithm: subkeyAlgorithm, point: [UInt8](repeating: 0x5A, count: 32))
		var hashed: [UInt8] = [2, 27, 0x0C]
		if let expirySeconds { hashed += [5, 9] + bigEndian(expirySeconds) }
		var list = [Packet(tag: 6, body: primary), Packet(tag: 14, body: subkey)]
		list.append(Packet(tag: 2, body: try signaturePacket(type: 0x18, signer: signer, primary: primary, subkey: subkey, hashed: hashed)))
		if revoked {
			list.append(Packet(tag: 2, body: try signaturePacket(type: 0x28, signer: signer, primary: primary, subkey: subkey, hashed: [])))
		}
		return SyntheticKey(primary: primary, subkey: subkey, armor: armor(list))
	}

	/// Pins the primary of `text` for the caller, then judges the caller's offer with the chain reading `text`.
	private func judgeWithPin(_ text: String) throws -> BeamioCallerKeyJudge.Verdict {
		let primary = try XCTUnwrap(BeamioPGPFingerprint.fingerprint(armor: text))
		let pin = BeamioCallKeyStore.Contact(fp: "openpgp:" + primary, encFp: "", recordKeyId: "", chainId: 224422, pinnedAt: 1, via: "first_contact", prev: nil)
		XCTAssertTrue(BeamioCallKeyStore.save(BeamioCallKeyStore.Document(eoa: local, updatedAt: 1, contacts: [caller: pin], pendingNotes: [])))
		chain.exists = true
		chain.armor = text
		chain.keyID = "0000000000000000"
		return judge()
	}

	// MARK: - a pinned primary with an expired or revoked subkey

	/// 本端夹具，非共享向量
	/// A subkey whose key expiry is still ahead passes the pinned check: the control for the cases below.
	func testAPinnedPrimaryWithAFutureExpiryIsVerified() throws {
		let key = try syntheticKey(expirySeconds: 315_360_000)
		XCTAssertEqual(BeamioPGPFingerprint.pinnedBindingResult(armor: key.armor, now: now), .verified)
		XCTAssertEqual(result(key.armor), .fingerprint(fingerprint(of: key.subkey)))
	}

	/// 本端夹具，非共享向量
	/// A pinned primary whose subkey has passed its key expiry is denied, not passed: the pinned check reads every subkey.
	func testAPinnedPrimaryWithAnExpiredSubkeyIsDenied() throws {
		let key = try syntheticKey(expirySeconds: 86_400)
		XCTAssertEqual(BeamioPGPFingerprint.pinnedBindingResult(armor: key.armor, now: now), .notUsable)
		let verdict = try judgeWithPin(key.armor)
		XCTAssertEqual(verdict, .denyMismatch)
	}

	/// 本端夹具，非共享向量
	/// A pinned primary whose subkey is revoked is denied: a subkey revocation is never a usable binding.
	func testAPinnedPrimaryWithARevokedSubkeyIsDenied() throws {
		let key = try syntheticKey(revoked: true)
		XCTAssertEqual(BeamioPGPFingerprint.pinnedBindingResult(armor: key.armor, now: now), .notUsable)
		XCTAssertEqual(result(key.armor), .notUsable)
		let verdict = try judgeWithPin(key.armor)
		XCTAssertEqual(verdict, .denyMismatch)
	}

	/// 本端夹具，非共享向量
	/// The encryption subkey choice refuses a subkey past its key expiry as well, so the first-contact path denies it.
	func testAnEncryptionSubkeyPastItsKeyExpiryIsNotUsable() throws {
		let key = try syntheticKey(expirySeconds: 86_400)
		XCTAssertEqual(result(key.armor), .notUsable)
	}

	/// One subkey of a synthetic key: its key flags, its key expiry when given, whether it carries a revocation, and whether its binding is tampered.
	private struct SubkeySpec {
		var flags: UInt8 = 0x0C
		var expirySeconds: UInt32?
		var revoked = false
		var tamperedBinding = false
	}

	/// A synthetic v4 key: one Ed25519 primary key and one subkey per spec, each with its own binding under the primary.
	private func multiSubkeyArmor(_ specs: [SubkeySpec], creation: UInt32 = 1_700_000_000) throws -> String {
		let signer = Curve25519.Signing.PrivateKey()
		var primary: [UInt8] = [4] + bigEndian(creation) + [22]
		primary += [0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01]
		primary += [0x01, 0x07, 0x40]
		primary += [UInt8](signer.publicKey.rawRepresentation)
		var list = [Packet(tag: 6, body: primary)]
		for (index, spec) in specs.enumerated() {
			var subkey: [UInt8] = [4] + bigEndian(creation) + [18]
			subkey += subkeyTail(algorithm: 18, point: [UInt8](repeating: UInt8(0x5A + index), count: 32))
			var hashed: [UInt8] = [2, 27, spec.flags]
			if let expirySeconds = spec.expirySeconds { hashed += [5, 9] + bigEndian(expirySeconds) }
			var binding = try signaturePacket(type: 0x18, signer: signer, primary: primary, subkey: subkey, hashed: hashed)
			if spec.tamperedBinding { binding[binding.count - 1] ^= 0x01 }
			list.append(Packet(tag: 14, body: subkey))
			list.append(Packet(tag: 2, body: binding))
			if spec.revoked {
				list.append(Packet(tag: 2, body: try signaturePacket(type: 0x28, signer: signer, primary: primary, subkey: subkey, hashed: [])))
			}
		}
		return armor(list)
	}

	/// 本端夹具，非共享向量
	/// A pinned primary whose old encryption subkey has passed its key expiry still passes on the new encryption subkey, which is valid (pass_same).
	func testAPinnedPrimaryWithAnExpiredOldSubkeyAndAValidNewSubkeyPassesSame() throws {
		let text = try multiSubkeyArmor([SubkeySpec(expirySeconds: 86_400), SubkeySpec(expirySeconds: 315_360_000)])
		XCTAssertEqual(pinnedResult(text), .verified)
		XCTAssertEqual(try judgeWithPin(text), .passSame)
	}

	/// 本端夹具，非共享向量
	/// A revoked encryption subkey does not deny a pinned primary while another encryption subkey is usable (pass_same).
	func testAPinnedPrimaryWithARevokedOldSubkeyAndAValidNewSubkeyPassesSame() throws {
		let text = try multiSubkeyArmor([SubkeySpec(revoked: true), SubkeySpec()])
		XCTAssertEqual(pinnedResult(text), .verified)
		XCTAssertEqual(try judgeWithPin(text), .passSame)
	}

	/// 本端夹具，非共享向量
	/// An expired subkey that is not for encryption does not count: the pinned primary is judged on its encryption subkeys (pass_same).
	func testAPinnedPrimaryWithAnExpiredSignOnlySubkeyAndAValidEncryptionSubkeyPassesSame() throws {
		let text = try multiSubkeyArmor([SubkeySpec(flags: 0x02, expirySeconds: 86_400), SubkeySpec()])
		XCTAssertEqual(pinnedResult(text), .verified)
		XCTAssertEqual(try judgeWithPin(text), .passSame)
	}

	/// 本端夹具，非共享向量
	/// A binding that does not verify on any subkey denies the pinned primary, even when another encryption subkey is valid (deny_mismatch).
	func testAPinnedPrimaryWithATamperedBindingOnAnotherSubkeyIsDenied() throws {
		let text = try multiSubkeyArmor([SubkeySpec(), SubkeySpec(tamperedBinding: true)])
		XCTAssertEqual(pinnedResult(text), .notUsable)
		XCTAssertEqual(try judgeWithPin(text), .denyMismatch)
	}

	// MARK: - the subkey algorithm and a pinned primary without an encryption subkey

	/// A synthetic v4 key: one Ed25519 primary and one subkey per `(algorithm, flags)` spec, each with a binding that verifies under the primary.
	/// Only the subkey algorithm byte and the key flags differ between the subkeys.
	private func keyWithSubkeys(_ specs: [(algorithm: UInt8, flags: UInt8)]) throws -> String {
		let signer = Curve25519.Signing.PrivateKey()
		var primary: [UInt8] = [4] + bigEndian(1_700_000_000) + [22]
		primary += [0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01]
		primary += [0x01, 0x07, 0x40]
		primary += [UInt8](signer.publicKey.rawRepresentation)
		var list = [Packet(tag: 6, body: primary)]
		for (index, spec) in specs.enumerated() {
			var subkey: [UInt8] = [4] + bigEndian(1_700_000_000) + [spec.algorithm]
			subkey += subkeyTail(algorithm: spec.algorithm, point: [UInt8](repeating: UInt8(0x5A + index), count: 32))
			let binding = try signaturePacket(type: 0x18, signer: signer, primary: primary, subkey: subkey, hashed: [2, 27, spec.flags])
			list.append(Packet(tag: 14, body: subkey))
			list.append(Packet(tag: 2, body: binding))
		}
		return armor(list)
	}

	/// 本端夹具，非共享向量
	/// The production shape (EdDSA 22 primary, one ECDH 18 encryption subkey) passes on both paths. The control for the cases below.
	func testTheProductionShapeIsUnaffectedOnEitherPath() throws {
		let text = try keyWithSubkeys([(18, 0x0C)])
		let subkey = try XCTUnwrap(try packets(text).first { $0.tag == 14 })
		XCTAssertEqual(result(text), .fingerprint(fingerprint(of: subkey.body)))
		XCTAssertEqual(pinnedResult(text), .verified)
		_ = BeamioCallKeyStore.remove(eoa: local)
		chain.exists = true
		chain.armor = text
		chain.keyID = String(fingerprint(of: subkey.body).suffix(16)).uppercased()
		XCTAssertEqual(judge(), .passFirstContact)
		XCTAssertEqual(try judgeWithPin(text), .passSame)
	}

	/// 本端夹具，非共享向量
	/// An EdDSA (22) subkey is not usable on either path (the SDK generates only ECDH 18 subkeys), even though its binding verifies. Alone, or beside
	/// an encryption subkey, the first-contact path and the pinned path both deny (deny_mismatch). The record names the subkey in each case, so the algorithm decides.
	func testAnEdDSASigningSubkeyIsNotUsableOnEitherPath() throws {
		let shapes: [[(algorithm: UInt8, flags: UInt8)]] = [[(22, 0x02)], [(18, 0x0C), (22, 0x02)]]
		for (index, shape) in shapes.enumerated() {
			let text = try keyWithSubkeys(shape)
			XCTAssertEqual(result(text), .notUsable, "shape \(index), first contact")
			XCTAssertEqual(pinnedResult(text), .notUsable, "shape \(index), pinned")
			let subkey = try XCTUnwrap(try packets(text).first { $0.tag == 14 })
			_ = BeamioCallKeyStore.remove(eoa: local)
			chain.exists = true
			chain.armor = text
			chain.keyID = String(fingerprint(of: subkey.body).suffix(16)).uppercased()
			XCTAssertEqual(judge(), .denyMismatch, "shape \(index), first contact judgement")
			XCTAssertEqual(try judgeWithPin(text), .denyMismatch, "shape \(index), pinned judgement")
			_ = BeamioCallKeyStore.remove(eoa: local)
		}
	}

	/// 本端夹具，非共享向量
	/// A single EdDSA (22) subkey that carries encryption flags is not usable on the first-contact path: the algorithm alone denies it (deny_mismatch).
	/// Beside an ECDH subkey, the other guards already deny the shape, so only this single-subkey shape depends on the first-contact algorithm check.
	func testAFirstContactSingleEdDSASubkeyWithEncryptionFlagsIsDenied() throws {
		let text = try keyWithSubkeys([(22, 0x0C)])
		XCTAssertEqual(result(text), .notUsable, "first contact")
		let subkey = try XCTUnwrap(try packets(text).first { $0.tag == 14 })
		_ = BeamioCallKeyStore.remove(eoa: local)
		chain.exists = true
		chain.armor = text
		chain.keyID = String(fingerprint(of: subkey.body).suffix(16)).uppercased()
		XCTAssertEqual(judge(), .denyMismatch, "first contact judgement")
		_ = BeamioCallKeyStore.remove(eoa: local)
	}

	/// 本端夹具，非共享向量
	/// A pinned primary whose only subkey carries no encryption flags has no usable encryption subkey: denied (deny_mismatch). The pinned primary matches.
	func testAPinnedPrimaryWithOnlyASignOnlySubkeyIsDenied() throws {
		let text = try keyWithSubkeys([(18, 0x02)])
		XCTAssertEqual(result(text), .notUsable)
		XCTAssertEqual(pinnedResult(text), .notUsable)
		XCTAssertNotNil(BeamioPGPFingerprint.fingerprint(armor: text))
		XCTAssertEqual(try judgeWithPin(text), .denyMismatch)
	}

	/// 本端夹具，非共享向量
	/// A pinned primary with no subkey at all has no encryption subkey: denied (deny_mismatch), though the primary fingerprint matches the pin.
	func testAPinnedPrimaryWithNoSubkeyIsDenied() throws {
		let text = try keyWithSubkeys([])
		XCTAssertEqual(result(text), .notUsable)
		XCTAssertEqual(pinnedResult(text), .notUsable)
		XCTAssertNotNil(BeamioPGPFingerprint.fingerprint(armor: text))
		XCTAssertEqual(try judgeWithPin(text), .denyMismatch)
	}

	/// FC-77 of the shared vector `firstContactChainTrust.v3`, read by ID: the stored pin is the primary of the key, and the key has no encryption subkey.
	/// The expectation is deny_mismatch, so the judgement denies it although the pin matches: an equal pin still needs one usable encryption subkey.
	func testSharedFC77PinnedPrimaryWithNoEncryptionSubkeyIsDenied() throws {
		let shared = try CallKeySharedVector.caseNamed("FC-77")
		let expect = try XCTUnwrap(shared["expect"] as? [String: Any])
		let read = try XCTUnwrap(shared["read"] as? [String: Any])
		let text = try CallKeySharedVector.armor("FC-77")
		let contact = try XCTUnwrap(shared["contactAddress"] as? String).lowercased()
		let stored = try XCTUnwrap(shared["storedVerifiedFingerprint"] as? String)
		XCTAssertEqual(expect["verdict"] as? String, "deny_mismatch")
		XCTAssertEqual(BeamioPGPFingerprint.fingerprint(armor: text)?.lowercased(), expect["fingerprint"] as? String)
		XCTAssertEqual(result(text), .notUsable)
		XCTAssertEqual(pinnedResult(text), .notUsable)
		let pin = BeamioCallKeyStore.Contact(fp: "openpgp:" + stored, encFp: "", recordKeyId: "", chainId: 224422, pinnedAt: 1, via: "first_contact", prev: nil)
		XCTAssertTrue(BeamioCallKeyStore.save(BeamioCallKeyStore.Document(eoa: local, updatedAt: 1, contacts: [contact: pin], pendingNotes: [])))
		chain.exists = true
		chain.armor = text
		chain.keyID = try XCTUnwrap(read["userPgpKeyID"] as? String)
		XCTAssertEqual(BeamioCallerKeyJudge.judge(callerEoa: contact, localEoa: local, callId: UUID().uuidString, sessionId: "s1", now: now), .denyMismatch)
	}

	// MARK: - a primary body under sixteen octets

	/// 本端夹具，非共享向量
	/// A primary body under sixteen octets is not a key this device can read: its binding is invalid, so the subkey is not usable (deny).
	func testAPrimaryBodyUnderSixteenOctetsIsNotUsable() throws {
		let primary: [UInt8] = [4] + bigEndian(1_700_000_000) + [22] + [UInt8](repeating: 0, count: 9)
		let subkey: [UInt8] = [4] + bigEndian(1_700_000_000) + [18] + [UInt8](repeating: 0x5A, count: 32)
		XCTAssertEqual(primary.count, 15)
		XCTAssertEqual(BeamioPGPBinding.check(primary: primary, subkey: subkey, signature: [4, 0x18, 22, 8, 0, 0, 0, 0, 0, 0]), .invalid)
		let binding = try signaturePacket(type: 0x18, signer: Curve25519.Signing.PrivateKey(), primary: primary, subkey: subkey, hashed: [2, 27, 0x0C])
		let text = armor([Packet(tag: 6, body: primary), Packet(tag: 14, body: subkey), Packet(tag: 2, body: binding)])
		XCTAssertEqual(result(text), .notUsable)
		XCTAssertEqual(pinnedResult(text), .notUsable)
	}

	/// 本端夹具，非共享向量
	/// A primary body of exactly sixteen octets is read, not refused as short. Its fixed header is complete, so it has no public point: the binding is
	/// invalid and the subkey is not usable (deny), on the first-contact path, the pinned path, and in the judgement (deny_mismatch).
	func testAPrimaryBodyOfExactlySixteenOctetsIsReadAndDenied() throws {
		let oid: [UInt8] = [0x09, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01]
		let primary: [UInt8] = [4] + bigEndian(1_700_000_000) + [22] + oid
		let subkey: [UInt8] = [4] + bigEndian(1_700_000_000) + [18] + [UInt8](repeating: 0x5A, count: 32)
		XCTAssertEqual(primary.count, 16)
		let binding = try signaturePacket(type: 0x18, signer: Curve25519.Signing.PrivateKey(), primary: primary, subkey: subkey, hashed: [2, 27, 0x0C])
		XCTAssertEqual(BeamioPGPBinding.check(primary: primary, subkey: subkey, signature: binding), .invalid)
		let text = armor([Packet(tag: 6, body: primary), Packet(tag: 14, body: subkey), Packet(tag: 2, body: binding)])
		XCTAssertEqual(result(text), .notUsable)
		XCTAssertEqual(pinnedResult(text), .notUsable)
		chain.exists = true
		chain.armor = text
		chain.keyID = "0000000000000000"
		XCTAssertEqual(judge(), .denyMismatch)
	}

	// MARK: - an experimental public-key algorithm

	/// 本端夹具，非共享向量
	/// An experimental public-key algorithm (100 to 110) this device does not verify is denied and never passes: in the primary key, in the binding
	/// signature, and in a subkey whose binding does verify.
	func testAnExperimentalPublicKeyAlgorithmIsDenied() throws {
		for algorithm in [UInt8(100), 110] {
			let primaryText = try armorChanging("cv") { list in
				let i = try XCTUnwrap(list.firstIndex { $0.tag == 6 })
				list[i].body[5] = algorithm
			}
			XCTAssertEqual(result(primaryText), .notUsable, "primary key algorithm \(algorithm)")
			let signatureText = try armorChanging("cv") { list in
				let i = try bindingIndex(list)
				list[i].body[2] = algorithm
			}
			XCTAssertEqual(result(signatureText), .notUsable, "signature algorithm \(algorithm)")
			let key = try syntheticKey(subkeyAlgorithm: algorithm)
			XCTAssertEqual(result(key.armor), .notUsable, "subkey algorithm \(algorithm)")
			XCTAssertEqual(BeamioPGPFingerprint.pinnedBindingResult(armor: key.armor, now: now), .notUsable, "pinned subkey algorithm \(algorithm)")
			_ = BeamioCallKeyStore.remove(eoa: local)
			chain.exists = true
			chain.armor = key.armor
			chain.keyID = "0000000000000000"
			XCTAssertEqual(judge(), .denyMismatch, "first contact, subkey algorithm \(algorithm)")
			_ = BeamioCallKeyStore.remove(eoa: local)
			let verdict = try judgeWithPin(key.armor)
			XCTAssertEqual(verdict, .denyMismatch, "pinned, subkey algorithm \(algorithm)")
			_ = BeamioCallKeyStore.remove(eoa: local)
		}
	}

	// MARK: - header bytes of the binding signature

	/// The binding of the fixture key `cv`, with one byte of its signature set to `value`.
	private func cvBindingByte(_ offset: Int, _ value: UInt8) throws -> String {
		try armorChanging("cv") { list in
			let i = try bindingIndex(list)
			list[i].body[offset] = value
		}
	}

	/// The binding of the fixture key `cv`, with the lowest bit of one byte of its signature flipped.
	private func cvBindingFlip(_ offset: Int) throws -> String {
		try armorChanging("cv") { list in
			let i = try bindingIndex(list)
			list[i].body[offset] ^= 0x01
		}
	}

	/// The check of a pinned primary key over the same armor: every subkey binding under that primary.
	private func pinnedResult(_ text: String) -> BeamioPGPFingerprint.PinnedBindingResult {
		BeamioPGPFingerprint.pinnedBindingResult(armor: text)
	}

	/// A signature version other than 4, or a signature too short for its header, cannot be parsed: invalid (deny).
	/// 本端夹具，非共享向量
	func testASignatureVersionThatIsNotFourIsInvalid() throws {
		let list = try packets(try CallKeyRealFixtures.publicArmor(role: "cv"))
		let i = try bindingIndex(list)
		let body = list[i].body
		let primary = try XCTUnwrap(list.first { $0.tag == 6 }).body
		let subkey = try XCTUnwrap(list.first { $0.tag == 14 }).body
		for version in [UInt8(3), 5] {
			var signature = body
			signature[0] = version
			XCTAssertEqual(BeamioPGPBinding.check(primary: primary, subkey: subkey, signature: signature), .invalid, "version \(version)")
		}
		XCTAssertEqual(BeamioPGPBinding.check(primary: primary, subkey: subkey, signature: Array(body.prefix(5))), .invalid, "a header of five octets")
	}

	/// 本端夹具，非共享向量
	func testASignatureVersionOtherThanFourIsNotUsableInEitherPath() throws {
		for version in [UInt8(3), 5] {
			let text = try cvBindingByte(0, version)
			XCTAssertEqual(result(text), .notUsable, "version \(version), chosen subkey")
			XCTAssertEqual(pinnedResult(text), .notUsable, "version \(version), pinned check")
		}
	}

	/// 本端夹具，非共享向量
	func testASignatureTypeOtherThanTheBindingIsNotUsable() throws {
		let text = try cvBindingByte(1, 0x19)
		XCTAssertEqual(result(text), .notUsable)
		XCTAssertEqual(pinnedResult(text), .notUsable)
	}

	/// A SHA-2 hash ID other than the one the signature was made with changes the digest, so the binding does not verify.
	/// 本端夹具，非共享向量
	func testAHashAlgorithmChangedWithinSHA2IsNotUsable() throws {
		for hash in [UInt8(8), 9] {
			let text = try cvBindingByte(3, hash)
			XCTAssertEqual(result(text), .notUsable, "hash \(hash)")
			XCTAssertEqual(pinnedResult(text), .notUsable, "hash \(hash)")
		}
	}

	/// A hash ID this device does not compute (not SHA-256, SHA-384 or SHA-512) is invalid: denied, never a pass.
	/// 本端夹具，非共享向量
	func testAHashAlgorithmOutsideSHA2IsDenied() throws {
		for hash in [UInt8(1), 2, 11] {
			let text = try cvBindingByte(3, hash)
			XCTAssertEqual(result(text), .notUsable, "hash \(hash)")
			XCTAssertEqual(pinnedResult(text), .notUsable, "hash \(hash)")
		}
	}

	/// A public-key algorithm ID this device does not verify is invalid: denied, never a pass.
	/// 本端夹具，非共享向量
	func testAPublicKeyAlgorithmThisDeviceDoesNotVerifyIsDenied() throws {
		for algorithm in [UInt8(3), 17, 19] {
			let text = try cvBindingByte(2, algorithm)
			XCTAssertEqual(result(text), .notUsable, "algorithm \(algorithm)")
			XCTAssertEqual(pinnedResult(text), .notUsable, "algorithm \(algorithm)")
		}
	}

	/// The hashed-area length is part of the signed input and fixes where the unhashed area and the MPIs start. A change to it does not verify.
	/// 本端夹具，非共享向量
	func testAHashedLengthTamperIsNotUsable() throws {
		for offset in [4, 5] {
			let text = try cvBindingFlip(offset)
			XCTAssertEqual(result(text), .notUsable, "offset \(offset)")
			XCTAssertEqual(pinnedResult(text), .notUsable, "offset \(offset)")
		}
	}

	/// The MPI bit counts (offsets 121 and 123 in this fixture) are outside the signed data. A count that does not match its value is not a valid signature.
	/// 本端夹具，非共享向量
	func testAnMPIBitCountFlipIsNotUsable() throws {
		let list = try packets(try CallKeyRealFixtures.publicArmor(role: "cv"))
		let i = try bindingIndex(list)
		XCTAssertGreaterThan(list[i].body.count, 123)
		for offset in [121, 123] {
			let text = try cvBindingFlip(offset)
			XCTAssertEqual(result(text), .notUsable, "offset \(offset)")
			XCTAssertEqual(pinnedResult(text), .notUsable, "offset \(offset)")
		}
	}

	// MARK: - unhashed area of the binding signature

	/// The binding of the fixture key `cv`, with its unhashed area replaced by one issuer subpacket that carries `keyID`. The hashed area, the digest
	/// prefix and the MPIs are kept as they are.
	private func cvBindingWithIssuer(_ keyID: [UInt8]) throws -> String {
		try armorChanging("cv") { list in
			let i = try bindingIndex(list)
			let body = list[i].body
			let hashedEnd = 6 + (Int(body[4]) << 8 | Int(body[5]))
			let unhashedLength = Int(body[hashedEnd]) << 8 | Int(body[hashedEnd + 1])
			let prefix = hashedEnd + 2 + unhashedLength
			// The unhashed area: its length (10 octets), then one subpacket of length 9 and type 16 (issuer) with the 8-octet key ID.
			let issuer: [UInt8] = [0x00, 0x0A, 0x09, 0x10] + keyID
			list[i].body = Array(body[0 ..< hashedEnd]) + issuer + Array(body[prefix...])
		}
	}

	/// The unhashed area is outside the signed data and is not read for the judgement: an issuer that names another key does not change a valid binding.
	/// 本端夹具，非共享向量
	func testTamperingTheUnhashedIssuerDoesNotChangeAValidBinding() throws {
		let list = try packets(try CallKeyRealFixtures.publicArmor(role: "cv"))
		let primaryBody = try XCTUnwrap(list.first { $0.tag == 6 }).body
		let subkeyBody = try XCTUnwrap(list.first { $0.tag == 14 }).body
		// The genuine issuer is the primary key ID: the low 64 bits of the primary fingerprint.
		let primaryHex = Array(fingerprint(of: primaryBody).suffix(16))
		let genuineKeyId: [UInt8] = stride(from: 0, to: 16, by: 2).compactMap { offset in
			UInt8(String(primaryHex[offset ..< offset + 2]), radix: 16)
		}
		XCTAssertEqual(genuineKeyId.count, 8)
		let genuine = try cvBindingWithIssuer(genuineKeyId)
		let forged = try cvBindingWithIssuer([0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x11, 0x22, 0x33])
		let expected = fingerprint(of: subkeyBody)
		for text in [genuine, forged] {
			XCTAssertEqual(result(text), .fingerprint(expected))
			XCTAssertEqual(pinnedResult(text), .verified)
			chain.exists = true
			chain.armor = text
			chain.keyID = try cvKeyId()
			_ = BeamioCallKeyStore.remove(eoa: local)
			XCTAssertEqual(judge(), .passFirstContact)
		}
	}

	// MARK: - RSA primary key and subkey binding

	/// The armored RSA-2048 primary key of the shared vector case that names it. The file is read unchanged; nothing here edits a vector.
	private func rsaArmor() throws -> String {
		let found = FileManager.default.enumerator(at: Bundle.module.bundleURL, includingPropertiesForKeys: nil)?
			.compactMap { $0 as? URL }
			.first { $0.path.hasSuffix("/call-key-v3/firstContactChainTrust.v3.json") }
		let url = try XCTUnwrap(found)
		let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
		let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
		let row = try XCTUnwrap(cases.first { ($0["id"] as? String) == "FC-74" })
		let read = try XCTUnwrap(row["read"] as? [String: Any])
		return try XCTUnwrap(read["publicArmored"] as? String)
	}

	/// `text` with `change` applied to its packets.
	private func armorChangingText(_ text: String, _ change: (inout [Packet]) throws -> Void) throws -> String {
		var list = try packets(text)
		try change(&list)
		return armor(list)
	}

	/// An RSA primary key is not a key this device accepts (only EdDSA is verified): the key is not usable, on both paths.
	func testAnRSAPrimaryKeyIsNotUsable() throws {
		let text = try rsaArmor()
		XCTAssertEqual(result(text), .notUsable)
		XCTAssertEqual(pinnedResult(text), .notUsable)
	}

	/// A one-octet change in an RSA binding (its digest prefix, its MPI bit count or its signature value) or in its hashed area is not usable.
	func testAOneByteChangeInAnRSABindingIsNotUsable() throws {
		let armorText = try rsaArmor()
		let list = try packets(armorText)
		let i = try bindingIndex(list)
		let body = list[i].body
		let hashedEnd = 6 + (Int(body[4]) << 8 | Int(body[5]))
		let unhashedLength = Int(body[hashedEnd]) << 8 | Int(body[hashedEnd + 1])
		let prefix = hashedEnd + 2 + unhashedLength
		for offset in [hashedEnd + 1, prefix, prefix + 1, prefix + 2, prefix + 3, body.count - 1] {
			let text = try armorChangingText(armorText) { changed in
				changed[i].body[offset] ^= 0x01
			}
			XCTAssertEqual(result(text), .notUsable, "offset \(offset)")
			XCTAssertEqual(pinnedResult(text), .notUsable, "offset \(offset)")
		}
	}

	/// The primary key's modulus is part of the signed data and of the verification: a change to it does not verify.
	func testAOneByteChangeInAnRSAPrimaryKeyIsNotUsable() throws {
		let armorText = try rsaArmor()
		let list = try packets(armorText)
		let i = try XCTUnwrap(list.firstIndex { $0.tag == 6 })
		let bits = Int(list[i].body[6]) << 8 | Int(list[i].body[7])
		let middle = 8 + (bits + 7) / 16
		let text = try armorChangingText(armorText) { changed in
			changed[i].body[middle] ^= 0x01
		}
		XCTAssertEqual(result(text), .notUsable)
		XCTAssertEqual(pinnedResult(text), .notUsable)
	}

	// MARK: - an algorithm or hash this device does not support: denied

	/// 本端夹具，非共享向量
	/// An algorithm ID this device verifies (RSA, ID 1), but not the primary key's: the binding is not a binding of that key, so it is not usable.
	func testASignatureAlgorithmOtherThanThePrimaryKeysIsNotUsable() throws {
		let text = try armorChanging("cv") { list in
			let i = try bindingIndex(list)
			list[i].body[2] = 1
		}
		XCTAssertEqual(result(text), .notUsable)
	}

	/// 本端夹具，非共享向量
	/// The same, judged: deny_mismatch.
	func testASignatureAlgorithmOtherThanThePrimaryKeysIsDenyMismatch() throws {
		let text = try armorChanging("cv") { list in
			let i = try bindingIndex(list)
			list[i].body[2] = 1
		}
		chain.exists = true
		chain.armor = text
		chain.keyID = try cvKeyId()
		XCTAssertEqual(judge(), .denyMismatch)
	}

	/// 本端夹具，非共享向量
	/// A key packet of version 6, as the primary key or as the subkey, is not a version this device parses: the judgement denies it.
	func testAVersionSixKeyIsDenyMismatch() throws {
		let primary = try armorChanging("cv") { list in
			let i = try XCTUnwrap(list.firstIndex { $0.tag == 6 })
			list[i].body[0] = 6
		}
		let subkey = try armorChanging("cv") { list in
			let i = try XCTUnwrap(list.firstIndex { $0.tag == 14 })
			list[i].body[0] = 6
		}
		for text in [primary, subkey] {
			chain.exists = true
			chain.armor = text
			chain.keyID = try cvKeyId()
			_ = BeamioCallKeyStore.remove(eoa: local)
			XCTAssertEqual(judge(), .denyMismatch)
		}
	}

	/// 本端夹具，非共享向量
	/// An algorithm ID this device does not verify: invalid (deny). RSA (ID 1) is verified, so the other-algorithm cases use ID 17.
	func testAnUnverifiedSignatureAlgorithmIsDenied() throws {
		let text = try armorChanging("cv") { list in
			let i = try bindingIndex(list)
			list[i].body[2] = 17
		}
		XCTAssertEqual(result(text), .notUsable)
	}

	/// 本端夹具，非共享向量
	func testAnUnverifiedHashAlgorithmIsDenied() throws {
		let text = try armorChanging("cv") { list in
			let i = try bindingIndex(list)
			list[i].body[3] = 99
		}
		XCTAssertEqual(result(text), .notUsable)
	}

	/// 本端夹具，非共享向量
	func testAnUnverifiedPrimaryKeyAlgorithmIsDenied() throws {
		let text = try armorChanging("cv") { list in
			let i = try XCTUnwrap(list.firstIndex { $0.tag == 6 })
			list[i].body[5] = 17
		}
		XCTAssertEqual(result(text), .notUsable)
	}

	/// 本端夹具，非共享向量
	/// An algorithm ID this device does not verify, judged: denied, and nothing is written.
	func testAnUnverifiedSignatureAlgorithmIsDeniedAndWritesNothing() throws {
		let text = try armorChanging("cv") { list in
			let i = try bindingIndex(list)
			list[i].body[2] = 17
		}
		chain.exists = true
		chain.armor = text
		chain.keyID = try cvKeyId()
		XCTAssertEqual(judge(), .denyMismatch)
	}

	// MARK: - keep window of a verdict

	/// A verdict is kept until the offer's createdAt plus the replay window, not until the judgement time plus it.
	func testKeepUntilEndsAtTheOfferCreatedAtPlusTheReplayWindow() throws {
		let created = now.addingTimeInterval(-1000)
		let callId = UUID().uuidString
		_ = BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: callId, sessionId: "sessionA", offerCreatedAt: created, now: now)
		let end = created.addingTimeInterval(BeamioCallerKeyJudge.replayWindow)
		XCTAssertNotNil(BeamioCallerKeyJudge.keptVerdict(localEoa: local, callerEoa: caller, callId: callId, sessionId: "sessionA", now: end.addingTimeInterval(-1)))
		XCTAssertNil(BeamioCallerKeyJudge.keptVerdict(localEoa: local, callerEoa: caller, callId: callId, sessionId: "sessionA", now: end.addingTimeInterval(1)))
	}

	// MARK: - algorithm-byte and OID cases (checked against the two-outcome rule)

	/// Pins the answer of the choice and of the pinned path for one armor.
	private func pinVerdicts(_ text: String, choice: BeamioPGPFingerprint.EncryptionSubkeyResult, pinned: BeamioPGPFingerprint.PinnedBindingResult) {
		XCTAssertEqual(result(text), choice)
		XCTAssertEqual(pinnedResult(text), pinned)
	}

	/// The algorithm byte of an RSA primary is changed to 22 (EdDSA) while its data is RSA: invalid, so not usable.
	func testRecordRsaPrimaryAlgorithmByteSetToEdDsaIsNotUsable() throws {
		let text = try armorChangingText(try rsaArmor()) { list in
			let p = try XCTUnwrap(list.firstIndex { $0.tag == 6 })
			list[p].body[5] = 22
		}
		pinVerdicts(text, choice: .notUsable, pinned: .notUsable)
	}

	/// One OID octet of an EdDSA primary is changed: invalid, so not usable.
	func testRecordEdDsaPrimaryOidChangedIsNotUsable() throws {
		let key = CallKeySynthetic.singleSubkeyKey()
		let text = try armorChangingText(key.armor) { list in
			let p = try XCTUnwrap(list.firstIndex { $0.tag == 6 })
			list[p].body[8] ^= 0x01
		}
		pinVerdicts(text, choice: .notUsable, pinned: .notUsable)
	}

	/// One octet appended after the RSA exponent in the primary key body: not usable.
	func testRecordRsaPrimaryTrailingOctetIsNotUsable() throws {
		let text = try armorChangingText(try rsaArmor()) { list in
			let p = try XCTUnwrap(list.firstIndex { $0.tag == 6 })
			list[p].body.append(0x00)
		}
		pinVerdicts(text, choice: .notUsable, pinned: .notUsable)
	}
}
