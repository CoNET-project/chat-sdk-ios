import CryptoKit
import XCTest
@testable import ConetChatSDK

/// The caller key judgement: the encryption subkey choice, the three chain conditions, the verdicts with the
/// per-account store, and the verdict cache. The chain is a mock transport; no test reaches a real node. Armor is built here from packets, so every
/// shape (one, several, sign-only, revoked, expired, version 6) is controlled. A subkey binding is a real Ed25519 signature of its primary key, made here;
/// the revocation and self-certification templates keep placeholder bytes (they are decided before any verification).
final class CallerKeyJudgeTests: XCTestCase {
	private let local = "0x2222222222222222222222222222222222222222"
	private let caller = "0x1111111111111111111111111111111111111111"
	private let now = Date(timeIntervalSince1970: 1_800_000_000)
	private var savedTransport: (URL, Data) -> Result<Data, Error> = { _, _ in .failure(AddressPGPChain.ReadError.unconfigured) }
	private var mock = MockChain()
	private var chainCalls = 0

	private struct MockChain {
		var exists = false
		var keyID = ""
		var armor = ""
		var readable = true
		/// The caller's mailbox route that `searchKey` answers. Present by default; nil or empty: the account has no route on chain.
		var route: String? = CallKeySynthetic.routeArmorText
	}

	override func setUp() {
		super.setUp()
		savedTransport = AddressPGPChain.transport
		AddressPGPChain.transport = { [unowned self] _, body in self.answer(body) }
		_ = BeamioCallKeyStore.remove(eoa: local)
		_ = BeamioCallKeyStore.remove(eoa: caller)
	}

	override func tearDown() {
		AddressPGPChain.transport = savedTransport
		_ = BeamioCallKeyStore.remove(eoa: local)
		super.tearDown()
	}

	// MARK: - Packet builders (RFC 4880, v4 keys and binding signatures)

	private func be32(_ value: UInt32) -> [UInt8] {
		[UInt8(value >> 24), UInt8((value >> 16) & 0xFF), UInt8((value >> 8) & 0xFF), UInt8(value & 0xFF)]
	}

	/// The signer of each key made by `keyBody`, by public point: the primary key that signs the bindings of its armor.
	private var signers: [Data: Curve25519.Signing.PrivateKey] = [:]

	/// An Ed25519 key body (version, creation time, EdDSA legacy, the OID, the public point as an MPI). The key is registered as a signer.
	private func keyBody(creation: UInt32, material: UInt8, version: UInt8 = 4, algorithm: UInt8 = 22) -> [UInt8] {
		let key = try! Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: material, count: 32))
		signers[key.publicKey.rawRepresentation] = key
		var body: [UInt8] = [version] + be32(creation)
		if algorithm == 18 {
			// An ECDH subkey on Curve25519 (RFC 6637 §9): the OID with its length octet, the point as an MPI, then the KDF parameters.
			body += [18, 10, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01, 0x01, 0x07, 0x40]
			body += Array(key.publicKey.rawRepresentation)
			body += [0x03, 0x01, 0x08, 0x07]
			return body
		}
		body += [algorithm, 9, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01, 0x01, 0x07, 0x40]
		body += Array(key.publicKey.rawRepresentation)
		return body
	}

	private func subpacket(_ type: UInt8, _ data: [UInt8]) -> [UInt8] {
		[UInt8(data.count + 1), type] + data
	}

	/// A v4 signature body. `type` 0x18 is a subkey binding, 0x28 a subkey revocation. Only the hashed subpackets carry key flags and expiry.
	private func signature(type: UInt8 = 0x18, flags: UInt8? = nil, expiry: UInt32? = nil) -> [UInt8] {
		var hashed: [UInt8] = []
		if let flags { hashed += subpacket(27, [flags]) }
		if let expiry { hashed += subpacket(9, be32(expiry)) }
		return [4, type, 22, 8, UInt8(hashed.count >> 8), UInt8(hashed.count & 0xFF)] + hashed + [0, 0, 0, 0]
	}

	private func packet(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] {
		[0x80 | (tag << 2), UInt8(body.count)] + body
	}

	private func armor(primary: [UInt8], subkeys: [(body: [UInt8], signatures: [[UInt8]])]) -> String {
		var packets = packet(6, primary) + packet(13, Array("alice".utf8)) + packet(2, signature(flags: 0x03))
		for subkey in subkeys {
			packets += packet(14, subkey.body)
			for sig in subkey.signatures { packets += packet(2, bound(sig, primary: primary, subkey: subkey.body)) }
		}
		return "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + Data(packets).base64EncodedString() + "\n=AAAA\n-----END PGP PUBLIC KEY BLOCK-----\n"
	}

	/// A binding template (type 0x18) signed by the primary key of `primary`. Other templates, and keys with no registered signer, are returned unchanged.
	private func bound(_ template: [UInt8], primary: [UInt8], subkey: [UInt8]) -> [UInt8] {
		guard template.count > 6, template[1] == 0x18, let signer = signers[Data(primary.suffix(32))] else { return template }
		let hashedEnd = 6 + (Int(template[4]) << 8 | Int(template[5]))
		return CallKeySynthetic.signBinding(header: Array(template[0 ..< hashedEnd]), primaryBody: primary, subkeyBody: subkey, signer: signer)
	}

	private func v4Fingerprint(_ body: [UInt8]) -> String {
		var input = Data([0x99, UInt8(body.count >> 8), UInt8(body.count & 0xFF)])
		input.append(contentsOf: body)
		return Insecure.SHA1.hash(data: input).map { String(format: "%02x", $0) }.joined()
	}

	/// One primary and one encryption subkey, the usual shape. Returns the armor and the two fingerprints.
	private func singleSubkeyKey() -> (armor: String, primaryFp: String, subkeyFp: String) {
		let primary = keyBody(creation: 1_700_000_000, material: 3)
		let subkey = keyBody(creation: 1_700_000_000, material: 9, algorithm: 18)
		let text = armor(primary: primary, subkeys: [(subkey, [signature(flags: 0x0C)])])
		return (text, v4Fingerprint(primary), v4Fingerprint(subkey))
	}

	// MARK: - Encryption subkey choice

	func testTheOnlyEncryptionSubkeyIsTheOneSelected() {
		let key = singleSubkeyKey()
		XCTAssertEqual(BeamioPGPFingerprint.encryptionSubkeyFingerprint(armor: key.armor, now: now), key.subkeyFp)
		XCTAssertNotEqual(key.subkeyFp, key.primaryFp)
	}

	func testASignOnlySubkeyIsNotAnEncryptionKey() {
		let primary = keyBody(creation: 1_700_000_000, material: 3)
		let subkey = keyBody(creation: 1_700_000_000, material: 9, algorithm: 18)
		XCTAssertNil(BeamioPGPFingerprint.encryptionSubkeyFingerprint(armor: armor(primary: primary, subkeys: [(subkey, [signature(flags: 0x02)])]), now: now))
	}

	func testASubkeyWithoutKeyFlagsIsUnresolved() {
		let primary = keyBody(creation: 1_700_000_000, material: 3)
		let subkey = keyBody(creation: 1_700_000_000, material: 9, algorithm: 18)
		XCTAssertNil(BeamioPGPFingerprint.encryptionSubkeyFingerprint(armor: armor(primary: primary, subkeys: [(subkey, [signature(flags: nil)])]), now: now))
	}

	func testSeveralEncryptionSubkeysAreAmbiguous() {
		let primary = keyBody(creation: 1_700_000_000, material: 3)
		let first = keyBody(creation: 1_700_000_000, material: 9, algorithm: 18)
		let second = keyBody(creation: 1_700_000_100, material: 10)
		let text = armor(primary: primary, subkeys: [(first, [signature(flags: 0x0C)]), (second, [signature(flags: 0x0C)])])
		XCTAssertNil(BeamioPGPFingerprint.encryptionSubkeyFingerprint(armor: text, now: now))
	}

	func testAKeyWithoutASubkeyIsUnresolved() {
		let primary = keyBody(creation: 1_700_000_000, material: 3)
		XCTAssertNil(BeamioPGPFingerprint.encryptionSubkeyFingerprint(armor: armor(primary: primary, subkeys: []), now: now))
	}

	func testARevokedSubkeyIsUnresolved() {
		let primary = keyBody(creation: 1_700_000_000, material: 3)
		let subkey = keyBody(creation: 1_700_000_000, material: 9, algorithm: 18)
		let text = armor(primary: primary, subkeys: [(subkey, [signature(flags: 0x0C), signature(type: 0x28)])])
		XCTAssertNil(BeamioPGPFingerprint.encryptionSubkeyFingerprint(armor: text, now: now))
	}

	func testTwoBindingSignaturesAreUnresolved() {
		let primary = keyBody(creation: 1_700_000_000, material: 3)
		let subkey = keyBody(creation: 1_700_000_000, material: 9, algorithm: 18)
		let text = armor(primary: primary, subkeys: [(subkey, [signature(flags: 0x0C), signature(flags: 0x0C)])])
		XCTAssertNil(BeamioPGPFingerprint.encryptionSubkeyFingerprint(armor: text, now: now))
	}

	func testAnExpiredSubkeyIsUnresolvedAndAnUnexpiredOneIsSelected() {
		let primary = keyBody(creation: 1_700_000_000, material: 3)
		let subkey = keyBody(creation: 1_700_000_000, material: 9, algorithm: 18)
		let expired = armor(primary: primary, subkeys: [(subkey, [signature(flags: 0x0C, expiry: 3600)])])
		XCTAssertNil(BeamioPGPFingerprint.encryptionSubkeyFingerprint(armor: expired, now: now))
		let valid = armor(primary: primary, subkeys: [(subkey, [signature(flags: 0x0C, expiry: 200_000_000)])])
		XCTAssertEqual(BeamioPGPFingerprint.encryptionSubkeyFingerprint(armor: valid, now: now), v4Fingerprint(subkey))
	}

	func testAVersionSixSubkeyIsNotUsable() {
		let primary = keyBody(creation: 1_700_000_000, material: 3)
		let subkey = keyBody(creation: 1_700_000_000, material: 9, version: 6)
		XCTAssertEqual(BeamioPGPFingerprint.encryptionSubkeyResult(armor: armor(primary: primary, subkeys: [(subkey, [signature(flags: 0x0C)])]), now: now), .notUsable)
	}

	func testAMalformedArmorIsUnresolved() {
		XCTAssertNil(BeamioPGPFingerprint.encryptionSubkeyFingerprint(armor: "not armor", now: now))
	}

	// MARK: - Chain read and verdicts

	private func word(_ n: Int) -> [UInt8] {
		[UInt8](repeating: 0, count: 24) + withUnsafeBytes(of: UInt64(n).bigEndian) { Array($0) }
	}

	private func encodedString(_ s: String) -> [UInt8] {
		let data = Array(s.utf8)
		let padded = data + [UInt8](repeating: 0, count: (32 - data.count % 32) % 32)
		return word(data.count) + padded
	}

	private func encodedKeys() -> [UInt8] {
		let s1 = encodedString(mock.exists ? mock.keyID : "")
		let s2 = encodedString(mock.exists ? mock.armor : "")
		let s3 = encodedString("")
		let head = 4 * 32
		let offset2 = head + s1.count
		let offset3 = offset2 + s2.count
		return word(head) + word(offset2) + word(offset3) + word(mock.exists ? 1 : 0) + s1 + s2 + s3
	}

	/// The `searchKey` answer: (userPgpKeyID, userPublicKeyArmored, routePgpKeyID, routePublicKeyArmored as base64, routeOnline). Same encoding as the
	/// shared chain mock; an empty route answers with empty strings.
	private func encodedRoute() -> [UInt8] {
		let present = !(mock.route ?? "").isEmpty
		let text0 = encodedString("")
		let text1 = encodedString("")
		let text2 = encodedString(present ? "0000000000000000" : "")
		let text3 = encodedString(present ? Data((mock.route ?? "").utf8).base64EncodedString() : "")
		let head = 5 * 32
		let offset1 = head + text0.count
		let offset2 = offset1 + text1.count
		let offset3 = offset2 + text2.count
		return word(head) + word(offset1) + word(offset2) + word(offset3) + word(1) + text0 + text1 + text2 + text3
	}

	private func hex(_ bytes: [UInt8]) -> String {
		"0x" + bytes.map { String(format: "%02x", $0) }.joined()
	}

	private func rpcResult(_ id: Any?, _ result: Any) -> Result<Data, Error> {
		.success(try! JSONSerialization.data(withJSONObject: ["jsonrpc": "2.0", "id": id ?? 1, "result": result]))
	}

	/// The mock node: chain id 224422, one block, and the two view calls of the read.
	private func answer(_ body: Data) -> Result<Data, Error> {
		guard let object = try? JSONSerialization.jsonObject(with: body) as? [String: Any], let method = object["method"] as? String else {
			return .failure(AddressPGPChain.ReadError.malformed)
		}
		chainCalls += 1
		if !mock.readable { return .failure(AddressPGPChain.ReadError.transport("timeout")) }
		switch method {
		case "eth_chainId":
			return rpcResult(object["id"], "0x36ca6")
		case "eth_blockNumber":
			return rpcResult(object["id"], "0x1f4")
		case "eth_call":
			let params = object["params"] as? [Any] ?? []
			let call = (params.first as? [String: Any]) ?? [:]
			let data = (call["data"] as? String) ?? ""
			if data.hasPrefix(hex(AddressPGPChain.selector("_pgpKeys(address)"))) {
				return rpcResult(object["id"], hex(encodedKeys()))
			}
			if data == hex(AddressPGPChain.selector("getEncryptedPrivateKey()")) {
				return rpcResult(object["id"], hex(word(32) + encodedString("")))
			}
			if data.hasPrefix(hex(AddressPGPChain.selector("searchKey(address)"))) {
				return rpcResult(object["id"], hex(encodedRoute()))
			}
			return .failure(AddressPGPChain.ReadError.rpc("unknown selector"))
		default:
			return .failure(AddressPGPChain.ReadError.rpc("method not allowed in this mock"))
		}
	}

	/// The chain record of the caller names `keyID` (the 16-hex key ID of a subkey) and carries `armor`.
	private func chainRecord(armor text: String, keyID: String) {
		mock = MockChain(exists: true, keyID: keyID, armor: text, readable: true)
	}

	private func judge(callId: String = UUID().uuidString) -> BeamioCallerKeyJudge.Verdict {
		BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1", offerCreatedAt: now, now: now)
	}

	private func judgeCall(_ callId: String, _ sessionId: String) -> BeamioCallerKeyJudge.Verdict {
		BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: callId, sessionId: sessionId, offerCreatedAt: now, now: now)
	}

	private func pin(fp: String, encFp: String = "", recordKeyId: String = "", pinnedAt: Int = 1) {
		let doc = BeamioCallKeyStore.Document(eoa: local, updatedAt: 1, contacts: [caller: BeamioCallKeyStore.Contact(
			fp: fp, encFp: encFp, recordKeyId: recordKeyId, chainId: 224422, pinnedAt: pinnedAt, via: "first_contact", prev: nil)], pendingNotes: [])
		XCTAssertTrue(BeamioCallKeyStore.save(doc))
	}

	private func storedContact() -> BeamioCallKeyStore.Contact? {
		guard case .loaded(let doc) = BeamioCallKeyStore.load(eoa: local) else { return nil }
		return doc.contacts[caller]
	}

	func testAFirstContactPassesAndPinsTheEncryptionKeyFingerprint() {
		let key = singleSubkeyKey()
		chainRecord(armor: key.armor, keyID: String(key.subkeyFp.suffix(16)).uppercased())
		XCTAssertEqual(judge(), .passFirstContact)
		let contact = storedContact()
		XCTAssertEqual(contact?.fp, "openpgp:" + key.primaryFp)
		XCTAssertEqual(contact?.via, "first_contact")
		XCTAssertNil(contact?.prev)
	}

	func testARecordThatDoesNotNameTheEncryptionKeyDeniesAndWritesNothing() {
		let key = singleSubkeyKey()
		chainRecord(armor: key.armor, keyID: "0000000000000000")
		XCTAssertEqual(judge(), .denyMismatch)
		XCTAssertNil(storedContact())
	}

	func testAStoredSameFingerprintPassesAndKeepsThePin() {
		let key = singleSubkeyKey()
		chainRecord(armor: key.armor, keyID: String(key.subkeyFp.suffix(16)).uppercased())
		pin(fp: "openpgp:" + key.primaryFp, encFp: key.subkeyFp)
		XCTAssertEqual(judge(), .passSame)
		XCTAssertEqual(storedContact()?.via, "first_contact")
	}

	func testAChangedFingerprintPassesWhenTheChainNamesTheNewKeyAndKeepsThePrevious() {
		let key = singleSubkeyKey()
		chainRecord(armor: key.armor, keyID: String(key.subkeyFp.suffix(16)).uppercased())
		let old = String(repeating: "a", count: 40)
		pin(fp: "openpgp:" + old)
		XCTAssertEqual(judge(), .passChanged)
		let contact = storedContact()
		XCTAssertEqual(contact?.fp, "openpgp:" + key.primaryFp)
		XCTAssertEqual(contact?.prev, "openpgp:" + old)
		XCTAssertEqual(contact?.via, "changed")
	}

	func testAChangedFingerprintDeniesWhenTheChainDoesNotNameTheNewKeyAndKeepsTheOldPin() {
		let key = singleSubkeyKey()
		chainRecord(armor: key.armor, keyID: "0000000000000000")
		let old = String(repeating: "a", count: 40)
		pin(fp: "openpgp:" + old)
		XCTAssertEqual(judge(), .denyMismatch)
		XCTAssertEqual(storedContact()?.fp, "openpgp:" + old)
	}

	func testAChainReadFailureIsUnconfirmedAndWritesNothing() {
		mock.readable = false
		XCTAssertEqual(judge(), .unconfirmed)
		XCTAssertNil(storedContact())
	}

	func testAnAmbiguousKeyIsDeniedEvenWhenTheRecordNamesOneOfItsSubkeys() {
		let primary = keyBody(creation: 1_700_000_000, material: 3)
		let first = keyBody(creation: 1_700_000_000, material: 9, algorithm: 18)
		let second = keyBody(creation: 1_700_000_100, material: 10)
		let text = armor(primary: primary, subkeys: [(first, [signature(flags: 0x0C)]), (second, [signature(flags: 0x0C)])])
		chainRecord(armor: text, keyID: String(v4Fingerprint(first).suffix(16)).uppercased())
		XCTAssertEqual(judge(), .denyMismatch)
		XCTAssertNil(storedContact())
	}

	func testTheSameCallIsJudgedOnceAndTheChainIsNotReadAgain() {
		let key = singleSubkeyKey()
		chainRecord(armor: key.armor, keyID: String(key.subkeyFp.suffix(16)).uppercased())
		let callId = UUID().uuidString
		XCTAssertEqual(judge(callId: callId), .passFirstContact)
		let calls = chainCalls
		XCTAssertEqual(judge(callId: callId), .passFirstContact)
		XCTAssertEqual(chainCalls, calls)
	}

	/// The verdict cache is keyed by the call: the same callId in another session, and another callId in the same session, are judged again.
	func testTheVerdictCacheIsKeyedByTheCallIdAndTheSession() {
		let key = singleSubkeyKey()
		chainRecord(armor: key.armor, keyID: String(key.subkeyFp.suffix(16)).uppercased())
		XCTAssertEqual(judgeCall("call-1", "s1"), .passFirstContact)
		let afterFirst = chainCalls
		XCTAssertEqual(judgeCall("call-1", "s1"), .passFirstContact)
		XCTAssertEqual(chainCalls, afterFirst, "the same callId and sessionId is a cache hit")
		XCTAssertTrue(judgeCall("call-1", "s2").passes)
		XCTAssertGreaterThan(chainCalls, afterFirst, "another sessionId is judged again")
		let afterSession = chainCalls
		XCTAssertTrue(judgeCall("call-2", "s1").passes)
		XCTAssertGreaterThan(chainCalls, afterSession, "another callId is judged again")
	}

	/// Records, from any queue, whether each chain read runs on the main thread.
	private final class ThreadLog {
		private let lock = NSLock()
		private var recorded: [Bool] = []

		func record(_ onMain: Bool) {
			lock.lock()
			recorded.append(onMain)
			lock.unlock()
		}

		var values: [Bool] {
			lock.lock()
			defer { lock.unlock() }
			return recorded
		}
	}

	/// The judgement runs off the main thread: every chain read is off it, and the verdict is delivered on it.
	func testTheJudgementReadsTheChainOffTheMainThreadAndDeliversOnIt() {
		let key = singleSubkeyKey()
		chainRecord(armor: key.armor, keyID: String(key.subkeyFp.suffix(16)).uppercased())
		let reads = ThreadLog()
		let answerChain = AddressPGPChain.transport
		AddressPGPChain.transport = { url, body in
			reads.record(Thread.isMainThread)
			return answerChain(url, body)
		}
		defer { AddressPGPChain.transport = answerChain }
		let done = expectation(description: "verdict delivered")
		var verdict: BeamioCallerKeyJudge.Verdict?
		var deliveredOnMain = false
		BeamioCallerKeyJudge.judgeAsync(callerEoa: caller, localEoa: local, callId: UUID().uuidString, sessionId: "s1") { result in
			verdict = result
			deliveredOnMain = Thread.isMainThread
			done.fulfill()
		}
		wait(for: [done], timeout: 10)
		XCTAssertEqual(verdict, .passFirstContact)
		XCTAssertFalse(reads.values.isEmpty, "the judgement read the chain")
		XCTAssertEqual(reads.values.filter { $0 }.count, 0, "no chain read ran on the main thread")
		XCTAssertTrue(deliveredOnMain, "the verdict is delivered on the main queue")
	}

	func testAnUnknownVersionStoreIsNoRecordAndIsMovedAsideBeforeTheWrite() throws {
		let key = singleSubkeyKey()
		chainRecord(armor: key.armor, keyID: String(key.subkeyFp.suffix(16)).uppercased())
		let url = try XCTUnwrap(BeamioCallKeyStore.fileURL(eoa: local))
		try Data("{\"v\":2}".utf8).write(to: url)
		XCTAssertEqual(judge(), .passFirstContact)
		XCTAssertTrue(FileManager.default.fileExists(atPath: url.path + ".bad"))
		XCTAssertEqual(storedContact()?.fp, "openpgp:" + key.primaryFp)
	}

	// MARK: - Clear identity and account switch

	func testRemoveForOwnerRemovesTheOwnersFileAndNoOther() throws {
		let other = "0x3333333333333333333333333333333333333333"
		defer { _ = BeamioCallKeyStore.remove(eoa: other) }
		pin(fp: "openpgp:" + String(repeating: "a", count: 40))
		let otherDoc = BeamioCallKeyStore.Document(eoa: other, updatedAt: 1, contacts: [:], pendingNotes: [])
		XCTAssertTrue(BeamioCallKeyStore.save(otherDoc))
		XCTAssertTrue(BeamioCallKeyStore.removeForOwner(.account(local)))
		XCTAssertEqual(BeamioCallKeyStore.load(eoa: local), .missing)
		XCTAssertEqual(BeamioCallKeyStore.load(eoa: other), .loaded(otherDoc))
	}

	func testRemoveForOwnerWithoutAReadableOwnerRemovesEveryFile() {
		pin(fp: "openpgp:" + String(repeating: "a", count: 40))
		XCTAssertTrue(BeamioCallKeyStore.removeForOwner(.unknown))
		XCTAssertEqual(BeamioCallKeyStore.load(eoa: local), .missing)
	}

	// MARK: - Store

	func testTheStoreRoundTripsAndAFileOfAnotherAccountIsNotRead() throws {
		let contact = BeamioCallKeyStore.Contact(fp: "openpgp:" + String(repeating: "b", count: 40), encFp: String(repeating: "c", count: 40), recordKeyId: "ABCDEF0123456789",
			chainId: 224422, pinnedAt: 5, via: "first_contact", prev: nil)
		let doc = BeamioCallKeyStore.Document(eoa: local, updatedAt: 7, contacts: [caller: contact],
			pendingNotes: [BeamioCallKeyStore.PendingNote(sendId: "keyjudge:c1:s1", peer: caller, createdAt: 9, failReason: "key_mismatch")])
		XCTAssertTrue(BeamioCallKeyStore.save(doc))
		XCTAssertEqual(BeamioCallKeyStore.load(eoa: local), .loaded(doc))
		XCTAssertEqual(BeamioCallKeyStore.load(eoa: "0x3333333333333333333333333333333333333333"), .missing)
	}

	func testTheStoreKeepsAtMostTwoThousandFortyEightContactsAndDropsTheOldest() {
		var doc = BeamioCallKeyStore.Document(eoa: local, updatedAt: 0, contacts: [:], pendingNotes: [])
		for i in 0 ..< 2049 {
			let contact = BeamioCallKeyStore.Contact(fp: "openpgp:x", encFp: "", recordKeyId: "", chainId: 224422, pinnedAt: i + 1, via: "first_contact", prev: nil)
			doc = BeamioCallKeyStore.withPinned(doc, peer: "0x" + String(format: "%040x", i), contact: contact)
		}
		XCTAssertEqual(doc.contacts.count, 2048)
		XCTAssertNil(doc.contacts["0x" + String(format: "%040x", 0)])
		XCTAssertNotNil(doc.contacts["0x" + String(format: "%040x", 2048)])
	}

	func testThePendingNotesAreCappedAtFifty() {
		var doc = BeamioCallKeyStore.Document(eoa: local, updatedAt: 0, contacts: [:], pendingNotes: [])
		for i in 0 ..< 51 {
			doc = BeamioCallKeyStore.withPendingNote(doc, BeamioCallKeyStore.PendingNote(sendId: "keyjudge:\(i):s", peer: caller, createdAt: i, failReason: "key_mismatch"))
		}
		XCTAssertEqual(doc.pendingNotes.count, 50)
		XCTAssertEqual(doc.pendingNotes.first?.sendId, "keyjudge:1:s")
	}

	func testTheChainRecordTrustConditionsNameTheWhitelistedSourceAndTheSubkey() {
		let fp = String(repeating: "d", count: 40)
		XCTAssertTrue(BeamioCallerKeyJudge.chainRecordTrusted(chainId: 224422, contract: BeamioCallerKeyJudge.addressPgp, queriedAddress: caller,
			contactAddress: caller, recordKeyId: String(fp.suffix(16)).uppercased(), encryptionFingerprint: fp))
		XCTAssertFalse(BeamioCallerKeyJudge.chainRecordTrusted(chainId: 1, contract: BeamioCallerKeyJudge.addressPgp, queriedAddress: caller,
			contactAddress: caller, recordKeyId: String(fp.suffix(16)), encryptionFingerprint: fp))
		XCTAssertFalse(BeamioCallerKeyJudge.chainRecordTrusted(chainId: 224422, contract: "0x" + String(repeating: "1", count: 40), queriedAddress: caller,
			contactAddress: caller, recordKeyId: String(fp.suffix(16)), encryptionFingerprint: fp))
		XCTAssertFalse(BeamioCallerKeyJudge.chainRecordTrusted(chainId: 224422, contract: BeamioCallerKeyJudge.addressPgp, queriedAddress: caller,
			contactAddress: "0x4444444444444444444444444444444444444444", recordKeyId: String(fp.suffix(16)), encryptionFingerprint: fp))
		XCTAssertFalse(BeamioCallerKeyJudge.chainRecordTrusted(chainId: 224422, contract: BeamioCallerKeyJudge.addressPgp, queriedAddress: caller,
			contactAddress: caller, recordKeyId: "", encryptionFingerprint: fp))
		XCTAssertFalse(BeamioCallerKeyJudge.chainRecordTrusted(chainId: 224422, contract: BeamioCallerKeyJudge.addressPgp, queriedAddress: caller,
			contactAddress: caller, recordKeyId: "0000000000000000", encryptionFingerprint: fp))
	}
}
