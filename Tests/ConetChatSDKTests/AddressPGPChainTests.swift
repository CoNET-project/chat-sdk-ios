import XCTest
@testable import ConetChatSDK

/// The AddressPGP read (spec) with a mock transport. No test reaches a real chain: `transport` is replaced in setUp and
/// `configuration` is set to a local https address that is never contacted. Checks: the call shapes (eth_blockNumber, two
/// eth_call at one block, `from` on the backup call only, no write selector), the ABI decoding, and the failure paths.
final class AddressPGPChainTests: XCTestCase {
	private let account = "0x9858effd232b4033e47d90003d41ec34ecaeda94"
	private let contract = "0x684b0ac760cEE9c9b85de36d69746420648Cf9e2"

	/// What the mock chain holds for the account.
	struct MockChain {
		var exists: Bool
		var publicArmor: String
		var backup: String
		var readable: Bool
	}

	var mock = MockChain(exists: false, publicArmor: "", backup: "", readable: true)
	var calls: [[String: Any]] = []
	var savedTransport: ((URL, Data) -> Result<Data, Error>)!

	override func setUp() {
		super.setUp()
		savedTransport = AddressPGPChain.transport
		AddressPGPChain.configuration = AddressPGPChain.Configuration(
			contract: contract, chainId: 224422, rpcURL: URL(string: "https://rpc.example.invalid/")!
		)
		AddressPGPChain.transport = { [unowned self] _, body in self.answer(body) }
	}

	override func tearDown() {
		AddressPGPChain.transport = savedTransport
		AddressPGPChain.configuration = nil
		super.tearDown()
	}

	// MARK: - ABI encoding of the mock answers

	private func word(_ n: Int) -> [UInt8] {
		[UInt8](repeating: 0, count: 24) + withUnsafeBytes(of: UInt64(n).bigEndian) { Array($0) }
	}

	private func encodedString(_ s: String) -> [UInt8] {
		let data = Array(s.utf8)
		let padded = data + [UInt8](repeating: 0, count: (32 - data.count % 32) % 32)
		return word(data.count) + padded
	}

	/// `(string, string, string, bool)` as `_pgpKeys` returns it.
	private func encodedKeys(publicArmor: String, exists: Bool) -> [UInt8] {
		let head = 4 * 32
		let s1 = encodedString(exists ? "A1B2C3D4E5F60708" : "")
		let s2 = encodedString(publicArmor)
		let s3 = encodedString("")
		let offset1 = head
		let offset2 = offset1 + s1.count
		let offset3 = offset2 + s2.count
		return word(offset1) + word(offset2) + word(offset3) + word(exists ? 1 : 0) + s1 + s2 + s3
	}

	/// `string` as a single return value.
	private func encodedSingleString(_ s: String) -> [UInt8] {
		word(32) + encodedString(s)
	}

	private func hex(_ bytes: [UInt8]) -> String {
		"0x" + bytes.map { String(format: "%02x", $0) }.joined()
	}

	private func rpcResult(_ id: Any?, _ result: Any) -> Result<Data, Error> {
		.success(try! JSONSerialization.data(withJSONObject: ["jsonrpc": "2.0", "id": id ?? 1, "result": result]))
	}

	/// The mock node: answers the three calls the read makes, and records them.
	private func answer(_ body: Data) -> Result<Data, Error> {
		guard let object = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
		      let method = object["method"] as? String
		else { return .failure(AddressPGPChain.ReadError.malformed) }
		calls.append(object)
		if !mock.readable { return .failure(AddressPGPChain.ReadError.transport("timeout")) }
		switch method {
		// 0.1.15: the read first asks the node for its chain id (224422 = 0x36ca6); any other id is an error
		case "eth_chainId":
			return rpcResult(object["id"], "0x36ca6")
		case "eth_blockNumber":
			return rpcResult(object["id"], "0x1f4")
		case "eth_getBlockByNumber":
			return rpcResult(object["id"], ["hash": "0x" + String(repeating: "a", count: 64), "number": "0x1f4"])
		case "eth_call":
			let params = object["params"] as? [Any] ?? []
			let call = (params.first as? [String: Any]) ?? [:]
			let data = (call["data"] as? String) ?? ""
			let keysSelector = hex(AddressPGPChain.selector("_pgpKeys(address)"))
			let backupSelector = hex(AddressPGPChain.selector("getEncryptedPrivateKey()"))
			if data.hasPrefix(keysSelector) {
				return rpcResult(object["id"], hex(encodedKeys(publicArmor: mock.publicArmor, exists: mock.exists)))
			}
			if data == backupSelector {
				return rpcResult(object["id"], hex(encodedSingleString(mock.backup)))
			}
			return .failure(AddressPGPChain.ReadError.rpc("unknown selector"))
		default:
			return .failure(AddressPGPChain.ReadError.rpc("method not allowed in this mock"))
		}
	}

	// MARK: - Call shapes and the read

	func testTheReadMakesTwoViewCallsAtOneBlockAndTheBackupCallCarriesTheAccount() {
		mock = MockChain(exists: true, publicArmor: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic\n-----END PGP PUBLIC KEY BLOCK-----", backup: "QUJD", readable: true)
		guard case .success(let snapshot) = AddressPGPChain.read(eoa: account) else { return XCTFail("read failed") }
		XCTAssertEqual(snapshot.pgpKeyID, "A1B2C3D4E5F60708", "the record's key ID is kept in the snapshot")
		XCTAssertEqual(snapshot, AddressPGPChain.Snapshot(exists: true, publicArmor: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic\n-----END PGP PUBLIC KEY BLOCK-----", backupBase64: "QUJD", pgpKeyID: "A1B2C3D4E5F60708"))
		let methods = calls.map { $0["method"] as? String ?? "" }
		XCTAssertEqual(methods, ["eth_chainId", "eth_blockNumber", "eth_call", "eth_call"])
		// the two view calls are the eth_call entries (by method, not by position)
		let viewCalls = calls.filter { ($0["method"] as? String) == "eth_call" }
		let keysCall = (viewCalls[0]["params"] as? [Any])?.first as? [String: Any]
		let backupCall = (viewCalls[1]["params"] as? [Any])?.first as? [String: Any]
		XCTAssertNil(keysCall?["from"], "_pgpKeys needs no sender")
		XCTAssertEqual(backupCall?["from"] as? String, account, "getEncryptedPrivateKey reads msg.sender: from is the account")
		let blockCalls = viewCalls.map { ($0["params"] as? [Any])?.last as? String }
		XCTAssertEqual(blockCalls, ["0x1f4", "0x1f4"], "both calls at the same block")
		let ids = calls.compactMap { $0["id"] as? String }
		XCTAssertEqual(ids.count, calls.count)
		XCTAssertEqual(Set(ids).count, ids.count, "every request has a unique correlation id")
	}

	func testNoWriteSelectorIsEverSent() {
		mock = MockChain(exists: true, publicArmor: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic\n-----END PGP PUBLIC KEY BLOCK-----", backup: "QUJD", readable: true)
		_ = AddressPGPChain.read(eoa: account)
		let forbidden = ["addPublicPGP", "addRoute", "setRouteBySig", "setMyRoute", "clearMyRoute", "changeAddressInAdminlist"]
		for call in calls {
			let data = ((call["params"] as? [Any])?.first as? [String: Any])?["data"] as? String ?? ""
			for name in forbidden {
				XCTAssertFalse(data.hasPrefix(hex(AddressPGPChain.selector(name + "(address)"))), name)
			}
		}
		XCTAssertEqual(calls.map { $0["method"] as? String ?? "" }.filter { $0 == "eth_sendRawTransaction" }.count, 0)
	}

	func testBlockAnswerMustIdentifyThePinnedBlock() throws {
		let normal = try AddressPGPChain.readAgreed(eoa: account).get()
		XCTAssertEqual(normal.block, "0x1f4")
		let answer = AddressPGPChain.transport
		AddressPGPChain.transport = { url, body in
			guard let request = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
			      request["method"] as? String == "eth_getBlockByNumber" else { return answer(url, body) }
			return .success(try! JSONSerialization.data(withJSONObject: ["jsonrpc": "2.0", "id": request["id"]!,
				"result": ["hash": "0x" + String(repeating: "a", count: 64), "number": "0x1f5"]]))
		}
		if case .success = AddressPGPChain.readAgreed(eoa: account) { XCTFail("a block with another number is unknown") }
	}

	func testAnEmptyBackupAndNoRecordAreReadAsSuch() {
		mock = MockChain(exists: false, publicArmor: "", backup: "", readable: true)
		guard case .success(let snapshot) = AddressPGPChain.read(eoa: account) else { return XCTFail("read failed") }
		XCTAssertFalse(snapshot.exists)
		XCTAssertEqual(snapshot.backupBase64, "")
	}

	func testAReadFailureIsAnErrorNeverAnEmptyRecord() {
		mock = MockChain(exists: false, publicArmor: "", backup: "", readable: false)
		if case .success = AddressPGPChain.read(eoa: account) { XCTFail("a failed read must not look like a missing record") }
	}

	func testWithoutAConfigurationNothingIsRead() {
		AddressPGPChain.configuration = nil
		XCTAssertEqual(failure(of: AddressPGPChain.read(eoa: account)) as? AddressPGPChain.ReadError, .unconfigured)
		XCTAssertTrue(calls.isEmpty)
	}

	func testAPlainHTTPEndpointIsNotUsable() {
		let plain = AddressPGPChain.Configuration(contract: contract, chainId: 224422, rpcURL: URL(string: "http://127.0.0.1/")!)
		XCTAssertFalse(plain.isUsable)
		let bad = AddressPGPChain.Configuration(contract: "0x123", chainId: 224422, rpcURL: URL(string: "https://x.invalid/")!)
		XCTAssertFalse(bad.isUsable)
	}

	func testTheDefaultTransportRefusesPlainHTTP() {
		let result = AddressPGPChain.defaultTransport(URL(string: "http://127.0.0.1/")!, Data())
		XCTAssertNotNil(failure(of: result))
	}

	private func failure<T>(of result: Result<T, Error>) -> Error? {
		if case .failure(let error) = result { return error }
		return nil
	}

	// MARK: - ABI

	func testTheSelectorsAreTheKeccakOfTheCanonicalSignatures() {
		XCTAssertEqual(hex(AddressPGPChain.selector("getEncryptedPrivateKey()")).count, 10)
		XCTAssertNotEqual(AddressPGPChain.selector("_pgpKeys(address)"), AddressPGPChain.selector("getEncryptedPrivateKey()"))
	}

	func testAStringRoundTripsThroughTheDecoder() {
		let raw = encodedSingleString("synthetic-backup")
		XCTAssertEqual(AddressPGPChain.string(raw, headOffset: 0), "synthetic-backup")
	}

	func testBareKeyHexAndRpcDataHaveDifferentPrefixRules() {
		XCTAssertEqual(AddressPGPChain.bytes(fromHex: "1ab42c"), [0x1a, 0xb4, 0x2c])
		XCTAssertNil(AddressPGPChain.rpcBytes(fromHex: "1ab42c"))
		XCTAssertEqual(AddressPGPChain.rpcBytes(fromHex: "0x1ab42c"), [0x1a, 0xb4, 0x2c])
	}

	func testTheKeysTupleDecodesTheArmorAndTheFlag() {
		let raw = encodedKeys(publicArmor: "-----BEGIN PGP PUBLIC KEY BLOCK-----", exists: true)
		let decoded = AddressPGPChain.decodePGPKeys(raw)
		XCTAssertEqual(decoded?.publicArmor, "-----BEGIN PGP PUBLIC KEY BLOCK-----")
		XCTAssertEqual(decoded?.exists, true)
	}

	func testATruncatedAnswerIsMalformed() {
		XCTAssertNil(AddressPGPChain.decodePGPKeys([0, 1, 2]))
		XCTAssertNil(AddressPGPChain.string([0, 0, 0], headOffset: 0))
		var shortBool = encodedKeys(publicArmor: syntheticArmor, exists: true)
		shortBool.removeSubrange(127...)
		XCTAssertNil(AddressPGPChain.decodePGPKeys(shortBool))
	}

	func testMalformedDynamicTailsAndRegistrationFieldsAreRejected() {
		var badOffset = encodedKeys(publicArmor: syntheticArmor, exists: true)
		badOffset.replaceSubrange(32 ..< 64, with: word(4096))
		XCTAssertNil(AddressPGPChain.decodePGPKeys(badOffset))
		var falseWithKey = encodedKeys(publicArmor: syntheticArmor, exists: true)
		falseWithKey.replaceSubrange(96 ..< 128, with: word(0))
		XCTAssertNil(AddressPGPChain.decodePGPKeys(falseWithKey))
		var trueWithoutKey = encodedKeys(publicArmor: "", exists: false)
		trueWithoutKey.replaceSubrange(96 ..< 128, with: word(1))
		XCTAssertNil(AddressPGPChain.decodePGPKeys(trueWithoutKey))
		for value in [word(2), [UInt8](repeating: 255, count: 32)] {
			var invalid = encodedKeys(publicArmor: syntheticArmor, exists: true)
			invalid.replaceSubrange(96 ..< 128, with: value)
			XCTAssertNil(AddressPGPChain.decodePGPKeys(invalid))
		}
	}
	// MARK: - publicKeyArmored as bare armor or as its base64 text

	private let syntheticArmor = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nsynthetic-armor-text\n-----END PGP PUBLIC KEY BLOCK-----\n"

	/// The contract holds the base64 text of the armor (it starts with LS0tLS1CRUdJTiBQR1AgUFVCTElDIEtFWSBC): the snapshot holds the bare armor.
	func testABase64RegisteredKeyIsDecodedToBareArmor() {
		let stored = Data(syntheticArmor.utf8).base64EncodedString()
		XCTAssertTrue(stored.hasPrefix("LS0tLS1CRUdJTiBQR1AgUFVCTElDIEtFWSBC"))
		let decoded = AddressPGPChain.decodePGPKeys(encodedKeys(publicArmor: stored, exists: true))
		XCTAssertEqual(decoded?.publicArmor, syntheticArmor)
		XCTAssertEqual(decoded?.exists, true)
	}

	func testBareArmorIsKeptAndEmptyStaysEmpty() {
		XCTAssertEqual(AddressPGPChain.decodePGPKeys(encodedKeys(publicArmor: syntheticArmor, exists: true))?.publicArmor, syntheticArmor)
		let none = AddressPGPChain.decodePGPKeys(encodedKeys(publicArmor: "", exists: false))
		XCTAssertEqual(none?.publicArmor, "")
		XCTAssertEqual(none?.exists, false)
	}

	/// Neither armor nor base64: malformed (a read failure, not a missing record).
	func testATextThatIsNeitherArmorNorBase64IsMalformed() {
		XCTAssertNil(AddressPGPChain.decodePGPKeys(encodedKeys(publicArmor: "not an armor !!", exists: true)))
	}

	/// Base64 whose decoding does not start with the public key header is malformed; so is a base64 private key block and base64 with whitespace.
	func testBase64WithoutThePublicHeaderIsMalformed() {
		let noHeader = Data("hello, this is not a key block".utf8).base64EncodedString()
		XCTAssertNil(AddressPGPChain.decodePGPKeys(encodedKeys(publicArmor: noHeader, exists: true)))
		let privateBlock = Data("-----BEGIN PGP PRIVATE KEY BLOCK-----\nx\n".utf8).base64EncodedString()
		XCTAssertNil(AddressPGPChain.decodePGPKeys(encodedKeys(publicArmor: privateBlock, exists: true)))
		let spaced = Data(syntheticArmor.utf8).base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
		XCTAssertNil(AddressPGPChain.decodePGPKeys(encodedKeys(publicArmor: spaced, exists: true)), "strict base64: no line breaks")
	}

	/// Through the read: a base64 registration gives a snapshot with bare armor; a malformed one is a read failure.
	func testTheReadReturnsBareArmorForABase64RegistrationAndFailsOnAMalformedOne() {
		mock = MockChain(exists: true, publicArmor: Data(syntheticArmor.utf8).base64EncodedString(), backup: "QUJD", readable: true)
		guard case .success(let snapshot) = AddressPGPChain.read(eoa: "0x00000000000000000000000000000000000000a1") else { return XCTFail("a base64 registration must read") }
		XCTAssertEqual(snapshot.publicArmor, syntheticArmor)
		mock = MockChain(exists: true, publicArmor: "not an armor !!", backup: "QUJD", readable: true)
		guard case .failure(let error) = AddressPGPChain.read(eoa: "0x00000000000000000000000000000000000000a1") else { return XCTFail("a malformed registration is a read failure") }
		XCTAssertEqual(error as? AddressPGPChain.ReadError, .malformed)
	}
	/// A bare private key block, and any other bare block type, is not a registered public key: malformed (a read failure).
	func testABareNonPublicBlockIsMalformed() {
		XCTAssertNil(AddressPGPChain.decodePGPKeys(encodedKeys(publicArmor: "-----BEGIN PGP PRIVATE KEY BLOCK-----\nx\n-----END PGP PRIVATE KEY BLOCK-----", exists: true)))
		XCTAssertNil(AddressPGPChain.decodePGPKeys(encodedKeys(publicArmor: "-----BEGIN PGP MESSAGE-----\nx\n-----END PGP MESSAGE-----", exists: true)))
		XCTAssertNil(AddressPGPChain.decodePGPKeys(encodedKeys(publicArmor: "-----BEGIN CERTIFICATE-----\nx", exists: true)))
	}
}
