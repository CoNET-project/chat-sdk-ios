#if BEAMIO_TEST_HOOKS
import XCTest
@testable import ConetChatSDK

/// 0.1.15, one CoNET public RPC node for the first identity (the project's decision, 2026-12-02: the two-endpoint agreed read is withdrawn). A trusted "not
/// registered" needs a successful read of that one node with the configured chain id. An RPC error, a timeout, a malformed or empty answer, or another
/// chain id is unknown: the run retries and makes nothing. The second endpoint is never asked and is not needed.
/// Mock transport only; no test reaches a chain.
final class SingleRpcReadTests: XCTestCase {
	private let account = FirstIdentityWorld.eoa
	private var savedTransport: ((URL, Data) -> Result<Data, Error>)!
	private var savedShellEndpoint: URL?
	private var world: FirstIdentityWorld!
	private var savedKeyStoreForFixture: BeamioChatWalletKeyStoring?
	private var mode = "ok"
	private var exists = false
	private var armor = ""
	private var calledURLs: [URL] = []
	private var corruptReply: (([String: Any], String, Any) -> [String: Any])?
	private var corruptKeys: (([UInt8]) -> [UInt8])?

	private let rpc1 = URL(string: "https://rpc1.test.invalid")!
	private let rpc2 = URL(string: "https://rpc2.test.invalid")!

	override func setUp() {
		super.setUp()
		savedTransport = AddressPGPChain.transport
		savedShellEndpoint = AddressPGPChain.shellEndpoint
		world = FirstIdentityWorld()
		// the coordinator and the registrar read through the real single read here, not through the world
		BeamioFirstIdentityCoordinator.readChain = { AddressPGPChain.readSingle(eoa: $0) }
		BeamioPGPRegistrar.readChain = { AddressPGPChain.readSingle(eoa: $0) }
		AddressPGPChain.transport = { [unowned self] url, body in self.answer(url, body) }
		// a live session of the account (J72): kick captures its owner only with one (captureFirstIdentityOwner)
		NativeAccountPointerIsolation.begin()
		BeamioConetChatSignBroker.setSignerEoa(account)
		// the account must have a mnemonic record (recordAccount, hasRecord reads the item only): a placeholder item in a memory store (J72)
		savedKeyStoreForFixture = BeamioNativeWallet.keyStore
		let fixtureStore = MemoryNativeKeyStore()
		XCTAssertTrue(fixtureStore.writeItem(.mnemonic, eoa: account, value: Data("synthetic-placeholder".utf8)))
		BeamioNativeWallet.keyStore = fixtureStore
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: true)
	}

	override func tearDown() {
		AddressPGPChain.transport = savedTransport
		AddressPGPChain.shellEndpoint = savedShellEndpoint
		BeamioConetChatSignBroker.clearSigner()
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		if let saved = savedKeyStoreForFixture { BeamioNativeWallet.keyStore = saved }
		NativeAccountPointerIsolation.end()
		world.restore()
		world = nil
		super.tearDown()
	}

	// MARK: - the mock node

	private func word(_ n: Int) -> [UInt8] { [UInt8](repeating: 0, count: 24) + withUnsafeBytes(of: UInt64(n).bigEndian) { Array($0) } }
	private func encodedString(_ s: String) -> [UInt8] {
		let d = Array(s.utf8)
		return word(d.count) + d + [UInt8](repeating: 0, count: (32 - d.count % 32) % 32)
	}
	private func encodedKeys(_ armor: String, _ exists: Bool) -> [UInt8] {
		let s1 = encodedString(exists ? "A1B2C3D4E5F60708" : ""), s2 = encodedString(armor), s3 = encodedString("")
		return word(128) + word(128 + s1.count) + word(128 + s1.count + s2.count) + word(exists ? 1 : 0) + s1 + s2 + s3
	}
	private func hex(_ bytes: [UInt8]) -> String { "0x" + bytes.map { String(format: "%02x", $0) }.joined() }
	private func reply(_ request: [String: Any], _ method: String, _ result: Any) -> Result<Data, Error> {
		let normal: [String: Any] = ["jsonrpc": "2.0", "id": request["id"]!, "result": result]
		return .success(try! JSONSerialization.data(withJSONObject: corruptReply?(normal, method, result) ?? normal))
	}

	private func answer(_ url: URL, _ body: Data) -> Result<Data, Error> {
		calledURLs.append(url)
		guard let object = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
		      let method = object["method"] as? String, let requestID = object["id"] else {
			return .failure(AddressPGPChain.ReadError.transport("bad request"))
		}
		switch mode {
		case "down": return .failure(AddressPGPChain.ReadError.transport("down"))
		case "malformed": return .success(Data("not json".utf8))
		case "no_result": return .success(try! JSONSerialization.data(withJSONObject: ["jsonrpc": "2.0", "id": requestID]))
		case "rpc_error": return .success(try! JSONSerialization.data(withJSONObject: ["jsonrpc": "2.0", "id": requestID,
			"error": ["code": 3, "message": "execution reverted"]]))
		default: break
		}
		if method == "eth_chainId" { return reply(object, method, mode == "chain_other" ? "0x1" : "0x36ca6") }
		if method == "eth_blockNumber" { return reply(object, method, "0x1f4") }
		let params = object["params"] as? [Any] ?? []
		let data = ((params.first as? [String: Any])?["data"] as? String) ?? ""
		if data.hasPrefix(hex(AddressPGPChain.selector("_pgpKeys(address)"))) {
			let keys = encodedKeys(armor, exists)
			return reply(object, method, hex(corruptKeys?(keys) ?? keys))
		}
		return reply(object, method, hex(word(32) + encodedString("")))
	}

	// MARK: - the read

	func testAnRPCErrorIsUnknownNotUnregistered() {
		mode = "rpc_error"
		if case .success = AddressPGPChain.readSingle(eoa: account) { XCTFail("an RPC error must not read as a snapshot") }
		XCTAssertEqual(AddressPGPChain.chainStatus(eoa: account), .unknown)
	}

	func testADownNodeIsUnknown() {
		mode = "down"
		if case .success = AddressPGPChain.readSingle(eoa: account) { XCTFail("a timeout or a down node is unknown") }
		XCTAssertEqual(AddressPGPChain.chainStatus(eoa: account), .unknown)
	}

	func testAMalformedOrEmptyAnswerIsUnknown() {
		for value in ["malformed", "no_result"] {
			mode = value
			if case .success = AddressPGPChain.readSingle(eoa: account) { XCTFail("\(value) is unknown") }
			XCTAssertEqual(AddressPGPChain.chainStatus(eoa: account), .unknown, value)
		}
	}

	func testAnotherChainIdIsUnknown() {
		mode = "chain_other"
		if case .success = AddressPGPChain.readSingle(eoa: account) { XCTFail("a chain id other than 224422 is unknown") }
		XCTAssertEqual(AddressPGPChain.chainStatus(eoa: account), .unknown)
	}

	func testAnAbsentAnswerFromTheOneNodeIsTheTrustedNotRegistered() throws {
		let single = try AddressPGPChain.readSingle(eoa: account).get()
		XCTAssertFalse(single.snapshot.exists)
		XCTAssertTrue(single.snapshot.backupBase64.isEmpty)
		XCTAssertEqual(AddressPGPChain.chainStatus(eoa: account), .unregistered)
	}

	func testARegisteredAnswerIsRegistered() throws {
		exists = true
		armor = FirstIdentityWorld.publicA
		let single = try AddressPGPChain.readSingle(eoa: account).get()
		XCTAssertTrue(single.snapshot.exists)
		XCTAssertEqual(single.snapshot.publicArmor, FirstIdentityWorld.publicA)
		XCTAssertEqual(AddressPGPChain.chainStatus(eoa: account), .registered)
	}

	func testInvalidRPCAndABIAnswersNeverCreateOrRotate() {
		let cases = ["wrong_id", "missing_version", "wrong_version", "result_and_error", "bool_two", "bool_ones", "bool_short", "offset_outside", "false_with_key", "true_without_key"]
		for scenario in cases {
			for registered in [false, true] {
				world.restore()
				world = FirstIdentityWorld()
				BeamioFirstIdentityCoordinator.readChain = { AddressPGPChain.readSingle(eoa: $0) }
				BeamioPGPRegistrar.readChain = { AddressPGPChain.readSingle(eoa: $0) }
				corruptReply = nil; corruptKeys = nil
				exists = registered
				armor = registered ? FirstIdentityWorld.publicA : ""
				switch scenario {
				case "wrong_id": corruptReply = { object, _, _ in var value = object; value["id"] = "another-request"; return value }
				case "missing_version": corruptReply = { object, _, _ in var value = object; value.removeValue(forKey: "jsonrpc"); return value }
				case "wrong_version": corruptReply = { object, _, _ in var value = object; value["jsonrpc"] = "1.0"; return value }
				case "result_and_error": corruptReply = { object, _, _ in var value = object; value["error"] = ["code": -1, "message": "bad"]; return value }
				case "bool_two": corruptKeys = { bytes in var value = bytes; value.replaceSubrange(96 ..< 128, with: self.word(2)); return value }
				case "bool_ones": corruptKeys = { bytes in var value = bytes; value.replaceSubrange(96 ..< 128, with: [UInt8](repeating: 255, count: 32)); return value }
				case "bool_short": corruptKeys = { bytes in Array(bytes.prefix(127)) }
				case "offset_outside": corruptKeys = { bytes in var value = bytes; value.replaceSubrange(32 ..< 64, with: self.word(4096)); return value }
				case "false_with_key": corruptKeys = { bytes in var value = bytes; value.replaceSubrange(96 ..< 128, with: self.word(0)); return value }
				case "true_without_key": corruptKeys = { bytes in var value = bytes; value.replaceSubrange(96 ..< 128, with: self.word(1)); return value }
				default: XCTFail(scenario)
				}
				// Only the inconsistent-field cases apply to the matching starting record.
				if (scenario == "false_with_key" && !registered) || (scenario == "true_without_key" && registered) { continue }
				var work: [String?] = []
				let outcome = BeamioFirstIdentityCoordinator.run(eoa: account) { work.append($0) }
				XCTAssertEqual(outcome, .retryLater("chain_read"), "\(scenario), registered=\(registered)")
				XCTAssertTrue(work.isEmpty, scenario)
				XCTAssertEqual(world.generated, 0, scenario)
				XCTAssertEqual(world.recoveries, 0, "no rotation evaluation: \(scenario)")
				XCTAssertTrue(world.posts.isEmpty, scenario)
				XCTAssertNil(world.pending, scenario)
			}
		}
		corruptReply = nil; corruptKeys = nil
		guard case .success(let normal) = AddressPGPChain.readSingle(eoa: account) else { return XCTFail("normal reply must still read") }
		XCTAssertTrue(normal.snapshot.exists)
	}

	func testAWrongIDAtEachReadStageIsUnknownWithoutCreatingAKey() {
		for stage in ["eth_chainId", "eth_blockNumber", "keys", "backup"] {
			var ethCalls = 0
			corruptReply = { object, method, _ in
				if method == "eth_call" { ethCalls += 1 }
				let selected = method == stage || (stage == "keys" && method == "eth_call" && ethCalls == 1) ||
					(stage == "backup" && method == "eth_call" && ethCalls == 2)
				guard selected else { return object }
				var value = object; value["id"] = "another-request"; return value
			}
			XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: account), .retryLater("chain_read"), stage)
			XCTAssertEqual(world.generated, 0, stage)
			XCTAssertTrue(world.posts.isEmpty, stage)
			XCTAssertNil(world.pending, stage)
		}
	}

	func testInvalidResultShapesAtEachReadStageMakeNoKey() {
		for stage in ["chain", "block", "keys", "backup"] {
			var ethCalls = 0
			corruptReply = { object, method, _ in
				if method == "eth_call" { ethCalls += 1 }
				var value = object
				switch stage {
				case "chain" where method == "eth_chainId": value["result"] = "0x036ca6"
				case "block" where method == "eth_blockNumber": value["result"] = "0x00"
				case "keys" where method == "eth_call" && ethCalls == 1: value["result"] = "0x123"
				case "backup" where method == "eth_call" && ethCalls == 2: value["result"] = "0x12"
				default: break
				}
				return value
			}
			XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: account), .retryLater("chain_read"), stage)
			XCTAssertEqual(world.generated, 0, stage)
			XCTAssertTrue(world.posts.isEmpty, stage)
			XCTAssertNil(world.pending, stage)
		}
	}

	func testOnlyTheConfiguredNodeIsAskedEvenWhenASecondIsSet() throws {
		AddressPGPChain.shellEndpointSecond = rpc2
		AddressPGPChain.configuration = AddressPGPChain.Configuration(contract: "0x" + String(repeating: "1", count: 40), chainId: 224422, rpcURL: rpc1)
		_ = try AddressPGPChain.readSingle(eoa: account).get()
		XCTAssertFalse(calledURLs.isEmpty)
		XCTAssertTrue(calledURLs.allSatisfy { $0 == rpc1 }, "no second endpoint is asked")
	}

	// MARK: - the run and the registration

	func testARunOnAnRPCErrorMakesNoKeyAndPostsNothing() {
		mode = "rpc_error"
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: account), .retryLater("chain_read"))
		XCTAssertEqual(world.generated, 0)
		XCTAssertTrue(world.posts.isEmpty)
		XCTAssertNil(world.pending)
	}

	func testMalformedResponsesRetryThenReportIdentityPending() {
		corruptReply = { object, _, _ in var value = object; value["id"] = "wrong"; return value }
		BeamioConetChatModule.firstIdentityStatusForTests = []
		BeamioFirstIdentityScheduler.delays = [0, 0, 0]
		BeamioFirstIdentityScheduler.gate = { _ in true }
		BeamioFirstIdentityScheduler.synchronous = true
		BeamioFirstIdentityScheduler.kick(eoa: account)
		let events = BeamioConetChatModule.firstIdentityStatusForTests
		XCTAssertEqual(events.compactMap { $0["state"] as? String }, ["retry_later", "retry_later", "retry_later", "identity_pending"])
		XCTAssertTrue(events.allSatisfy { $0["reason"] as? String == "read_unavailable" })
		XCTAssertEqual(world.generated, 0)
		XCTAssertTrue(world.posts.isEmpty)
		XCTAssertNil(world.pending)
	}

	func testTheRegistrationIsConfiguredByOneEndpointOnly() {
		AddressPGPChain.shellEndpointSecond = nil
		XCTAssertTrue(BeamioPGPRegistrar.isConfigured, "one node is enough")
		BeamioPGPRegistrar.apiBase = nil
		XCTAssertFalse(BeamioPGPRegistrar.isConfigured, "no API origin, nothing is sent")
	}

	func testTheSDKDefaultsAreTheOneCoNETPublicNodeAndTheBeamioAPIOrigin() {
		XCTAssertEqual(AddressPGPChain.defaultShellEndpoint.absoluteString, "https://rpc1.conet.network", "the node Android uses by default")
		XCTAssertEqual(BeamioPGPRegistrar.defaultApiBase.absoluteString, "https://beamio.ca")
	}

	func testTheShellConfigurationFallsBackToTheSDKDefaultNodeWhenTheHostGivesNone() {
		AddressPGPChain.shellEndpoint = nil
		let contract = "0x" + String(repeating: "2", count: 40)
		XCTAssertTrue(BeamioConetChatModule.configureAddressPGPChain(from: ["addressPgpContractAddress": contract, "chainId": 224422]))
		XCTAssertEqual(AddressPGPChain.configuration?.rpcURL, AddressPGPChain.defaultShellEndpoint)
		XCTAssertEqual(AddressPGPChain.configuration?.chainId, 224422)
	}
}
#endif
