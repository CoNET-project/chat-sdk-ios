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
	private var mode = "ok"
	private var exists = false
	private var armor = ""
	private var calledURLs: [URL] = []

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
	}

	override func tearDown() {
		AddressPGPChain.transport = savedTransport
		AddressPGPChain.shellEndpoint = savedShellEndpoint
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
		let s1 = encodedString(""), s2 = encodedString(armor), s3 = encodedString("")
		return word(128) + word(128 + s1.count) + word(128 + s1.count + s2.count) + word(exists ? 1 : 0) + s1 + s2 + s3
	}
	private func hex(_ bytes: [UInt8]) -> String { "0x" + bytes.map { String(format: "%02x", $0) }.joined() }
	private func reply(_ result: Any) -> Result<Data, Error> {
		.success(try! JSONSerialization.data(withJSONObject: ["jsonrpc": "2.0", "id": 1, "result": result]))
	}

	private func answer(_ url: URL, _ body: Data) -> Result<Data, Error> {
		calledURLs.append(url)
		switch mode {
		case "down": return .failure(AddressPGPChain.ReadError.transport("down"))
		case "malformed": return .success(Data("not json".utf8))
		case "no_result": return .success(Data(#"{"jsonrpc":"2.0","id":1}"#.utf8))
		case "rpc_error": return .success(Data(#"{"jsonrpc":"2.0","id":1,"error":{"message":"execution reverted"}}"#.utf8))
		default: break
		}
		guard let object = try? JSONSerialization.jsonObject(with: body) as? [String: Any], let method = object["method"] as? String else {
			return .failure(AddressPGPChain.ReadError.transport("bad request"))
		}
		if method == "eth_chainId" { return reply(mode == "chain_other" ? "0x1" : "0x36ca6") }
		if method == "eth_blockNumber" { return reply("0x1f4") }
		let params = object["params"] as? [Any] ?? []
		let data = ((params.first as? [String: Any])?["data"] as? String) ?? ""
		if data.hasPrefix(hex(AddressPGPChain.selector("_pgpKeys(address)"))) { return reply(hex(encodedKeys(armor, exists))) }
		return reply(hex(word(32) + encodedString("")))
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
