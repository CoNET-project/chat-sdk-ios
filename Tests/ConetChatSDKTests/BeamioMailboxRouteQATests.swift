#if BEAMIO_QA
import XCTest
@testable import ConetChatSDK

/// The QA route diagnostics (`BEAMIO_QA` only). Checks: the wrapped RPC and read return what the unlogged path returns; every line has the fixed shape and
/// carries only fixed codes, a read number and a relative time (no address, armor, body or key text); each stage records its code; nothing is logged outside
/// a read; the READONLY gate writes its one line and keeps its result. No test reaches a chain: `transport` is a fake node that answers by method.
final class BeamioMailboxRouteQATests: XCTestCase {
	private let eoa = "0x9858effd232b4033e47d90003d41ec34ecaeda94"
	private let contract = "0x684b0ac760cEE9c9b85de36d69746420648Cf9e2"
	private let chainHex = "0x" + String(224422, radix: 16)

	/// What the fake node answers for one method.
	enum Answer {
		case result(Any)
		case rpcError(String)
		case transportFailure
	}

	private var answers: [String: Answer] = [:]
	private var lines: [String] = []
	private var savedTransport: ((URL, Data) -> Result<Data, Error>)!
	private var savedConfiguration: AddressPGPChain.Configuration?
	private var savedShellEndpoint: URL?
	private var savedReadOnlyPreflight: () -> Bool = { false }

	/// The healthy node: the configured chain, a latest block, and an empty route (no registration).
	private var healthy: [String: Answer] {
		["eth_chainId": .result(chainHex), "eth_blockNumber": .result("0x1f4"), "eth_call": .result(abi([160, 192, 224, 256, 0, 0, 0, 0, 0]))]
	}

	override func setUp() {
		super.setUp()
		savedTransport = AddressPGPChain.transport
		savedConfiguration = AddressPGPChain.configuration
		savedShellEndpoint = AddressPGPChain.shellEndpoint
		savedReadOnlyPreflight = BeamioFirstIdentityCoordinator.readOnlyQAPreflight
		AddressPGPChain.transport = { [unowned self] _, body in self.fakeNode(body) }
		BeamioMailboxRouteQAScope.lineSink = { [unowned self] in self.lines.append($0) }
		answers = healthy
		lines = []
	}

	override func tearDown() {
		AddressPGPChain.transport = savedTransport
		AddressPGPChain.configuration = savedConfiguration
		AddressPGPChain.shellEndpoint = savedShellEndpoint
		BeamioFirstIdentityCoordinator.readOnlyQAPreflight = savedReadOnlyPreflight
		BeamioMailboxRouteQAScope.lineSink = nil
		super.tearDown()
	}

	// MARK: - Fake node

	private func fakeNode(_ body: Data) -> Result<Data, Error> {
		guard let request = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
		      let id = request["id"] as? String, let method = request["method"] as? String
		else { return .failure(AddressPGPChain.ReadError.malformed) }
		switch answers[method] ?? .transportFailure {
		case .transportFailure:
			return .failure(AddressPGPChain.ReadError.transport("timeout"))
		case .rpcError(let message):
			let reply: [String: Any] = ["jsonrpc": "2.0", "id": id, "error": ["code": -32000, "message": message]]
			return .success((try? JSONSerialization.data(withJSONObject: reply)) ?? Data())
		case .result(let value):
			let reply: [String: Any] = ["jsonrpc": "2.0", "id": id, "result": value]
			return .success((try? JSONSerialization.data(withJSONObject: reply)) ?? Data())
		}
	}

	private func hex64(_ n: Int) -> String {
		let digits = String(n, radix: 16)
		return String(repeating: "0", count: 64 - digits.count) + digits
	}

	/// A `0x` ABI answer made of 32-byte words.
	private func abi(_ words: [Int]) -> String {
		"0x" + words.map(hex64).joined()
	}

	// MARK: - Helpers

	private func describe(_ result: Result<Any, Error>) -> String {
		switch result {
		case .success(let value): return "ok:\(value)"
		case .failure(let error): return "error:\(error)"
		}
	}

	private func outcome(_ result: Result<BeamioMailboxRouteReadiness.VerifiedRoute?, Error>) -> String {
		switch result {
		case .success(let route): return route == nil ? "no_route" : "route"
		case .failure(let error): return "error:\(error)"
		}
	}

	/// The codes of the captured lines in order: a `code=` token, or the `result=` token of the last line.
	private func tokens() -> [String] {
		lines.compactMap { line in
			line.split(separator: " ").map(String.init).first { $0.hasPrefix("code=") || $0.hasPrefix("result=") }
				.map { String($0.drop(while: { $0 != "=" }).dropFirst()) }
		}
	}

	/// The fixed line format: a bracket tag, a read number, a code or a result, a time, and for a result the tag and finality. Nothing else.
	private static let linePattern = try! NSRegularExpression(
		pattern: #"^\[beamioQA\.mailboxRoute\] read=[0-9]+ (code=[a-z_]+ ms=[0-9]+|result=[a-z_]+ ms=[0-9]+ tag=latest finalized=not_applicable)$"#
	)

	private func assertLinesAreFixed(file: StaticString = #filePath, line sourceLine: UInt = #line) {
		let allowed = Set(BeamioMailboxRouteQAScope.Code.allCases.map { $0.rawValue } + ["failed"])
		for text in lines {
			let range = NSRange(text.startIndex..., in: text)
			XCTAssertNotNil(Self.linePattern.firstMatch(in: text, range: range), "a line has the fixed shape: \(text)", file: file, line: sourceLine)
			for token in tokens() where !allowed.contains(token) {
				XCTFail("a code is in the fixed set: \(token)", file: file, line: sourceLine)
			}
			XCTAssertNil(text.range(of: #"0x[0-9a-fA-F]{40}"#, options: .regularExpression), "no address-like text in a line", file: file, line: sourceLine)
			XCTAssertFalse(text.contains("BEGIN PGP"), "no armor header in a line", file: file, line: sourceLine)
			XCTAssertFalse(text.lowercased().contains(eoa.lowercased()), "no account in a line", file: file, line: sourceLine)
		}
	}

	// MARK: - Wrapped RPC returns the same values

	func testWrappedRPCReturnsWhatTheUnloggedRPCReturns() {
		let config = AddressPGPChain.Configuration(contract: contract, chainId: 224422, rpcURL: URL(string: "https://rpc.example.invalid/")!)
		let cases: [(String, Answer)] = [
			("eth_chainId", .result(chainHex)),
			("eth_blockNumber", .result("0x1f4")),
			("eth_call", .rpcError("boom")),
			("eth_call", .transportFailure),
		]
		for (method, answer) in cases {
			answers = [method: answer]
			let wrapped = AddressPGPChain.rpc(method, [], using: config)
			let unlogged = AddressPGPChain.rpcUnlogged(method, [], using: config)
			XCTAssertEqual(describe(wrapped), describe(unlogged), "the wrapper returns the unlogged answer for \(method)")
		}
	}

	func testRPCOutsideARouteReadLogsNothing() {
		let config = AddressPGPChain.Configuration(contract: contract, chainId: 224422, rpcURL: URL(string: "https://rpc.example.invalid/")!)
		_ = AddressPGPChain.rpc("eth_chainId", [], using: config)
		_ = AddressPGPChain.rpc("eth_blockNumber", [], using: config)
		XCTAssertTrue(lines.isEmpty, "no line without a bound read scope")
	}

	// MARK: - Read returns the same values, and the stages record their codes

	func testReadReturnsWhatTheUnloggedReadReturns() {
		for (label, mutate) in [
			("no route", { (_: inout [String: Answer]) in }),
			("decode header", { $0["eth_call"] = .result("0x" + String(repeating: "0", count: 24) + "684b0ac760cee9c9b85de36d69746420648cf9e2") }),
			("decode tail", { $0["eth_call"] = .result(self.abi([160, 192, 224, 256, 0, 0, 0, 0, 0, 0])) }),
			("chain id", { $0["eth_chainId"] = .result("0x1") }),
		] as [(String, (inout [String: Answer]) -> Void)] {
			answers = healthy
			mutate(&answers)
			let wrapped = BeamioMailboxRouteReadiness.read(eoa: eoa)
			let unlogged = BeamioMailboxRouteReadiness.readUnlogged(eoa: eoa)
			XCTAssertEqual(outcome(wrapped), outcome(unlogged), "the wrapped read returns the unlogged read: \(label)")
		}
	}

	func testNoRouteRecordsEveryStageAndTheResult() {
		answers = healthy
		let result = BeamioMailboxRouteReadiness.read(eoa: eoa)
		XCTAssertEqual(outcome(result), "no_route")
		XCTAssertEqual(tokens(), ["chain_id_ok", "latest_block_ok", "call_ok", "no_route"])
		XCTAssertTrue(lines.last?.hasSuffix("tag=latest finalized=not_applicable") ?? false, "the result line says the read has no finalized branch")
		assertLinesAreFixed()
	}

	func testEachFailureRecordsItsCode() {
		let cases: [(String, [String: Answer], String?, [String])] = [
			("decode header", ["eth_call": .result("0x" + String(repeating: "0", count: 24) + "684b0ac760cee9c9b85de36d69746420648cf9e2")], nil,
			 ["chain_id_ok", "latest_block_ok", "call_ok", "decode_header", "failed"]),
			("decode tail", ["eth_call": .result(abi([160, 192, 224, 256, 0, 0, 0, 0, 0, 0]))], nil,
			 ["chain_id_ok", "latest_block_ok", "call_ok", "decode_tail", "failed"]),
			("call result not hex", ["eth_call": .result("0xzz")], nil,
			 ["chain_id_ok", "latest_block_ok", "call_ok", "call_result_malformed", "failed"]),
			("call result not text", ["eth_call": .result(42)], nil,
			 ["chain_id_ok", "latest_block_ok", "call_ok", "call_result_malformed", "failed"]),
			("chain id mismatch", ["eth_chainId": .result("0x1")], nil,
			 ["chain_id_mismatch", "failed"]),
			("chain id transport", ["eth_chainId": .transportFailure], nil,
			 ["chain_id_transport", "failed"]),
			("chain id rpc error", ["eth_chainId": .rpcError("boom")], nil,
			 ["chain_id_rpc_error", "failed"]),
			("latest block malformed", ["eth_blockNumber": .result("0x01")], nil,
			 ["chain_id_ok", "latest_block_malformed", "failed"]),
			("latest block transport", ["eth_blockNumber": .transportFailure], nil,
			 ["chain_id_ok", "latest_block_transport", "failed"]),
			("call rpc error", ["eth_call": .rpcError("boom")], nil,
			 ["chain_id_ok", "latest_block_ok", "call_rpc_error", "failed"]),
			("config unusable", healthy, "http://rpc.example.invalid/",
			 ["config_unusable", "failed"]),
		]
		for (label, override, endpoint, expected) in cases {
			lines = []
			answers = healthy.merging(override) { _, new in new }
			AddressPGPChain.shellEndpoint = endpoint.flatMap { URL(string: $0) }
			let result = BeamioMailboxRouteReadiness.read(eoa: eoa)
			XCTAssertEqual(outcome(result).hasPrefix("error:"), true, "the read fails: \(label)")
			XCTAssertEqual(tokens(), expected, "the stage codes: \(label)")
			assertLinesAreFixed()
		}
		AddressPGPChain.shellEndpoint = savedShellEndpoint
	}

	func testUppercaseAccountRecordsCallBuild() {
		answers = healthy
		let result = BeamioMailboxRouteReadiness.read(eoa: eoa.uppercased().replacingOccurrences(of: "0X", with: "0x"))
		XCTAssertEqual(outcome(result).hasPrefix("error:"), true)
		XCTAssertEqual(tokens(), ["call_build", "failed"])
		assertLinesAreFixed()
	}

	func testResponseTextDoesNotReachALine() {
		// The node answers with an address-like word in the body. The line must not carry it.
		answers = healthy.merging(["eth_call": .result("0x" + String(repeating: "0", count: 24) + "684b0ac760cee9c9b85de36d69746420648cf9e2")]) { _, new in new }
		_ = BeamioMailboxRouteReadiness.read(eoa: eoa)
		XCTAssertFalse(lines.isEmpty)
		for text in lines {
			XCTAssertNil(text.range(of: "684b0ac760cee9c9b85de36d69746420648cf9e2", options: [.caseInsensitive]), "the body does not reach a line")
		}
		assertLinesAreFixed()
	}

	// MARK: - READONLY gate

	func testReadOnlyGateWritesItsLineAndKeepsItsResult() {
		BeamioFirstIdentityCoordinator.readOnlyQAPreflight = { true }
		let pending = BeamioChatPgpKeychain.PendingIdentity(privateArmor: "", publicArmor: "", idempotencyKey: "", seen: "")
		let result = BeamioPGPRegistrar.submitAndVerify(eoa: eoa, pending: pending)
		guard case .retryLater(let reason) = result else {
			return XCTFail("the gate still suppresses the registration: \(result)")
		}
		XCTAssertEqual(reason, "qa_registration_suppressed")
		XCTAssertEqual(lines, ["[beamioQA.readOnlyGate] code=qa_registration_suppressed"])
	}
}
#endif
