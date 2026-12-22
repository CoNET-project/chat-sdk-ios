import XCTest
@testable import ConetChatSDK

/// The judgement's chain read (H46 §2.1): the retry schedule (primary at 0, 1.2 s and 2.3 s; backup at once, then Retry-After or 1 s, then 2 s, each with
/// jitter), the cap of Retry-After, the budget, a slow node inside the request ceiling, an answer that is never retried, and that the judgement read
/// never asks for the backup. Time is a fake clock; nothing waits and no test reaches a real chain: `transport` is replaced in setUp.
final class AddressPGPChainRetryTests: XCTestCase {
	private let contract = "0x684b0ac760cEE9c9b85de36d69746420648Cf9e2"
	private let account = "0x9858effd232b4033e47d90003d41ec34ecaeda94"
	private let primaryHost = "rpc.example.invalid"
	private let backupHost = "publicrpc.conet.network"

	private var now: TimeInterval = 1_000
	private var sleeps: [TimeInterval] = []
	/// The JSON-RPC bodies the transport received, in order, with the host each went to.
	private var calls: [[String: Any]] = []
	private var hosts: [String] = []
	/// Scripted answers of the next transport calls. When empty, the answer is the valid one of the method.
	private var script: [Result<String, Error>] = []

	private var savedTransport: ((URL, Data) -> Result<Data, Error>)!
	private var savedConfiguration: AddressPGPChain.Configuration?
	private var savedClock: () -> TimeInterval = { 0 }
	private var savedSleep: (TimeInterval) -> Void = { _ in }
	private var savedJitter: () -> TimeInterval = { 0 }
	private var savedAnswerWait: (DispatchSemaphore, TimeInterval) -> Bool = { _, _ in true }
	private var savedCap: TimeInterval = 0

	override func setUp() {
		super.setUp()
		savedTransport = AddressPGPChain.transport
		savedConfiguration = AddressPGPChain.configuration
		savedClock = AddressPGPChain.retryClock
		savedSleep = AddressPGPChain.retrySleep
		savedJitter = AddressPGPChain.retryJitter
		savedAnswerWait = AddressPGPChain.answerWait
		savedCap = AddressPGPChain.requestCapSeconds
		AddressPGPChain.configuration = AddressPGPChain.Configuration(
			contract: contract, chainId: 224422, rpcURL: URL(string: "https://\(primaryHost)/")!
		)
		AddressPGPChain.retryClock = { [unowned self] in self.now }
		AddressPGPChain.retrySleep = { [unowned self] seconds in
			self.sleeps.append(seconds)
			self.now += seconds
		}
		AddressPGPChain.retryJitter = { 0.25 }
		AddressPGPChain.transport = { [unowned self] url, body in
			self.hosts.append(url.host ?? "")
			return self.answer(body)
		}
	}

	override func tearDown() {
		AddressPGPChain.transport = savedTransport
		AddressPGPChain.configuration = savedConfiguration
		AddressPGPChain.retryClock = savedClock
		AddressPGPChain.retrySleep = savedSleep
		AddressPGPChain.retryJitter = savedJitter
		AddressPGPChain.answerWait = savedAnswerWait
		AddressPGPChain.requestCapSeconds = savedCap
		super.tearDown()
	}

	// MARK: - Mock node

	private func answer(_ body: Data) -> Result<Data, Error> {
		guard let object = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
		      let method = object["method"] as? String, let id = object["id"] as? String
		else { return .failure(AddressPGPChain.ReadError.malformed) }
		calls.append(object)
		if !script.isEmpty {
			switch script.removeFirst() {
			case .failure(let error): return .failure(error)
			case .success(let result): return envelope(id, result)
			}
		}
		switch method {
		case "eth_chainId": return envelope(id, "0x36ca6")
		case "eth_blockNumber": return envelope(id, "0x1f4")
		default: return envelope(id, "0x")
		}
	}

	private func envelope(_ id: String, _ result: String) -> Result<Data, Error> {
		let object: [String: Any] = ["jsonrpc": "2.0", "id": id, "result": result]
		return .success((try? JSONSerialization.data(withJSONObject: object)) ?? Data())
	}

	private func millis(_ values: [TimeInterval]) -> [Int] {
		values.map { Int(($0 * 1000).rounded()) }
	}

	private var primary: AddressPGPChain.Configuration { AddressPGPChain.configuration! }
	private var backup: AddressPGPChain.Configuration { AddressPGPChain.alternateConfiguration(for: primary)! }

	/// Runs the driver with an attempt that fails with the given errors in order (nil = succeeds); each attempt may take `takes` seconds of the fake clock.
	/// Returns the outcome and the hosts the attempts went to.
	private func drive(_ outcomes: [Error?], takes: TimeInterval = 0) -> (Result<Int, Error>, [String]) {
		var attempted: [String] = []
		var index = 0
		let outcome = AddressPGPChain.retryJudgement(primary: primary, alternate: backup) { endpoint, _ -> Result<Int, Error> in
			attempted.append(endpoint.rpcURL.host ?? "")
			let i = index
			index += 1
			self.now += takes
			if i < outcomes.count, let error = outcomes[i] { return .failure(error) }
			return .success(1)
		}
		return (outcome, attempted)
	}

	private func timeout() -> Error { AddressPGPChain.ReadError.transport("timeout") }

	// MARK: - Schedule

	/// Attempt 2 and 3 on the primary come at 1.2 s and 2.3 s after the first failure.
	func testPrimaryPhaseRetriesAtOffsetsFromTheFirstFailure() {
		let (outcome, hosts) = drive([timeout(), timeout(), nil])
		guard case .success = outcome else { return XCTFail("the third attempt answers") }
		XCTAssertEqual(hosts, [primaryHost, primaryHost, primaryHost])
		XCTAssertEqual(millis(sleeps), [1200, 1100], "1.2 s and 2.3 s from the first failure")
	}

	/// After the primary phase, the backup is tried at once, with no wait.
	func testBackupStartsAtOnceAfterThePrimaryPhase() {
		let (outcome, hosts) = drive([timeout(), timeout(), timeout(), nil])
		guard case .success = outcome else { return XCTFail("the backup answers") }
		XCTAssertEqual(hosts, [primaryHost, primaryHost, primaryHost, backupHost])
		XCTAssertEqual(millis(sleeps), [1200, 1100], "no wait before the backup's first attempt")
	}

	/// A valid Retry-After from the backup's failure is honoured, capped at 3 s.
	func testBackupRetryAfterIsCappedAtThreeSeconds() {
		let limited = AddressPGPChain.HTTPStatusFailure(status: 429, retryAfter: 9)
		let (outcome, hosts) = drive([timeout(), timeout(), timeout(), limited, nil])
		guard case .success = outcome else { return XCTFail("the second backup attempt answers") }
		XCTAssertEqual(hosts, [primaryHost, primaryHost, primaryHost, backupHost, backupHost])
		XCTAssertEqual(millis(sleeps), [1200, 1100, 3000], "Retry-After 9 is capped at 3 seconds")
	}

	/// Without Retry-After the backup waits 1 s plus jitter, then the last attempt waits 2 s plus jitter.
	func testBackupWithoutRetryAfterWaitsOneThenTwoSecondsPlusJitter() {
		let (outcome, hosts) = drive(Array(repeating: timeout(), count: 6))
		guard case .failure = outcome else { return XCTFail("every attempt failed") }
		XCTAssertEqual(hosts.count, 6, "three on the primary, three on the backup")
		XCTAssertEqual(millis(sleeps), [1200, 1100, 1250, 2250])
	}

	/// The schedule stops at the budget: each attempt here takes 2 s of the fake clock, so the sixth attempt never starts.
	func testTheBudgetEndsTheScheduleBeforeTheSixthAttempt() {
		let (outcome, hosts) = drive(Array(repeating: timeout(), count: 6), takes: 2)
		guard case .failure = outcome else { return XCTFail("the budget ends the read") }
		XCTAssertEqual(hosts.count, 5, "the fifth attempt is the last one that still has budget for its wait")
	}

	/// A chain-side answer that does not decode, or a chain id that is not CoNET L1, is an answer of its own: one attempt, no wait.
	func testAnAnswerIsNeverRetried() {
		let (undecoded, undecodedHosts) = drive([AddressPGPChain.ReadError.undecodable])
		guard case .failure(let first) = undecoded, let firstError = first as? AddressPGPChain.ReadError else { return XCTFail("fails") }
		XCTAssertEqual(firstError, .undecodable)
		XCTAssertEqual(undecodedHosts.count, 1)

		let (mismatch, mismatchHosts) = drive([AddressPGPChain.ReadError.disagreement("chain_id")])
		guard case .failure(let second) = mismatch, let secondError = second as? AddressPGPChain.ReadError else { return XCTFail("fails") }
		XCTAssertEqual(secondError, .disagreement("chain_id"))
		XCTAssertEqual(mismatchHosts.count, 1)
		XCTAssertTrue(sleeps.isEmpty)
	}

	// MARK: - Ceiling of one request

	/// A node that answers in about 3 s: a 2 s ceiling loses it, a 4 s ceiling reads it.
	func testSlowNodeAnswersWithinTheCeiling() {
		AddressPGPChain.answerWait = { done, seconds in
			if seconds < 3 { return false }
			return done.wait(timeout: .now() + 5) == .success
		}
		AddressPGPChain.requestCapSeconds = 4
		let slow = AddressPGPChain.rpcBudgeted("eth_chainId", [], using: primary, deadline: AddressPGPChain.RetryDeadline())
		guard case .success(let value) = slow else { return XCTFail("a 3 s answer inside a 4 s ceiling is read: \(slow)") }
		XCTAssertEqual(value as? String, "0x36ca6")

		AddressPGPChain.requestCapSeconds = 2
		let cut = AddressPGPChain.rpcBudgeted("eth_chainId", [], using: primary, deadline: AddressPGPChain.RetryDeadline())
		guard case .failure = cut else { return XCTFail("a 2 s ceiling loses a 3 s answer") }
	}

	// MARK: - Judgement read

	/// The judgement read asks for the record and the route only: the backup selector never leaves the device.
	func testJudgementReadNeverAsksForTheBackup() {
		// The record answer is empty, so the read ends at the decoding of the record; the calls made before that are what is checked.
		script = []
		_ = AddressPGPChain.judgementRead(eoa: account, using: primary)
		let backupData = "0x" + AddressPGPChain.selector("getEncryptedPrivateKey()").map { String(format: "%02x", $0) }.joined()
		let methods = calls.compactMap { $0["method"] as? String }
		XCTAssertEqual(methods, ["eth_chainId", "eth_blockNumber", "eth_call"], "preflight, then the record; no second eth_call for the backup")
		for call in calls {
			let params = call["params"] as? [Any] ?? []
			let data = ((params.first as? [String: Any])?["data"] as? String) ?? ""
			XCTAssertNotEqual(data, backupData, "the backup is not read by the judgement")
		}
	}

	/// The chain id is asked once per node within a judgement: a retry of the block read does not ask it again.
	func testChainIdIsAskedOncePerNodeWithinAJudgement() {
		script = [.success("0x36ca6"), .failure(AddressPGPChain.ReadError.transport("timeout"))]
		_ = AddressPGPChain.judgementRead(eoa: account, using: primary)
		let methods = calls.compactMap { $0["method"] as? String }
		XCTAssertEqual(methods, ["eth_chainId", "eth_blockNumber", "eth_blockNumber", "eth_call"])
		XCTAssertEqual(millis(sleeps), [1200])
	}

	/// A chain id that is not CoNET L1 fails the judgement read at once, on the primary.
	func testJudgementReadChainIdMismatchEndsAtOnce() {
		script = [.success("0x1")]
		let outcome = AddressPGPChain.judgementRead(eoa: account, using: primary)
		guard case .failure(let error) = outcome, let readError = error as? AddressPGPChain.ReadError else {
			return XCTFail("the chain id mismatch fails the read")
		}
		XCTAssertEqual(readError, .disagreement("chain_id"))
		XCTAssertEqual(calls.count, 1)
		XCTAssertTrue(sleeps.isEmpty)
	}
}
