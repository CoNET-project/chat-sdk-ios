import XCTest
@testable import ConetChatSDK

/// The judgement's chain read (H46 §2.1): the retry schedule, the ceiling of each request, a hanging node, what counts as a transport failure,
/// and what closes the offline pass. Time is a fake clock carried by the profile; no test reaches a real chain: `transport` is replaced.
final class AddressPGPChainRetryTests: XCTestCase {
	private let contract = "0x684b0ac760cEE9c9b85de36d69746420648Cf9e2"
	private let account = "0x9858effd232b4033e47d90003d41ec34ecaeda94"
	private let primaryHost = "rpc.example.invalid"
	private let backupHost = "publicrpc.conet.network"
	private let chain = CallKeyChainMock()
	private let clock = FakeClock()

	/// The host and method of every request, in order.
	private var log: [(host: String, method: String)] = []
	private let logLock = NSLock()
	private var sleeps: [TimeInterval] = []
	/// The wait allowed to each request, in order.
	private var ceilings: [TimeInterval] = []
	private var savedTransport: ((URL, Data) -> Result<Data, Error>)!
	private var release: [DispatchSemaphore] = []
	private var cancelled = 0

	override func setUp() {
		super.setUp()
		savedTransport = AddressPGPChain.transport
		chain.install()
		let key = CallKeySynthetic.singleSubkeyKey()
		chain.exists = true
		chain.armor = key.armor
		chain.keyID = String(key.subkeyFp.suffix(16)).uppercased()
	}

	override func tearDown() {
		logLock.lock()
		release.forEach { $0.signal() }
		logLock.unlock()
		AddressPGPChain.transport = savedTransport
		super.tearDown()
	}

	// MARK: - Fake node

	/// Routes every request through `behave`; nil means the mock chain answers. Every request is logged.
	private func node(_ behave: @escaping (_ host: String, _ method: String) -> Result<Data, Error>?) {
		chain.install()
		let answer = AddressPGPChain.transport
		AddressPGPChain.transport = { [unowned self] url, body in
			let object = (try? JSONSerialization.jsonObject(with: body) as? [String: Any]) ?? [:]
			let method = object["method"] as? String ?? ""
			let host = url.host ?? ""
			self.logLock.lock()
			self.log.append((host, method))
			self.logLock.unlock()
			return behave(host, method) ?? answer(url, body)
		}
	}

	/// A request that never answers until its waiter cancels it (or the test ends).
	private func hang() -> Result<Data, Error> {
		let gate = DispatchSemaphore(value: 0)
		logLock.lock()
		release.append(gate)
		logLock.unlock()
		AddressPGPChain.RequestCancel.current?.onCancel { [unowned self] in
			self.logLock.lock()
			self.cancelled += 1
			self.logLock.unlock()
			gate.signal()
		}
		_ = gate.wait(timeout: .now() + 10)
		return .failure(AddressPGPChain.ReadError.transport("timeout"))
	}

	/// A timing on the fake clock: a request not answered in real 0.3 s uses up its whole ceiling on the fake clock.
	private func timing() -> AddressPGPChain.JudgementTiming {
		AddressPGPChain.JudgementTiming(
			clock: { [clock] in clock.now },
			sleep: { [unowned self] seconds in
				self.sleeps.append(seconds)
				self.clock.advance(to: self.clock.now + seconds)
			},
			jitter: { 0.25 },
			answerWait: { [unowned self] done, seconds in
				let start = self.clock.now
				self.logLock.lock()
				self.ceilings.append(seconds)
				self.logLock.unlock()
				if done.wait(timeout: .now() + 0.3) == .success { return true }
				self.clock.advance(to: start + seconds)
				return false
			})
	}

	private func profile(_ base: AddressPGPChain.JudgementProfile = AddressPGPChain.standardProfile) -> AddressPGPChain.JudgementProfile {
		var next = base
		next.timing = timing()
		return next
	}

	private var primary: AddressPGPChain.Configuration {
		AddressPGPChain.Configuration(contract: contract, chainId: 224422, rpcURL: URL(string: "https://\(primaryHost)/")!)
	}

	private func read(_ base: AddressPGPChain.JudgementProfile = AddressPGPChain.standardProfile) -> AddressPGPChain.JudgementReport {
		AddressPGPChain.judgementReadReport(eoa: account, using: primary, profile: profile(base))
	}

	private func succeeded(_ report: AddressPGPChain.JudgementReport) -> Bool {
		if case .success = report.result { return true }
		return false
	}

	private func millis(_ values: [TimeInterval]) -> [Int] {
		values.map { Int(($0 * 1000).rounded()) }
	}

	private func requests(_ host: String, _ method: String) -> Int {
		logLock.lock()
		defer { logLock.unlock() }
		return log.filter { $0.host == host && $0.method == method }.count
	}

	/// Runs the driver with an attempt that fails with the given errors in order (nil or past the end = succeeds); each attempt takes `takes`
	/// seconds of the fake clock. Returns the outcome, the hosts the attempts went to, and the offline basis.
	private func drive(_ outcomes: [Error?], takes: TimeInterval = 0) -> (Result<Int, Error>, [String], Bool) {
		var attempted: [String] = []
		var index = 0
		let backup = AddressPGPChain.alternateConfiguration(for: primary)
		let (outcome, basis) = AddressPGPChain.retryJudgementReport(primary: primary, alternate: backup, profile: profile()) { endpoint, _ -> Result<Int, Error> in
			attempted.append(endpoint.rpcURL.host ?? "")
			let i = index
			index += 1
			self.clock.advance(to: self.clock.now + takes)
			if i < outcomes.count, let error = outcomes[i] { return .failure(error) }
			return .success(1)
		}
		return (outcome, attempted, basis)
	}

	private var fast: Error { AddressPGPChain.ReadError.rpc("down") }
	private var timedOut: Error { AddressPGPChain.ReadError.transport("timeout") }

	// MARK: - Schedule

	/// Fast failures: attempts 2 and 3 on the primary come at 1.2 s and 2.3 s after the first failure.
	func testPrimaryPhaseRetriesAtOffsetsFromTheFirstFailure() {
		let (outcome, hosts, _) = drive([fast, fast, nil])
		guard case .success = outcome else { return XCTFail("the third attempt answers") }
		XCTAssertEqual(hosts, [primaryHost, primaryHost, primaryHost])
		XCTAssertEqual(millis(sleeps), [1200, 1100], "1.2 s and 2.3 s from the first failure")
	}

	/// A timeout is not waited after, and the second primary timeout hands over to the backup.
	func testTwoPrimaryTimeoutsHandOverToTheBackupWithNoWait() {
		let (outcome, hosts, _) = drive([timedOut, timedOut, nil])
		guard case .success = outcome else { return XCTFail("the backup answers") }
		XCTAssertEqual(hosts, [primaryHost, primaryHost, backupHost])
		XCTAssertTrue(sleeps.isEmpty)
	}

	/// After the primary phase, the backup is tried at once, with no wait.
	func testBackupStartsAtOnceAfterThePrimaryPhase() {
		let (outcome, hosts, _) = drive([fast, fast, fast, nil])
		guard case .success = outcome else { return XCTFail("the backup answers") }
		XCTAssertEqual(hosts, [primaryHost, primaryHost, primaryHost, backupHost])
		XCTAssertEqual(millis(sleeps), [1200, 1100])
	}

	/// A valid Retry-After from the backup's failure is honoured, capped at 3 s.
	func testBackupRetryAfterIsCappedAtThreeSeconds() {
		let limited = AddressPGPChain.HTTPStatusFailure(status: 429, retryAfter: 9)
		let (outcome, hosts, _) = drive([fast, fast, fast, limited, nil])
		guard case .success = outcome else { return XCTFail("the second backup attempt answers") }
		XCTAssertEqual(hosts, [primaryHost, primaryHost, primaryHost, backupHost, backupHost])
		XCTAssertEqual(millis(sleeps), [1200, 1100, 3000])
	}

	/// Without Retry-After the backup waits 1 s plus jitter, then 2 s plus jitter; a timeout on the backup waits too.
	func testBackupWithoutRetryAfterWaitsOneThenTwoSecondsPlusJitter() {
		let (outcome, hosts, basis) = drive([fast, fast, fast, timedOut, timedOut, fast])
		guard case .failure = outcome else { return XCTFail("every attempt failed") }
		XCTAssertEqual(hosts.count, 6, "three on the primary, three on the backup")
		XCTAssertEqual(millis(sleeps), [1200, 1100, 1250, 2250])
		XCTAssertTrue(basis, "both nodes used up on transport failures")
	}

	/// The schedule stops at the budget: each attempt here takes 2 s, so the sixth attempt never starts.
	func testTheBudgetEndsTheScheduleBeforeTheSixthAttempt() {
		let (outcome, hosts, _) = drive(Array(repeating: fast, count: 6), takes: 2)
		guard case .failure = outcome else { return XCTFail("the budget ends the read") }
		XCTAssertEqual(hosts.count, 5)
	}

	/// Slow failures that are no timeouts do not eat the backup's 3 s: the primary is left while they remain.
	func testSlowPrimaryFailuresLeaveTheBackupItsReserve() {
		let (outcome, hosts, _) = drive([fast, fast, nil], takes: 4.5)
		guard case .success = outcome else { return XCTFail("the backup answers") }
		XCTAssertEqual(hosts, [primaryHost, primaryHost, backupHost])
	}

	/// The budget gone after the primary alone is no offline basis.
	func testAPrimaryThatUsesTheWholeBudgetIsNoOfflineBasis() {
		let (outcome, hosts, basis) = drive([fast, fast], takes: 11)
		guard case .failure = outcome else { return XCTFail("the budget ends the read") }
		XCTAssertEqual(hosts, [primaryHost])
		XCTAssertFalse(basis)
	}

	/// One answer of a wrong shape among transport failures is no offline basis.
	func testAWrongShapeAmongTransportFailuresIsNoOfflineBasis() {
		let (_, hosts, basis) = drive([AddressPGPChain.ReadError.malformed, fast, fast, fast, fast, fast])
		XCTAssertEqual(hosts.count, 6)
		XCTAssertFalse(basis)
	}

	/// A chain-side answer that does not decode, or a chain id that is not CoNET L1, is an answer of its own: one attempt, no wait.
	func testAnAnswerIsNeverRetried() {
		for answer: Error in [AddressPGPChain.JudgementFault.undecodable, AddressPGPChain.ReadError.disagreement("chain_id")] {
			let (outcome, hosts, basis) = drive([answer])
			guard case .failure = outcome else { return XCTFail("fails") }
			XCTAssertEqual(hosts.count, 1)
			XCTAssertFalse(basis)
		}
		XCTAssertTrue(sleeps.isEmpty)
	}

	// MARK: - A hanging or slow node (§2.1: 4.0 + 3.0 + 4.0 = 11 s)

	/// The primary never answers: two primary attempts capped at 4 and 3 s, then the backup, which reads and answers.
	func testAHangingPrimaryIsLeftForTheBackupWhichAnswers() {
		node { [unowned self] host, _ in host == self.primaryHost ? self.hang() : nil }
		let start = clock.now
		let report = read()
		XCTAssertTrue(succeeded(report), "the backup answers: \(report.result)")
		XCTAssertEqual(millis(Array(ceilings.prefix(6))), [4000, 4000, 3000, 3000, 4000, 4000])
		XCTAssertEqual(millis([clock.now - start]), [7000])
		XCTAssertEqual(requests(primaryHost, "eth_chainId"), 2)
		XCTAssertEqual(requests(backupHost, "eth_chainId"), 1, "the backup checks the chain id itself")
		XCTAssertEqual(cancelled, 4, "every abandoned request is cancelled")
	}

	/// Neither node answers: it ends within the 11 s budget, and the backup was asked.
	func testBothNodesHangingEndsInsideElevenSecondsAfterTheBackupWasAsked() {
		node { [unowned self] _, _ in self.hang() }
		let start = clock.now
		let report = read()
		XCTAssertFalse(succeeded(report))
		XCTAssertLessThanOrEqual(clock.now - start, 11.001)
		XCTAssertGreaterThanOrEqual(requests(backupHost, "eth_chainId"), 1)
		XCTAssertTrue(report.offlineBasis)
	}

	/// Every answer takes 3 s: the two phases run in parallel, so the whole read passes on the primary in about 6 s.
	func testAThreeSecondNodeStillAnswersTheWholeJudgement() {
		node { _, _ in nil }
		var slow = profile()
		slow.timing.answerWait = { [unowned self] done, seconds in
			let start = self.clock.now
			if seconds < 3 {
				self.clock.advance(to: start + seconds)
				return false
			}
			let answered = done.wait(timeout: .now() + 5) == .success
			self.clock.advance(to: start + 3)
			return answered
		}
		let start = clock.now
		let report = AddressPGPChain.judgementReadReport(eoa: account, using: primary, profile: slow)
		XCTAssertTrue(succeeded(report), "\(report.result)")
		XCTAssertLessThanOrEqual(clock.now - start, 9.001)
		XCTAssertEqual(requests(backupHost, "eth_chainId"), 0)
	}

	/// The count of a ceiling is per phase: the record's first request has the 4 s ceiling even after a repeated block read.
	func testTheFirstRecordRequestKeepsTheFirstCeiling() {
		var failedOnce = false
		node { _, method in
			guard method == "eth_blockNumber", !failedOnce else { return nil }
			failedOnce = true
			return .failure(AddressPGPChain.ReadError.rpc("busy"))
		}
		XCTAssertTrue(succeeded(read()))
		XCTAssertEqual(millis(ceilings), [4000, 4000, 3000, 4000, 4000])
		XCTAssertEqual(requests(primaryHost, "eth_chainId"), 1, "the chain id is asked once per node")
		XCTAssertEqual(millis(sleeps), [1200])
	}

	// MARK: - What the judgement read asks and reports

	/// The record and the route only: the backup selector never leaves the device.
	func testJudgementReadNeverAsksForTheBackup() {
		var selectors: [String] = []
		node { _, _ in nil }
		let answer = AddressPGPChain.transport
		let lock = NSLock()
		AddressPGPChain.transport = { url, body in
			let params = ((try? JSONSerialization.jsonObject(with: body) as? [String: Any])?["params"] as? [Any]) ?? []
			if let data = (params.first as? [String: Any])?["data"] as? String {
				lock.lock()
				selectors.append(String(data.prefix(10)))
				lock.unlock()
			}
			return answer(url, body)
		}
		XCTAssertTrue(succeeded(read()))
		let backup = "0x" + AddressPGPChain.selector("getEncryptedPrivateKey()").map { String(format: "%02x", $0) }.joined()
		XCTAssertEqual(selectors.count, 2)
		XCTAssertFalse(selectors.contains(backup))
	}

	func testJudgementReadChainIdMismatchEndsAtOnce() {
		chain.chainIdHex = "0x1"
		node { _, _ in nil }
		let report = read()
		guard case .failure(let error) = report.result else { return XCTFail("the chain id mismatch fails the read") }
		XCTAssertEqual(error as? AddressPGPChain.ReadError, .disagreement("chain_id"))
		XCTAssertFalse(report.offlineBasis)
		XCTAssertEqual(log.count, 2)
		XCTAssertTrue(sleeps.isEmpty)
	}

	/// A DNS failure as URLSession reports it, and a reply that is no JSON-RPC envelope, are transport failures.
	func testAResolverErrorAndAReplyWithNoEnvelopeAreTransportFailures() {
		for reply: Result<Data, Error> in [.failure(URLError(.cannotFindHost)), .success(Data("<html>".utf8))] {
			node { _, _ in reply }
			let report = read()
			XCTAssertFalse(succeeded(report))
			XCTAssertTrue(report.offlineBasis, "\(report.result)")
		}
	}

	/// The record was read, the route never answered: no offline basis.
	func testARecordReadThenARouteFailureIsNoOfflineBasis() {
		chain.searchKeyFails = true
		node { _, _ in nil }
		let report = read()
		XCTAssertFalse(succeeded(report))
		XCTAssertTrue(report.recordSeen)
		XCTAssertFalse(report.offlineBasis)
	}

	/// The route answer is kept although the record read of the same attempt failed: it closes the offline basis too.
	func testARouteReadWhileTheRecordFailedIsNoOfflineBasis() {
		let selector = "0x" + AddressPGPChain.selector("_pgpKeys(address)").map { String(format: "%02x", $0) }.joined()
		node { _, _ in nil }
		let answer = AddressPGPChain.transport
		AddressPGPChain.transport = { url, body in
			String(decoding: body, as: UTF8.self).contains(selector) ? .failure(AddressPGPChain.ReadError.rpc("busy")) : answer(url, body)
		}
		let report = read()
		XCTAssertFalse(succeeded(report))
		XCTAssertTrue(report.recordSeen)
		XCTAssertFalse(report.offlineBasis)
	}

	/// A record, a route or a chain id of the wrong shape is no offline basis.
	func testAnAnswerOfTheWrongShapeIsNoOfflineBasis() {
		chain.keysAnswer = "0x1234"
		chain.searchKeyFails = true
		node { _, _ in nil }
		XCTAssertFalse(read().offlineBasis, "a record that does not decode")

		chain.keysAnswer = nil
		chain.searchKeyFails = false
		chain.searchKeyAnswer = "0x00"
		let selector = "0x" + AddressPGPChain.selector("_pgpKeys(address)").map { String(format: "%02x", $0) }.joined()
		node { _, _ in nil }
		let answer = AddressPGPChain.transport
		AddressPGPChain.transport = { url, body in
			String(decoding: body, as: UTF8.self).contains(selector) ? .failure(AddressPGPChain.ReadError.rpc("busy")) : answer(url, body)
		}
		XCTAssertFalse(read().offlineBasis, "a route that does not decode, beside a failing record read")

		chain.searchKeyAnswer = nil
		chain.chainIdHex = "zz"
		node { _, method in method == "eth_blockNumber" ? .failure(AddressPGPChain.ReadError.rpc("busy")) : nil }
		XCTAssertFalse(read().offlineBasis, "a chain id that is no quantity")
	}

	/// The accept recheck: one hanging attempt takes the whole 4 s; fast failures reach the backup with at least 1 s left.
	func testTheAcceptRecheckScheduleStaysInsideFourSeconds() {
		node { [unowned self] _, _ in self.hang() }
		var start = clock.now
		XCTAssertFalse(succeeded(read(AddressPGPChain.acceptRecheckProfile)))
		XCTAssertLessThanOrEqual(clock.now - start, 4.001)
		XCTAssertEqual(requests(primaryHost, "eth_chainId"), 1)
		XCTAssertEqual(requests(backupHost, "eth_chainId"), 0)

		node { [unowned self] host, _ in host == self.primaryHost ? .failure(AddressPGPChain.ReadError.rpc("down")) : nil }
		start = clock.now
		XCTAssertTrue(succeeded(read(AddressPGPChain.acceptRecheckProfile)))
		XCTAssertEqual(millis([clock.now - start]), [2300])
	}

	/// The reject preparation: the same schedule in 8 s, ceilings 3.5 and 1.5 s on the primary and 3.0 s on the backup.
	func testTheRejectPreparationScheduleStaysInsideEightSeconds() {
		node { [unowned self] _, _ in self.hang() }
		let start = clock.now
		XCTAssertFalse(succeeded(read(AddressPGPChain.rejectProfile(budget: 8))))
		XCTAssertEqual(millis(ceilings), [3500, 3500, 1500, 1500, 3000, 3000])
		XCTAssertLessThanOrEqual(clock.now - start, 8.001)
	}
}

/// A clock moved only by the test's timing. Test only.
private final class FakeClock {
	private let lock = NSLock()
	private var value: TimeInterval = 1_000

	var now: TimeInterval {
		lock.lock()
		defer { lock.unlock() }
		return value
	}

	func advance(to time: TimeInterval) {
		lock.lock()
		value = max(value, time)
		lock.unlock()
	}
}
