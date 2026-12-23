import Foundation
import XCTest
@testable import ConetChatSDK

/// The judgement rounds of the caller key verdict (H46, commit two). One round per key: a request for a key being judged joins it. Only pass and deny are
/// kept; an unconfirmed verdict is never kept. A round ended by an account change answers unconfirmed and writes nothing. The accept entry rechecks an
/// unconfirmed call once, off the main thread, within 4 seconds. The chain is the shared mock transport; synthetic addresses only.
final class CallerKeyRoundTests: XCTestCase {
	private let local = "0x2222222222222222222222222222222222222222"
	private let caller = "0x1111111111111111111111111111111111111111"
	private let now = Date(timeIntervalSince1970: 1_800_000_000)
	private let chain = CallKeyChainMock()
	private let probe = TransportProbe()
	private var savedTransport: (URL, Data) -> Result<Data, Error> = { _, _ in .failure(AddressPGPChain.ReadError.unconfigured) }
	private var savedObserver: ((String, String, String, String) -> Void)?

	override func setUp() {
		super.setUp()
		savedTransport = AddressPGPChain.transport
		savedObserver = BeamioConetChatModule.callKeyVerdictObserver
		BeamioConetChatModule.callKeyVerdictObserver = nil
		chain.install()
		AddressPGPChain.transport = probe.wrap(AddressPGPChain.transport)
		chain.exists = false
		chain.readable = true
		chain.chainIdHex = "0x36ca6"
		BeamioCallerKeyJudge.forgetVerdicts()
		_ = BeamioCallKeyStore.remove(eoa: local)
	}

	override func tearDown() {
		probe.openGate()
		BeamioConetChatModule.callKeyVerdictObserver = savedObserver
		AddressPGPChain.transport = savedTransport
		_ = BeamioCallKeyStore.remove(eoa: local)
		BeamioCallerKeyJudge.forgetVerdicts()
		super.tearDown()
	}

	/// The accept recheck's schedule on a clock that moves 0.1 s at every reading, so its 4 s need no real 4 s; no sleep between attempts.
	private func countingProfile() -> (AddressPGPChain.JudgementProfile, () -> TimeInterval) {
		let lock = NSLock()
		var value: TimeInterval = 1_000
		var profile = AddressPGPChain.noSleep(AddressPGPChain.acceptRecheckProfile)
		profile.timing.clock = {
			lock.lock()
			defer { lock.unlock() }
			value += 0.1
			return value
		}
		return (profile, { lock.lock(); defer { lock.unlock() }; return value })
	}

	/// The chain answers with a record the judgement passes.
	private func answerWithAPassingRecord() {
		let key = CallKeySynthetic.singleSubkeyKey()
		chain.exists = true
		chain.armor = key.armor
		chain.keyID = String(key.subkeyFp.suffix(16)).uppercased()
		chain.readable = true
		chain.chainIdHex = "0x36ca6"
	}

	private func judgeNow(_ callId: String) -> BeamioCallerKeyJudge.Verdict {
		BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1", now: Date(),
		                           profile: AddressPGPChain.noSleep(AddressPGPChain.standardProfile))
	}

	private func offer(_ callId: String) -> [String: Any] {
		["callId": callId, "sessionId": "s1", "from": caller]
	}

	private func pause(_ seconds: TimeInterval) {
		let done = expectation(description: "pause")
		DispatchQueue.main.asyncAfter(deadline: .now() + seconds) { done.fulfill() }
		wait(for: [done], timeout: seconds + 5)
	}

	/// Runs `judgeAsync` and waits for its completion on the main queue; returns the verdict.
	private func judgeOnce(callId: String) -> BeamioCallerKeyJudge.Verdict? {
		let done = expectation(description: "judged")
		var got: BeamioCallerKeyJudge.Verdict?
		BeamioCallerKeyJudge.judgeAsync(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1") { verdict in
			got = verdict
			done.fulfill()
		}
		wait(for: [done], timeout: 20)
		return got
	}

	/// The accept gate, called off the main thread as the live entry does. The test waits without blocking the main queue.
	private func admitsOffMain(_ offer: [String: Any],
	                           profile: AddressPGPChain.JudgementProfile = AddressPGPChain.noSleep(AddressPGPChain.acceptRecheckProfile)) -> Bool {
		let done = expectation(description: "accept gate")
		var result = true
		DispatchQueue.global(qos: .userInitiated).async {
			result = BeamioCallerKeyJudge.admitsAccept(localEoa: self.local, offer: offer, profile: profile)
			done.fulfill()
		}
		wait(for: [done], timeout: 30)
		return result
	}

	// MARK: - what is kept

	func testUnconfirmedIsNotKeptSoTheNextJudgementReadsAgain() {
		chain.readable = false
		let callId = UUID().uuidString
		XCTAssertEqual(BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1", now: now), .unconfirmed)
		let afterFirst = probe.count
		XCTAssertEqual(BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1", now: now), .unconfirmed)
		XCTAssertGreaterThan(probe.count, afterFirst, "an unconfirmed verdict is not cached, so the chain is read again")
	}

	func testDenyIsKeptAndNotReadAgain() {
		let callId = UUID().uuidString
		XCTAssertEqual(BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1", now: now), .denyMismatch)
		let afterFirst = probe.count
		XCTAssertEqual(BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1", now: now), .denyMismatch)
		XCTAssertEqual(probe.count, afterFirst, "a kept deny answers without a chain read")
	}

	// MARK: - one round per key

	func testSameKeyRequestsJoinOneRound() {
		let before = probe.count
		XCTAssertNotNil(judgeOnce(callId: UUID().uuidString))
		let oneRound = probe.count - before
		XCTAssertGreaterThan(oneRound, 0)

		let callId = UUID().uuidString
		let start = probe.count
		probe.closeGate()
		let both = expectation(description: "both answered")
		both.expectedFulfillmentCount = 2
		BeamioCallerKeyJudge.judgeAsync(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1") { _ in both.fulfill() }
		BeamioCallerKeyJudge.judgeAsync(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1") { _ in both.fulfill() }
		probe.openGate()
		wait(for: [both], timeout: 20)
		XCTAssertEqual(probe.count - start, oneRound, "the second request joined the running round and read nothing of its own")
	}

	func testForgetAnswersARunningRoundUnconfirmedAndKeepsNothing() {
		let callId = UUID().uuidString
		probe.closeGate()
		let done = expectation(description: "answered")
		var got: BeamioCallerKeyJudge.Verdict?
		BeamioCallerKeyJudge.judgeAsync(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1") { verdict in
			got = verdict
			done.fulfill()
		}
		BeamioCallerKeyJudge.forgetVerdicts()
		probe.openGate()
		wait(for: [done], timeout: 20)
		XCTAssertEqual(got, .unconfirmed)
		let afterForget = probe.count
		_ = BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1", now: now)
		XCTAssertGreaterThan(probe.count, afterForget, "nothing from the closed round was kept")
	}

	// MARK: - the accept gate

	func testAcceptRechecksAnUnconfirmedCallOnce() {
		chain.readable = false
		let callId = UUID().uuidString
		XCTAssertEqual(judgeNow(callId), .unconfirmed)
		let before = probe.count
		XCTAssertFalse(admitsOffMain(offer(callId)))
		let afterFirst = probe.count
		XCTAssertGreaterThan(afterFirst, before, "the first accept rechecks the chain")
		XCTAssertFalse(admitsOffMain(offer(callId)))
		XCTAssertEqual(probe.count, afterFirst, "the second accept does not recheck again")
	}

	func testAcceptRefusesACallNeverJudgedWithoutReading() {
		let callId = UUID().uuidString
		let before = probe.count
		XCTAssertFalse(admitsOffMain(offer(callId)))
		XCTAssertEqual(probe.count, before, "a call never judged is refused, with no chain read")
	}

	func testARecheckThatPassesAdmits() {
		chain.readable = false
		let callId = UUID().uuidString
		XCTAssertEqual(judgeNow(callId), .unconfirmed)
		answerWithAPassingRecord()
		XCTAssertTrue(admitsOffMain(offer(callId)))
	}

	/// The recheck (read and wait together) gives up within 4 seconds of the judgement clock, even when the node never answers (H46 r4).
	func testAcceptRecheckReturnsWithinFourSecondsOnTheInjectedClock() {
		chain.readable = false
		let callId = UUID().uuidString
		XCTAssertEqual(judgeNow(callId), .unconfirmed)
		probe.closeGate()
		let (profile, now) = countingProfile()
		let started = now()
		XCTAssertFalse(admitsOffMain(offer(callId), profile: profile))
		XCTAssertLessThanOrEqual(now() - started, 4.5)
	}

	/// The caller is part of every kept record: the same call and session ids from another caller share nothing.
	func testTheSameIdsFromAnotherCallerShareNothing() {
		answerWithAPassingRecord()
		let callId = UUID().uuidString
		let other = "0x3333333333333333333333333333333333333333"
		XCTAssertTrue(judgeNow(callId).passes)
		let reads = chain.keysCalls.count
		XCTAssertNil(BeamioCallerKeyJudge.keptVerdict(localEoa: local, callerEoa: other, callId: callId, sessionId: "s1", now: Date()))
		XCTAssertFalse(admitsOffMain(["callId": callId, "sessionId": "s1", "from": other]), "one caller's pass admits no other")
		XCTAssertEqual(chain.keysCalls.count, reads)
		chain.exists = false
		XCTAssertEqual(BeamioCallerKeyJudge.judge(callerEoa: other, localEoa: local, callId: callId, sessionId: "s1", now: Date(),
		                                          profile: AddressPGPChain.noSleep(AddressPGPChain.standardProfile)), .denyMismatch)
		XCTAssertGreaterThan(chain.keysCalls.count, reads, "the other caller is read from the chain on its own")
		XCTAssertTrue(admitsOffMain(offer(callId)), "the first caller's pass is still there")
	}

	/// Two rounds for one call are in flight when a third finds the mismatch. Both can pass on their own read: the kept mismatch stands, both
	/// close with it, and the accept is refused.
	func testAKeptMismatchStandsAgainstARoundThatPassesLater() {
		let hold = HeldRequests(count: 4)
		AddressPGPChain.transport = hold.wrap(AddressPGPChain.transport)
		let callId = UUID().uuidString
		let profile = AddressPGPChain.noSleep(AddressPGPChain.standardProfile)
		let merged = expectation(description: "the round of judgeAsync closes")
		let direct = expectation(description: "the round of judge returns")
		var mergedVerdict: BeamioCallerKeyJudge.Verdict?
		var directVerdict: BeamioCallerKeyJudge.Verdict?
		BeamioCallerKeyJudge.judgeAsync(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1", profile: profile) { verdict in
			mergedVerdict = verdict
			merged.fulfill()
		}
		DispatchQueue.global(qos: .userInitiated).async {
			directVerdict = BeamioCallerKeyJudge.judge(callerEoa: self.caller, localEoa: self.local, callId: callId, sessionId: "s1", profile: profile)
			direct.fulfill()
		}
		let deadline = Date().addingTimeInterval(3)
		while hold.waiting < 4, Date() < deadline { Thread.sleep(forTimeInterval: 0.01) }
		XCTAssertEqual(hold.waiting, 4, "both rounds are held at their first reads")
		XCTAssertEqual(judgeNow(callId), .denyMismatch, "no record on chain: the mismatch is kept first")
		answerWithAPassingRecord()
		hold.release()
		wait(for: [merged, direct], timeout: 20)
		XCTAssertEqual(mergedVerdict, .denyMismatch)
		XCTAssertEqual(directVerdict, .denyMismatch)
		XCTAssertEqual(BeamioCallerKeyJudge.keptVerdict(localEoa: local, callerEoa: caller, callId: callId, sessionId: "s1", now: Date()), .denyMismatch)
		XCTAssertFalse(admitsOffMain(offer(callId)))
	}

	// MARK: - the accept gate and a judgement still running

	func testAcceptWaitsForTheRunningFirstJudgementAndAdmitsItsPass() {
		answerWithAPassingRecord()
		let callId = UUID().uuidString
		probe.closeGate()
		BeamioCallerKeyJudge.judgeAsync(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1") { _ in }
		DispatchQueue.main.asyncAfter(deadline: .now() + 2) { self.probe.openGate() }
		XCTAssertTrue(admitsOffMain(offer(callId), profile: AddressPGPChain.acceptRecheckProfile))
	}

	/// No answer in 4 s: refused, and the one recheck is not spent, so a later accept still rechecks.
	func testAcceptGivesUpOnARunningJudgementAfterFourSecondsAndKeepsItsRecheck() {
		chain.readable = false
		let callId = UUID().uuidString
		probe.closeGate()
		let judged = expectation(description: "first judgement ended")
		BeamioCallerKeyJudge.judgeAsync(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1",
		                                profile: AddressPGPChain.noSleep(AddressPGPChain.standardProfile)) { _ in judged.fulfill() }
		let (profile, now) = countingProfile()
		let started = now()
		XCTAssertFalse(admitsOffMain(offer(callId), profile: profile))
		XCTAssertLessThanOrEqual(now() - started, 4.5)
		probe.openGate()
		wait(for: [judged], timeout: 20)
		answerWithAPassingRecord()
		XCTAssertTrue(admitsOffMain(offer(callId)), "the recheck was still there to use")
	}

	/// The running judgement ends unconfirmed: the unused recheck runs in the time left.
	func testAcceptRechecksAfterTheRunningJudgementEndsUnconfirmed() {
		chain.chainIdHex = "0x1"
		let callId = UUID().uuidString
		probe.closeGate()
		var first: BeamioCallerKeyJudge.Verdict?
		BeamioCallerKeyJudge.judgeAsync(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1") { verdict in
			first = verdict
			self.answerWithAPassingRecord()
		}
		DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { self.probe.openGate() }
		XCTAssertTrue(admitsOffMain(offer(callId), profile: AddressPGPChain.acceptRecheckProfile))
		XCTAssertEqual(first, .unconfirmed)
	}

	func testTheMainThreadNeitherWaitsNorRechecks() {
		chain.readable = false
		let judged = UUID().uuidString
		XCTAssertEqual(judgeNow(judged), .unconfirmed)
		let running = UUID().uuidString
		probe.closeGate()
		let closed = expectation(description: "the running round closes")
		BeamioCallerKeyJudge.judgeAsync(callerEoa: caller, localEoa: local, callId: running, sessionId: "s1") { _ in closed.fulfill() }
		pause(0.3)
		let before = probe.count
		let started = Date()
		XCTAssertFalse(BeamioCallerKeyJudge.admitsAccept(localEoa: local, offer: offer(judged)))
		XCTAssertFalse(BeamioCallerKeyJudge.admitsAccept(localEoa: local, offer: offer(running)))
		XCTAssertLessThan(Date().timeIntervalSince(started), 0.5)
		XCTAssertEqual(probe.count, before, "no chain read from the main thread call")
		// The held round ends here, so none of its reads reach the next test's chain.
		probe.openGate()
		wait(for: [closed], timeout: 20)
	}

	/// A mismatch first found by the accept recheck is told to the shell once and noted.
	func testAMismatchFoundByTheAcceptRecheckIsAnnouncedAndNotedOnce() {
		var heard: [String] = []
		BeamioConetChatModule.callKeyVerdictObserver = { _, _, _, verdict in heard.append(verdict) }
		chain.readable = false
		let callId = UUID().uuidString
		XCTAssertEqual(judgeNow(callId), .unconfirmed)
		chain.readable = true
		XCTAssertFalse(admitsOffMain(offer(callId)))
		XCTAssertFalse(admitsOffMain(offer(callId)))
		pause(0.3)
		XCTAssertEqual(heard, ["deny_mismatch"])
		guard case .loaded(let document) = BeamioCallKeyStore.load(eoa: local) else { return XCTFail("no caller key file") }
		XCTAssertEqual(document.pendingNotes.count, 1)
	}
}

/// Counts the chain requests and can hold them at a gate, so a test can overlap two requests for one key. Test only.
/// Holds the first `count` requests until `release`; later ones pass at once.
private final class HeldRequests {
	private let lock = NSLock()
	private let gate = DispatchSemaphore(value: 0)
	private let count: Int
	private var held = 0

	init(count: Int) { self.count = count }

	var waiting: Int {
		lock.lock()
		defer { lock.unlock() }
		return held
	}

	func wrap(_ inner: @escaping (URL, Data) -> Result<Data, Error>) -> (URL, Data) -> Result<Data, Error> {
		return { [self] url, body in
			lock.lock()
			let hold = held < count
			if hold { held += 1 }
			lock.unlock()
			if hold { gate.wait() }
			return inner(url, body)
		}
	}

	func release() {
		for _ in 0..<count { gate.signal() }
	}
}

private final class TransportProbe {
	private let condition = NSCondition()
	private var gated = false
	private var calls = 0

	func wrap(_ inner: @escaping (URL, Data) -> Result<Data, Error>) -> (URL, Data) -> Result<Data, Error> {
		return { [self] url, body in
			condition.lock()
			calls += 1
			while gated { condition.wait() }
			condition.unlock()
			return inner(url, body)
		}
	}

	var count: Int {
		condition.lock()
		defer { condition.unlock() }
		return calls
	}

	func closeGate() {
		condition.lock()
		gated = true
		condition.unlock()
	}

	func openGate() {
		condition.lock()
		gated = false
		condition.broadcast()
		condition.unlock()
	}
}
