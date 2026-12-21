import XCTest
import Network
@testable import ConetChatSDK

/// Roster entry pool and two-protocol send. Synthetic rows and a scripted wire only:
/// nothing here reaches a real node, a real host or the network. Public IPs are documentation-free test values.
final class EntryPoolWarmupTests: XCTestCase {
	private typealias Node = BeamioChatPgpKeychain.SiNode

	/// Scripted wire. Plain replies keyed by IP, https replies keyed by domain. Unknown keys are unreachable.
	private final class Wire {
		private let lock = NSLock()
		var plainReplies: [String: EntryWireReply] = [:]
		var tlsReplies: [String: EntryWireReply] = [:]
		private(set) var plainCalls: [String] = []
		private(set) var tlsCalls: [String] = []
		private var inFlight = 0
		private(set) var maxInFlight = 0
		var delay: TimeInterval = 0

		static let unreachable = EntryWireReply(status: 0, error: "failed", connected: false, sent: false)
		static func answer(_ status: Int, _ body: String = "{\"ok\":true}", type: String = "application/json") -> EntryWireReply {
			EntryWireReply(status: status, contentType: type, body: body, error: "", connected: true, sent: true)
		}

		private(set) var plainConnectCaps: [TimeInterval] = []
		func plain(_ ip: String, _ method: String, _ path: String, _ body: Data?, _ timeout: TimeInterval,
		           _ stop: Bool, _ preopened: NWConnection?, _ connectCap: TimeInterval) -> EntryWireReply {
			lock.lock(); plainCalls.append("\(method) \(ip) \(path)"); plainConnectCaps.append(connectCap); inFlight += 1; maxInFlight = max(maxInFlight, inFlight); lock.unlock()
			if delay > 0 { Thread.sleep(forTimeInterval: delay) }
			lock.lock(); inFlight -= 1; let reply = plainReplies[ip] ?? Wire.unreachable; lock.unlock()
			return reply
		}

		func tls(_ domain: String, _ method: String, _ path: String, _ body: Data?, _ timeout: TimeInterval,
		         _ stop: Bool, _ preopened: NWConnection?) -> EntryWireReply {
			lock.lock(); tlsCalls.append("\(method) \(domain) \(path)"); lock.unlock()
			lock.lock(); let reply = tlsReplies[domain] ?? Wire.unreachable; lock.unlock()
			return reply
		}
	}

	private final class Clock {
		var now = Date(timeIntervalSince1970: 1_800_000_000)
	}

	private var wire: Wire!
	private var clock: Clock!
	private var roster: [Node] = []
	/// The local table carries the verified-by-this-device marker. False forces https only.
	private var tableVerified = true

	override func setUp() {
		super.setUp()
		wire = Wire()
		clock = Clock()
		roster = []
	}

	private func node(_ ip: String, _ index: Int) -> Node {
		Node(ip: ip, domain: "entry\(index)", region: "t", armoredPublicKey: "-----BEGIN PGP PUBLIC KEY BLOCK-----\(index)")
	}

	private func makePool() -> BeamioEntryPool {
		let clock = self.clock!
		let rows = roster
		let wire = self.wire!
		let verified = self.tableVerified
		return BeamioEntryPool(dependencies: EntryPoolDependencies(
			clock: { clock.now },
			roster: { rows },
			plain: { ip, method, path, body, timeout, stop, pre, cap in wire.plain(ip, method, path, body, timeout, stop, pre, cap) },
			tls: { domain, method, path, body, timeout, stop, pre in wire.tls(domain, method, path, body, timeout, stop, pre) },
			openHot: { _, _, _, _ in nil },
			tableVerified: { verified },
			monitorNetwork: false
		))
	}

	private func deps() -> EntryPoolDependencies {
		let clock = self.clock!
		let rows = roster
		let wire = self.wire!
		let verified = self.tableVerified
		return EntryPoolDependencies(
			clock: { clock.now },
			roster: { rows },
			plain: { ip, method, path, body, timeout, stop, pre, cap in wire.plain(ip, method, path, body, timeout, stop, pre, cap) },
			tls: { domain, method, path, body, timeout, stop, pre in wire.tls(domain, method, path, body, timeout, stop, pre) },
			openHot: { _, _, _, _ in nil },
			tableVerified: { verified },
			monitorNetwork: false
		)
	}

	private func oneNode(_ ip: String = "8.8.8.8") -> EntryNode {
		EntryNode(ip: ip, domain: "entry0", armoredPublicKey: "k", transport: .httpIp, latencyMs: 10)
	}

	private let body = Data("{\"data\":\"-----BEGIN PGP MESSAGE-----x\"}".utf8)

	/// `acquire` returns the first entry that passes, so the rest of the roster is probed in further calls until every row is warm.
	private func warmAll(_ pool: BeamioEntryPool) {
		var warmed = Set<String>()
		for _ in roster {
			let r = pool.acquire(EntryAcquireRequest(excludeDomains: warmed))
			if let d = r.entry?.domain { warmed.insert(d) }
		}
	}

	// MARK: - Probing

	func testProbeHttpPassRecordsHttpIp() {
		roster = [node("8.8.8.8", 0)]
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		let pool = makePool()
		let r = pool.acquire(EntryAcquireRequest())
		XCTAssertEqual(r.entry?.ip, "8.8.8.8")
		XCTAssertEqual(r.entry?.transport, .httpIp)
		XCTAssertNil(r.reason)
	}

	func testProbeHttpFailThenHttpsPassRecordsHttpsDomain() {
		roster = [node("8.8.8.8", 0)]
		wire.tlsReplies["entry0"] = Wire.answer(204)
		let pool = makePool()
		let r = pool.acquire(EntryAcquireRequest())
		XCTAssertEqual(r.entry?.transport, .httpsDomain, "http refused, https 2xx passes")
		XCTAssertEqual(wire.tlsCalls, ["GET entry0 /"], "the https probe runs once and only after plain failed")
	}

	func testProbeRedirectIsNotAPass() {
		roster = [node("8.8.8.8", 0)]
		wire.plainReplies["8.8.8.8"] = Wire.answer(301, "", type: "text/html")
		wire.tlsReplies["entry0"] = Wire.answer(301, "", type: "text/html")
		let r = makePool().acquire(EntryAcquireRequest())
		XCTAssertNil(r.entry, "a 3xx on both protocols proves nothing and is never followed")
		XCTAssertEqual(r.reason, .allUnreachable)
	}

	func testProbeHttpsFourXxPasses() {
		roster = [node("8.8.8.8", 0)]
		wire.tlsReplies["entry0"] = Wire.answer(404, "{\"ok\":false}")
		let r = makePool().acquire(EntryAcquireRequest())
		XCTAssertEqual(r.entry?.transport, .httpsDomain, "https passes on 2xx or 4xx")
	}

	func testLiveProbeFalseMakesNoNetworkCall() {
		roster = [node("8.8.8.8", 0)]
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		let r = makePool().acquire(EntryAcquireRequest(liveProbe: false))
		XCTAssertNil(r.entry)
		XCTAssertEqual(r.reason, .allUnreachable, "a cold pool with liveProbe=false returns no entry")
		XCTAssertTrue(wire.plainCalls.isEmpty)
		XCTAssertTrue(wire.tlsCalls.isEmpty)
	}

	func testRosterEmptyAndAllExcludedReasons() {
		let empty = makePool().acquire(EntryAcquireRequest())
		XCTAssertEqual(empty.reason, .rosterEmpty)
		roster = [node("8.8.8.8", 0)]
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		let excluded = makePool().acquire(EntryAcquireRequest(excludeIps: ["8.8.8.8"]))
		XCTAssertEqual(excluded.reason, .allExcluded)
	}

	func testLiveProbeRunsAtMostSixInParallel() {
		roster = (0..<10).map { node("9.9.9.\($0 + 1)", $0) }
		wire.delay = 0.05
		let r = makePool().acquire(EntryAcquireRequest())
		XCTAssertNil(r.entry)
		XCTAssertEqual(wire.plainCalls.count, 6, "at most six random candidates are probed in one round")
		XCTAssertLessThanOrEqual(wire.maxInFlight, 6)
		XCTAssertGreaterThan(wire.maxInFlight, 1, "the probes run in parallel")
	}

	func testConcurrentAcquiresDoNotDeadlock() {
		roster = (0..<4).map { node("8.8.4.\($0 + 1)", $0) }
		for ip in roster.map(\.ip) { wire.plainReplies[ip] = Wire.answer(200) }
		let pool = makePool()
		let group = DispatchGroup()
		let results = NSLock()
		var entries: [EntryNode?] = []
		for _ in 0..<4 {
			group.enter()
			DispatchQueue.global().async {
				let r = pool.acquire(EntryAcquireRequest())
				results.lock(); entries.append(r.entry); results.unlock()
				group.leave()
			}
		}
		XCTAssertEqual(group.wait(timeout: .now() + 10), .success, "concurrent acquires finish")
		XCTAssertEqual(entries.count, 4)
		XCTAssertTrue(entries.allSatisfy { $0 != nil }, "every caller gets a checked entry")
	}

	func testMissingTableMarkerAllowsOnlyHttpsEvenWhenPlainWouldPass() {
		roster = [node("8.8.8.8", 0)]
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		wire.tlsReplies["entry0"] = Wire.answer(200)
		tableVerified = false
		let r = makePool().acquire(EntryAcquireRequest())
		XCTAssertEqual(r.entry?.transport, .httpsDomain, "a table without this device's verified marker never uses plain HTTP")
		XCTAssertTrue(wire.plainCalls.isEmpty, "no plain address is probed or sent to while the marker is missing")
	}

	// MARK: - Freshness and expiry

	func testWarmEntryExpiresAfterNinetySeconds() {
		roster = [node("8.8.8.8", 0)]
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		let pool = makePool()
		XCTAssertNotNil(pool.acquire(EntryAcquireRequest()).entry)
		clock.now = clock.now.addingTimeInterval(89)
		XCTAssertNotNil(pool.acquire(EntryAcquireRequest(liveProbe: false)).entry, "89 s is still within the 90 s window")
		clock.now = clock.now.addingTimeInterval(2)
		XCTAssertNil(pool.acquire(EntryAcquireRequest(liveProbe: false)).entry, "91 s: the warm entry is expired and is not returned")
	}

	func testStaleCacheKeyIsNeverRead() {
		let key = "conet.entryPool.cache.v1"
		BeamioDefaults.standard.set(["at": Date().timeIntervalSince1970, "ips": ["8.8.8.8"]], forKey: key)
		defer { BeamioDefaults.standard.removeObject(forKey: key) }
		roster = [node("8.8.8.8", 0)]
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		let r = makePool().acquire(EntryAcquireRequest(liveProbe: false))
		XCTAssertNil(r.entry, "the 30-minute cache is gone: an old saved IP is never handed out unchecked")
	}

	func testBothProtocolsFailRemovesNodeForOneHundredTwentySeconds() {
		roster = [node("8.8.8.8", 0)]
		let pool = makePool()
		XCTAssertNil(pool.acquire(EntryAcquireRequest()).entry)
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		clock.now = clock.now.addingTimeInterval(119)
		let during = pool.acquire(EntryAcquireRequest())
		XCTAssertNil(during.entry, "a node dead on both protocols stays out for 120 s")
		XCTAssertTrue(wire.plainCalls.count <= 2, "the node is not probed again inside the 120 s")
		clock.now = clock.now.addingTimeInterval(2)
		XCTAssertNotNil(pool.acquire(EntryAcquireRequest()).entry, "after 120 s it may be probed again")
	}

	func testReportedHttpsFailureRemovesWarmEntry() {
		roster = [node("8.8.8.8", 0)]
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		let pool = makePool()
		XCTAssertNotNil(pool.acquire(EntryAcquireRequest()).entry)
		pool.reportOutcome(EntryOutcomeReport(domain: "entry0", transport: .httpIp, ok: false, failureKind: .notSent))
		XCTAssertNotNil(pool.acquire(EntryAcquireRequest(liveProbe: false)).entry, "an http failure degrades the entry only; it stays")
		pool.reportOutcome(EntryOutcomeReport(domain: "entry0", transport: .httpsDomain, ok: false, failureKind: .notSent))
		XCTAssertNil(pool.acquire(EntryAcquireRequest(liveProbe: false)).entry, "an https failure removes the entry")
	}

	// MARK: - Transport state

	func testHttpFailureDegradesOnlyThatNodeForOneHundredTwentySeconds() {
		roster = [node("8.8.8.8", 0), node("8.8.4.4", 1)]
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		wire.plainReplies["8.8.4.4"] = Wire.answer(200)
		let pool = makePool()
		warmAll(pool)
		pool.reportOutcome(EntryOutcomeReport(domain: "entry0", transport: .httpIp, ok: false, failureKind: .notSent))
		pool.reportOutcome(EntryOutcomeReport(domain: "entry0", transport: .httpsDomain, ok: true, latencyMs: 40))
		let degraded = pool.acquire(EntryAcquireRequest(excludeDomains: ["entry1"], liveProbe: false))
		XCTAssertEqual(degraded.entry?.transport, .httpsDomain, "that node goes https-only while degraded")
		let other = pool.acquire(EntryAcquireRequest(excludeDomains: ["entry0"], liveProbe: false))
		XCTAssertEqual(other.entry?.transport, .httpIp, "the other node keeps plain HTTP")
	}

	func testThreeDistinctNodesDegradeGloballyForOneHundredTwentySeconds() {
		roster = (0..<4).map { node("8.8.8.\($0 + 1)", $0) }
		for ip in roster.map(\.ip) { wire.plainReplies[ip] = Wire.answer(200) }
		let pool = makePool()
		warmAll(pool)
		for i in 0..<3 {
			pool.reportOutcome(EntryOutcomeReport(domain: "entry\(i)", transport: .httpIp, ok: false, failureKind: .notSent))
			pool.reportOutcome(EntryOutcomeReport(domain: "entry\(i)", transport: .httpsDomain, ok: true, latencyMs: 40))
		}
		let fourth = pool.acquire(EntryAcquireRequest(excludeDomains: ["entry0", "entry1", "entry2"], liveProbe: false))
		XCTAssertEqual(fourth.entry?.transport, .httpsDomain, "three nodes with http failure and https success: all go https for 120 s")
	}

	func testHttpsFailureOfNodeDoesNotCountTowardGlobalDegrade() {
		roster = (0..<4).map { node("8.8.8.\($0 + 1)", $0) }
		for ip in roster.map(\.ip) { wire.plainReplies[ip] = Wire.answer(200) }
		let pool = makePool()
		warmAll(pool)
		for i in 0..<2 {
			pool.reportOutcome(EntryOutcomeReport(domain: "entry\(i)", transport: .httpIp, ok: false, failureKind: .notSent))
			pool.reportOutcome(EntryOutcomeReport(domain: "entry\(i)", transport: .httpsDomain, ok: true, latencyMs: 40))
		}
		pool.reportOutcome(EntryOutcomeReport(domain: "entry2", transport: .httpIp, ok: false, failureKind: .notSent))
		pool.reportOutcome(EntryOutcomeReport(domain: "entry2", transport: .httpsDomain, ok: false, failureKind: .notSent))
		let fourth = pool.acquire(EntryAcquireRequest(excludeDomains: ["entry0", "entry1", "entry2"], liveProbe: false))
		XCTAssertEqual(fourth.entry?.transport, .httpIp, "a node dead on both protocols is not a plain-HTTP degrade and does not trigger the global rule")
	}

	func testNetworkResetClearsDegradeAndWarmsAgain() {
		roster = [node("8.8.8.8", 0)]
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		let pool = makePool()
		_ = pool.acquire(EntryAcquireRequest())
		pool.reportOutcome(EntryOutcomeReport(domain: "entry0", transport: .httpIp, ok: false, failureKind: .notSent))
		pool.reportOutcome(EntryOutcomeReport(domain: "entry0", transport: .httpsDomain, ok: true, latencyMs: 40))
		XCTAssertEqual(pool.acquire(EntryAcquireRequest(liveProbe: false)).entry?.transport, .httpsDomain)
		pool.resetNetworkState()
		XCTAssertEqual(pool.acquire(EntryAcquireRequest()).entry?.transport, .httpIp, "a network switch clears degrade and unavailable marks")
	}

	// MARK: - Two-protocol send

	func testHtmlTwoHundredIsInterceptedAndFallsBackOnce() {
		wire.tlsReplies["entry0"] = Wire.answer(200, "{\"ok\":true}")
		wire.plainReplies["8.8.8.8"] = Wire.answer(200, "<html>portal</html>", type: "text/html")
		let out = EntrySender.send(node: oneNode(), body: body, uncertainResend: true, singleAttempt: false,
		                           timeout: 5, deps: deps())
		XCTAssertTrue(out.ok)
		XCTAssertTrue(out.fellBack)
		XCTAssertEqual(out.transport, .httpsDomain)
		XCTAssertEqual(wire.tlsCalls.count, 1)
		XCTAssertEqual(out.attempts, 2)
	}

	func testNotSentFallsBackToHttpsExactlyOnce() {
		wire.tlsReplies["entry0"] = Wire.answer(200)
		let out = EntrySender.send(node: oneNode(), body: body, uncertainResend: false, singleAttempt: false,
		                           timeout: 5, deps: deps())
		XCTAssertTrue(out.ok)
		XCTAssertEqual(wire.plainCalls.count, 1, "the refused plain connection is not sent")
		XCTAssertEqual(wire.tlsCalls.count, 1, "the node receives the request once, over https")
	}

	func testUncertainWithoutResendStopsAfterOnePlainRequest() {
		wire.plainReplies["8.8.8.8"] = EntryWireReply(status: 0, error: "timeout", connected: true, sent: true)
		wire.tlsReplies["entry0"] = Wire.answer(200)
		let out = EntrySender.send(node: oneNode(), body: body, uncertainResend: false, singleAttempt: false,
		                           timeout: 5, deps: deps())
		XCTAssertFalse(out.ok)
		XCTAssertEqual(out.failure, .uncertain)
		XCTAssertEqual(out.attempts, 1)
		XCTAssertTrue(wire.tlsCalls.isEmpty, "no protocol switch and no other entry when the request may have arrived")
	}

	func testUncertainWithResendMayFallBack() {
		wire.plainReplies["8.8.8.8"] = EntryWireReply(status: 0, error: "timeout", connected: true, sent: true)
		wire.tlsReplies["entry0"] = Wire.answer(200)
		let out = EntrySender.send(node: oneNode(), body: body, uncertainResend: true, singleAttempt: false,
		                           timeout: 5, deps: deps())
		XCTAssertTrue(out.ok)
		XCTAssertEqual(wire.tlsCalls.count, 1)
	}

	func testNodeJsonBusinessAnswerDoesNotFallBack() {
		wire.plainReplies["8.8.8.8"] = Wire.answer(404, "{\"ok\":false,\"error\":\"not_found\"}")
		let out = EntrySender.send(node: oneNode(), body: body, uncertainResend: true, singleAttempt: false,
		                           timeout: 5, deps: deps())
		XCTAssertFalse(out.ok)
		XCTAssertEqual(out.failure, .businessError)
		XCTAssertEqual(out.status, 404)
		XCTAssertTrue(wire.tlsCalls.isEmpty, "a JSON answer from the node is the node's answer and never triggers https")
	}

	func testNonJsonFourXxOverPlainIsIntercepted() {
		wire.plainReplies["8.8.8.8"] = Wire.answer(502, "bad gateway", type: "text/plain")
		wire.tlsReplies["entry0"] = Wire.answer(200)
		let out = EntrySender.send(node: oneNode(), body: body, uncertainResend: true, singleAttempt: false,
		                           timeout: 5, deps: deps())
		XCTAssertTrue(out.ok)
		XCTAssertTrue(out.fellBack)
	}

	func testRedirectOverPlainFallsBackWithoutFollowing() {
		wire.plainReplies["8.8.8.8"] = Wire.answer(302, "", type: "text/html")
		wire.tlsReplies["entry0"] = Wire.answer(200)
		let out = EntrySender.send(node: oneNode(), body: body, uncertainResend: false, singleAttempt: false,
		                           timeout: 5, deps: deps())
		XCTAssertTrue(out.ok)
		XCTAssertEqual(wire.plainCalls.count, 1, "the 3xx is not followed")
	}

	func testSingleAttemptMediaFrameTriesOneAddressOnly() {
		wire.plainReplies["8.8.8.8"] = Wire.unreachable
		wire.tlsReplies["entry0"] = Wire.answer(200)
		let out = EntrySender.send(node: oneNode(), body: body, uncertainResend: true, singleAttempt: true,
		                           timeout: 2, deps: deps())
		XCTAssertFalse(out.ok)
		XCTAssertEqual(out.attempts, 1)
		XCTAssertTrue(wire.tlsCalls.isEmpty, "a media frame never double-tries one entry")
	}

	// MARK: - Plain address rules

	/// The plain rule of the wire: only a public IPv4 literal is ever addressed over plain HTTP.
	func testPlainWireRefusesNonPublicAndIPv6Addresses() {
		for ip in ["10.0.0.5", "127.0.0.1", "100.64.0.1", "224.0.0.1", "2001:db8::1", "8.8.8.8.8"] {
			let r = EntryWire.plainRequest(ip: ip, method: "GET", path: "/", body: nil, timeout: 1, stopAfterStatusLine: true, preopened: nil, connectCap: 1)
			XCTAssertEqual(r.error, "invalid_origin", ip)
			XCTAssertEqual(r.status, 0, ip)
		}
	}

	// MARK: - Host budget of a single media attempt (timeout 1.0 s, singleAttempt)

	/// The host sends a media frame through `relayPost(singleAttempt: true, timeout: 1.0)` (`VoiceV4RelayTransport`).
	/// That one attempt must reach the wire; a 1.5 s floor may not refuse it before the first byte.
	func testSingleAttemptPlainMediaSendWithHostBudgetReachesTheWire() {
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		let out = EntrySender.send(node: oneNode(), body: body, uncertainResend: true, singleAttempt: true,
		                           timeout: 1.0, deps: deps())
		XCTAssertTrue(out.ok, "a media frame with a 1.0 s budget is sent, not refused as notSent")
		XCTAssertEqual(wire.plainCalls.count, 1, "the plain request reaches the wire once")
		XCTAssertEqual(wire.plainConnectCaps, [1.0], "the single attempt's connect cap is the whole budget")
		XCTAssertTrue(wire.tlsCalls.isEmpty)
	}

	/// The same host budget on a node that is https-only (IPv6, unverified table, or degraded) must also reach the wire.
	func testSingleAttemptHttpsMediaSendWithHostBudgetReachesTheWire() {
		wire.tlsReplies["entry0"] = Wire.answer(200)
		let node = EntryNode(ip: "8.8.8.8", domain: "entry0", armoredPublicKey: "k", transport: .httpsDomain, latencyMs: 10)
		let out = EntrySender.send(node: node, body: body, uncertainResend: true, singleAttempt: true,
		                           timeout: 1.0, deps: deps())
		XCTAssertTrue(out.ok, "an https-only media frame with a 1.0 s budget is sent")
		XCTAssertEqual(wire.tlsCalls, ["POST entry0 /post"], "the https request reaches the wire once")
		XCTAssertTrue(wire.plainCalls.isEmpty)
	}

	/// A non-single send whose plain connect uses its cap (1.5 s of a 3 s control budget) must still give https what is left.
	func testPlainFailureAfterOneAndAHalfSecondsStillFallsBackToDomain() {
		let clock = self.clock!
		var plainCaps: [TimeInterval] = []
		var tlsTimeouts: [TimeInterval] = []
		let deps = EntryPoolDependencies(
			clock: { clock.now },
			roster: { [] },
			plain: { _, _, _, _, _, _, _, cap in
				plainCaps.append(cap)
				clock.now = clock.now.addingTimeInterval(1.6)
				return EntryWireReply(status: 0, error: "connect_timeout", connected: false, sent: false)
			},
			tls: { _, _, _, _, timeout, _, _ in
				tlsTimeouts.append(timeout)
				return EntryWireReply(status: 200, contentType: "application/json", body: "{\"ok\":true}",
				                      error: "", connected: true, sent: true)
			},
			openHot: { _, _, _, _ in nil },
			tableVerified: { true },
			monitorNetwork: false
		)
		let out = EntrySender.send(node: oneNode(), body: body, uncertainResend: true, singleAttempt: false,
		                           timeout: 3, deps: deps)
		XCTAssertTrue(out.ok, "the domain fallback runs after the plain connect used its cap")
		XCTAssertEqual(out.transport, .httpsDomain)
		XCTAssertEqual(plainCaps, [1.5], "the plain connect keeps max(0.5, min(2, 3 - 1.5))")
		XCTAssertEqual(tlsTimeouts.count, 1)
		XCTAssertEqual(tlsTimeouts.first ?? -1, 1.4, accuracy: 0.001, "https gets exactly what is left")
	}

	/// Negative control: with no budget left nothing is started on either protocol.
	func testNothingIsStartedWhenNoBudgetIsLeft() {
		let out = EntrySender.send(node: oneNode(), body: body, uncertainResend: true, singleAttempt: true,
		                           timeout: 0, deps: deps())
		XCTAssertFalse(out.ok)
		XCTAssertEqual(out.failure, .notSent)
		XCTAssertTrue(wire.plainCalls.isEmpty)
		XCTAssertTrue(wire.tlsCalls.isEmpty)
	}

	// MARK: - Node /post success reply is judged by its body, not by Content-Type

	/// A node answers /post with `response200Html`: the header is always text/html, the body is JSON (or empty for the
	/// local mailbox). That plain 2xx is the node's answer. It must not be read as an interception and must not fall back.
	func testPlainTextHtmlHeaderWithJsonOkIsDeliveredOnceWithoutFallback() {
		wire.plainReplies["8.8.8.8"] = Wire.answer(200, "{\"ok\":true}", type: "text/html; charset=utf-8")
		let out = EntrySender.send(node: oneNode(), body: body, uncertainResend: true, singleAttempt: false,
		                           timeout: 5, deps: deps())
		XCTAssertTrue(out.ok, "a JSON ok reply under a text/html header is delivered")
		XCTAssertFalse(out.fellBack, "a text/html header alone is not an interception")
		XCTAssertEqual(out.transport, .httpIp)
		XCTAssertEqual(wire.plainCalls.count, 1, "the request is written once, over plain HTTP")
		XCTAssertTrue(wire.tlsCalls.isEmpty, "no https resend")
		XCTAssertEqual(out.reports.count, 1)
		XCTAssertEqual(out.reports.first?.ok, true)
		XCTAssertNil(out.reports.first?.failureKind, "no degrade is recorded for a delivered plain reply")
	}

	func testPlainTextHtmlHeaderWithEmptyBodyIsDeliveredWithoutFallback() {
		wire.plainReplies["8.8.8.8"] = Wire.answer(200, "", type: "text/html; charset=utf-8")
		let out = EntrySender.send(node: oneNode(), body: body, uncertainResend: true, singleAttempt: false,
		                           timeout: 5, deps: deps())
		XCTAssertTrue(out.ok, "an empty 2xx body under a text/html header is the local mailbox answer")
		XCTAssertFalse(out.fellBack)
		XCTAssertEqual(wire.plainCalls.count, 1)
		XCTAssertTrue(wire.tlsCalls.isEmpty)
		XCTAssertNil(out.reports.first?.failureKind)
	}

	func testPlainTextHtmlHeaderWithJsonBusinessRefusalIsTheEntryAnswer() {
		wire.plainReplies["8.8.8.8"] = Wire.answer(200, "{\"ok\":false,\"error\":\"rejected\"}", type: "text/html")
		let out = EntrySender.send(node: oneNode(), body: body, uncertainResend: true, singleAttempt: false,
		                           timeout: 5, deps: deps())
		XCTAssertFalse(out.ok)
		XCTAssertEqual(out.failure, .businessError, "ok false in the JSON body is the node's business answer")
		XCTAssertFalse(out.fellBack)
		XCTAssertTrue(wire.tlsCalls.isEmpty, "a business answer is not resent over https")
	}

	/// The same node reply on the single media attempt (1.0 s host budget, `singleAttempt: true`) reaches the wire once.
	func testSingleMediaAttemptWithTextHtmlJsonOkIsDelivered() {
		wire.plainReplies["8.8.8.8"] = Wire.answer(200, "{\"ok\":true}", type: "text/html")
		let out = EntrySender.send(node: oneNode(), body: body, uncertainResend: true, singleAttempt: true,
		                           timeout: 1.0, deps: deps())
		XCTAssertTrue(out.ok)
		XCTAssertEqual(wire.plainCalls.count, 1)
		XCTAssertTrue(wire.tlsCalls.isEmpty)
		XCTAssertNil(out.reports.first?.failureKind)
	}

	/// Negative control: a plain 2xx whose body starts with `<` is still an interception, whatever the Content-Type says.
	func testPlainHtmlBodyIsInterceptedEvenUnderAJsonContentType() {
		wire.plainReplies["8.8.8.8"] = Wire.answer(200, "<html>portal</html>", type: "application/json")
		wire.tlsReplies["entry0"] = Wire.answer(200, "{\"ok\":true}")
		let out = EntrySender.send(node: oneNode(), body: body, uncertainResend: true, singleAttempt: false,
		                           timeout: 5, deps: deps())
		XCTAssertTrue(out.ok)
		XCTAssertTrue(out.fellBack, "a body that starts with < is a captive portal and falls back once")
		XCTAssertEqual(wire.tlsCalls.count, 1)
	}

	// MARK: - Roster and transport units

	/// When the first protocol uses the whole budget, the second is not started at all.
	func testSecondProtocolIsNotStartedWhenTheBudgetIsSpent() {
		let clock = self.clock!
		var tlsCalls = 0
		let deps = EntryPoolDependencies(
			clock: { clock.now },
			roster: { [] },
			plain: { _, _, _, _, _, _, _, _ in
				// The first protocol spends the whole 13 s budget: nothing is left for the second.
				clock.now = clock.now.addingTimeInterval(13)
				return EntryWireReply(status: 0, error: "failed", connected: false, sent: false)
			},
			tls: { _, _, _, _, _, _, _ in
				tlsCalls += 1
				return EntryWireReply(status: 0, error: "failed", connected: false, sent: false)
			},
			openHot: { _, _, _, _ in nil },
			tableVerified: { true },
			monitorNetwork: false
		)
		let entry = EntryNode(ip: "8.8.8.8", domain: "entry0", armoredPublicKey: "k", transport: .httpIp, latencyMs: 10)
		let out = EntrySender.send(node: entry, body: body, uncertainResend: true, singleAttempt: false, timeout: 13, deps: deps)
		XCTAssertFalse(out.ok)
		XCTAssertEqual(tlsCalls, 0, "a second protocol may not start when no budget is left")
		XCTAssertEqual(out.attempts, 1)
	}

	/// The second protocol is given the remaining budget, not the full call timeout again.
	func testSecondProtocolGetsOnlyTheRemainingBudget() {
		let clock = self.clock!
		var tlsTimeouts: [TimeInterval] = []
		let deps = EntryPoolDependencies(
			clock: { clock.now },
			roster: { [] },
			plain: { _, _, _, _, _, _, _, _ in
				clock.now = clock.now.addingTimeInterval(4)
				return EntryWireReply(status: 0, error: "failed", connected: false, sent: false)
			},
			tls: { _, _, _, _, timeout, _, _ in
				tlsTimeouts.append(timeout)
				return Wire.answer(200)
			},
			openHot: { _, _, _, _ in nil },
			tableVerified: { true },
			monitorNetwork: false
		)
		let entry = EntryNode(ip: "8.8.8.8", domain: "entry0", armoredPublicKey: "k", transport: .httpIp, latencyMs: 10)
		_ = EntrySender.send(node: entry, body: body, uncertainResend: true, singleAttempt: false, timeout: 13, deps: deps)
		XCTAssertLessThanOrEqual(tlsTimeouts.first ?? 0, 9.0001, "the second attempt may use only the 9 s left of a 13 s budget")
	}

	/// Many warm-up requests while one round runs or waits queue at most one more round.
	func testWarmNowCoalescesQueuedRounds() {
		let clock = self.clock!
		var rosterReads = 0
		let rows = [node("8.8.8.8", 0)]
		let wire = self.wire!
		wire.delay = 0.2
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		let pool = BeamioEntryPool(dependencies: EntryPoolDependencies(
			clock: { clock.now },
			roster: { rosterReads += 1; return rows },
			plain: { ip, m, p, b, t, s, pre, cap in wire.plain(ip, m, p, b, t, s, pre, cap) },
			tls: { d, m, p, b, t, s, pre in wire.tls(d, m, p, b, t, s, pre) },
			openHot: { _, _, _, _ in nil },
			tableVerified: { true },
			monitorNetwork: false
		))
		pool.hold("test")
		Thread.sleep(forTimeInterval: 1.0)
		rosterReads = 0
		for _ in 0 ..< 10 { pool.warmNow() }
		Thread.sleep(forTimeInterval: 1.5)
		XCTAssertLessThanOrEqual(rosterReads, 2, "queued warm-up requests must coalesce into one pending round")
		pool.release("test")
	}

	/// A failed probe while no network path is up says nothing about the entry.
	func testFailedProbeWhileNoNetworkMarksNothing() {
		roster = [node("8.8.8.8", 0)]
		var d = deps()
		d.networkUp = { false }
		let pool = BeamioEntryPool(dependencies: d)
		let r = pool.acquire(EntryAcquireRequest())
		XCTAssertNil(r.entry)
		XCTAssertFalse(pool.isUnavailable(ip: "8.8.8.8"), "no network is not an entry failure")
	}

	/// A network change clears the warm set; after the path is back the pool warms again at once.
	func testNetworkChangeClearsAndWarmsAgain() {
		roster = [node("8.8.8.8", 0)]
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		let pool = makePool()
		pool.hold("test")
		Thread.sleep(forTimeInterval: 0.5)
		XCTAssertTrue(pool.warmIps().contains("8.8.8.8"))
		pool.handlePathChange(satisfied: false, key: "down")
		XCTAssertTrue(pool.warmIps().isEmpty, "the warm set is dropped when the path goes down")
		pool.handlePathChange(satisfied: true, key: "up")
		Thread.sleep(forTimeInterval: 1.0)
		XCTAssertTrue(pool.warmIps().contains("8.8.8.8"), "the pool warms again once the path is back")
		pool.release("test")
	}

	/// A probe that started before a network reset may not write its result after the reset.
	func testProbeStartedBeforeResetIsNotWrittenBack() {
		roster = [node("8.8.8.8", 0)]
		wire.delay = 0.5
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		let pool = makePool()
		let done = expectation(description: "acquire returns")
		DispatchQueue.global().async {
			_ = pool.acquire(EntryAcquireRequest())
			done.fulfill()
		}
		Thread.sleep(forTimeInterval: 0.15)
		pool.resetNetworkState()
		wait(for: [done], timeout: 5)
		XCTAssertTrue(pool.warmIps().isEmpty, "a result from before the reset must not enter the warm set")
	}

	/// An IPv6 entry is reached over https only; no plain attempt is made and none is assumed before a probe.
	func testIPv6EntryIsReachedOverHttpsOnly() {
		let v6 = "2001:4860:4860::8888"
		roster = [node(v6, 0)]
		wire.plainReplies[v6] = Wire.answer(200)
		wire.tlsReplies["entry0"] = Wire.answer(200)
		let pool = makePool()
		XCTAssertEqual(pool.transportFor(ip: v6), .httpsDomain)
		let r = pool.acquire(EntryAcquireRequest())
		XCTAssertEqual(r.entry?.transport, .httpsDomain)
		XCTAssertTrue(wire.plainCalls.isEmpty, "no plain-HTTP attempt may be made to an IPv6 address")
	}

	/// A plain probe that passes but is over the latency cap is not an entry.
	/// It is not retried over https and not marked unavailable, so the next probe may still take it.
	func testSlowPlainProbeIsRefusedWithoutFallback() {
		roster = [node("8.8.8.8", 0)]
		wire.plainReplies["8.8.8.8"] = EntryWireReply(status: 200, contentType: "application/json", body: "{}", error: "", connected: true, sent: true, ms: 1600)
		wire.tlsReplies["entry0"] = Wire.answer(200)
		let pool = makePool()
		let r = pool.acquire(EntryAcquireRequest())
		XCTAssertNil(r.entry)
		XCTAssertEqual(r.reason, .allUnreachable)
		XCTAssertTrue(wire.tlsCalls.isEmpty, "a plain answer over the latency cap ends this probe")
		XCTAssertFalse(pool.isUnavailable(ip: "8.8.8.8"))
	}

	/// An https probe over the latency cap is refused the same way.
	func testSlowHttpsProbeIsRefused() {
		roster = [node("8.8.8.8", 0)]
		wire.tlsReplies["entry0"] = EntryWireReply(status: 200, contentType: "application/json", body: "{}", error: "", connected: true, sent: true, ms: 1600)
		let pool = makePool()
		let r = pool.acquire(EntryAcquireRequest())
		XCTAssertNil(r.entry)
		XCTAssertEqual(r.reason, .allUnreachable)
		XCTAssertFalse(pool.isUnavailable(ip: "8.8.8.8"))
	}

	/// A transport change of an entry moves its epoch, so the voice pool can restart its samples.
	func testTransportEpochMovesWhenAnEntryIsDegraded() {
		roster = [node("8.8.8.8", 0)]
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		let pool = makePool()
		XCTAssertNotNil(pool.acquire(EntryAcquireRequest()).entry)
		let before = pool.transportEpoch(for: "entry0")
		pool.reportOutcome(EntryOutcomeReport(domain: "entry0", transport: .httpIp, ok: false, latencyMs: nil, failureKind: .notSent))
		XCTAssertNotEqual(pool.transportEpoch(for: "entry0"), before)
	}


	/// The roster is read once per roster version: 200 voice rounds over 472 rows do not read it per frame.
	func testRosterIsReadOnceForManyVoiceRounds() {
		roster = (0 ..< 472).map { node("11.\($0 / 200).\($0 % 200).1", $0) }
		final class ReadCounter { var count = 0 }
		let reads = ReadCounter()
		var d = deps()
		let source = d.roster
		d.roster = {
			reads.count += 1
			return source()
		}
		let pool = BeamioEntryPool(dependencies: d)
		struct Candidate: VoiceEntryNode {
			let name: String
			func domain() -> String { name }
		}
		let domains = roster.map(\.domain)
		let voice = VoiceEntryPool<Candidate>(
			pickCandidates: { count, exclude in
				domains.filter { !exclude.contains($0) }.prefix(count).map { Candidate(name: $0) }
			},
			random: { 0.5 }
		)
		voice.transportEpochOf = { pool.transportEpoch(for: $0) }
		for i in 0 ..< 200 {
			let now = Int64(1_000_000 + i)
			guard let picked = voice.next(exclude: [], nowMs: now) else {
				return XCTFail("a voice round must find a node")
			}
			voice.record(domain: picked.domain(), ms: 50, ok: true, nowMs: now)
		}
		XCTAssertEqual(reads.count, 1, "the roster is read once for this roster version, not once per frame")
	}

	/// A send with a 3 s budget: the plain connect is capped at min(2, 3 - 1.5) = 1.5 s, so https keeps at least 1.5 s.
	func testPlainConnectTimeoutLeavesHttpsItsMinimumWindowInAThreeSecondBudget() {
		let clock = self.clock!
		var plainCaps: [TimeInterval] = []
		var tlsTimeouts: [TimeInterval] = []
		let target = EntryNode(ip: "8.8.8.8", domain: "entry0", armoredPublicKey: "k", transport: .httpIp, latencyMs: 10)
		let d = EntryPoolDependencies(
			clock: { clock.now },
			roster: { [] },
			plain: { _, _, _, _, _, _, _, cap in
				plainCaps.append(cap)
				clock.now.addTimeInterval(cap)
				return EntryWireReply(status: 0, error: "connect_timeout", connected: false, sent: false)
			},
			tls: { _, _, _, _, timeout, _, _ in
				tlsTimeouts.append(timeout)
				return Wire.answer(200)
			},
			openHot: { _, _, _, _ in nil },
			tableVerified: { true },
			monitorNetwork: false
		)
		let outcome = EntrySender.send(node: target, body: body, uncertainResend: false, singleAttempt: false, timeout: 3, deps: d)
		XCTAssertEqual(plainCaps, [1.5], "a fallback-allowing plain connect is capped at min(2, 3 - 1.5) s")
		XCTAssertEqual(tlsTimeouts.count, 1, "https is started after the plain connect timed out")
		XCTAssertGreaterThanOrEqual(tlsTimeouts.first ?? 0, 1.5, "https keeps at least the minimum window")
		XCTAssertTrue(outcome.ok)
	}

	/// The first path observation only records the state: warm entries stay warm.
	func testFirstSatisfiedPathObservationKeepsWarmEntries() {
		roster = [node("8.8.8.8", 0)]
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		let pool = makePool()
		_ = pool.acquire(EntryAcquireRequest(excludeIps: [], liveProbe: true))
		XCTAssertEqual(pool.stats.ready, 1)
		pool.handlePathChange(satisfied: true, key: "wifi")
		XCTAssertEqual(pool.stats.ready, 1, "the first path observation does not clear warm entries")
	}

	/// An empty roster read at a given roster version is not kept by the pool index: once the roster has nodes, acquire selects one.
	func testAnEmptyRosterReadIsNotKeptByThePoolIndex() {
		let clock = self.clock!
		let wire = self.wire!
		var current: [Node] = []
		let pool = BeamioEntryPool(dependencies: EntryPoolDependencies(
			clock: { clock.now },
			roster: { current },
			plain: { ip, method, path, body, timeout, stop, pre, cap in wire.plain(ip, method, path, body, timeout, stop, pre, cap) },
			tls: { domain, method, path, body, timeout, stop, pre in wire.tls(domain, method, path, body, timeout, stop, pre) },
			openHot: { _, _, _, _ in nil },
			tableVerified: { true },
			monitorNetwork: false
		))
		XCTAssertNil(pool.acquire(EntryAcquireRequest()).entry, "an empty roster yields no entry")
		current = [node("8.8.8.8", 0)]
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		XCTAssertEqual(pool.acquire(EntryAcquireRequest()).entry?.domain, "entry0", "the empty read was not kept; the table now selects a node")
	}

	// MARK: - Single media frame: a timeout is no verdict on the entry

	/// A request that was written and then timed out (`uncertain`).
	private static let timedOut = EntryWireReply(status: 0, error: "timeout", connected: true, sent: true)

	private func mediaNode(_ ip: String, _ index: Int, _ transport: EntryTransport) -> EntryNode {
		EntryNode(ip: ip, domain: "entry\(index)", armoredPublicKey: "k", transport: transport, latencyMs: 10)
	}

	/// The sender hands its reports to the pool, as `BeamioSiCipherPost` does.
	private func deliver(_ out: EntrySendOutcome, to pool: BeamioEntryPool) {
		for r in out.reports { pool.reportAttempt(r) }
	}

	/// A single media frame that times out over plain HTTP writes no plain degrade and no pending mark.
	func testSingleMediaPlainTimeoutWritesNoDegradeOrPendingMark() {
		roster = [node("8.8.8.8", 0)]
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		let pool = makePool()
		warmAll(pool)
		wire.plainReplies["8.8.8.8"] = Self.timedOut
		let out = EntrySender.send(node: oneNode(), body: body, uncertainResend: true, singleAttempt: true, timeout: 1.0, deps: deps())
		XCTAssertEqual(out.failure, .uncertain)
		deliver(out, to: pool)
		XCTAssertEqual(pool.transportFor(ip: "8.8.8.8"), .httpIp, "one media timeout does not put the entry on https")
		XCTAssertEqual(pool.acquire(EntryAcquireRequest(liveProbe: false)).entry?.transport, .httpIp)
	}

	/// Three entries each time out on one media frame and answer over https afterwards: no global https-only window.
	func testThreeSingleMediaTimeoutsThenHttpsSuccessDoNotDegradeGlobally() {
		roster = (0..<4).map { node("8.8.8.\($0 + 1)", $0) }
		for ip in roster.map(\.ip) { wire.plainReplies[ip] = Wire.answer(200) }
		let pool = makePool()
		warmAll(pool)
		for i in 0..<3 {
			let ip = "8.8.8.\(i + 1)"
			wire.plainReplies[ip] = Self.timedOut
			let media = EntrySender.send(node: mediaNode(ip, i, .httpIp), body: body, uncertainResend: true, singleAttempt: true,
			                             timeout: 1.0, deps: deps())
			deliver(media, to: pool)
			pool.reportOutcome(EntryOutcomeReport(domain: "entry\(i)", transport: .httpsDomain, ok: true, latencyMs: 40))
		}
		let fourth = pool.acquire(EntryAcquireRequest(excludeDomains: ["entry0", "entry1", "entry2"], liveProbe: false))
		XCTAssertEqual(fourth.entry?.transport, .httpIp, "media timeouts are not counted: the untouched entry keeps plain HTTP")
	}

	/// Control: intercepted plain answers are not timeouts. Three of them confirmed over https still degrade globally.
	func testThreeSingleMediaInterceptionsStillDegradeGlobally() {
		roster = (0..<4).map { node("8.8.8.\($0 + 1)", $0) }
		for ip in roster.map(\.ip) { wire.plainReplies[ip] = Wire.answer(200) }
		let pool = makePool()
		warmAll(pool)
		for i in 0..<3 {
			let ip = "8.8.8.\(i + 1)"
			wire.plainReplies[ip] = Wire.answer(200, "<html>portal</html>", type: "text/html")
			let media = EntrySender.send(node: mediaNode(ip, i, .httpIp), body: body, uncertainResend: true, singleAttempt: true,
			                             timeout: 1.0, deps: deps())
			XCTAssertEqual(media.reports.first?.failureKind, .intercepted)
			deliver(media, to: pool)
			pool.reportOutcome(EntryOutcomeReport(domain: "entry\(i)", transport: .httpsDomain, ok: true, latencyMs: 40))
		}
		let fourth = pool.acquire(EntryAcquireRequest(excludeDomains: ["entry0", "entry1", "entry2"], liveProbe: false))
		XCTAssertEqual(fourth.entry?.transport, .httpsDomain, "an interception is still counted: the untouched entry goes https")
	}

	/// A single media frame that times out over https leaves the entry out of selection only for the short cooldown.
	/// It stays in the warm pool and is selected again after the cooldown, well before the 120 s removal and the 8 s SSE reopen.
	func testSingleMediaHttpsTimeoutCoolsTheEntryBrieflyAndSelectsItAgain() {
		roster = [node("8.8.8.8", 0)]
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		let pool = makePool()
		warmAll(pool)
		wire.tlsReplies["entry0"] = Self.timedOut
		let media = EntrySender.send(node: mediaNode("8.8.8.8", 0, .httpsDomain), body: body, uncertainResend: true,
		                             singleAttempt: true, timeout: 1.0, deps: deps())
		XCTAssertEqual(media.failure, .uncertain)
		deliver(media, to: pool)
		XCTAssertTrue(pool.isUnavailable(ip: "8.8.8.8"), "out of selection right after the timeout")
		XCTAssertEqual(pool.stats.ready, 1, "the entry is not removed from the warm pool")
		clock.now = clock.now.addingTimeInterval(1.9)
		XCTAssertNil(pool.acquire(EntryAcquireRequest(liveProbe: false)).entry, "still cooling inside the short window")
		clock.now = clock.now.addingTimeInterval(0.2)
		XCTAssertFalse(pool.isUnavailable(ip: "8.8.8.8"), "the cooldown ends at the probe timeout, not at 120 s")
		XCTAssertEqual(pool.acquire(EntryAcquireRequest(liveProbe: false)).entry?.ip, "8.8.8.8",
		               "after the cooldown the entry is selected again")
	}

	/// Control: the same https timeout outside a media frame keeps the 120 s removal.
	func testNonMediaHttpsTimeoutStillRemovesTheNodeForOneHundredTwentySeconds() {
		roster = [node("8.8.8.8", 0)]
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		let pool = makePool()
		warmAll(pool)
		wire.tlsReplies["entry0"] = Self.timedOut
		let out = EntrySender.send(node: mediaNode("8.8.8.8", 0, .httpsDomain), body: body, uncertainResend: true,
		                           singleAttempt: false, timeout: 3, deps: deps())
		deliver(out, to: pool)
		XCTAssertTrue(pool.isUnavailable(ip: "8.8.8.8"))
		clock.now = clock.now.addingTimeInterval(119)
		XCTAssertTrue(pool.isUnavailable(ip: "8.8.8.8"), "still removed at 119 s")
		clock.now = clock.now.addingTimeInterval(2)
		XCTAssertFalse(pool.isUnavailable(ip: "8.8.8.8"), "back after 120 s")
	}

	/// Control: a plain timeout outside a media frame still degrades the entry to https.
	func testNonMediaPlainTimeoutStillDegradesTheEntry() {
		roster = [node("8.8.8.8", 0)]
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		let pool = makePool()
		warmAll(pool)
		wire.plainReplies["8.8.8.8"] = Self.timedOut
		let out = EntrySender.send(node: oneNode(), body: body, uncertainResend: false, singleAttempt: false, timeout: 3, deps: deps())
		XCTAssertEqual(out.failure, .uncertain)
		deliver(out, to: pool)
		XCTAssertEqual(pool.transportFor(ip: "8.8.8.8"), .httpsDomain, "a non-media plain timeout degrades the entry for 120 s")
	}

	/// Control: `singleAttempt` with a one-shot budget (3 s) is not a media frame, so its plain timeout still degrades the entry.
	func testSingleAttemptWithLongBudgetIsNotAMediaFrame() {
		roster = [node("8.8.8.8", 0)]
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		let pool = makePool()
		warmAll(pool)
		wire.plainReplies["8.8.8.8"] = Self.timedOut
		let out = EntrySender.send(node: oneNode(), body: body, uncertainResend: true, singleAttempt: true, timeout: 3, deps: deps())
		XCTAssertEqual(out.reports.first?.mediaFrame, false)
		deliver(out, to: pool)
		XCTAssertEqual(pool.transportFor(ip: "8.8.8.8"), .httpsDomain, "a 3 s single attempt is a one-shot request: it degrades as before")
	}

	/// Control: the same long-budget single attempt over https keeps the 120 s removal.
	func testSingleAttemptWithLongBudgetHttpsTimeoutStillRemovesTheNode() {
		roster = [node("8.8.8.8", 0)]
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		let pool = makePool()
		warmAll(pool)
		wire.tlsReplies["entry0"] = Self.timedOut
		let out = EntrySender.send(node: mediaNode("8.8.8.8", 0, .httpsDomain), body: body, uncertainResend: true,
		                           singleAttempt: true, timeout: 3, deps: deps())
		deliver(out, to: pool)
		clock.now = clock.now.addingTimeInterval(119)
		XCTAssertTrue(pool.isUnavailable(ip: "8.8.8.8"), "still removed at 119 s")
		clock.now = clock.now.addingTimeInterval(2)
		XCTAssertFalse(pool.isUnavailable(ip: "8.8.8.8"), "back after 120 s")
	}

	/// Reselection after a silent reopen (8 s): a media-frame cooldown on one entry leaves an interception degrade of another
	/// entry in force, so the reselected entry is still reached over https.
	func testReselectAfterEightSecondsKeepsInterceptionDegrade() {
		roster = [node("8.8.8.8", 0), node("8.8.4.4", 1)]
		wire.plainReplies["8.8.8.8"] = Wire.answer(200)
		wire.plainReplies["8.8.4.4"] = Wire.answer(200)
		let pool = makePool()
		warmAll(pool)
		// Entry 0: intercepted over plain HTTP (not a media frame): degraded to https for 120 s.
		wire.plainReplies["8.8.8.8"] = Wire.answer(200, "<html>portal</html>", type: "text/html")
		wire.tlsReplies["entry0"] = Wire.answer(200)
		let intercepted = EntrySender.send(node: oneNode(), body: body, uncertainResend: true, singleAttempt: false, timeout: 3, deps: deps())
		XCTAssertEqual(intercepted.reports.first?.failureKind, .intercepted)
		deliver(intercepted, to: pool)
		// Entry 1: one media frame timed out over https: short cooldown.
		wire.tlsReplies["entry1"] = Self.timedOut
		let media = EntrySender.send(node: mediaNode("8.8.4.4", 1, .httpsDomain), body: body, uncertainResend: true,
		                             singleAttempt: true, timeout: 1.0, deps: deps())
		deliver(media, to: pool)
		clock.now = clock.now.addingTimeInterval(8)
		XCTAssertFalse(pool.isUnavailable(ip: "8.8.4.4"), "the media cooldown has ended at 8 s, so the entry is selectable")
		XCTAssertFalse(pool.isUnavailable(ip: "8.8.8.8"), "the interception degrade is not a removal")
		XCTAssertEqual(pool.transportFor(ip: "8.8.8.8"), .httpsDomain, "the intercepted entry still goes https after reselection")
		XCTAssertEqual(pool.acquire(EntryAcquireRequest(excludeDomains: ["entry1"], liveProbe: false)).entry?.transport, .httpsDomain)
	}
}
