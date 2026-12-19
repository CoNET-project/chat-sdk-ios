import Foundation
import Network
import Security

/// OpenPGP POST and SSE over HTTPS/1.1. Guardian IPs are routing-table
/// identifiers. The validated DNS origin supplies the dial target, SNI and
/// HTTP Host. Responses are parsed locally and cannot initiate a redirect.
public enum BeamioSiCipherPost {
	public struct Result {
		public var ok: Bool
		public var status: Int
		public var body: String
		public var error: String
	}

	public struct RawResponse {
		public var status: Int
		public var body: String
		public var error: String
		public var ms: Int
	}

	private static let totalBudgetSeconds: TimeInterval = 13

	public static func normalizeIp(_ raw: String) -> String? {
		var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
		guard !trimmed.isEmpty, !trimmed.contains("/"), !trimmed.contains(" ") else { return nil }
		if trimmed.hasPrefix("[") && trimmed.hasSuffix("]") {
			trimmed = String(trimmed.dropFirst().dropLast())
		}
		if trimmed.contains(":") {
			guard !trimmed.contains("%"), IPv6Address(trimmed) != nil else { return nil }
			return trimmed.lowercased()
		}
		let parts = trimmed.split(separator: ".", omittingEmptySubsequences: false)
		guard parts.count == 4 else { return nil }
		for part in parts {
			guard !part.isEmpty, part.count <= 3, part.utf8.allSatisfy({ (48...57).contains($0) }) else { return nil }
			if part.count > 1 && part.hasPrefix("0") { return nil }
			guard let n = Int(part), (0 ... 255).contains(n) else { return nil }
		}
		return trimmed
	}

	/// For legacy callers holding an IP, look up its named origin in the roster.
	public static func postUrl(for ip: String) -> URL? {
		target(forRosterIP: ip)?.url
	}

	struct Target {
		let url: URL
		let host: String
		let endpoint: NWEndpoint
		let tls: Bool

		init?(url: URL) {
			guard let host = BeamioConetOrigin.httpsHost(of: url),
			      let parts = URLComponents(url: url, resolvingAgainstBaseURL: false),
			      parts.percentEncodedPath == "/post", parts.query == nil else { return nil }
			self.url = url
			self.host = host
			endpoint = .hostPort(host: NWEndpoint.Host(host), port: 443)
			tls = true
		}

		init?(routeID: String) {
			guard let url = BeamioConetOrigin.relayURL(routeID: routeID) else { return nil }
			self.init(url: url)
		}

		func connection(timeout: TimeInterval, keepalive: Bool = false) -> NWConnection {
			let tcp = NWProtocolTCP.Options()
			tcp.connectionTimeout = max(1, Int(timeout.rounded(.up)))
			tcp.noDelay = true
			tcp.enableKeepalive = keepalive
			if keepalive { tcp.keepaliveIdle = 30 }
			let security = tls ? NWProtocolTLS.Options() : nil
			if let security {
				sec_protocol_options_set_tls_server_name(security.securityProtocolOptions, host)
				sec_protocol_options_add_tls_application_protocol(security.securityProtocolOptions, "http/1.1")
			}
			return NWConnection(to: endpoint, using: NWParameters(tls: security, tcp: tcp))
		}
	}

	private static func target(forRosterIP rawIP: String) -> Target? {
		guard let ip = normalizeIp(rawIP) else { return nil }
		let origins = Set(BeamioChatPgpKeychain.loadSiNodes().compactMap { node -> URL? in
			guard normalizeIp(node.ip) == ip else { return nil }
			return BeamioConetOrigin.relayURL(routeID: node.domain)
		})
		guard origins.count == 1, let url = origins.first else { return nil }
		return Target(url: url)
	}

	// MARK: - Entry state (delegates to BeamioEntryPool)

	/// Legacy hook for a finished attempt. An unreachable result is an https failure for the IP (removed for 120 s);
	/// a reachable result needs no action here, the pool learns it from `reportOutcome`.
	public static func scoreEntry(ip raw: String, reachable: Bool, latencyMs: Int) {
		guard !reachable, let ip = normalizeIp(raw) else { return }
		BeamioEntryPool.shared.reportFailure(ip: ip)
	}

	public static func isMarkedUnreachable(_ raw: String) -> Bool {
		guard let ip = normalizeIp(raw) else { return false }
		return BeamioEntryPool.shared.isUnavailable(ip: ip)
	}

	/// Roster rows usable as entries: a valid IP, a valid route label, one row per IP. Public key is checked by the pool.
	private static func rosterRows(_ nodes: [BeamioChatPgpKeychain.SiNode]) -> [BeamioChatPgpKeychain.SiNode] {
		var seen = Set<String>()
		return nodes.compactMap { node -> BeamioChatPgpKeychain.SiNode? in
			guard Target(routeID: node.domain) != nil, let ip = normalizeIp(node.ip), seen.insert(ip).inserted else { return nil }
			return BeamioChatPgpKeychain.SiNode(ip: ip, domain: node.domain, region: node.region, armoredPublicKey: node.armoredPublicKey)
		}
	}

	/// One checked roster node: from the warm pool, else probed now. Never an unchecked or cached entry.
	public static func getRandomNode(
		nodes: [BeamioChatPgpKeychain.SiNode],
		excludeIps: Set<String>,
		probeTimeout: TimeInterval = 2
	) -> BeamioChatPgpKeychain.SiNode? {
		let rows = rosterRows(nodes)
		guard !rows.isEmpty else { return nil }
		let blocked = Set(excludeIps.compactMap { normalizeIp($0) })
		guard let entry = BeamioEntryPool.shared.acquireInternal(EntryAcquireRequest(excludeIps: blocked), roster: rows).entry else {
			return nil
		}
		return rows.first { $0.ip == entry.ip }
	}

	/// Sends the outcomes of one call to the pool, in order.
	private static func reportAttempts(_ out: EntrySendOutcome) {
		for r in out.reports {
			BeamioEntryPool.shared.reportOutcome(EntryOutcomeReport(
				domain: r.domain, transport: r.transport, ok: r.ok, latencyMs: r.latencyMs, failureKind: r.failureKind
			))
		}
	}

	// MARK: - One-shot POST

	/// POST until one 2xx. Each attempt goes through one entry (`EntrySender`): plain `http://<IP>/post` first when the
	/// entry allows it, `https://<domain>.conet.network/post` after. `uncertainResend: false` stops at the first attempt
	/// whose outcome is unknown (the request may have arrived): no protocol switch and no other entry.
	///
	/// Entries come from the warm pool (`BeamioEntryPool.acquire`). `hedgeAfter`: a second entry starts when the first has
	/// not answered in that time; the first 2xx wins (for call control, where a duplicate is harmless).
	public static func post(
		armor: String,
		nodes: [BeamioChatPgpKeychain.SiNode],
		excludeIps: Set<String>,
		maxAttempts: Int = 4,
		timeout: TimeInterval = 12,
		hedgeAfter: TimeInterval? = nil
	) -> Result {
		postPolicy(armor: armor, nodes: nodes, excludeIps: excludeIps, maxAttempts: maxAttempts, timeout: timeout,
		           hedgeAfter: hedgeAfter, uncertainResend: true)
	}

	/// `post` with the policy for an unknown outcome. Not public: no caller outside the SDK uses it.
	static func postPolicy(
		armor: String,
		nodes: [BeamioChatPgpKeychain.SiNode],
		excludeIps: Set<String>,
		maxAttempts: Int,
		timeout: TimeInterval,
		hedgeAfter: TimeInterval?,
		uncertainResend: Bool
	) -> Result {
		let trimmed = armor.trimmingCharacters(in: .whitespacesAndNewlines)
		guard trimmed.contains("BEGIN PGP MESSAGE") else {
			return Result(ok: false, status: 0, body: "", error: "not_pgp")
		}
		guard let body = try? JSONSerialization.data(withJSONObject: ["data": trimmed]) else {
			return Result(ok: false, status: 0, body: "", error: "encode")
		}
		let blocked = Set(excludeIps.compactMap { normalizeIp($0) })
		let roster = rosterRows(nodes).filter { !blocked.contains($0.ip) }
		guard !roster.isEmpty else {
			return Result(ok: false, status: 0, body: "", error: "no_si_roster")
		}
		let rosterIps = Set(roster.map(\.ip))

		final class State {
			let lock = NSLock()
			var skip: Set<String>
			var winner: Result?
			var lastStatus = 0
			var lastErr = ""
			var lanesRunning = 0
			let done = DispatchSemaphore(value: 0)
			init(skip: Set<String>) { self.skip = skip }
			var decided: Bool { lock.lock(); defer { lock.unlock() }; return winner != nil }
		}
		let state = State(skip: blocked)
		let started = Date()
		let attempts = max(1, maxAttempts)

		func lane(_ id: Int) {
			defer {
				state.lock.lock()
				state.lanesRunning -= 1
				state.lock.unlock()
				state.done.signal()
			}
			for _ in 0 ..< attempts {
				if state.decided { return }
				// The PWA bridge waits 15 s for this call. Stay inside that budget.
				let remaining = totalBudgetSeconds - Date().timeIntervalSince(started)
				if remaining < 2.5 { return }
				state.lock.lock()
				let skipNow = state.skip
				state.lock.unlock()
				guard let entry = BeamioEntryPool.shared.acquireInternal(
					EntryAcquireRequest(excludeIps: skipNow), roster: roster
				).entry else {
					NSLog("[BeamioSiPost] no reachable entry left")
					return
				}
				state.lock.lock()
				state.skip.insert(entry.ip)
				state.lock.unlock()
				let left = totalBudgetSeconds - Date().timeIntervalSince(started)
				if left < 1.5 { return }
				let conn = BeamioEntryPool.shared.takeHot(ip: entry.ip, transport: entry.transport)
				let out = EntrySender.send(
					node: entry, body: body, uncertainResend: uncertainResend, singleAttempt: false,
					timeout: min(timeout, left - 0.5), deps: BeamioEntryPool.shared.dependencies, preopened: conn
				)
				reportAttempts(out)
				state.lock.lock()
				state.lastStatus = out.status
				if let failure = out.failure { state.lastErr = "\(failure)" }
				state.lock.unlock()
				if out.ok {
					let capped = out.body.count > 48_000 ? String(out.body.prefix(48_000)) : out.body
					NSLog("[BeamioSiPost] post ok lane=%d transport=%@ fellBack=%@", id, "\(out.transport)", out.fellBack ? "yes" : "no")
					state.lock.lock()
					if state.winner == nil {
						state.winner = Result(ok: true, status: out.status, body: capped, error: "")
					}
					state.lock.unlock()
					return
				}
				NSLog("[BeamioSiPost] post failed status=%d kind=%@", out.status, "\(out.failure.map { "\($0)" } ?? "none")")
				// The request may have reached the entry: do not send it again elsewhere.
				if out.failure == .uncertain && !uncertainResend { return }
			}
		}

		state.lanesRunning = 1
		if let hedgeAfter, rosterIps.count > 1 {
			state.lanesRunning = 2
			DispatchQueue.global(qos: .userInitiated).async {
				Thread.sleep(forTimeInterval: hedgeAfter)
				if state.decided {
					state.lock.lock()
					state.lanesRunning -= 1
					state.lock.unlock()
					state.done.signal()
					return
				}
				lane(1)
			}
		}
		lane(0)
		// Wait for the other lane only while nothing has succeeded.
		while true {
			state.lock.lock()
			let won = state.winner
			let running = state.lanesRunning
			state.lock.unlock()
			if won != nil || running <= 0 { break }
			let left = totalBudgetSeconds - Date().timeIntervalSince(started)
			if left <= 0 { break }
			_ = state.done.wait(timeout: .now() + left)
		}
		state.lock.lock()
		let winner = state.winner
		let lastStatus = state.lastStatus
		let lastErr = state.lastErr
		state.lock.unlock()
		if let winner { return winner }
		NSLog("[BeamioSiPost] post failed status=%d tried=%d", lastStatus, attempts)
		return Result(ok: false, status: lastStatus, body: "", error: lastErr.isEmpty ? "post_failed" : lastErr)
	}

	/// Open a TCP connection to `ip:80` and wait until it is ready. The warm pool
	/// keeps one or two of these so a send skips the handshake. Nil on failure.
	public static func openConnection(ip rawIp: String, timeout: TimeInterval) -> NWConnection? {
		guard let target = target(forRosterIP: rawIp) else { return nil }
		let conn = target.connection(timeout: timeout)
		let sem = DispatchSemaphore(value: 0)
		let flag = NSLock()
		var ok = false
		var signalled = false
		conn.stateUpdateHandler = { state in
			flag.lock()
			defer { flag.unlock() }
			guard !signalled else { return }
			switch state {
			case .ready:
				ok = true
				signalled = true
				sem.signal()
			case .failed, .waiting, .cancelled:
				signalled = true
				sem.signal()
			default:
				break
			}
		}
		conn.start(queue: DispatchQueue(label: "beamio.sipost.preopen"))
		_ = sem.wait(timeout: .now() + timeout)
		flag.lock()
		let ready = ok
		flag.unlock()
		if !ready {
			conn.cancel()
			return nil
		}
		return conn
	}

	/// Prefer JSON `ok` / `success` when present; empty or non-JSON 2xx → true.
	private static func bodyOk(_ text: String) -> Bool {
		let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
		guard !trimmed.isEmpty,
		      let data = trimmed.data(using: .utf8),
		      let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
		else {
			return true
		}
		if let ok = obj["ok"] as? Bool { return ok }
		if let success = obj["success"] as? Bool { return success }
		return true
	}

	// MARK: - Entry requests (plain HTTP on port 80, https on the domain)

	/// One request to one roster IP. POST `/post` is a single attempt (media frames); GET `/` is a probe:
	/// plain first, https domain after.
	public static func httpRequest(
		ip rawIp: String,
		method: String,
		path: String,
		body: Data?,
		timeout: TimeInterval,
		stopAfterStatusLine: Bool
	) -> RawResponse {
		guard let ip = normalizeIp(rawIp),
		      let row = rosterRows(BeamioChatPgpKeychain.loadSiNodes()).first(where: { $0.ip == ip })
		else {
			return RawResponse(status: 0, body: "", error: "invalid_origin", ms: 0)
		}
		if method == "POST", path == "/post", let body {
			let node = EntryNode(ip: ip, domain: row.domain, armoredPublicKey: row.armoredPublicKey,
			                     transport: BeamioEntryPool.shared.transportFor(ip: ip), latencyMs: 0)
			let out = EntrySender.send(node: node, body: body, uncertainResend: true, singleAttempt: true,
			                           timeout: timeout, deps: BeamioEntryPool.shared.dependencies)
			reportAttempts(out)
			return RawResponse(status: out.status, body: out.body, error: out.ok ? "" : "\(out.failure.map { "\($0)" } ?? "failed")", ms: 0)
		}
		guard method == "GET", path == "/" else {
			return RawResponse(status: 0, body: "", error: "invalid_request_target", ms: 0)
		}
		let plain = EntryWire.plainRequest(ip: ip, method: "GET", path: "/", body: nil, timeout: timeout,
		                                   stopAfterStatusLine: stopAfterStatusLine, preopened: nil, connectCap: timeout)
		if EntryReplyRules.probePasses(plain, plain: true) {
			return RawResponse(status: plain.status, body: plain.body, error: "", ms: plain.ms)
		}
		let https = EntryWire.tlsRequest(domain: row.domain, method: "GET", path: "/", body: nil, timeout: timeout,
		                                 stopAfterStatusLine: stopAfterStatusLine, preopened: nil)
		return RawResponse(status: https.status, body: https.body, error: https.error, ms: https.ms)
	}

	/// One relay POST to a route label. Plain HTTP first when the entry allows it; `singleAttempt` tries one address only.
	public static func relayPost(routeID: String, armor: String, timeout: TimeInterval, singleAttempt: Bool = false) -> RawResponse {
		guard Target(routeID: routeID) != nil else {
			return RawResponse(status: 0, body: "", error: "invalid_origin", ms: 0)
		}
		guard let body = try? JSONSerialization.data(withJSONObject: ["data": armor]) else {
			return RawResponse(status: 0, body: "", error: "encode", ms: 0)
		}
		let row = BeamioChatPgpKeychain.loadSiNodes().first { $0.domain == routeID }
		let ip = row.flatMap { normalizeIp($0.ip) } ?? ""
		let node = EntryNode(
			ip: ip, domain: routeID, armoredPublicKey: row?.armoredPublicKey ?? "",
			transport: ip.isEmpty ? .httpsDomain : BeamioEntryPool.shared.transportFor(ip: ip), latencyMs: 0
		)
		let out = EntrySender.send(node: node, body: body, uncertainResend: true, singleAttempt: singleAttempt,
		                           timeout: timeout, deps: BeamioEntryPool.shared.dependencies)
		reportAttempts(out)
		return RawResponse(status: out.status, body: out.body, error: out.ok ? "" : "\(out.failure.map { "\($0)" } ?? "failed")", ms: 0)
	}

	// MARK: - Long-lived SSE POST

	/// Handle for a running SSE stream. Call `cancel` to close it.
	public final class SseHandle {
		private let lock = NSLock()
		private var action: (() -> Void)?
		private var cancelled = false

		fileprivate func install(_ cancel: @escaping () -> Void) {
			lock.lock()
			action = cancel
			let already = cancelled
			lock.unlock()
			if already { cancel() }
		}

		public func cancel() {
			lock.lock()
			cancelled = true
			let a = action
			lock.unlock()
			a?()
		}
	}

	/// Long-lived SSE POST over HTTPS/1.1 (chunked or raw body).
	/// Invokes `onEvent` for each SSE data block (joined `data:` lines).
	@discardableResult
	public static func postSse(
		url: URL,
		armor: String,
		connectTimeout: TimeInterval = 12,
		idleTimeout: TimeInterval = 120,
		onOpen: (() -> Void)? = nil,
		onEvent: @escaping (_ payload: String) -> Void,
		onClosed: @escaping (_ error: String?) -> Void
	) -> SseHandle? {
		let trimmed = armor.trimmingCharacters(in: .whitespacesAndNewlines)
		guard trimmed.contains("BEGIN PGP MESSAGE"),
		      let body = try? JSONSerialization.data(withJSONObject: ["data": trimmed])
		else {
			onClosed("not_pgp")
			return nil
		}
		guard let target = Target(url: url) else {
			onClosed("invalid_origin")
			return nil
		}
		let row = BeamioChatPgpKeychain.loadSiNodes().first {
			BeamioConetOrigin.relayURL(routeID: $0.domain)?.host == target.host
		}
		// Plain HTTP first when the verified table allows it for this entry; https is the fallback before the 2xx header.
		let plainIp: String? = row.flatMap { node in
			EntryPlainAddress.isPublicIPv4(node.ip) && BeamioEntryPool.shared.transportFor(ip: node.ip) == .httpIp ? node.ip : nil
		}
		let stream = RawSseStream(
			target: target,
			plainIp: plainIp,
			domain: row?.domain ?? "",
			body: body,
			connectTimeout: connectTimeout,
			idleTimeout: idleTimeout,
			onOpen: onOpen,
			onEvent: onEvent,
			onClosed: onClosed
		)
		let handle = SseHandle()
		handle.install { stream.cancel() }
		stream.start()
		return handle
	}
}

/// The plain-first rules of `postSse`. Pure, so the decision is testable without a socket.
enum SseAttemptPlan {
	enum Next: Equatable {
		case fallbackHttps
		case finish
	}

	/// A plain attempt that fails before the 2xx header falls back to https once; an https attempt never falls back.
	static func afterPreOpenFailure(transport: EntryTransport, alreadyFellBack: Bool) -> Next {
		transport == .httpIp && !alreadyFellBack ? .fallbackHttps : .finish
	}

	/// Connect cap of one attempt. A plain attempt may fall back, so it leaves https its minimum window:
	/// max(0.5, min(2, timeout - 1.5)). https keeps the caller's timeout.
	static func connectCap(transport: EntryTransport, connectTimeout: TimeInterval) -> TimeInterval {
		transport == .httpIp
			? max(0.5, min(EntryWire.plainConnectCap, connectTimeout - EntrySender.minAttemptWindow))
			: connectTimeout
	}
}

/// One SSE connection: POST, parse response headers, decode chunked/raw body, split events.
private final class RawSseStream {
	private let target: BeamioSiCipherPost.Target
	/// Public IPv4 of the entry when the first attempt is plain HTTP; nil for https only.
	private let plainIp: String?
	/// Roster domain of the entry, for the warm-pool reports.
	private let domain: String
	/// Identifies the current attempt; callbacks of an abandoned attempt are ignored.
	private var attemptId = 0
	private var attemptTransport: EntryTransport = .httpsDomain
	private var fellBack = false
	/// The attempt whose connection became ready (its request was sent).
	private var connectedAttempt = 0
	private var sentOnAttempt = false
	private let body: Data
	private let connectTimeout: TimeInterval
	private let idleTimeout: TimeInterval
	private let onOpen: (() -> Void)?
	private let onEvent: (String) -> Void
	private let onClosed: (String?) -> Void

	private let queue = DispatchQueue(label: "beamio.sipost.sse")
	private var conn: NWConnection?
	private var timer: DispatchSourceTimer?
	private let lock = NSLock()
	private var closed = false
	private var opened = false
	private var started = Date()
	private var lastActivity = Date()

	private var rx = Data()
	private var head = SseHeadParser()
	private var headerParsed = false
	private var chunked = false
	private var chunkRemaining: Int?
	private var needChunkCrlf = false
	private var sseBuf = Data()

	init(
		target: BeamioSiCipherPost.Target,
		plainIp: String?,
		domain: String,
		body: Data,
		connectTimeout: TimeInterval,
		idleTimeout: TimeInterval,
		onOpen: (() -> Void)?,
		onEvent: @escaping (String) -> Void,
		onClosed: @escaping (String?) -> Void
	) {
		self.target = target
		self.plainIp = plainIp
		self.domain = domain
		self.body = body
		self.connectTimeout = connectTimeout
		self.idleTimeout = idleTimeout
		self.onOpen = onOpen
		self.onEvent = onEvent
		self.onClosed = onClosed
	}

	func start() {
		beginAttempt(plainIp != nil ? .httpIp : .httpsDomain)
	}

	/// One attempt: a new connection and the request. A plain attempt gets the 2 s connect cap.
	private func beginAttempt(_ transport: EntryTransport) {
		lock.lock()
		attemptId += 1
		let id = attemptId
		attemptTransport = transport
		sentOnAttempt = false
		connectedAttempt = 0
		started = Date()
		lastActivity = Date()
		lock.unlock()
		// Nothing of the previous attempt's head or body survives into this one.
		rx.removeAll()
		sseBuf.removeAll()
		headerParsed = false
		chunked = false
		chunkRemaining = nil
		needChunkCrlf = false
		head.begin(plain: transport == .httpIp)

		let hostHeader = transport == .httpIp ? (plainIp ?? target.host) : target.host
		var head = "POST /post HTTP/1.1\r\nHost: \(hostHeader)\r\nUser-Agent: BeamioShell/1\r\n"
		head += "Content-Type: application/json;charset=UTF-8\r\nAccept: text/event-stream\r\nCache-Control: no-cache\r\n"
		head += "Connection: keep-alive\r\nContent-Length: \(body.count)\r\n\r\n"
		var request = Data(head.utf8)
		request.append(body)

		let connection: NWConnection
		if transport == .httpIp, let plainIp {
			let cap = SseAttemptPlan.connectCap(transport: .httpIp, connectTimeout: connectTimeout)
			connection = EntryWire.plainConnection(ip: plainIp, timeout: cap, keepalive: true)
		} else {
			connection = target.connection(timeout: connectTimeout, keepalive: true)
		}
		conn = connection

		connection.stateUpdateHandler = { [weak self] state in
			guard let self else { return }
			switch state {
			case .ready:
				self.sendRequest(id, connection, request)
			case .failed(let error):
				self.preOpenFailed(id, "connect:failed:\(error)")
			case .waiting(let error):
				self.preOpenFailed(id, "connect:waiting:\(error)")
			default:
				break
			}
		}
		connection.start(queue: queue)
		if transport == .httpIp {
			let cap = SseAttemptPlan.connectCap(transport: .httpIp, connectTimeout: connectTimeout)
			queue.asyncAfter(deadline: .now() + cap) { [weak self] in
				self?.connectDeadline(id)
			}
		}

		if timer == nil {
			let t = DispatchSource.makeTimerSource(queue: queue)
			t.schedule(deadline: .now() + 2, repeating: 2)
			t.setEventHandler { [weak self] in self?.tick() }
			timer = t
			t.resume()
		}
	}

	private func sendRequest(_ id: Int, _ connection: NWConnection, _ request: Data) {
		lock.lock()
		guard id == attemptId, !closed else { lock.unlock(); return }
		connectedAttempt = id
		sentOnAttempt = true
		lock.unlock()
		connection.send(content: request, completion: .contentProcessed { [weak self] error in
			if let error {
				self?.preOpenFailed(id, "connect:send:\(error)")
				return
			}
			guard let self else { return }
			self.receiveLoop(id, connection)
		})
	}

	/// The plain connect cap: an attempt that is not ready in time is abandoned.
	private func connectDeadline(_ id: Int) {
		lock.lock()
		let stalled = connectedAttempt != id
		lock.unlock()
		if stalled { preOpenFailed(id, "connect:timeout") }
	}

	private func currentAttemptId() -> Int {
		lock.lock(); defer { lock.unlock() }
		return attemptId
	}

	/// A failure before the 2xx header. A plain attempt falls back to https once; otherwise the stream ends.
	/// The outcome goes to the warm pool either way.
	private func preOpenFailed(_ id: Int, _ err: String) {
		lock.lock()
		guard id == attemptId, !closed, !opened else { lock.unlock(); return }
		let transport = attemptTransport
		let kind: EntryFailureKind = sentOnAttempt ? .uncertain : .notSent
		let already = fellBack
		lock.unlock()
		conn?.cancel()
		conn = nil
		reportAttempt(transport: transport, ok: false, latencyMs: nil, failure: kind)
		switch SseAttemptPlan.afterPreOpenFailure(transport: transport, alreadyFellBack: already) {
		case .fallbackHttps:
			lock.lock()
			fellBack = true
			lock.unlock()
			beginAttempt(.httpsDomain)
		case .finish:
			finish(err)
		}
	}

	private func reportAttempt(transport: EntryTransport, ok: Bool, latencyMs: Int?, failure: EntryFailureKind?) {
		BeamioEntryPool.shared.reportOutcome(EntryOutcomeReport(
			domain: domain, transport: transport, ok: ok, latencyMs: latencyMs, failureKind: failure
		))
	}

	func cancel() {
		finish("cancelled")
	}

	private func tick() {
		lock.lock()
		let isClosed = closed
		let isOpened = opened
		let started = self.started
		let last = lastActivity
		lock.unlock()
		if isClosed { return }
		if !isOpened, Date().timeIntervalSince(started) > connectTimeout + 3 {
			preOpenFailed(currentAttemptId(), "connect:timeout")
			return
		}
		if isOpened, Date().timeIntervalSince(last) > idleTimeout {
			finish("idle_timeout")
		}
	}

	/// Reads from one connection of one attempt. A callback of an earlier connection or attempt does nothing.
	private func receiveLoop(_ id: Int, _ connection: NWConnection) {
		connection.receive(minimumIncompleteLength: 1, maximumLength: 32 * 1024) { [weak self] data, _, isComplete, error in
			guard let self, self.isCurrent(id, connection) else { return }
			if let data, !data.isEmpty {
				self.lock.lock()
				self.lastActivity = Date()
				self.lock.unlock()
				self.consume(data, id)
			}
			guard self.isCurrent(id, connection) else { return }
			if self.isClosed { return }
			if let error {
				if self.wasOpened { self.finish("recv:\(error)") } else { self.preOpenFailed(id, "connect:recv:\(error)") }
				return
			}
			if isComplete {
				if self.wasOpened { self.finish(nil) } else { self.preOpenFailed(id, "connect:closed_no_status") }
				return
			}
			self.receiveLoop(id, connection)
		}
	}

	private func isCurrent(_ id: Int, _ connection: NWConnection) -> Bool {
		lock.lock(); defer { lock.unlock() }
		return !closed && id == attemptId && conn === connection
	}

	private var isClosed: Bool {
		lock.lock(); defer { lock.unlock() }
		return closed
	}

	private var wasOpened: Bool {
		lock.lock(); defer { lock.unlock() }
		return opened
	}

	private func consume(_ data: Data, _ id: Int) {
		lock.lock()
		let transport = attemptTransport
		lock.unlock()
		if headerParsed {
			rx.append(data)
		} else {
			switch head.feed(data, plain: transport == .httpIp) {
			case .needMore:
				return
			case .preOpenFailure(let why):
				preOpenFailed(id, why)
				return
			case .rejected(let why):
				finish(why)
				return
			case .open(let isChunked):
				chunked = isChunked
				headerParsed = true
				rx = head.buffer
				let ms = Int(Date().timeIntervalSince(started) * 1000)
				lock.lock()
				opened = true
				lock.unlock()
				reportAttempt(transport: transport, ok: true, latencyMs: ms, failure: nil)
				onOpen?()
			}
		}
		if chunked { drainChunked() } else { drainRaw() }
	}

	private func drainRaw() {
		if rx.isEmpty { return }
		sseBuf.append(rx)
		rx.removeAll(keepingCapacity: true)
		emitEvents()
	}

	private func drainChunked() {
		let crlf = Data("\r\n".utf8)
		while !isClosed {
			if needChunkCrlf {
				guard rx.count >= 2 else { return }
				rx.removeSubrange(..<(rx.startIndex + 2))
				needChunkCrlf = false
			}
			if chunkRemaining == nil {
				guard let lineEnd = rx.range(of: crlf) else { return }
				let line = String(data: rx[..<lineEnd.lowerBound], encoding: .utf8) ?? ""
				rx.removeSubrange(..<lineEnd.upperBound)
				let hex = line.split(separator: ";").first.map(String.init)?.trimmingCharacters(in: .whitespaces) ?? ""
				guard let size = Int(hex, radix: 16) else {
					finish("bad_chunk")
					return
				}
				if size == 0 {
					finish(nil)
					return
				}
				chunkRemaining = size
			}
			guard let remaining = chunkRemaining else { return }
			if rx.isEmpty { return }
			let take = min(remaining, rx.count)
			sseBuf.append(rx.prefix(take))
			rx.removeSubrange(..<(rx.startIndex + take))
			if take == remaining {
				chunkRemaining = nil
				needChunkCrlf = true
			} else {
				chunkRemaining = remaining - take
			}
			emitEvents()
		}
	}

	private func emitEvents() {
		while let (blockEnd, consume) = nextBoundary() {
			let block = sseBuf.subdata(in: sseBuf.startIndex ..< (sseBuf.startIndex + blockEnd))
			sseBuf.removeSubrange(..<(sseBuf.startIndex + blockEnd + consume))
			if let text = String(data: block, encoding: .utf8) {
				let payload = Self.sseDataPayload(from: text)
				if !payload.isEmpty { onEvent(payload) }
			}
		}
	}

	/// Earliest blank-line boundary (`\n\n` or `\r\n\r\n`) → (block length, separator length).
	private func nextBoundary() -> (Int, Int)? {
		let a = sseBuf.range(of: Data("\r\n\r\n".utf8))
		let b = sseBuf.range(of: Data("\n\n".utf8))
		switch (a, b) {
		case (nil, nil):
			return nil
		case (let r?, nil):
			return (r.lowerBound - sseBuf.startIndex, 4)
		case (nil, let r?):
			return (r.lowerBound - sseBuf.startIndex, 2)
		case (let ra?, let rb?):
			if ra.lowerBound <= rb.lowerBound {
				return (ra.lowerBound - sseBuf.startIndex, 4)
			}
			return (rb.lowerBound - sseBuf.startIndex, 2)
		}
	}

	private static func sseDataPayload(from block: String) -> String {
		let lines = block.split(separator: "\n", omittingEmptySubsequences: false).map {
			$0.trimmingCharacters(in: CharacterSet(charactersIn: "\r"))
		}
		let dataLines = lines.filter { $0.hasPrefix("data:") }.map {
			String($0.dropFirst(5)).trimmingCharacters(in: .whitespaces)
		}
		if !dataLines.isEmpty { return dataLines.joined(separator: "\n") }
		return block.trimmingCharacters(in: .whitespacesAndNewlines)
	}

	private func finish(_ err: String?) {
		lock.lock()
		guard !closed else {
			lock.unlock()
			return
		}
		closed = true
		let wasOpen = opened
		lock.unlock()
		timer?.cancel()
		timer = nil
		conn?.cancel()
		conn = nil
		if !wasOpen, let err, err.hasPrefix("connect:") {
			let ms = Int(Date().timeIntervalSince(started) * 1000)
			NSLog("[BeamioSiPost] sse failed err=%@ ms=%d", err, ms)
		}
		onClosed(err)
	}
}
