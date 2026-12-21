import Foundation
import Network
import os

/// System log of the entry pool. Events carry counts and enumerations only.
private let entryLog = OSLog(subsystem: "com.beamio.chat-sdk", category: "entry")

/// Transport state and the two-protocol send of the roster entry pool.
/// Internal to the SDK. The public surface is in BeamioEntryPool.swift.

/// One HTTP exchange as seen by the pool. `connected` and `sent` tell a refused connection
/// (never sent) from a request that was written and then lost (uncertain).
struct EntryWireReply: Equatable {
	var status = 0
	var contentType = ""
	var body = ""
	/// "" when a status line arrived. "redirect" for 3xx, "upgrade" for 101, otherwise a transport error.
	var error = ""
	var connected = false
	var sent = false
	var ms = 0
}

/// Everything the pool and the sender touch from the outside. `live` talks to the network; any other value replaces it.
struct EntryPoolDependencies {
	typealias PlainRequest = (
		_ ip: String, _ method: String, _ path: String, _ body: Data?,
		_ timeout: TimeInterval, _ stopAfterStatusLine: Bool, _ preopened: NWConnection?, _ connectCap: TimeInterval
	) -> EntryWireReply
	typealias TlsRequest = (
		_ domain: String, _ method: String, _ path: String, _ body: Data?,
		_ timeout: TimeInterval, _ stopAfterStatusLine: Bool, _ preopened: NWConnection?
	) -> EntryWireReply

	var clock: () -> Date
	var roster: () -> [BeamioChatPgpKeychain.SiNode]
	var plain: PlainRequest
	var tls: TlsRequest
	var openHot: (_ transport: EntryTransport, _ ip: String, _ domain: String, _ timeout: TimeInterval) -> NWConnection?
	/// The local table carries this device's verified marker. While false, only https is used.
	var tableVerified: () -> Bool
	/// Starts the path monitor and the warm-up lifecycle. False starts nothing.
	var monitorNetwork: Bool
	/// Whether a network path is currently satisfied. A failed probe while no path is up is not an entry failure.
	var networkUp: () -> Bool = { true }
	/// Roster version: moves when the roster content is written. The default serves callers that never change the table.
	var rosterVersion: () -> Int = { 0 }

	static let live = EntryPoolDependencies(
		clock: { Date() },
		roster: { BeamioChatPgpKeychain.loadSiNodes() },
		plain: { ip, method, path, body, timeout, stop, pre, cap in
			EntryWire.plainRequest(ip: ip, method: method, path: path, body: body, timeout: timeout,
			                       stopAfterStatusLine: stop, preopened: pre, connectCap: cap)
		},
		tls: { domain, method, path, body, timeout, stop, pre in
			EntryWire.tlsRequest(domain: domain, method: method, path: path, body: body, timeout: timeout,
			                     stopAfterStatusLine: stop, preopened: pre)
		},
		openHot: { transport, ip, domain, timeout in
			EntryWire.openConnection(transport: transport, ip: ip, domain: domain, timeout: timeout)
		},
		tableVerified: { BeamioGuardianNodeWatch.shared.tableVerified },
		monitorNetwork: true,
		networkUp: { BeamioEntryPool.shared.pathIsSatisfied },
		rosterVersion: { BeamioChatPgpKeychain.rosterVersion }
	)
}

/// One report the sender produced for the pool (`BeamioEntryPool.reportOutcome`).
struct EntryAttemptReport: Equatable {
	var domain: String
	var transport: EntryTransport
	var ok: Bool
	var latencyMs: Int?
	var failureKind: EntryFailureKind?
	/// The attempt was one media frame: a single attempt within `EntrySender.mediaFrameBudget`. Its uncertain (timed out)
	/// failure is not an entry verdict. A single attempt with a longer budget is not a media frame.
	var mediaFrame: Bool = false
}

/// Result of sending one request to one entry through the two protocols.
struct EntrySendOutcome: Equatable {
	var ok: Bool
	var status: Int
	var body: String
	/// The protocol that answered, or the last one tried.
	var transport: EntryTransport
	var failure: EntryFailureKind?
	/// True when https was tried after a plain-HTTP failure on the same entry.
	var fellBack: Bool
	/// Requests written to the wire for this call (both protocols counted).
	var attempts: Int
	/// What the pool must learn from this call, in order.
	var reports: [EntryAttemptReport]
}

/// The verdict on one reply.
enum EntryVerdict: Equatable {
	/// The entry accepted the request (2xx, not intercepted, not a JSON business refusal).
	case delivered(status: Int, body: String)
	/// The entry answered with JSON that is a business reply (`ok` false, or a JSON 4xx/5xx). It is the entry's answer.
	case businessAnswer(status: Int, body: String)
	case failed(EntryFailureKind)
}

enum EntryReplyRules {
	/// Classifies a reply. `plain` selects the plain-HTTP rules: a non-JSON 4xx/5xx is interception, and so is a 2xx whose
	/// body starts with `<`. The Content-Type is not read for a 2xx: nodes answer /post with text/html and a JSON or empty body.
	static func verdict(_ reply: EntryWireReply, plain: Bool) -> EntryVerdict {
		if reply.status == 0 {
			return .failed(reply.sent ? .uncertain : .notSent)
		}
		if (300 ..< 400).contains(reply.status) || reply.error == "redirect" { return .failed(.redirect) }
		if reply.error == "upgrade" { return .failed(plain ? .intercepted : .httpError) }
		if !reply.error.isEmpty { return .failed(.uncertain) }
		let json = jsonObject(reply.body)
		if (200 ..< 300).contains(reply.status) {
			if plain, bodyStartsAsMarkup(reply) { return .failed(.intercepted) }
			if let obj = json, let ok = (obj["ok"] as? Bool) ?? (obj["success"] as? Bool), ok == false {
				return .businessAnswer(status: reply.status, body: reply.body)
			}
			return .delivered(status: reply.status, body: reply.body)
		}
		if json != nil { return .businessAnswer(status: reply.status, body: reply.body) }
		return .failed(plain ? .intercepted : .httpError)
	}

	/// Probe rule: plain passes on 2xx; https passes on 2xx or 4xx. 3xx, 101, 5xx and transport errors do not pass.
	static func probePasses(_ reply: EntryWireReply, plain: Bool) -> Bool {
		guard reply.status > 0, reply.error.isEmpty else { return false }
		if plain { return (200 ..< 300).contains(reply.status) }
		return (200 ..< 300).contains(reply.status) || (400 ..< 500).contains(reply.status)
	}

	/// A plain 2xx whose first non-blank character is `<` is a portal or page, not the node's answer.
	private static func bodyStartsAsMarkup(_ reply: EntryWireReply) -> Bool {
		reply.body.trimmingCharacters(in: .whitespacesAndNewlines).first == "<"
	}

	private static func jsonObject(_ text: String) -> [String: Any]? {
		let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
		guard trimmed.hasPrefix("{"), let data = trimmed.data(using: .utf8) else { return nil }
		return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
	}
}

/// The per-IP transport state and the unavailable marks. Guarded by its own lock.
final class EntryTransportBook {
	static let degradeTTL: TimeInterval = 120
	static let globalDistinctNodes = 3
	/// Out of selection after one media frame timed out over https. Short, so a silent call finds the entry again.
	/// Equal to the probe timeout of one entry (`EntryWire.probeTimeout`), and below the 8 s SSE silence reopen.
	static let mediaCooldown: TimeInterval = EntryWire.probeTimeout

	private let lock = NSLock()
	/// Plain HTTP failed on this IP and https succeeded: this IP goes https-only until the date.
	private var degradedUntil: [String: Date] = [:]
	/// Global https-only window, set when `globalDistinctNodes` nodes confirmed the same pattern.
	private var globalUntil: Date?
	/// IPs with a plain-HTTP failure inside the window, not yet confirmed by https or removed.
	private var pendingHttp: [String: Date] = [:]
	/// Confirmed plain-HTTP failures (node reached over https afterwards), for the global count.
	private var confirmed: [String: Date] = [:]
	/// Dead on both protocols: out of every selection until the date.
	private var unavailableUntil: [String: Date] = [:]
	/// A media frame timed out over https: out of selection until the date, kept in the pool. Not a 120 s mark.
	private var cooledUntil: [String: Date] = [:]

	/// True when this IP must use https now (per-IP or global degrade).
	func isDegraded(_ ip: String, now: Date) -> Bool {
		lock.lock(); defer { lock.unlock() }
		if let until = globalUntil, until > now { return true }
		if let until = degradedUntil[ip], until > now { return true }
		return false
	}

	/// True while `ip` is out of selection: dead on both protocols, or cooling after a media-frame timeout.
	func isUnavailable(_ ip: String, now: Date) -> Bool {
		lock.lock(); defer { lock.unlock() }
		if let until = unavailableUntil[ip], until > now { return true }
		if let until = cooledUntil[ip], until > now { return true }
		return false
	}

	/// Plain HTTP failed on `ip` (not a business answer): degrade this IP for 120 s and wait for the https result.
	func httpFailed(_ ip: String, now: Date) {
		lock.lock(); defer { lock.unlock() }
		degradedUntil[ip] = now.addingTimeInterval(Self.degradeTTL)
		pendingHttp[ip] = now
	}

	/// https succeeded on `ip`. When plain HTTP had failed first inside the window, the global rule counts it.
	func httpsSucceeded(_ ip: String, now: Date) {
		lock.lock(); defer { lock.unlock() }
		guard let failedAt = pendingHttp.removeValue(forKey: ip) else { return }
		guard now.timeIntervalSince(failedAt) <= Self.degradeTTL else { return }
		confirmed[ip] = now
		confirmed = confirmed.filter { $0.value.addingTimeInterval(Self.degradeTTL) > now }
		if confirmed.count >= Self.globalDistinctNodes {
			// Logged on the edge only: when the global window was not already open. Counts only, no address or domain.
			let alreadyOpen = globalUntil.map { $0 > now } ?? false
			if !alreadyOpen {
				os_log(.default, log: entryLog, "entry_global_degrade count=%{public}ld ttl=%{public}ld", confirmed.count, Int(Self.degradeTTL))
			}
			globalUntil = now.addingTimeInterval(Self.degradeTTL)
		}
	}

	/// https failed on `ip` (not a business answer): the node is dead for 120 s and leaves the count.
	func httpsFailed(_ ip: String, now: Date) {
		lock.lock(); defer { lock.unlock() }
		pendingHttp.removeValue(forKey: ip)
		confirmed.removeValue(forKey: ip)
		degradedUntil.removeValue(forKey: ip)
		unavailableUntil[ip] = now.addingTimeInterval(Self.degradeTTL)
	}

	/// One media frame timed out over https on `ip`: a short cooldown only. The entry keeps its warm and hot state.
	func mediaCooldown(_ ip: String, now: Date) {
		lock.lock(); defer { lock.unlock() }
		cooledUntil[ip] = now.addingTimeInterval(Self.mediaCooldown)
	}

	/// Both protocols failed during a probe: the same mark as an https failure.
	func markUnavailable(_ ip: String, now: Date) {
		httpsFailed(ip, now: now)
	}

	/// A network switch clears degrade and unavailable marks.
	func reset() {
		lock.lock(); defer { lock.unlock() }
		degradedUntil.removeAll()
		globalUntil = nil
		pendingHttp.removeAll()
		confirmed.removeAll()
		unavailableUntil.removeAll()
		cooledUntil.removeAll()
	}
}

/// The two-protocol send of one entry: plain HTTP first when the entry allows it, https domain after.
/// `timeout` is the budget of the whole send. Each protocol gets only the time left, and a protocol is started whenever
/// some budget is left. `minAttemptWindow` only sizes the connect cap of a plain connection that may still fall back.
enum EntrySender {
	static let minAttemptWindow: TimeInterval = 1.5
	/// The largest budget of a media frame. A single attempt with a longer budget is a one-shot request, not a media frame.
	static let mediaFrameBudget: TimeInterval = 1.0

	/// `node.ip` is used for the plain attempt only when it is a public IPv4 address; IPv6 and empty go to https only.
	static func send(
		node: EntryNode,
		body: Data,
		uncertainResend: Bool,
		singleAttempt: Bool,
		timeout: TimeInterval,
		deps: EntryPoolDependencies,
		preopened: NWConnection? = nil
	) -> EntrySendOutcome {
		var attempts = 0
		var reports: [EntryAttemptReport] = []
		let plainFirst = node.transport == .httpIp && EntryPlainAddress.isPublicIPv4(node.ip)
		var fellBack = false
		var lastFailure: EntryFailureKind = .notSent
		let started = deps.clock()
		func left() -> TimeInterval { timeout - deps.clock().timeIntervalSince(started) }
		// Media frame: one attempt, short budget. Both conditions are needed.
		let mediaFrame = singleAttempt && timeout <= EntrySender.mediaFrameBudget

		func finish(ok: Bool, status: Int, body text: String, transport: EntryTransport, failure: EntryFailureKind?) -> EntrySendOutcome {
			let marked = reports.map { report -> EntryAttemptReport in
				var report = report
				report.mediaFrame = mediaFrame
				return report
			}
			return EntrySendOutcome(ok: ok, status: status, body: text, transport: transport, failure: failure,
			                        fellBack: fellBack, attempts: attempts, reports: marked)
		}

		if plainFirst {
			let budget = left()
			guard budget > 0 else {
				return finish(ok: false, status: 0, body: "", transport: .httpIp, failure: .notSent)
			}
			attempts += 1
			// A plain connect that may fall back leaves https at least `minAttemptWindow`; a single attempt gets the cap alone.
			let connectCap = singleAttempt
				? min(EntryWire.plainConnectCap, budget)
				: max(0.5, min(EntryWire.plainConnectCap, budget - minAttemptWindow))
			let reply = deps.plain(node.ip, "POST", "/post", body, budget, false, preopened, connectCap)
			switch EntryReplyRules.verdict(reply, plain: true) {
			case .delivered(let status, let text):
				reports.append(EntryAttemptReport(domain: node.domain, transport: .httpIp, ok: true, latencyMs: reply.ms, failureKind: nil))
				return finish(ok: true, status: status, body: text, transport: .httpIp, failure: nil)
			case .businessAnswer(let status, let text):
				reports.append(EntryAttemptReport(domain: node.domain, transport: .httpIp, ok: false, latencyMs: nil, failureKind: .businessError))
				return finish(ok: false, status: status, body: text, transport: .httpIp, failure: .businessError)
			case .failed(let kind):
				reports.append(EntryAttemptReport(domain: node.domain, transport: .httpIp, ok: false, latencyMs: nil, failureKind: kind))
				lastFailure = kind
				if singleAttempt { return finish(ok: false, status: reply.status, body: "", transport: .httpIp, failure: kind) }
				if kind == .uncertain && !uncertainResend {
					return finish(ok: false, status: reply.status, body: "", transport: .httpIp, failure: kind)
				}
				fellBack = true
			}
		}

		let budget = left()
		guard budget > 0 else {
			return finish(ok: false, status: 0, body: "", transport: .httpsDomain, failure: lastFailure)
		}
		attempts += 1
		let reply = deps.tls(node.domain, "POST", "/post", body, budget, false, plainFirst ? nil : preopened)
		switch EntryReplyRules.verdict(reply, plain: false) {
		case .delivered(let status, let text):
			reports.append(EntryAttemptReport(domain: node.domain, transport: .httpsDomain, ok: true, latencyMs: reply.ms, failureKind: nil))
			return finish(ok: true, status: status, body: text, transport: .httpsDomain, failure: nil)
		case .businessAnswer(let status, let text):
			reports.append(EntryAttemptReport(domain: node.domain, transport: .httpsDomain, ok: false, latencyMs: nil, failureKind: .businessError))
			return finish(ok: false, status: status, body: text, transport: .httpsDomain, failure: .businessError)
		case .failed(let kind):
			reports.append(EntryAttemptReport(domain: node.domain, transport: .httpsDomain, ok: false, latencyMs: nil, failureKind: kind))
			return finish(ok: false, status: reply.status, body: "", transport: .httpsDomain, failure: kind)
		}
	}
}

/// Plain `http://<IP>/` addressing rules: IPv4 public unicast only.
enum EntryPlainAddress {
	/// Public unicast IPv4 only. Private, loopback, link-local, CGNAT, multicast, documentation and reserved ranges are refused.
	static func isPublicIPv4(_ ip: String) -> Bool {
		let octets = ip.split(separator: ".").compactMap { Int($0) }
		guard octets.count == 4 else { return false }
		let (a, b, c) = (octets[0], octets[1], octets[2])
		if a == 0 || a == 10 || a == 127 || a >= 224 { return false }
		if a == 100 && (64 ... 127).contains(b) { return false }
		if a == 169 && b == 254 { return false }
		if a == 172 && (16 ... 31).contains(b) { return false }
		if a == 192 && b == 168 { return false }
		if a == 192 && b == 0 && (c == 0 || c == 2) { return false }
		if a == 192 && b == 88 && c == 99 { return false }
		if a == 198 && (b == 18 || b == 19) { return false }
		if a == 198 && b == 51 && c == 100 { return false }
		if a == 203 && b == 0 && c == 113 { return false }
		return true
	}
}

/// Wire helpers: one request on one connection, classified by what reached the wire.
enum EntryWire {
	static let plainPort: NWEndpoint.Port = 80
	static let probeTimeout: TimeInterval = 2
	/// Connect cap of one plain-HTTP connection.
	static let plainConnectCap: TimeInterval = 2


	static func plainRequest(
		ip: String, method: String, path: String, body: Data?, timeout: TimeInterval,
		stopAfterStatusLine: Bool, preopened: NWConnection?, connectCap: TimeInterval
	) -> EntryWireReply {
		guard BeamioSiCipherPost.normalizeIp(ip) != nil, EntryPlainAddress.isPublicIPv4(ip) else {
			return EntryWireReply(status: 0, error: "invalid_origin")
		}
		let conn = preopened ?? plainConnection(ip: ip, timeout: connectCap)
		return exchange(on: conn, alreadyReady: preopened != nil, host: ip, method: method, path: path, body: body,
		                timeout: timeout, stopAfterStatusLine: stopAfterStatusLine,
		                connectDeadline: preopened == nil ? connectCap : nil)
	}

	static func tlsRequest(
		domain: String, method: String, path: String, body: Data?, timeout: TimeInterval,
		stopAfterStatusLine: Bool, preopened: NWConnection?
	) -> EntryWireReply {
		guard let target = BeamioSiCipherPost.Target(routeID: domain) else {
			return EntryWireReply(status: 0, error: "invalid_origin")
		}
		let conn = preopened ?? target.connection(timeout: timeout)
		return exchange(on: conn, alreadyReady: preopened != nil, host: target.host, method: method, path: path, body: body,
		                timeout: timeout, stopAfterStatusLine: stopAfterStatusLine)
	}

	/// A connection opened ahead of time for the warm pool. Nil when it is not ready in time.
	static func openConnection(transport: EntryTransport, ip: String, domain: String, timeout: TimeInterval) -> NWConnection? {
		let conn: NWConnection
		switch transport {
		case .httpIp:
			guard EntryPlainAddress.isPublicIPv4(ip) else { return nil }
			conn = plainConnection(ip: ip, timeout: timeout)
		case .httpsDomain:
			guard let target = BeamioSiCipherPost.Target(routeID: domain) else { return nil }
			conn = target.connection(timeout: timeout)
		}
		return waitReady(conn, timeout: timeout) ? conn : nil
	}

	static func plainConnection(ip: String, timeout: TimeInterval, keepalive: Bool = false) -> NWConnection {
		let tcp = NWProtocolTCP.Options()
		tcp.connectionTimeout = max(1, Int(timeout.rounded(.up)))
		tcp.noDelay = true
		tcp.enableKeepalive = keepalive
		if keepalive { tcp.keepaliveIdle = 30 }
		return NWConnection(to: .hostPort(host: NWEndpoint.Host(ip), port: plainPort), using: NWParameters(tls: nil, tcp: tcp))
	}

	private static func waitReady(_ conn: NWConnection, timeout: TimeInterval) -> Bool {
		let sem = DispatchSemaphore(value: 0)
		let flag = NSLock()
		var ok = false
		var signalled = false
		conn.stateUpdateHandler = { state in
			flag.lock(); defer { flag.unlock() }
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
		conn.start(queue: DispatchQueue(label: "beamio.entry.preopen"))
		_ = sem.wait(timeout: .now() + timeout)
		flag.lock(); let ready = ok; flag.unlock()
		if !ready { conn.cancel() }
		return ready
	}

	private final class Io {
		let lock = NSLock()
		var finished = false
		var connected = false
		var sent = false
		var status = 0
		var error = ""
		var contentType = ""
		var body = ""
		var buffer = Data()
	}

	/// One HTTP/1.1 exchange. Sets `connected` once the connection is ready and `sent` before the request is written.
	static func exchange(
		on connection: NWConnection, alreadyReady: Bool, host: String, method: String, path: String,
		body: Data?, timeout: TimeInterval, stopAfterStatusLine: Bool, connectDeadline: TimeInterval? = nil
	) -> EntryWireReply {
		let started = Date()
		var head = "\(method) \(path) HTTP/1.1\r\nHost: \(host)\r\nUser-Agent: BeamioShell/1\r\nAccept: */*\r\nConnection: close\r\n"
		if let body { head += "Content-Type: application/json\r\nContent-Length: \(body.count)\r\n" }
		head += "\r\n"
		var request = Data(head.utf8)
		if let body { request.append(body) }
		let io = Io()
		let sem = DispatchSemaphore(value: 0)

		func finish(status: Int, error: String) {
			io.lock.lock()
			if io.finished { io.lock.unlock(); return }
			io.finished = true
			io.status = status
			io.error = error
			if status > 0, let parsed = parseHead(io.buffer) {
				io.contentType = parsed.contentType
				io.body = parsed.body
			}
			io.lock.unlock()
			connection.cancel()
			sem.signal()
		}

		/// True when the reply is decided (and `finish` has run).
		func decide(isComplete: Bool) -> Bool {
			io.lock.lock()
			let data = io.buffer
			io.lock.unlock()
			guard let parsed = parseHead(data) else {
				if data.count > 64 * 1024 { finish(status: 0, error: "bad_response"); return true }
				return false
			}
			if (300 ..< 400).contains(parsed.status) {
				finish(status: parsed.status, error: "redirect")
				return true
			}
			if parsed.status == 101 {
				finish(status: parsed.status, error: "upgrade")
				return true
			}
			if stopAfterStatusLine || parsed.complete || isComplete {
				finish(status: parsed.status, error: "")
				return true
			}
			return false
		}

		func receiveLoop() {
			connection.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { data, _, isComplete, error in
				if let data, !data.isEmpty {
					io.lock.lock(); io.buffer.append(data); io.lock.unlock()
				}
				if decide(isComplete: isComplete || error != nil) { return }
				if let error { finish(status: 0, error: "recv:\(error)"); return }
				if isComplete { finish(status: 0, error: "closed_no_status"); return }
				receiveLoop()
			}
		}

		func sendRequest() {
			io.lock.lock(); io.sent = true; io.lock.unlock()
			connection.send(content: request, completion: .contentProcessed { error in
				if let error { finish(status: 0, error: "send:\(error)"); return }
				receiveLoop()
			})
		}

		connection.stateUpdateHandler = { state in
			switch state {
			case .ready:
				io.lock.lock(); io.connected = true; io.lock.unlock()
				if !alreadyReady { sendRequest() }
			case .failed(let error):
				finish(status: 0, error: "failed:\(error)")
			case .waiting(let error):
				finish(status: 0, error: "waiting:\(error)")
			default:
				break
			}
		}
		if alreadyReady {
			io.lock.lock(); io.connected = true; io.lock.unlock()
			sendRequest()
		} else {
			connection.start(queue: DispatchQueue(label: "beamio.entry.wire"))
			if let connectDeadline {
				// A connection that is not ready in time is abandoned: nothing was sent, so the caller may fall back.
				DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + connectDeadline) {
					io.lock.lock()
					let stalled = !io.connected && !io.finished
					io.lock.unlock()
					if stalled { finish(status: 0, error: "connect_timeout") }
				}
			}
		}

		if sem.wait(timeout: .now() + timeout + 0.5) == .timedOut {
			io.lock.lock()
			if !io.finished {
				io.finished = true
				io.status = 0
				io.error = "timeout"
			}
			io.lock.unlock()
			connection.cancel()
		}
		io.lock.lock()
		let reply = EntryWireReply(
			status: io.status, contentType: io.contentType, body: io.body, error: io.error,
			connected: io.connected, sent: io.sent,
			ms: Int(Date().timeIntervalSince(started) * 1000)
		)
		io.lock.unlock()
		return reply
	}

	private struct ParsedHead {
		var status: Int
		var contentType: String
		var body: String
		var complete: Bool
	}

	private static func parseHead(_ data: Data) -> ParsedHead? {
		guard let headerEnd = data.range(of: Data("\r\n\r\n".utf8)) else {
			guard let lineEnd = data.range(of: Data("\r\n".utf8)),
			      let line = String(data: data[..<lineEnd.lowerBound], encoding: .utf8),
			      let status = statusCode(line)
			else { return nil }
			return ParsedHead(status: status, contentType: "", body: "", complete: false)
		}
		guard let headText = String(data: data[..<headerEnd.lowerBound], encoding: .utf8) else { return nil }
		let lines = headText.components(separatedBy: "\r\n")
		guard let first = lines.first, let status = statusCode(first) else { return nil }
		var contentLength: Int?
		var chunked = false
		var contentType = ""
		for line in lines.dropFirst() {
			let lower = line.lowercased()
			if lower.hasPrefix("content-length:") {
				contentLength = Int(line.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces))
			} else if lower.hasPrefix("transfer-encoding:"), lower.contains("chunked") {
				chunked = true
			} else if lower.hasPrefix("content-type:") {
				contentType = String(line.dropFirst("content-type:".count)).trimmingCharacters(in: .whitespaces)
			}
		}
		let bodyData = data[headerEnd.upperBound...]
		var complete = false
		if status == 204 || status == 304 || (100 ..< 200).contains(status) {
			complete = true
		} else if let contentLength {
			complete = bodyData.count >= contentLength
		} else if chunked {
			complete = bodyData.suffix(5) == Data("0\r\n\r\n".utf8)
		}
		let text = chunked ? decodeChunked(Data(bodyData)) : (String(data: bodyData.prefix(48_000), encoding: .utf8) ?? "")
		return ParsedHead(status: status, contentType: contentType, body: text, complete: complete)
	}

	private static func statusCode(_ line: String) -> Int? {
		let parts = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
		guard parts.count >= 2, parts[0].hasPrefix("HTTP/"), let code = Int(parts[1]) else { return nil }
		return code
	}

	private static func decodeChunked(_ data: Data) -> String {
		var out = Data()
		var rest = data[...]
		let crlf = Data("\r\n".utf8)
		while let lineEnd = rest.range(of: crlf) {
			let sizeLine = String(data: rest[..<lineEnd.lowerBound], encoding: .utf8) ?? ""
			let hex = sizeLine.split(separator: ";").first.map(String.init)?.trimmingCharacters(in: .whitespaces) ?? ""
			guard let size = Int(hex, radix: 16) else { break }
			let start = lineEnd.upperBound
			if size == 0 { break }
			guard rest.distance(from: start, to: rest.endIndex) >= size else {
				out.append(rest[start...])
				break
			}
			let end = rest.index(start, offsetBy: size)
			out.append(rest[start ..< end])
			let after = rest.index(end, offsetBy: min(2, rest.distance(from: end, to: rest.endIndex)))
			rest = rest[after...]
		}
		return String(data: out.prefix(48_000), encoding: .utf8) ?? ""
	}
}
