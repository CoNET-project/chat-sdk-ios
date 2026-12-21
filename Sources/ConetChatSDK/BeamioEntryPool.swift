import Foundation
import Network
#if canImport(UIKit)
import UIKit
#endif

/// How a roster entry is reached. `httpIp` is plain `http://<IP>/` on port 80; `httpsDomain` is `https://<domain>.conet.network/`.
public enum EntryTransport: Equatable {
	case httpIp
	case httpsDomain
}

/// Why one send to an entry did not get an answer from it.
public enum EntryFailureKind: Equatable {
	/// The connection was never established, so the request was not sent.
	case notSent
	/// The request body was written, then the connection timed out or dropped.
	case uncertain
	/// The entry answered with a 3xx. Not followed.
	case redirect
	/// A 2xx that is HTML, or a non-JSON 4xx/5xx over plain HTTP: a network in the middle answered.
	case intercepted
	/// A non-JSON 4xx/5xx over HTTPS.
	case httpError
	/// The entry answered with a JSON business reply (`ok` false, or a JSON 4xx/5xx). Not a transport failure.
	case businessError
}

/// Why `acquire` returned no entry.
public enum EntryUnavailableReason: Equatable {
	case rosterEmpty
	case allExcluded
	case allUnreachable
}

/// Options for `BeamioEntryPool.acquire`.
public struct EntryAcquireRequest: Equatable {
	/// Only these domains may be returned. `nil` means every roster domain.
	public var allowedDomains: Set<String>?
	public var excludeDomains: Set<String>
	public var excludeIps: Set<String>
	/// `false`: look only at the warm pool, make no network call.
	public var liveProbe: Bool

	public init(
		allowedDomains: Set<String>? = nil,
		excludeDomains: Set<String> = [],
		excludeIps: Set<String> = [],
		liveProbe: Bool = true
	) {
		self.allowedDomains = allowedDomains
		self.excludeDomains = excludeDomains
		self.excludeIps = excludeIps
		self.liveProbe = liveProbe
	}
}

/// One checked roster entry handed to a caller.
public struct EntryNode: Equatable {
	public var ip: String
	public var domain: String
	public var armoredPublicKey: String
	public var transport: EntryTransport
	public var latencyMs: Int

	public init(ip: String, domain: String, armoredPublicKey: String, transport: EntryTransport, latencyMs: Int) {
		self.ip = ip
		self.domain = domain
		self.armoredPublicKey = armoredPublicKey
		self.transport = transport
		self.latencyMs = latencyMs
	}
}

/// Exactly one of `entry` and `reason` is non-nil.
public struct EntryAcquireResult: Equatable {
	public var entry: EntryNode?
	public var reason: EntryUnavailableReason?

	public init(entry: EntryNode?, reason: EntryUnavailableReason?) {
		self.entry = entry
		self.reason = reason
	}
}

/// A caller's report on one send, so the pool can update the entry.
public struct EntryOutcomeReport: Equatable {
	public var domain: String
	public var transport: EntryTransport
	public var ok: Bool
	public var latencyMs: Int?
	public var failureKind: EntryFailureKind?

	public init(domain: String, transport: EntryTransport, ok: Bool, latencyMs: Int? = nil, failureKind: EntryFailureKind? = nil) {
		self.domain = domain
		self.transport = transport
		self.ok = ok
		self.latencyMs = latencyMs
		self.failureKind = failureKind
	}
}

/// Warm entry pool for roster entries (`BeamioSiCipherPost.post` and the voice relay picks).
///
/// Keeps up to eight roster entries that answered a probe lately (plain `GET http://<IP>/` first, then
/// `GET https://<domain>.conet.network/`), so a caller takes a checked entry at once instead of probing first.
/// Each pick is random and avoids the last few picks. Up to two connections to warm entries are opened ahead of
/// time, matched to each entry's current transport.
///
/// Runs only while the SDK is active: app in the foreground, or a hold from the shell (ringing, dialing, in a
/// call, push wake). Nothing runs in the background otherwise. Probes are bare `GET /`: no wallet, no signature,
/// no identity, no call data.
public final class BeamioEntryPool {
	public static let shared = BeamioEntryPool()

	struct Entry {
		var ip: String
		var domain: String
		var transport: EntryTransport
		var latencyMs: Int
		var checkedAt: Date
	}

	private struct Hot {
		var conn: NWConnection
		var openedAt: Date
		var transport: EntryTransport
	}

	typealias Row = BeamioChatPgpKeychain.SiNode

	// Tunables for the node pool.
	static let targetReady = 8
	static let hotTarget = 2
	static let tickInterval: TimeInterval = 15
	static let maxLatencyMs = 1500
	static let probeTimeout: TimeInterval = 2
	static let entryMaxAge: TimeInterval = 90
	static let hotMaxAge: TimeInterval = 15
	static let recentAvoid = 3
	static let probeBatch = 6
	/// The 30-minute cache of the previous version. Removed on first launch of this version.
	private static let legacyCacheKey = "conet.entryPool.cache.v1"

	private let lock = NSLock()
	private let queue = DispatchQueue(label: "beamio.entrypool")
	private let deps: EntryPoolDependencies
	private let book = EntryTransportBook()
	private var ready: [String: Entry] = [:]
	private var recent: [String] = []
	private var hot: [String: Hot] = [:]
	private var foreground = false
	private var holds = Set<String>()
	private var timer: DispatchSourceTimer?
	private var tickRunning = false
	private var tickAgain = false
	private var pathMonitor: NWPathMonitor?
	private var lastPathKey: String?
	/// Network path state from the monitor (live `networkUp`).
	private var pathSatisfied = true
	/// Bumped on every network reset; probe results from an older generation are not written back.
	private var generation = 0
	/// A warm-up round is queued or running.
	private var warmPending = false
	/// A forced round (network change) arrived while a round was pending: run one more after it.
	private var warmAgain = false
	/// Last effective transport per domain, and the epoch counter that moves when it changes.
	private var epochState: [String: EntryTransport] = [:]
	private var epochs: [String: Int] = [:]
	/// Roster rows of one roster version, with the first row per domain and per IP (rebuilt when the version moves).
	private struct RosterIndex {
		let version: Int
		let rows: [Row]
		let byDomain: [String: Row]
		let byIp: [String: Row]
	}
	private var rosterIndex: RosterIndex?

	private init() {
		deps = .live
		BeamioDefaults.standard.removeObject(forKey: Self.legacyCacheKey)
		#if canImport(UIKit)
		let center = NotificationCenter.default
		center.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: nil) { [weak self] _ in
			self?.setForeground(true)
		}
		center.addObserver(forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: nil) { [weak self] _ in
			self?.setForeground(false)
		}
		DispatchQueue.main.async { [weak self] in
			self?.setForeground(UIApplication.shared.applicationState != .background)
		}
		#endif
		startPathMonitor()
	}

	/// An isolated pool with an injected clock, roster and wire. Starts no observers and no timer.
	init(dependencies: EntryPoolDependencies) {
		deps = dependencies
		if deps.monitorNetwork { startPathMonitor() }
	}

	var dependencies: EntryPoolDependencies { deps }

	/// Whether the network check reports a satisfied path.
	var isNetworkUp: Bool { deps.networkUp() }

	/// The monitor's latest path state. Read by the live dependencies.
	var pathIsSatisfied: Bool {
		lock.lock(); defer { lock.unlock() }
		return pathSatisfied
	}

	/// Per-domain transport epoch. It moves when the transport used for the entry changes between two
	/// reads; the voice pool restarts its latency samples when it moves. Read lazily, like the Android pool.
	func transportEpoch(for domain: String) -> Int {
		let now = deps.clock()
		guard let row = indexedRoster().byDomain[domain] else {
			lock.lock(); defer { lock.unlock() }
			return epochs[domain] ?? 0
		}
		let degraded = !deps.tableVerified() || Self.isIPv6(row.ip) || book.isDegraded(row.ip, now: now)
		lock.lock(); defer { lock.unlock() }
		let effective: EntryTransport = degraded ? .httpsDomain : (ready[row.ip]?.transport ?? .httpIp)
		if let previous = epochState[domain], previous != effective {
			epochs[domain, default: 0] += 1
		}
		epochState[domain] = effective
		return epochs[domain] ?? 0
	}

	/// The usable roster rows and their lookups. The roster is read and normalized only when its version moves.
	private func indexedRoster() -> RosterIndex {
		let version = deps.rosterVersion()
		lock.lock()
		if let index = rosterIndex, index.version == version {
			lock.unlock()
			return index
		}
		lock.unlock()
		let rows = usableRows(deps.roster())
		var byDomain: [String: Row] = [:]
		var byIp: [String: Row] = [:]
		for row in rows {
			if byDomain[row.domain] == nil { byDomain[row.domain] = row }
			if byIp[row.ip] == nil { byIp[row.ip] = row }
		}
		let index = RosterIndex(version: version, rows: rows, byDomain: byDomain, byIp: byIp)
		// An index of an empty roster is not kept: the roster may not be readable yet, so the next call reads it again.
		if !rows.isEmpty {
			lock.lock()
			rosterIndex = index
			lock.unlock()
		}
		return index
	}

	/// IPv6 entries are reached over https only (plain HTTP addresses IPv4 only).
	static func isIPv6(_ ip: String) -> Bool { ip.contains(":") }

	/// A network path update. A change clears the warm set and the degrade marks; a satisfied path
	/// warms again at once, a path that is down makes no probe.
	func handlePathChange(satisfied: Bool, key: String) {
		lock.lock()
		let first = lastPathKey == nil
		let changed = lastPathKey != key
		lastPathKey = key
		pathSatisfied = satisfied
		lock.unlock()
		guard changed else { return }
		// The first observation only records the state: nothing was warmed under another path yet.
		if first && satisfied { return }
		resetNetworkState()
		if satisfied { requestWarm(force: true) }
	}

	// MARK: - Activity

	/// True while warming runs (foreground or any hold).
	public var isActive: Bool {
		lock.lock()
		defer { lock.unlock() }
		return foreground || !holds.isEmpty
	}

	/// Keep warming while `reason` holds (e.g. `"call"`, `"incomingCall"`).
	public func hold(_ reason: String) {
		lock.lock()
		let inserted = holds.insert(reason).inserted
		lock.unlock()
		if inserted { activityChanged() }
	}

	public func release(_ reason: String) {
		lock.lock()
		let removed = holds.remove(reason) != nil
		lock.unlock()
		if removed { activityChanged() }
	}

	/// Refresh now (push wake, node table change). No-op while inactive.
	public func warmNow() {
		requestWarm(force: false)
	}

	/// One round is queued or running: a further plain request is dropped, a forced one queues one more round.
	private func requestWarm(force: Bool) {
		lock.lock()
		if warmPending {
			if force { warmAgain = true }
			lock.unlock()
			return
		}
		warmPending = true
		lock.unlock()
		queue.async { [weak self] in self?.runWarmRound() }
	}

	private func runWarmRound() {
		tick()
		lock.lock()
		let again = warmAgain
		warmAgain = false
		warmPending = again
		lock.unlock()
		if again { queue.async { [weak self] in self?.runWarmRound() } }
	}

	/// Current generation; a probe result is written back only while its generation is still current.
	private func isCurrentGeneration(_ gen: Int) -> Bool {
		lock.lock(); defer { lock.unlock() }
		return generation == gen
	}

	private func setForeground(_ on: Bool) {
		lock.lock()
		let changed = foreground != on
		foreground = on
		lock.unlock()
		if changed { activityChanged() }
	}

	private func activityChanged() {
		queue.async { [weak self] in
			guard let self else { return }
			if self.isActive {
				if self.timer == nil {
					let t = DispatchSource.makeTimerSource(queue: self.queue)
					t.schedule(deadline: .now(), repeating: Self.tickInterval, leeway: .seconds(2))
					t.setEventHandler { [weak self] in self?.requestWarm(force: false) }
					self.timer = t
					t.resume()
				}
			} else {
				self.timer?.cancel()
				self.timer = nil
				self.closeAllHot()
			}
		}
	}

	/// Network path changed: clear degrade and unavailable marks, drop the warm set, and warm again at once.
	private func startPathMonitor() {
		guard deps.monitorNetwork else { return }
		let monitor = NWPathMonitor()
		monitor.pathUpdateHandler = { [weak self] path in
			guard let self else { return }
			let key = "\(path.status)|" + path.availableInterfaces.map { "\($0.type)" }.joined(separator: ",")
			self.handlePathChange(satisfied: path.status == .satisfied, key: key)
		}
		monitor.start(queue: DispatchQueue(label: "beamio.entrypool.path"))
		pathMonitor = monitor
	}

	/// Clears the transport state, the warm set and the pre-opened connections (network switch).
	func resetNetworkState() {
		book.reset()
		lock.lock()
		generation += 1
		ready.removeAll()
		let conns = hot.values.map(\.conn)
		hot.removeAll()
		lock.unlock()
		conns.forEach { $0.cancel() }
	}

	// MARK: - Use

	/// Compatibility: a checked IP inside `allowed` and outside `excluding`, with its pre-opened connection when one is ready.
	func take(allowed: Set<String>, excluding: Set<String>) -> (ip: String, conn: NWConnection?)? {
		let rows = rowsOf(ips: allowed)
		guard let entry = acquireInternal(EntryAcquireRequest(excludeIps: excluding), roster: rows).entry else { return nil }
		let conn = takeHot(ip: entry.ip, transport: entry.transport)
		warmNow()
		return (entry.ip, conn)
	}

	/// A warm IP inside `allowed`, outside `excluding`, for callers that open their own connection. Never probes.
	public func pickIp(allowed: Set<String>, excluding: Set<String>) -> String? {
		let rows = rowsOf(ips: allowed)
		return acquireInternal(EntryAcquireRequest(excludeIps: excluding, liveProbe: false), roster: rows).entry?.ip
	}

	/// Returns one checked entry that matches `request`, or the reason none is available. Blocks while it probes.
	/// Never returns an unprobed, expired or cached entry.
	public func acquire(_ request: EntryAcquireRequest) -> EntryAcquireResult {
		acquireInternal(request, roster: nil)
	}

	/// Records one send's outcome. HTTP failures degrade the entry; HTTPS failures remove it for 120 s.
	public func reportOutcome(_ report: EntryOutcomeReport) {
		applyOutcome(domain: report.domain, transport: report.transport, ok: report.ok,
		             latencyMs: report.latencyMs, failureKind: report.failureKind)
	}

	/// Records one attempt the sender reported, with its media-frame mark (`EntryAttemptReport.mediaFrame`).
	func reportAttempt(_ report: EntryAttemptReport) {
		applyOutcome(domain: report.domain, transport: report.transport, ok: report.ok,
		             latencyMs: report.latencyMs, failureKind: report.failureKind, mediaFrame: report.mediaFrame)
	}

	/// IPs that answered a probe lately (within 90 s).
	public func warmIps() -> Set<String> {
		lock.lock()
		defer { lock.unlock() }
		let now = deps.clock()
		return Set(ready.values.filter { now.timeIntervalSince($0.checkedAt) < Self.entryMaxAge }.map(\.ip))
	}

	/// A send through `ip` failed over https: remove it for 120 s.
	public func reportFailure(ip: String) {
		guard let row = indexedRoster().byIp[ip] else { return }
		applyOutcome(domain: row.domain, transport: .httpsDomain, ok: false, latencyMs: nil, failureKind: nil)
	}

	/// Node table changed: removed IPs leave the pool now; new ones are probed first.
	public func nodesChanged(removed: Set<String>) {
		lock.lock()
		var dropped: [NWConnection] = []
		for ip in removed {
			ready.removeValue(forKey: ip)
			if let h = hot.removeValue(forKey: ip) { dropped.append(h.conn) }
		}
		lock.unlock()
		dropped.forEach { $0.cancel() }
		warmNow()
	}

	/// For logs: warm entries and open connections.
	public var stats: (ready: Int, hot: Int) {
		lock.lock()
		defer { lock.unlock() }
		return (ready.count, hot.count)
	}

	/// The pre-opened connection for `ip`, when it matches the transport and is still fresh. Other connections are closed.
	func takeHot(ip: String, transport: EntryTransport) -> NWConnection? {
		lock.lock()
		let h = hot.removeValue(forKey: ip)
		lock.unlock()
		guard let h else { return nil }
		let now = deps.clock()
		guard h.transport == transport, h.conn.state == .ready, now.timeIntervalSince(h.openedAt) < Self.hotMaxAge else {
			h.conn.cancel()
			return nil
		}
		return h.conn
	}

	func isUnavailable(ip: String) -> Bool {
		book.isUnavailable(ip, now: deps.clock())
	}

	/// The transport to use for `ip` now: https while degraded, else the probed transport (plain HTTP when not probed yet).
	func transportFor(ip: String) -> EntryTransport {
		lock.lock()
		let probed = ready[ip]?.transport
		lock.unlock()
		if !deps.tableVerified() || Self.isIPv6(ip) || book.isDegraded(ip, now: deps.clock()) { return .httpsDomain }
		return probed ?? .httpIp
	}

	// MARK: - Acquire

	/// The selection behind `acquire` and the legacy calls. `roster` overrides the table (callers that hold their own rows).
	func acquireInternal(_ request: EntryAcquireRequest, roster override: [Row]?) -> EntryAcquireResult {
		let now = deps.clock()
		let rows = override.map { usableRows($0) } ?? indexedRoster().rows
		guard !rows.isEmpty else { return EntryAcquireResult(entry: nil, reason: .rosterEmpty) }
		let candidates = rows.filter { row in
			if let allowed = request.allowedDomains, !allowed.contains(row.domain) { return false }
			return !request.excludeDomains.contains(row.domain) && !request.excludeIps.contains(row.ip)
		}
		guard !candidates.isEmpty else { return EntryAcquireResult(entry: nil, reason: .allExcluded) }
		let live = candidates.filter { !book.isUnavailable($0.ip, now: now) }

		// The warm pool first: checked within 90 s, random, not one of the last few picks.
		lock.lock()
		let warm: [(row: Row, entry: Entry)] = live.compactMap { row in
			guard let e = ready[row.ip], now.timeIntervalSince(e.checkedAt) < Self.entryMaxAge else { return nil }
			return (row, e)
		}
		let picked = pickWarmLocked(warm)
		lock.unlock()
		if let picked {
			return EntryAcquireResult(entry: entryNode(picked.row, picked.entry, now: now), reason: nil)
		}
		guard request.liveProbe else {
			warmNow()
			return EntryAcquireResult(entry: nil, reason: .allUnreachable)
		}
		guard !live.isEmpty else { return EntryAcquireResult(entry: nil, reason: .allUnreachable) }
		let batch = Array(live.shuffled().prefix(Self.probeBatch))
		return probeFirst(batch)
	}

	private func pickWarmLocked(_ warm: [(row: Row, entry: Entry)]) -> (row: Row, entry: Entry)? {
		guard !warm.isEmpty else { return nil }
		let fresh = warm.filter { !recent.contains($0.row.ip) }
		let pool = fresh.isEmpty ? warm : fresh
		guard let picked = pool.randomElement() else { return nil }
		recent.append(picked.row.ip)
		if recent.count > Self.recentAvoid { recent.removeFirst(recent.count - Self.recentAvoid) }
		return picked
	}

	/// The transport a caller must use now: https while the entry is degraded, else the probed transport.
	private func entryNode(_ row: Row, _ entry: Entry, now: Date) -> EntryNode {
		let degraded = !deps.tableVerified() || Self.isIPv6(row.ip) || book.isDegraded(row.ip, now: now)
		return EntryNode(
			ip: row.ip, domain: row.domain, armoredPublicKey: row.armoredPublicKey,
			transport: degraded ? .httpsDomain : entry.transport, latencyMs: entry.latencyMs
		)
	}

	/// Probes `batch` in parallel. Returns at the first pass; the rest keep running and enter the pool when they pass.
	private func probeFirst(_ batch: [Row]) -> EntryAcquireResult {
		let first = DispatchSemaphore(value: 0)
		let all = DispatchGroup()
		let gate = NSLock()
		var winner: EntryNode?
		let gen = currentGenerationValue()
		for row in batch {
			all.enter()
			DispatchQueue.global(qos: .utility).async { [self] in
				defer { all.leave() }
				guard let probed = probe(row, generation: gen) else { return }
				let (transport, ms) = probed
				let now = deps.clock()
				lock.lock()
				guard generation == gen else { lock.unlock(); return }
				ready[row.ip] = Entry(ip: row.ip, domain: row.domain, transport: transport, latencyMs: ms, checkedAt: now)
				lock.unlock()
				gate.lock()
				if winner == nil, isCurrentGeneration(gen) {
					winner = EntryNode(ip: row.ip, domain: row.domain, armoredPublicKey: row.armoredPublicKey, transport: transport, latencyMs: ms)
					first.signal()
				}
				gate.unlock()
			}
		}
		DispatchQueue.global(qos: .utility).async { all.wait(); first.signal() }
		_ = first.wait(timeout: .now() + Self.probeTimeout * 2 + 1.5)
		gate.lock()
		let got = winner
		gate.unlock()
		guard let got else { return EntryAcquireResult(entry: nil, reason: .allUnreachable) }
		lock.lock()
		recent.append(got.ip)
		if recent.count > Self.recentAvoid { recent.removeFirst(recent.count - Self.recentAvoid) }
		lock.unlock()
		return EntryAcquireResult(entry: got, reason: nil)
	}

	private func currentGenerationValue() -> Int {
		lock.lock(); defer { lock.unlock() }
		return generation
	}

	/// One probe: plain `GET http://<IP>/` (2 s) then `GET https://<domain>.conet.network/` (2 s). Both failing marks the
	/// entry unavailable, unless no network path is up or the network was reset while the probe ran.
	/// A plain answer over the latency cap ends the probe as a refusal (not retried over https, not marked).
	private func probe(_ row: Row, generation gen: Int) -> (EntryTransport, Int)? {
		// Without the table marker no plain address is touched: only the https domain is probed.
		// IPv6 addresses are never probed over plain HTTP.
		if deps.tableVerified(), !Self.isIPv6(row.ip) {
			let plain = deps.plain(row.ip, "GET", "/", nil, Self.probeTimeout, true, nil, Self.probeTimeout)
			if EntryReplyRules.probePasses(plain, plain: true) {
				return plain.ms <= Self.maxLatencyMs ? (.httpIp, plain.ms) : nil
			}
		}
		let https = deps.tls(row.domain, "GET", "/", nil, Self.probeTimeout, true, nil)
		if EntryReplyRules.probePasses(https, plain: false) {
			return https.ms <= Self.maxLatencyMs ? (.httpsDomain, https.ms) : nil
		}
		if deps.networkUp(), isCurrentGeneration(gen) {
			book.markUnavailable(row.ip, now: deps.clock())
		}
		return nil
	}

	// MARK: - Outcomes

	private func applyOutcome(
		domain: String, transport: EntryTransport, ok: Bool, latencyMs: Int?, failureKind: EntryFailureKind?, mediaFrame: Bool = false
	) {
		guard let row = indexedRoster().byDomain[domain] else { return }
		let now = deps.clock()
		if !ok {
			if failureKind == .businessError { return }
			// One media frame (a single attempt within the media budget) that timed out (uncertain) is no verdict on the entry:
			// no plain degrade, no pending plain mark that a later https success could count toward the global rule, and no
			// 120 s removal. Interception, redirect and not-sent keep their rules, and so does every other attempt.
			let mediaTimeout = mediaFrame && failureKind == .uncertain
			switch transport {
			case .httpIp:
				if mediaTimeout { return }
				book.httpFailed(row.ip, now: now)
			case .httpsDomain:
				if mediaTimeout {
					// Short cooldown only: the node stays in the warm and hot pools.
					book.mediaCooldown(row.ip, now: now)
					return
				}
				book.httpsFailed(row.ip, now: now)
				lock.lock()
				ready.removeValue(forKey: row.ip)
				let h = hot.removeValue(forKey: row.ip)
				lock.unlock()
				h?.conn.cancel()
			}
			return
		}
		if transport == .httpsDomain { book.httpsSucceeded(row.ip, now: now) }
		if let latencyMs {
			lock.lock()
			if var e = ready[row.ip] {
				e.latencyMs = latencyMs
				ready[row.ip] = e
			}
			lock.unlock()
		}
	}

	// MARK: - Refresh

	/// Usable rows: a public key, a valid route label, and one row per IP.
	private func usableRows(_ rows: [Row]) -> [Row] {
		var seen = Set<String>()
		return rows.compactMap { node -> Row? in
			guard let ip = BeamioSiCipherPost.normalizeIp(node.ip),
			      !node.armoredPublicKey.isEmpty,
			      BeamioConetOrigin.relayURL(routeID: node.domain) != nil,
			      seen.insert(ip).inserted
			else { return nil }
			return Row(ip: ip, domain: node.domain, region: node.region, armoredPublicKey: node.armoredPublicKey)
		}
	}

	private func rowsOf(ips: Set<String>) -> [Row] {
		indexedRoster().rows.filter { ips.contains($0.ip) }
	}

	/// On `queue`. Probes run in parallel, at most `probeBatch` per round.
	private func tick() {
		guard isActive else { return }
		// The node table check rides on the same activity (no polling while inactive).
		BeamioGuardianNodeWatch.shared.tick()
		// No path, no probe: a probe would fail for the network, not for the entry.
		guard deps.networkUp() else { return }
		if tickRunning {
			tickAgain = true
			return
		}
		tickRunning = true
		defer {
			tickRunning = false
			if tickAgain {
				tickAgain = false
				queue.async { [weak self] in self?.tick() }
			}
		}

		let rows = indexedRoster().rows
		let rosterIps = Set(rows.map(\.ip))
		let now = deps.clock()

		// Drop entries that left the roster; re-probe old ones; rotate the oldest once the set is full.
		lock.lock()
		for ip in ready.keys where !rosterIps.contains(ip) { ready.removeValue(forKey: ip) }
		var stale = ready.values.filter { now.timeIntervalSince($0.checkedAt) > Self.entryMaxAge }.map(\.ip)
		if ready.count >= Self.targetReady, let oldest = ready.values.min(by: { $0.checkedAt < $1.checkedAt }) {
			ready.removeValue(forKey: oldest.ip)
			stale.removeAll { $0 == oldest.ip }
		}
		let have = Set(ready.keys)
		lock.unlock()

		let need = max(0, Self.targetReady - have.count + stale.count)
		let fresh = rows.filter { !have.contains($0.ip) && !book.isUnavailable($0.ip, now: now) }.shuffled().prefix(need + 2)
		let staleRows = rows.filter { stale.contains($0.ip) }
		let batch = Array((staleRows + fresh).prefix(Self.probeBatch))
		let gen = currentGenerationValue()
		let results = probeAll(batch, generation: gen)

		lock.lock()
		guard generation == gen else {
			lock.unlock()
			refreshHot()
			return
		}
		for (row, result) in results {
			if let probed = result {
				ready[row.ip] = Entry(ip: row.ip, domain: row.domain, transport: probed.0, latencyMs: probed.1, checkedAt: deps.clock())
			} else {
				ready.removeValue(forKey: row.ip)
			}
		}
		// Keep at most the target, fastest first.
		if ready.count > Self.targetReady {
			let keep = Set(ready.values.sorted { $0.latencyMs < $1.latencyMs }.prefix(Self.targetReady).map(\.ip))
			ready = ready.filter { keep.contains($0.key) }
		}
		lock.unlock()

		refreshHot()
	}

	private func probeAll(_ batch: [Row], generation gen: Int) -> [(Row, (EntryTransport, Int)?)] {
		guard !batch.isEmpty else { return [] }
		let group = DispatchGroup()
		let gate = NSLock()
		var out: [(Row, (EntryTransport, Int)?)] = []
		for row in batch {
			group.enter()
			DispatchQueue.global(qos: .utility).async { [self] in
				let result = probe(row, generation: gen)
				gate.lock(); out.append((row, result)); gate.unlock()
				group.leave()
			}
		}
		_ = group.wait(timeout: .now() + Self.probeTimeout * 2 + 1.5)
		gate.lock(); defer { gate.unlock() }
		return out
	}

	/// Retires stale pre-opened connections and opens up to `hotTarget` for warm entries, matched to their transport.
	private func refreshHot() {
		let now = deps.clock()
		lock.lock()
		var retired: [NWConnection] = []
		for (ip, h) in hot {
			let entry = ready[ip]
			let transport = entry.map { entryTransportNow($0, now: now) }
			if now.timeIntervalSince(h.openedAt) > Self.hotMaxAge || h.conn.state != .ready || entry == nil || transport != h.transport {
				retired.append(h.conn)
				hot.removeValue(forKey: ip)
			}
		}
		let openCount = Self.hotTarget - hot.count
		let candidates = ready.values.filter { hot[$0.ip] == nil && !recent.contains($0.ip) }.shuffled()
		lock.unlock()
		retired.forEach { $0.cancel() }

		guard isActive, openCount > 0 else { return }
		for entry in candidates.prefix(openCount) {
			let transport = entryTransportNow(entry, now: now)
			guard let conn = deps.openHot(transport, entry.ip, entry.domain, Self.probeTimeout) else { continue }
			lock.lock()
			if isActiveLocked() {
				hot[entry.ip] = Hot(conn: conn, openedAt: deps.clock(), transport: transport)
				lock.unlock()
			} else {
				lock.unlock()
				conn.cancel()
			}
		}
	}

	private func entryTransportNow(_ entry: Entry, now: Date) -> EntryTransport {
		if !deps.tableVerified() || Self.isIPv6(entry.ip) || book.isDegraded(entry.ip, now: now) { return .httpsDomain }
		return entry.transport
	}

	private func isActiveLocked() -> Bool { foreground || !holds.isEmpty }

	private func closeAllHot() {
		lock.lock()
		let conns = hot.values.map(\.conn)
		hot.removeAll()
		lock.unlock()
		conns.forEach { $0.cancel() }
	}
}
