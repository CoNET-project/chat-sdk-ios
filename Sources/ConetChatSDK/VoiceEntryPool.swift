import Foundation

/// Per-call entry pool for media frames (A-1 + C1/C1a/C1b). Distinct from
/// `BeamioEntryPool` (warm GET pool for one-shot POSTs). Media uplink remains
/// host-owned; hosts may adopt this pool without changing the bridge or wire format.
///
/// Every frame still goes through a random entry, but only among a few entries
/// picked at random for this call whose post times are close to the fastest.
/// A new call picks a new set; the set is thrown away when the call ends.

/// Post-time samples an entry needs before it is judged.
public let ENTRY_BAND_MIN_SAMPLES = 3
/**
 Kept: average ≤ fastest × ratio + slack. Narrower than one 80 ms frame, so
 frames on different band entries rarely overtake each other.
 */
public let ENTRY_BAND_RATIO = 1.0
public let ENTRY_BAND_SLACK_MS = 50
/// Never fewer than this many entries in the band.
public let ENTRY_BAND_MIN_KEEP = 2
/// Look for more candidates until this many are close to the fastest.
public let ENTRY_BAND_WANT = 3
/// One pick in this many measures a not-yet-measured candidate.
public let ENTRY_BAND_PROBE_EVERY = 8
/// Entries tried at the start of a call (and refilled to).
public let ENTRY_POOL_TARGET = 6
/// Candidates tried per call at most while looking for close entries.
public let ENTRY_POOL_MAX_TRIED = 12
/// Cool a transport-failed entry for this many ms (do not pick; do not drop yet).
public let ENTRY_TRANSPORT_COOLDOWN_MS: Int64 = 3_000
/// Drop an entry only after this many counted transport fails in one call.
public let ENTRY_TRANSPORT_FAIL_LIMIT = 3
/// At most this many POSTs per entry per rolling second in one call.
public let ENTRY_MAX_POSTS_PER_SEC = 15
/// After the per-call try budget, fewer usable entries than this switches to full-table random.
public let ENTRY_FALLBACK_MIN_AVAILABLE = 2

private let ENTRY_POOL_MIN = 3
private let EWMA_KEEP = 0.7

/// C1b dynamic band floor: max(2, ceil(callPostsPerSec / 15)).
/// Rate is the call-wide POST count in the last wall-clock second.
func entryRateBandMinKeep(callPostsPerSec: Int) -> Int {
	let rate = max(0, callPostsPerSec)
	let need = Int(ceil(Double(rate) / Double(ENTRY_MAX_POSTS_PER_SEC)))
	return max(ENTRY_BAND_MIN_KEEP, need)
}

/// Entry that carries a domain identity (IP or roster key).
public protocol VoiceEntryNode {
	func domain() -> String
}

/// Entries allowed to carry the next frame. `pickIndex` counts picks in this call.
/// Warm-up (first target × min-samples picks, or fewer than two measured): all.
func entryLatencyBand(
	_ entries: [String],
	ewma: [String: Double],
	samples: [String: Int],
	pickIndex: Int,
	poolTarget: Int = ENTRY_POOL_TARGET
) -> [String] {
	if entries.count <= ENTRY_BAND_MIN_KEEP { return entries }
	let measured = entries.filter { (samples[$0] ?? 0) >= ENTRY_BAND_MIN_SAMPLES }
	if pickIndex < poolTarget * ENTRY_BAND_MIN_SAMPLES || measured.count < ENTRY_BAND_MIN_KEEP {
		return entries
	}
	let group = closeGroup(measured, ewma: ewma)
	let keep = group.count >= ENTRY_BAND_MIN_KEEP
		? group
		: sortedByTime(measured, ewma: ewma).prefix(ENTRY_BAND_MIN_KEEP).map { $0 }
	let unmeasured = entries.filter { (samples[$0] ?? 0) < ENTRY_BAND_MIN_SAMPLES }
	if !unmeasured.isEmpty, pickIndex % ENTRY_BAND_PROBE_EVERY == ENTRY_BAND_PROBE_EVERY - 1 {
		return [unmeasured[(pickIndex / ENTRY_BAND_PROBE_EVERY) % unmeasured.count]]
	}
	return keep
}

private func sortedByTime(_ entries: [String], ewma: [String: Double]) -> [String] {
	entries.sorted { (ewma[$0] ?? .infinity) < (ewma[$1] ?? .infinity) }
}

/// The fastest group of entries whose times lie within the band of its first
/// (fastest) member and that has at least two members; else the fastest alone.
/// A lone fast entry does not pull a much slower partner into the band.
private func closeGroup(_ measured: [String], ewma: [String: Double]) -> [String] {
	let sorted = sortedByTime(measured, ewma: ewma)
	for i in sorted.indices {
		let anchor = ewma[sorted[i]] ?? .infinity
		let limit = anchor * ENTRY_BAND_RATIO + Double(ENTRY_BAND_SLACK_MS)
		let group = Array(sorted.dropFirst(i)).filter { (ewma[$0] ?? .infinity) <= limit }
		if group.count >= ENTRY_BAND_MIN_KEEP { return group }
	}
	return Array(sorted.prefix(1))
}

/// Measured entries in the band (the close group; one entry when none pairs up).
func entriesCloseToFastest(
	_ entries: [String],
	ewma: [String: Double],
	samples: [String: Int]
) -> [String] {
	let measured = entries.filter { (samples[$0] ?? 0) >= ENTRY_BAND_MIN_SAMPLES }
	if measured.isEmpty { return [] }
	return closeGroup(measured, ewma: ewma)
}

/// Random member of `band`, not `last` when there is a choice.
func pickFromBand(
	_ band: [String],
	last: String?,
	random: () -> Double = { Double.random(in: 0..<1) }
) -> String? {
	if band.isEmpty { return nil }
	let choices = (band.count > 1 && last != nil) ? band.filter { $0 != last } : band
	let list = choices.isEmpty ? band : choices
	let idx = min(list.count - 1, Int(floor(random() * Double(list.count))))
	return list[max(0, idx)]
}

/// Per-call entry pool for media frames. Holds no state beyond the call.
///
/// `pickCandidates` returns random candidates, none in `exclude` (the SDK's
/// healthy-entry picker). Synchronous so unit tests need no concurrency;
/// hosts may wrap a network picker on a background thread.
public final class VoiceEntryPool<N: VoiceEntryNode> {
	private let lock = NSLock()
	private var nodes: [N] = []
	private var ewma: [String: Double] = [:]
	private var samples: [String: Int] = [:]
	private var dropped = Set<String>()
	private var last: String?
	private var pickIndex = 0
	private var tried = 0
	private var refilling = false
	/// C1a: cool-until wall ms per domain.
	private var coolUntilMs: [String: Int64] = [:]
	/// C1a: counted transport fails (only when same frame had another success).
	private var transportFailCount: [String: Int] = [:]
	/// C1b: recent POST timestamps (ms) per domain for the rolling 1 s window.
	private var recentPostMs: [String: [Int64]] = [:]
	/// C1b: call-wide POST timestamps (ms) for the rolling 1 s window (band floor).
	private var callPostMs: [Int64] = []
	/// When usable entries stay below 2 after the 12-slot budget, fall back to full-table random.
	private var fallbackRandom = false

	private let pickCandidates: (_ count: Int, _ exclude: Set<String>) -> [N]
	private let random: () -> Double
	/// Transport epoch of a domain. The default reads the shared entry pool.
	internal var transportEpochOf: (String) -> Int = { BeamioEntryPool.shared.transportEpoch(for: $0) }
	/// Last epoch seen per domain; a change restarts that domain's latency samples.
	private var epochTracker = TransportEpochTracker()

	public init(
		pickCandidates: @escaping (_ count: Int, _ exclude: Set<String>) -> [N],
		random: @escaping () -> Double = { Double.random(in: 0..<1) }
	) {
		self.pickCandidates = pickCandidates
		self.random = random
	}

	public var size: Int {
		lock.lock(); defer { lock.unlock() }
		return nodes.count
	}

	/// Entry for the next frame; never one in `exclude` (relay, mailboxes, already tried).
	/// Pass `nowMs` so cool-down and C1b rate windows match wall time (defaults to Date).
	public func next(exclude: Set<String>, nowMs: Int64? = nil) -> N? {
		let now = nowMs ?? Int64(Date().timeIntervalSince1970 * 1000)
		lock.lock()
		for node in nodes { syncTransportEpochLocked(node.domain()) }
		var usable = usableNodesLocked(exclude: exclude, nowMs: now)
		if usable.count < ENTRY_FALLBACK_MIN_AVAILABLE, tried >= ENTRY_POOL_MAX_TRIED {
			fallbackRandom = true
		}
		let useFallback = fallbackRandom
		let needMin = !useFallback && usable.count < ENTRY_POOL_MIN
		let needCloser = !useFallback && !needMin && needsCloserEntriesLocked(exclude: exclude)
		lock.unlock()

		if useFallback {
			return nextFallback(exclude: exclude, nowMs: now)
		}
		if needMin {
			refill(exclude: exclude, closer: false)
		} else if needCloser {
			refill(exclude: exclude, closer: true)
		}
		lock.lock()
		usable = usableNodesLocked(exclude: exclude, nowMs: now)
		// After the try budget, fewer than ENTRY_FALLBACK_MIN_AVAILABLE usable → full-table random.
		if usable.count < ENTRY_FALLBACK_MIN_AVAILABLE, tried >= ENTRY_POOL_MAX_TRIED {
			fallbackRandom = true
			lock.unlock()
			return nextFallback(exclude: exclude, nowMs: now)
		}
		defer { lock.unlock() }
		if usable.isEmpty { return nil }
		let rawBand = entryLatencyBand(usable.map { $0.domain() }, ewma: ewma, samples: samples, pickIndex: pickIndex)
		let isProbeSlot = rawBand.count == 1
			&& usable.count > ENTRY_BAND_MIN_KEEP
			&& pickIndex >= ENTRY_POOL_TARGET * ENTRY_BAND_MIN_SAMPLES
			&& (samples[rawBand[0]] ?? 0) < ENTRY_BAND_MIN_SAMPLES
			&& pickIndex % ENTRY_BAND_PROBE_EVERY == ENTRY_BAND_PROBE_EVERY - 1
			&& postsInLastSecondLocked(rawBand[0], nowMs: now) < ENTRY_MAX_POSTS_PER_SEC
		let band = expandBandForRateLimitLocked(band: rawBand, avail: usable, nowMs: now, skipMinKeep: isProbeSlot)
		let inBand = band.filter { !isCoolingLocked($0, nowMs: now) }
		let underCap = inBand.filter { postsInLastSecondLocked($0, nowMs: now) < ENTRY_MAX_POSTS_PER_SEC }
		var pickBand = underCap
		if pickBand.isEmpty {
			let availUnderCap = usable
				.map { $0.domain() }
				.filter { postsInLastSecondLocked($0, nowMs: now) < ENTRY_MAX_POSTS_PER_SEC }
			pickBand = availUnderCap.isEmpty ? inBand : availUnderCap
		}
		if pickBand.isEmpty { return nil }
		pickIndex += 1
		guard let domain = pickFromBand(pickBand, last: last, random: random) else { return nil }
		last = domain
		notePostLocked(domain: domain, nowMs: now)
		return usable.first { $0.domain() == domain }
	}

	/// Record one POST outcome for `domain`.
	///
	/// Classification is derived from the raw fields:
	/// - Business only when a response arrived, HTTP status is 200, and `businessError`
	///   is non-blank after trimming. Switch entry only: no cool, no fail count, no drop,
	///   no EWMA write (even if `ok` is true).
	/// - Success when it is not business and `ok` is true: clear cool. Update EWMA and
	///   samples only when `ms` is finite and ≥ 0 and the domain is still in the pool.
	/// - Every other `ok == false` is transport (connect/RST/timeout/empty body, HTTP 200
	///   without a business error, 4xx, 5xx): cool `ENTRY_TRANSPORT_COOLDOWN_MS`; count
	///   one fail only when `frameHadOtherSuccess`; drop at `ENTRY_TRANSPORT_FAIL_LIMIT`.
	///
	/// POST/s counts are taken at `next` (when the uplink is chosen), not here.
	public func record(
		domain: String,
		ms: Double,
		ok: Bool,
		httpStatus: Int? = nil,
		gotResponse: Bool = false,
		businessError: String? = nil,
		frameHadOtherSuccess: Bool = false,
		nowMs: Int64? = nil
	) {
		let now = nowMs ?? Int64(Date().timeIntervalSince1970 * 1000)
		lock.lock(); defer { lock.unlock() }
		syncTransportEpochLocked(domain)

		if isBusinessFailure(gotResponse: gotResponse, httpStatus: httpStatus, businessError: businessError) {
			return
		}

		if ok {
			coolUntilMs.removeValue(forKey: domain)
			if !ms.isFinite || ms < 0 { return }
			guard !dropped.contains(domain), nodes.contains(where: { $0.domain() == domain }) else { return }
			if let prev = ewma[domain] {
				ewma[domain] = prev * EWMA_KEEP + ms * (1.0 - EWMA_KEEP)
			} else {
				ewma[domain] = ms
			}
			samples[domain] = (samples[domain] ?? 0) + 1
			return
		}

		guard !dropped.contains(domain), nodes.contains(where: { $0.domain() == domain }) else { return }
		coolUntilMs[domain] = now + ENTRY_TRANSPORT_COOLDOWN_MS
		guard frameHadOtherSuccess else { return }
		let fails = (transportFailCount[domain] ?? 0) + 1
		transportFailCount[domain] = fails
		if fails >= ENTRY_TRANSPORT_FAIL_LIMIT {
			dropDomainLocked(domain)
		}
	}

	/// Call with `lock` held. A changed transport epoch drops the domain's latency samples (they are not comparable).
	private func syncTransportEpochLocked(_ domain: String) {
		let epoch = transportEpochOf(domain)
		if epochTracker.observe(domain, epoch: epoch) {
			ewma.removeValue(forKey: domain)
			samples.removeValue(forKey: domain)
		}
	}

	/// Entry is no longer qualified (left the node table, became a mailbox or target relay).
	/// Remove immediately; do not cool or count as a transport fail.
	public func disqualify(domain: String) {
		lock.lock(); defer { lock.unlock() }
		dropDomainLocked(domain)
	}

	private func isBusinessFailure(gotResponse: Bool, httpStatus: Int?, businessError: String?) -> Bool {
		guard gotResponse, httpStatus == 200 else { return false }
		let trimmed = businessError?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
		return !trimmed.isEmpty
	}

	private func dropDomainLocked(_ domain: String) {
		nodes.removeAll { $0.domain() == domain }
		ewma.removeValue(forKey: domain)
		samples.removeValue(forKey: domain)
		coolUntilMs.removeValue(forKey: domain)
		transportFailCount.removeValue(forKey: domain)
		recentPostMs.removeValue(forKey: domain)
		dropped.insert(domain)
	}

	private func callPostsInLastSecondLocked(nowMs: Int64) -> Int {
		callPostMs = callPostMs.filter { nowMs - $0 < 1_000 }
		return callPostMs.count
	}

	private func isCoolingLocked(_ domain: String, nowMs: Int64) -> Bool {
		guard let until = coolUntilMs[domain] else { return false }
		if nowMs >= until {
			coolUntilMs.removeValue(forKey: domain)
			return false
		}
		return true
	}

	private func notePostLocked(domain: String, nowMs: Int64) {
		var stamps = (recentPostMs[domain] ?? []).filter { nowMs - $0 < 1_000 }
		stamps.append(nowMs)
		recentPostMs[domain] = stamps
		callPostMs = callPostMs.filter { nowMs - $0 < 1_000 }
		callPostMs.append(nowMs)
	}

	private func postsInLastSecondLocked(_ domain: String, nowMs: Int64) -> Int {
		let stamps = (recentPostMs[domain] ?? []).filter { nowMs - $0 < 1_000 }
		recentPostMs[domain] = stamps
		return stamps.count
	}

	private func usableNodesLocked(exclude: Set<String>, nowMs: Int64) -> [N] {
		nodes.filter {
			!exclude.contains($0.domain())
				&& !dropped.contains($0.domain())
				&& !isCoolingLocked($0.domain(), nowMs: nowMs)
		}
	}

	/// C1b: enlarge `band` so it has at least the dynamic floor
	/// (max(2, ceil(callPosts/s / 15))), then keep expanding with the
	/// next-fastest candidates until at least one member is still under
	/// `ENTRY_MAX_POSTS_PER_SEC` in the last second.
	/// Probe slots with an unmeasured candidate under `ENTRY_MAX_POSTS_PER_SEC` skip the minKeep expansion.
	/// Caller holds `lock`.
	private func expandBandForRateLimitLocked(
		band: [String],
		avail: [N],
		nowMs: Int64,
		skipMinKeep: Bool
	) -> [String] {
		var out = band
		if out.isEmpty { return out }
		let availDomains = avail.map { $0.domain() }
		let ordered = sortedByTime(availDomains, ewma: ewma)
		let skipBecauseProbe = skipMinKeep
			&& out.count == 1
			&& postsInLastSecondLocked(out[0], nowMs: nowMs) < ENTRY_MAX_POSTS_PER_SEC
		if !skipBecauseProbe {
			let minKeep = entryRateBandMinKeep(callPostsPerSec: callPostsInLastSecondLocked(nowMs: nowMs))
			while out.count < minKeep {
				guard let next = ordered.first(where: { !out.contains($0) }) else { break }
				out.append(next)
			}
		}
		while !out.isEmpty, out.allSatisfy({ postsInLastSecondLocked($0, nowMs: nowMs) >= ENTRY_MAX_POSTS_PER_SEC }) {
			guard let next = ordered.first(where: { !out.contains($0) }) else { break }
			out.append(next)
		}
		return out
	}

	private func nextFallback(exclude: Set<String>, nowMs: Int64) -> N? {
		lock.lock()
		var cooling = Set<String>()
		for domain in Array(coolUntilMs.keys) {
			if isCoolingLocked(domain, nowMs: nowMs) {
				cooling.insert(domain)
			}
		}
		var atCap = Set<String>()
		for domain in Array(recentPostMs.keys) {
			if postsInLastSecondLocked(domain, nowMs: nowMs) >= ENTRY_MAX_POSTS_PER_SEC {
				atCap.insert(domain)
			}
		}
		let baseExclude = exclude.union(dropped).union(cooling)
		let prevLast = last
		lock.unlock()

		func pickFromFullTable(_ excluded: Set<String>) -> [N] {
			pickCandidates(1, excluded).filter { !baseExclude.contains($0.domain()) }
		}

		var candidates: [N] = []
		let underCapExclude = baseExclude.union(atCap)
		if let prevLast, !underCapExclude.contains(prevLast) {
			candidates = pickFromFullTable(underCapExclude.union([prevLast]))
		}
		if candidates.isEmpty {
			candidates = pickFromFullTable(underCapExclude)
		}
		if candidates.isEmpty, !atCap.isEmpty {
			if let prevLast, !baseExclude.contains(prevLast) {
				candidates = pickFromFullTable(baseExclude.union([prevLast]))
			}
			if candidates.isEmpty {
				candidates = pickFromFullTable(baseExclude)
			}
		}
		guard !candidates.isEmpty else { return nil }
		let domains = candidates.map { $0.domain() }
		guard let chosenDomain = pickFromBand(domains, last: prevLast, random: random),
		      let chosen = candidates.first(where: { $0.domain() == chosenDomain })
		else { return nil }

		lock.lock(); defer { lock.unlock() }
		guard !exclude.contains(chosenDomain),
		      !dropped.contains(chosenDomain),
		      !isCoolingLocked(chosenDomain, nowMs: nowMs)
		else { return nil }
		last = chosenDomain
		notePostLocked(domain: chosenDomain, nowMs: nowMs)
		return chosen
	}

	/// Fewer than three measured entries close to the fastest, every candidate
	/// measured, and the per-call budget not used up: try two more. Entries far
	/// outside the band then leave the pool so it stays small.
	/// Caller must hold `lock`.
	private func needsCloserEntriesLocked(exclude: Set<String>) -> Bool {
		if tried >= ENTRY_POOL_MAX_TRIED { return false }
		let avail = nodes.filter { !exclude.contains($0.domain()) }.map { $0.domain() }
		if avail.contains(where: { (samples[$0] ?? 0) < ENTRY_BAND_MIN_SAMPLES }) { return false }
		if pickIndex < ENTRY_POOL_TARGET * ENTRY_BAND_MIN_SAMPLES { return false }
		return entriesCloseToFastest(avail, ewma: ewma, samples: samples).count < ENTRY_BAND_WANT
	}

	/// Back to the target size, or (`closer`) two more after dropping far entries.
	/// Candidate picking runs outside the lock so a host picker that re-enters the pool cannot deadlock.
	private func refill(exclude: Set<String>, closer: Bool) {
		lock.lock()
		if refilling {
			lock.unlock()
			return
		}
		refilling = true
		if closer, nodes.count >= ENTRY_POOL_TARGET {
			let close = Set(entriesCloseToFastest(nodes.map { $0.domain() }, ewma: ewma, samples: samples))
			let far = nodes
				.filter {
					!close.contains($0.domain()) && (samples[$0.domain()] ?? 0) >= ENTRY_BAND_MIN_SAMPLES
				}
				.sorted { (ewma[$0.domain()] ?? 0) > (ewma[$1.domain()] ?? 0) }
			let dropCount = max(0, nodes.count - ENTRY_POOL_TARGET)
			for n in far.prefix(dropCount) {
				let d = n.domain()
				if let idx = nodes.firstIndex(where: { $0.domain() == d }) {
					nodes.remove(at: idx)
				}
				dropped.insert(d)
			}
		}
		var known = exclude.union(dropped).union(nodes.map { $0.domain() })
		let avail = nodes.filter { !exclude.contains($0.domain()) }.count
		let target = closer ? avail + 2 : ENTRY_POOL_TARGET
		let want = min(target - avail, ENTRY_POOL_MAX_TRIED - tried)
		lock.unlock()
		let fresh = want > 0 ? pickCandidates(want, known) : []
		lock.lock()
		defer {
			refilling = false
			lock.unlock()
		}
		guard want > 0 else { return }
		for n in fresh {
			if known.contains(n.domain()) { continue }
			nodes.append(n)
			tried += 1
			known.insert(n.domain())
		}
	}
}
