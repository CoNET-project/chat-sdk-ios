import Foundation

/// Per-call entry pool for media frames (same rules as PWA `voice-entry-pool.ts`
/// / Android `VoiceEntryPool.kt`). Distinct from `BeamioEntryPool` (warm GET pool
/// for one-shot POSTs). Media uplink remains host-owned; hosts may adopt this
/// pool without changing the bridge or wire format.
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

private let ENTRY_POOL_MIN = 3
private let EWMA_KEEP = 0.7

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

	private let pickCandidates: (_ count: Int, _ exclude: Set<String>) -> [N]
	private let random: () -> Double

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
	public func next(exclude: Set<String>) -> N? {
		lock.lock()
		let needMin = nodes.filter({ !exclude.contains($0.domain()) }).count < ENTRY_POOL_MIN
		let needCloser = !needMin && needsCloserEntriesLocked(exclude: exclude)
		lock.unlock()
		if needMin {
			refill(exclude: exclude, closer: false)
		} else if needCloser {
			refill(exclude: exclude, closer: true)
		}
		lock.lock(); defer { lock.unlock() }
		let avail = nodes.filter { !exclude.contains($0.domain()) }
		if avail.isEmpty { return nil }
		let band = entryLatencyBand(avail.map { $0.domain() }, ewma: ewma, samples: samples, pickIndex: pickIndex)
		pickIndex += 1
		guard let domain = pickFromBand(band, last: last, random: random) else { return nil }
		last = domain
		return avail.first { $0.domain() == domain }
	}

	/// One post through `domain`: its time, or a failure (the entry leaves this call's pool).
	public func record(domain: String, ms: Double, ok: Bool) {
		if ok, !ms.isFinite || ms < 0 { return }
		lock.lock(); defer { lock.unlock() }
		if !ok {
			nodes.removeAll { $0.domain() == domain }
			ewma.removeValue(forKey: domain)
			samples.removeValue(forKey: domain)
			dropped.insert(domain)
			return
		}
		guard nodes.contains(where: { $0.domain() == domain }) else { return }
		if let prev = ewma[domain] {
			ewma[domain] = prev * EWMA_KEEP + ms * (1.0 - EWMA_KEEP)
		} else {
			ewma[domain] = ms
		}
		samples[domain] = (samples[domain] ?? 0) + 1
	}

	struct Snapshot: Equatable {
		let domain: String
		let ms: Int?
		let samples: Int
	}

	/// Diagnostics: entries in the pool with their average post time.
	func snapshot() -> [Snapshot] {
		lock.lock(); defer { lock.unlock() }
		return nodes.map { n in
			Snapshot(
				domain: n.domain(),
				ms: ewma[n.domain()].map { Int(($0).rounded()) },
				samples: samples[n.domain()] ?? 0
			)
		}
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
