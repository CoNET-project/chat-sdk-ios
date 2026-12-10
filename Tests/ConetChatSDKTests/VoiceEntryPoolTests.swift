import XCTest
@testable import ConetChatSDK

/// Mirrors PWA `scripts/testVoiceEntryPool.ts` / Android `VoiceEntryPoolTest` for A-1.
final class VoiceEntryPoolTests: XCTestCase {
	private struct Node: VoiceEntryNode {
		let d: String
		func domain() -> String { d }
	}

	private func ms(_ pairs: [(String, Double)]) -> [String: Double] {
		Dictionary(uniqueKeysWithValues: pairs)
	}

	private func n(_ pairs: [(String, Int)]) -> [String: Int] {
		Dictionary(uniqueKeysWithValues: pairs)
	}

	func testWarmUpKeepsAllEntriesUntilMeasured() {
		let entries = ["a", "b", "c", "d", "e", "f"]
		XCTAssertEqual(entryLatencyBand(entries, ewma: [:], samples: [:], pickIndex: 0), entries)
		XCTAssertEqual(
			entryLatencyBand(entries, ewma: ms([("a", 300)]), samples: n([("a", 3)]), pickIndex: 17),
			entries
		)
	}

	func testAfterWarmUpOnlyBandEntries() {
		let entries = ["a", "b", "c", "d", "e", "f"]
		let ewma = ms([
			("a", 300), ("b", 320), ("c", 345),
			("d", 395), ("e", 600), ("f", 700),
		])
		let samples = n(entries.map { ($0, 5) })
		XCTAssertEqual(
			entryLatencyBand(entries, ewma: ewma, samples: samples, pickIndex: 18).sorted(),
			["a", "b", "c"]
		)

		let lone = ms([
			("a", 200), ("b", 500), ("c", 520),
			("d", 560), ("e", 600), ("f", 700),
		])
		XCTAssertEqual(entryLatencyBand(entries, ewma: lone, samples: samples, pickIndex: 18), ["b", "c"])

		let spread = ms([
			("a", 200), ("b", 300), ("c", 400),
			("d", 500), ("e", 600), ("f", 700),
		])
		XCTAssertEqual(entryLatencyBand(entries, ewma: spread, samples: samples, pickIndex: 18), ["a", "b"])

		XCTAssertEqual(
			entryLatencyBand(entries, ewma: ewma, samples: samples, pickIndex: 3 * ENTRY_BAND_PROBE_EVERY - 1).sorted(),
			["a", "b", "c"]
		)

		let grown = entries + ["g"]
		XCTAssertEqual(
			entryLatencyBand(grown, ewma: ewma, samples: samples, pickIndex: 3 * ENTRY_BAND_PROBE_EVERY - 1),
			["g"]
		)
		XCTAssertEqual(
			entryLatencyBand(grown, ewma: ewma, samples: samples, pickIndex: 3 * ENTRY_BAND_PROBE_EVERY).sorted(),
			["a", "b", "c"]
		)
	}

	func testPickFromBandNeverRepeatsWhenChoiceExists() {
		var r = 0
		let rnd: () -> Double = {
			r = (r * 9301 + 49297) % 233280
			return Double(r) / 233280.0
		}
		var last: String?
		var seen = Set<String>()
		for _ in 0..<200 {
			let pick = pickFromBand(["a", "b", "c"], last: last, random: rnd)
			XCTAssertNotEqual(last, pick)
			seen.insert(pick!)
			last = pick
		}
		XCTAssertEqual(seen.sorted(), ["a", "b", "c"])
		XCTAssertEqual(pickFromBand(["a"], last: "a"), "a")
		XCTAssertNil(pickFromBand([], last: nil))
	}

	private var means: [String: Double] = [:]
	private var universe: [Node] = []
	private var seed: Int64 = 11

	private func rand() -> Double {
		seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648
		return Double(seed) / 2_147_483_648.0
	}

	private func resetUniverse() {
		means.removeAll()
		universe.removeAll()
		for i in 0..<25 {
			let domain = "e\(i)"
			universe.append(Node(d: domain))
			means[domain] = 300.0 + Double((i * 37) % 400)
		}
	}

	private func picker(count: Int, exclude: Set<String>) -> [Node] {
		var free = universe.filter { !exclude.contains($0.domain()) }
		var out: [Node] = []
		while out.count < count, !free.isEmpty {
			let idx = min(free.count - 1, max(0, Int(rand() * Double(free.count))))
			out.append(free.remove(at: idx))
		}
		return out
	}

	func testPoolExcludesMailboxesAndRelayAndDropsFailures() {
		resetUniverse()
		seed = 11
		let pool = VoiceEntryPool(pickCandidates: picker, random: rand)
		let exclude: Set<String> = ["e0", "e1", "e2"]
		let t0: Int64 = 1_000_000
		for i in 0..<50 {
			let node = pool.next(exclude: exclude, nowMs: t0 + Int64(i))
			XCTAssertNotNil(node)
			XCTAssertFalse(exclude.contains(node!.domain()))
			pool.record(domain: node!.domain(), ms: means[node!.domain()]!, ok: true, nowMs: t0 + Int64(i))
		}
		let before = pool.snapshot().map(\.domain)
		XCTAssertFalse(before.isEmpty)
		let victim = before[0]
		// C1a: transport fail without same-frame success → cool only, do not drop.
		pool.record(
			domain: victim,
			ms: 0,
			ok: false,
			httpStatus: nil,
			frameHadOtherSuccess: false,
			nowMs: t0 + 100
		)
		XCTAssertTrue(pool.snapshot().contains { $0.domain == victim })
		XCTAssertTrue(pool.isCooling(domain: victim, nowMs: t0 + 100))
		XCTAssertEqual(pool.transportFails(domain: victim), 0)
		// Three counted transport fails (same frame had another success) → drop.
		for i in 1...ENTRY_TRANSPORT_FAIL_LIMIT {
			pool.record(
				domain: victim,
				ms: 0,
				ok: false,
				httpStatus: 503,
				frameHadOtherSuccess: true,
				nowMs: t0 + 100 + Int64(i) * ENTRY_TRANSPORT_COOLDOWN_MS
			)
		}
		XCTAssertFalse(pool.snapshot().contains { $0.domain == victim })
		for i in 0..<20 {
			let node = pool.next(exclude: exclude, nowMs: t0 + 50_000 + Int64(i))
			XCTAssertNotEqual(victim, node?.domain())
		}
	}

	func testBusinessFailureDoesNotCoolOrDrop() {
		resetUniverse()
		seed = 13
		let pool = VoiceEntryPool(pickCandidates: picker, random: rand)
		let t0: Int64 = 2_000_000
		let node = pool.next(exclude: [], nowMs: t0)!
		pool.record(domain: node.domain(), ms: 300, ok: true, nowMs: t0)
		pool.record(
			domain: node.domain(),
			ms: 0,
			ok: false,
			httpStatus: 200,
			gotResponse: true,
			businessError: "target_voice_session_not_found",
			frameHadOtherSuccess: true,
			nowMs: t0 + 10
		)
		XCTAssertTrue(pool.snapshot().contains { $0.domain == node.domain() })
		XCTAssertFalse(pool.isCooling(domain: node.domain(), nowMs: t0 + 10))
		XCTAssertEqual(pool.transportFails(domain: node.domain()), 0)
	}

	func testEmptyHttp200IsTransport() throws {
		resetUniverse()
		seed = 29
		let pool = VoiceEntryPool(pickCandidates: picker, random: rand)
		let t0: Int64 = 6_000_000
		let node = try XCTUnwrap(pool.next(exclude: [], nowMs: t0))
		pool.record(domain: node.domain(), ms: 300, ok: true, nowMs: t0)
		pool.record(
			domain: node.domain(),
			ms: 0,
			ok: false,
			httpStatus: 200,
			gotResponse: false,
			nowMs: t0 + 10
		)
		XCTAssertTrue(pool.snapshot().contains { $0.domain == node.domain() })
		XCTAssertTrue(pool.isCooling(domain: node.domain(), nowMs: t0 + 10))
		XCTAssertEqual(pool.transportFails(domain: node.domain()), 0)
		pool.record(
			domain: node.domain(),
			ms: 0,
			ok: false,
			httpStatus: 200,
			gotResponse: true,
			businessError: "   ",
			frameHadOtherSuccess: true,
			nowMs: t0 + 20
		)
		XCTAssertTrue(pool.isCooling(domain: node.domain(), nowMs: t0 + 20))
		XCTAssertEqual(pool.transportFails(domain: node.domain()), 1)
		XCTAssertTrue(pool.snapshot().contains { $0.domain == node.domain() })
	}

	func testHttp4xxIsTransport() throws {
		resetUniverse()
		seed = 31
		let pool = VoiceEntryPool(pickCandidates: picker, random: rand)
		let t0: Int64 = 7_000_000
		let node = try XCTUnwrap(pool.next(exclude: [], nowMs: t0))
		pool.record(domain: node.domain(), ms: 300, ok: true, nowMs: t0)
		pool.record(
			domain: node.domain(),
			ms: 0,
			ok: false,
			httpStatus: 404,
			gotResponse: true,
			businessError: "not_found",
			frameHadOtherSuccess: true,
			nowMs: t0 + 10
		)
		XCTAssertTrue(pool.snapshot().contains { $0.domain == node.domain() })
		XCTAssertTrue(pool.isCooling(domain: node.domain(), nowMs: t0 + 10))
		XCTAssertEqual(pool.transportFails(domain: node.domain()), 1)
	}

	func testDisqualifyDropsWithoutFailCount() {
		resetUniverse()
		seed = 17
		let pool = VoiceEntryPool(pickCandidates: picker, random: rand)
		let t0: Int64 = 3_000_000
		let node = pool.next(exclude: [], nowMs: t0)!
		pool.record(domain: node.domain(), ms: 280, ok: true, nowMs: t0)
		pool.disqualify(domain: node.domain())
		XCTAssertFalse(pool.snapshot().contains { $0.domain == node.domain() })
		XCTAssertEqual(pool.transportFails(domain: node.domain()), 0)
	}

	func testFallbackRandomWhenQuotaExhaustedAndUsableBelowTwo() {
		resetUniverse()
		seed = 19
		let pool = VoiceEntryPool(pickCandidates: picker, random: rand)
		let t0: Int64 = 4_000_000
		// Burn the 12-slot budget: each pick → record → disqualify forces refill
		// until tried reaches ENTRY_POOL_MAX_TRIED.
		var burned = Set<String>()
		for i in 0..<(ENTRY_POOL_MAX_TRIED * 3) {
			let now = t0 + Int64(i) * 80
			guard let node = pool.next(exclude: [], nowMs: now) else { break }
			pool.record(domain: node.domain(), ms: means[node.domain()]!, ok: true, nowMs: now)
			burned.insert(node.domain())
			pool.disqualify(domain: node.domain())
			if burned.count >= ENTRY_POOL_MAX_TRIED { break }
		}
		XCTAssertGreaterThanOrEqual(burned.count, ENTRY_POOL_MAX_TRIED)
		// Fallback refill may have staged several candidates; drop any leftovers.
		for domain in pool.snapshot().map(\.domain) {
			burned.insert(domain)
			pool.disqualify(domain: domain)
		}
		XCTAssertTrue(pool.snapshot().isEmpty)
		// Budget spent + usable < 2 → C1 full-table random.
		let after = pool.next(exclude: [], nowMs: t0 + 200_000)
		XCTAssertTrue(pool.isFallbackRandom)
		XCTAssertNotNil(after, "fallback must pick from remaining unqualified-free candidates")
		XCTAssertFalse(burned.contains(after!.domain()), "fallback should prefer never-dropped candidates")
	}

	func testC1bRateLimitExpandsBandAndCapsPostsPerEntry() {
		resetUniverse()
		seed = 23
		let pool = VoiceEntryPool(pickCandidates: picker, random: rand)
		let t0: Int64 = 5_000_000
		var counts: [String: Int] = [:]
		for i in 0..<60 {
			let now = t0 + Int64(i) * 20
			guard let node = pool.next(exclude: [], nowMs: now) else { continue }
			counts[node.domain(), default: 0] += 1
			pool.record(domain: node.domain(), ms: 300, ok: true, nowMs: now)
		}
		XCTAssertFalse(counts.isEmpty)
		for (domain, n) in counts {
			XCTAssertLessThanOrEqual(
				n,
				ENTRY_MAX_POSTS_PER_SEC + 5,
				"\(domain) posted \(n) times in ~1.2s window across the burst"
			)
		}
		// In any single rolling second, pool should refuse to keep hammering one entry.
		let mid = t0 + 600
		var sameSecond = 0
		for i in 0..<ENTRY_MAX_POSTS_PER_SEC + 5 {
			let now = mid + Int64(i)
			if let node = pool.next(exclude: [], nowMs: now) {
				sameSecond += 1
				pool.record(domain: node.domain(), ms: 290, ok: true, nowMs: now)
			}
		}
		XCTAssertGreaterThan(sameSecond, 0)
	}

	func testDynamicBandMinKeepFormula() {
		// 10/s → max(2, ceil(10/15)) = 2
		XCTAssertEqual(entryRateBandMinKeep(callPostsPerSec: 10), 2)
		// 16.7/s (Opus 60 ms) → max(2, ceil(16.7/15)) = 2
		XCTAssertEqual(entryRateBandMinKeep(callPostsPerSec: 17), 2)
		XCTAssertEqual(entryRateBandMinKeep(callPostsPerSec: 16), 2)
		// 31/s → max(2, ceil(31/15)) = 3
		XCTAssertEqual(entryRateBandMinKeep(callPostsPerSec: 31), 3)
		XCTAssertEqual(entryRateBandMinKeep(callPostsPerSec: 0), 2)
		XCTAssertEqual(entryRateBandMinKeep(callPostsPerSec: 15), 2)
		// 30/s → ceil(30/15)=2 → floor 2; 31 crosses to 3
		XCTAssertEqual(entryRateBandMinKeep(callPostsPerSec: 30), 2)
		XCTAssertEqual(entryRateBandMinKeep(callPostsPerSec: 46), 4)
	}

	func testDynamicBandMinExpandsAtHighRateAndShrinksWhenRateDrops() {
		resetUniverse()
		seed = 19
		let pool = VoiceEntryPool(pickCandidates: picker, random: rand)
		let t0: Int64 = 1_000_000
		// Warm a measured pool with close latencies so A-1 band is small.
		for i in 0..<30 {
			let now = t0 + Int64(i) * 80
			let n = pool.next(exclude: [], nowMs: now)!
			pool.record(domain: n.domain(), ms: 300.0 + (rand() * 20.0), ok: true, nowMs: now)
		}
		var clock = t0 + 30 * 80 + 1_000
		// Drive ~31 posts in one second (≈32 ms spacing).
		var highCounts: [String: Int] = [:]
		for i in 0..<31 {
			let now = clock + Int64(i) * 32
			let n = pool.next(exclude: [], nowMs: now)!
			highCounts[n.domain(), default: 0] += 1
			pool.record(domain: n.domain(), ms: 300.0, ok: true, nowMs: now)
		}
		XCTAssertGreaterThanOrEqual(
			highCounts.count,
			3,
			"high rate should spread across ≥3 domains, got \(highCounts)"
		)
		// Let the 1 s window empty, then post slowly (~10/s → floor 2).
		clock += 31 * 32 + 1_200
		var lowCounts: [String: Int] = [:]
		for i in 0..<10 {
			let now = clock + Int64(i) * 100
			let n = pool.next(exclude: [], nowMs: now)!
			lowCounts[n.domain(), default: 0] += 1
			pool.record(domain: n.domain(), ms: 300.0, ok: true, nowMs: now)
		}
		XCTAssertFalse(lowCounts.isEmpty, "low rate still works: \(lowCounts)")
		// Floor formula itself drops back to 2 at 10/s.
		XCTAssertEqual(entryRateBandMinKeep(callPostsPerSec: 10), 2)
	}

	private func outOfOrder(useBand: Bool, callSeed: Int64) -> Double {
		seed = callSeed
		resetUniverse()
		let pool = VoiceEntryPool(pickCandidates: picker, random: rand)
		var arrivals: [(Double, Int)] = []
		let t0: Int64 = 9_000_000
		for seq in 0..<750 {
			// Advance wall time like 80 ms PCM frames so C1b's 15 POST/s cap does not starve picks.
			let now = t0 + Int64(seq) * 80
			let domain: String
			if useBand {
				let node = pool.next(exclude: [], nowMs: now)!
				domain = node.domain()
			} else {
				domain = universe[Int(rand() * Double(universe.count))].domain()
			}
			let post = means[domain]! + (rand() * 40.0 - 20.0)
			if useBand { pool.record(domain: domain, ms: post, ok: true, nowMs: now) }
			arrivals.append((Double(seq) * 80.0 + post, seq))
		}
		arrivals.sort { $0.0 < $1.0 }
		var ooo = 0
		var maxSeq = -1
		for (_, seq) in arrivals {
			if seq < maxSeq { ooo += 1 }
			maxSeq = max(maxSeq, seq)
		}
		return Double(ooo) / Double(arrivals.count)
	}

	func testBandReducesOutOfOrderVersusFullTableRandom() {
		resetUniverse()
		var sumOld = 0.0
		var sumNew = 0.0
		let seeds: [Int64] = [3, 5, 7, 9, 11, 13]
		for s in seeds {
			let oldOoo = outOfOrder(useBand: false, callSeed: s)
			let newOoo = outOfOrder(useBand: true, callSeed: s)
			XCTAssertGreaterThan(oldOoo, 0.2, "old ooo \(oldOoo)")
			XCTAssertLessThan(newOoo, oldOoo / 2.0, "seed \(s): new ooo \(newOoo) old \(oldOoo)")
			sumOld += oldOoo
			sumNew += newOoo
		}
		XCTAssertLessThan(
			sumNew / Double(seeds.count),
			sumOld / Double(seeds.count) / 3.0,
			"avg new \(sumNew / Double(seeds.count)) old \(sumOld / Double(seeds.count))"
		)
	}

	func testEachCallStartsFreshPool() {
		resetUniverse()
		seed = 99
		let a = VoiceEntryPool(pickCandidates: picker, random: rand)
		_ = a.next(exclude: [], nowMs: 10_000_000)
		let b = VoiceEntryPool(pickCandidates: picker, random: rand)
		_ = b.next(exclude: [], nowMs: 10_000_000)
		XCTAssertNotEqual(
			a.snapshot().map(\.domain).sorted(),
			b.snapshot().map(\.domain).sorted()
		)
	}

	func testPoolSizeStaysAtMostTargetPlusTwoAndTriedBudget() {
		resetUniverse()
		seed = 21
		let pool = VoiceEntryPool(pickCandidates: picker, random: rand)
		var maxSize = 0
		let t0: Int64 = 11_000_000
		for i in 0..<600 {
			let now = t0 + Int64(i) * 80
			let node = pool.next(exclude: [], nowMs: now)!
			pool.record(
				domain: node.domain(),
				ms: means[node.domain()]! + (rand() * 40.0 - 20.0),
				ok: true,
				nowMs: now
			)
			maxSize = max(maxSize, pool.size)
		}
		XCTAssertLessThanOrEqual(maxSize, 8, "pool grew to \(maxSize)")
	}

	func testConstantsMatchPwaByteForByteNamesAndValues() {
		XCTAssertEqual(ENTRY_POOL_TARGET, 6)
		XCTAssertEqual(ENTRY_POOL_MAX_TRIED, 12)
		XCTAssertEqual(ENTRY_BAND_MIN_SAMPLES, 3)
		XCTAssertEqual(ENTRY_BAND_RATIO, 1.0, accuracy: 0.0)
		XCTAssertEqual(ENTRY_BAND_SLACK_MS, 50)
		XCTAssertEqual(ENTRY_BAND_MIN_KEEP, 2)
		XCTAssertEqual(ENTRY_BAND_WANT, 3)
		XCTAssertEqual(ENTRY_BAND_PROBE_EVERY, 8)
		XCTAssertEqual(ENTRY_POOL_TARGET * ENTRY_BAND_MIN_SAMPLES, 18)
		XCTAssertEqual(ENTRY_TRANSPORT_COOLDOWN_MS, 3_000)
		XCTAssertEqual(ENTRY_TRANSPORT_FAIL_LIMIT, 3)
		XCTAssertEqual(ENTRY_MAX_POSTS_PER_SEC, 15)
		XCTAssertEqual(ENTRY_FALLBACK_MIN_AVAILABLE, 2)
	}

	func testNeverReuseSameEntryTwiceInBandWhenAlternativesExist() {
		var lastBand: String?
		for _ in 0..<100 {
			let pick = pickFromBand(["x", "y", "z"], last: lastBand) { Double.random(in: 0..<1) }
			XCTAssertNotEqual(lastBand, pick)
			lastBand = pick
		}
	}

	func testCallEndDropsStateByDiscardingPoolInstance() {
		resetUniverse()
		seed = 7
		let pool = VoiceEntryPool(pickCandidates: picker, random: rand)
		let t0: Int64 = 12_000_000
		for i in 0..<30 {
			let now = t0 + Int64(i) * 80
			let n = pool.next(exclude: [], nowMs: now)!
			pool.record(domain: n.domain(), ms: means[n.domain()]!, ok: true, nowMs: now)
		}
		XCTAssertGreaterThan(pool.size, 0)
		let nextCall = VoiceEntryPool(pickCandidates: picker, random: rand)
		XCTAssertEqual(nextCall.size, 0)
		XCTAssertTrue(nextCall.snapshot().isEmpty)
	}
}
