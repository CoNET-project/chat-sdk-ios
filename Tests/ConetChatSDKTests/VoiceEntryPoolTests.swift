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

	func testPoolExcludesMailboxesAndRelayAndDropsFailures() throws {
		resetUniverse()
		seed = 11
		let pool = VoiceEntryPool(pickCandidates: picker, random: rand)
		let exclude: Set<String> = ["e0", "e1", "e2"]
		let t0: Int64 = 1_000_000
		for i in 0..<50 {
			let node = try XCTUnwrap(pool.next(exclude: exclude, nowMs: t0 + Int64(i)))
			XCTAssertFalse(exclude.contains(node.domain()))
			let ms = try XCTUnwrap(means[node.domain()])
			pool.record(domain: node.domain(), ms: ms, ok: true, nowMs: t0 + Int64(i))
		}

		// Use a deterministic 2-node pool to assert cooldown, uncounted vs counted failures, and permanent drop
		// purely through public API (next, record, size).
		let two = [Node(d: "v0"), Node(d: "v1")]
		let detPool = VoiceEntryPool(
			pickCandidates: { count, ex in
				Array(two.filter { !ex.contains($0.domain()) }.prefix(count))
			},
			random: { 0.0 }
		)
		let dt0: Int64 = 1_500_000
		// Stage both v0 and v1 before isolating v0 with exclude: ["v1"].
		let first = try XCTUnwrap(detPool.next(exclude: [], nowMs: dt0))
		XCTAssertEqual(first.domain(), "v0")
		XCTAssertEqual(detPool.size, 2)
		detPool.record(domain: "v0", ms: 120.0, ok: true, nowMs: dt0)

		// C1a: transport fail without same-frame success -> cool only, do not count or drop.
		for step in 0..<(ENTRY_TRANSPORT_FAIL_LIMIT + 1) {
			let failT = dt0 + 100 + Int64(step) * (ENTRY_TRANSPORT_COOLDOWN_MS + 10)
			detPool.record(
				domain: "v0",
				ms: 0,
				ok: false,
				httpStatus: nil,
				frameHadOtherSuccess: false,
				nowMs: failT
			)
			XCTAssertEqual(detPool.size, 2, "uncounted fail step \(step) must not drop")
			XCTAssertNil(detPool.next(exclude: ["v1"], nowMs: failT + 10), "uncounted fail must cool")
			let recovered = try XCTUnwrap(
				detPool.next(exclude: ["v1"], nowMs: failT + ENTRY_TRANSPORT_COOLDOWN_MS),
				"v0 must recover after cooldown since uncounted fails must not accumulate"
			)
			XCTAssertEqual(recovered.domain(), "v0")
		}

		// Three counted transport fails (same frame had another success) -> drop permanently.
		let baseCounted = dt0 + 100_000
		for i in 1...ENTRY_TRANSPORT_FAIL_LIMIT {
			let failT = baseCounted + Int64(i) * (ENTRY_TRANSPORT_COOLDOWN_MS + 10)
			detPool.record(
				domain: "v0",
				ms: 0,
				ok: false,
				httpStatus: 503,
				frameHadOtherSuccess: true,
				nowMs: failT
			)
			if i < ENTRY_TRANSPORT_FAIL_LIMIT {
				XCTAssertEqual(detPool.size, 2)
				XCTAssertNil(detPool.next(exclude: ["v1"], nowMs: failT + 10))
				let back = try XCTUnwrap(detPool.next(exclude: ["v1"], nowMs: failT + ENTRY_TRANSPORT_COOLDOWN_MS))
				XCTAssertEqual(back.domain(), "v0")
			} else {
				XCTAssertEqual(detPool.size, 1, "v0 must drop on fail \(ENTRY_TRANSPORT_FAIL_LIMIT)")
			}
		}
		XCTAssertNil(
			detPool.next(exclude: ["v1"], nowMs: baseCounted + 50_000),
			"dropped v0 must stay unavailable well past cooldown"
		)
		for i in 0..<20 {
			let node = detPool.next(exclude: [], nowMs: baseCounted + 60_000 + Int64(i) * 10)
			XCTAssertNotEqual("v0", node?.domain())
		}
	}

	func testBusinessFailureDoesNotCoolOrDrop() throws {
		let two = [Node(d: "b0"), Node(d: "b1")]
		let pool = VoiceEntryPool(
			pickCandidates: { count, ex in
				Array(two.filter { !ex.contains($0.domain()) }.prefix(count))
			},
			random: { 0.0 }
		)
		let t0: Int64 = 2_000_000
		let node = try XCTUnwrap(pool.next(exclude: [], nowMs: t0))
		XCTAssertEqual(node.domain(), "b0")
		XCTAssertEqual(pool.size, 2)
		pool.record(domain: "b0", ms: 300, ok: true, nowMs: t0)
		for step in 1...(ENTRY_TRANSPORT_FAIL_LIMIT + 2) {
			pool.record(
				domain: "b0",
				ms: 0,
				ok: false,
				httpStatus: 200,
				gotResponse: true,
				businessError: "target_voice_session_not_found",
				frameHadOtherSuccess: true,
				nowMs: t0 + Int64(step) * 10
			)
		}
		XCTAssertEqual(pool.size, 2)
		let immediatelyAfter = try XCTUnwrap(pool.next(exclude: ["b1"], nowMs: t0 + 100))
		XCTAssertEqual(immediatelyAfter.domain(), "b0")
	}

	func testEmptyHttp200IsTransport() throws {
		let two = [Node(d: "t0"), Node(d: "t1")]
		let pool = VoiceEntryPool(
			pickCandidates: { count, ex in
				Array(two.filter { !ex.contains($0.domain()) }.prefix(count))
			},
			random: { 0.0 }
		)
		let t0: Int64 = 6_000_000
		let node = try XCTUnwrap(pool.next(exclude: [], nowMs: t0))
		XCTAssertEqual(node.domain(), "t0")
		XCTAssertEqual(pool.size, 2)
		pool.record(domain: "t0", ms: 300, ok: true, nowMs: t0)

		// gotResponse == false on HTTP 200 is an uncounted transport cool when frameHadOtherSuccess == false.
		for step in 0..<(ENTRY_TRANSPORT_FAIL_LIMIT + 1) {
			let failT = t0 + 10 + Int64(step) * (ENTRY_TRANSPORT_COOLDOWN_MS + 10)
			pool.record(
				domain: "t0",
				ms: 0,
				ok: false,
				httpStatus: 200,
				gotResponse: false,
				frameHadOtherSuccess: false,
				nowMs: failT
			)
			XCTAssertEqual(pool.size, 2)
			XCTAssertNil(pool.next(exclude: ["t1"], nowMs: failT + 10))
			let recovered = try XCTUnwrap(pool.next(exclude: ["t1"], nowMs: failT + ENTRY_TRANSPORT_COOLDOWN_MS))
			XCTAssertEqual(recovered.domain(), "t0")
		}

		// Whitespace-only businessError with gotResponse == true and frameHadOtherSuccess == true counts and drops at 3.
		let baseBlank = t0 + 50_000
		for i in 1...ENTRY_TRANSPORT_FAIL_LIMIT {
			let failT = baseBlank + Int64(i) * (ENTRY_TRANSPORT_COOLDOWN_MS + 10)
			pool.record(
				domain: "t0",
				ms: 0,
				ok: false,
				httpStatus: 200,
				gotResponse: true,
				businessError: "   ",
				frameHadOtherSuccess: true,
				nowMs: failT
			)
			if i < ENTRY_TRANSPORT_FAIL_LIMIT {
				XCTAssertEqual(pool.size, 2)
				XCTAssertNil(pool.next(exclude: ["t1"], nowMs: failT + 10))
			} else {
				XCTAssertEqual(pool.size, 1)
			}
		}
		XCTAssertNil(pool.next(exclude: ["t1"], nowMs: baseBlank + 50_000))
	}

	func testHttp4xxIsTransport() throws {
		let two = [Node(d: "h0"), Node(d: "h1")]
		let pool = VoiceEntryPool(
			pickCandidates: { count, ex in
				Array(two.filter { !ex.contains($0.domain()) }.prefix(count))
			},
			random: { 0.0 }
		)
		let t0: Int64 = 7_000_000
		let node = try XCTUnwrap(pool.next(exclude: [], nowMs: t0))
		XCTAssertEqual(node.domain(), "h0")
		XCTAssertEqual(pool.size, 2)
		pool.record(domain: "h0", ms: 300, ok: true, nowMs: t0)
		for i in 1...ENTRY_TRANSPORT_FAIL_LIMIT {
			let failT = t0 + Int64(i) * (ENTRY_TRANSPORT_COOLDOWN_MS + 10)
			pool.record(
				domain: "h0",
				ms: 0,
				ok: false,
				httpStatus: 404,
				gotResponse: true,
				businessError: "not_found",
				frameHadOtherSuccess: true,
				nowMs: failT
			)
			if i < ENTRY_TRANSPORT_FAIL_LIMIT {
				XCTAssertEqual(pool.size, 2)
				XCTAssertNil(pool.next(exclude: ["h1"], nowMs: failT + 10))
				let recovered = try XCTUnwrap(pool.next(exclude: ["h1"], nowMs: failT + ENTRY_TRANSPORT_COOLDOWN_MS))
				XCTAssertEqual(recovered.domain(), "h0")
			} else {
				XCTAssertEqual(pool.size, 1)
			}
		}
		XCTAssertNil(pool.next(exclude: ["h1"], nowMs: t0 + 50_000))
	}

	func testDisqualifyDropsWithoutFailCount() throws {
		let three = [Node(d: "d0"), Node(d: "d1"), Node(d: "d2")]
		let pool = VoiceEntryPool(
			pickCandidates: { count, ex in
				Array(three.filter { !ex.contains($0.domain()) }.prefix(count))
			},
			random: { 0.0 }
		)
		let t0: Int64 = 3_000_000
		let node = try XCTUnwrap(pool.next(exclude: [], nowMs: t0))
		XCTAssertEqual(node.domain(), "d0")
		XCTAssertEqual(pool.size, 3)
		pool.record(domain: "d0", ms: 280, ok: true, nowMs: t0)
		pool.disqualify(domain: "d0")
		XCTAssertEqual(pool.size, 2, "disqualify drops immediately without fail count")
		XCTAssertNil(
			pool.next(exclude: ["d1", "d2"], nowMs: t0 + ENTRY_TRANSPORT_COOLDOWN_MS + 10_000),
			"disqualified entry must not re-enter even well past cooldown"
		)
		for i in 0..<20 {
			let picked = pool.next(exclude: [], nowMs: t0 + 50_000 + Int64(i) * 10)
			XCTAssertNotEqual(picked?.domain(), "d0")
		}
	}

	func testFallbackRandomWhenQuotaExhaustedAndUsableBelowTwo() throws {
		resetUniverse()
		seed = 19
		var staged = Set<String>()
		var fallbackExcludes: [Set<String>] = []
		var inFallback = false
		let pool = VoiceEntryPool(
			pickCandidates: { (count: Int, ex: Set<String>) -> [Node] in
				if inFallback {
					fallbackExcludes.append(ex)
					return self.picker(count: count, exclude: ex)
				}
				let batch = self.picker(count: count, exclude: ex)
				for item in batch {
					staged.insert(item.domain())
				}
				return batch
			},
			random: rand
		)
		let t0: Int64 = 4_000_000
		// Burn the 12-slot budget: each pick -> record -> disqualify forces refill
		// until tried reaches ENTRY_POOL_MAX_TRIED.
		var burned = Set<String>()
		for i in 0..<(ENTRY_POOL_MAX_TRIED * 3) {
			let now = t0 + Int64(i) * 80
			guard let node = pool.next(exclude: [], nowMs: now) else { break }
			let ms = try XCTUnwrap(means[node.domain()])
			pool.record(domain: node.domain(), ms: ms, ok: true, nowMs: now)
			burned.insert(node.domain())
			pool.disqualify(domain: node.domain())
			if burned.count >= ENTRY_POOL_MAX_TRIED { break }
		}
		XCTAssertGreaterThanOrEqual(burned.count, ENTRY_POOL_MAX_TRIED)
		// Drop any leftover staged candidates without using internal hooks.
		for domain in staged where !burned.contains(domain) {
			burned.insert(domain)
			pool.disqualify(domain: domain)
		}
		XCTAssertEqual(pool.size, 0)
		// Budget spent + usable < 2 -> C1 full-table random (does not grow pool.size).
		inFallback = true
		let after = try XCTUnwrap(
			pool.next(exclude: [], nowMs: t0 + 200_000),
			"fallback must pick from remaining non-dropped candidates"
		)
		XCTAssertEqual(pool.size, 0, "C1 full-table fallback must not append to pool.nodes")
		XCTAssertFalse(fallbackExcludes.isEmpty, "C1 fallback must query full table via pickCandidates")
		XCTAssertFalse(burned.contains(after.domain()), "fallback should prefer never-dropped candidates")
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

	func testEachCallStartsFreshPool() throws {
		resetUniverse()
		seed = 99
		var stagedA: [String] = []
		var stagedB: [String] = []
		let a = VoiceEntryPool(
			pickCandidates: { (count: Int, ex: Set<String>) -> [Node] in
				let batch = self.picker(count: count, exclude: ex)
				stagedA.append(contentsOf: batch.map { $0.domain() })
				return batch
			},
			random: rand
		)
		let pickedA = try XCTUnwrap(a.next(exclude: [], nowMs: 10_000_000))
		let b = VoiceEntryPool(
			pickCandidates: { (count: Int, ex: Set<String>) -> [Node] in
				let batch = self.picker(count: count, exclude: ex)
				stagedB.append(contentsOf: batch.map { $0.domain() })
				return batch
			},
			random: rand
		)
		XCTAssertEqual(b.size, 0)
		_ = try XCTUnwrap(b.next(exclude: [], nowMs: 10_000_000))
		XCTAssertNotEqual(stagedA.sorted(), stagedB.sorted())
		a.disqualify(domain: pickedA.domain())
		XCTAssertEqual(a.size, ENTRY_POOL_TARGET - 1)
		XCTAssertEqual(b.size, ENTRY_POOL_TARGET)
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

	func testCallEndDropsStateByDiscardingPoolInstance() throws {
		resetUniverse()
		seed = 7
		let pool = VoiceEntryPool(pickCandidates: picker, random: rand)
		let t0: Int64 = 12_000_000
		for i in 0..<30 {
			let now = t0 + Int64(i) * 80
			let n = try XCTUnwrap(pool.next(exclude: [], nowMs: now))
			let ms = try XCTUnwrap(means[n.domain()])
			pool.record(domain: n.domain(), ms: ms, ok: true, nowMs: now)
		}
		XCTAssertGreaterThan(pool.size, 0)
		let nextCall = VoiceEntryPool(pickCandidates: picker, random: rand)
		XCTAssertEqual(nextCall.size, 0)
		_ = try XCTUnwrap(nextCall.next(exclude: [], nowMs: t0 + 5_000))
		XCTAssertEqual(nextCall.size, ENTRY_POOL_TARGET)
	}

	func testNegCtrl1_AllInBandAtRateCapFallsBackToInBandInsteadOfNil() throws {
		let fixedNodes = (0..<6).map { Node(d: "c\($0)") }
		let pool = VoiceEntryPool(
			pickCandidates: { count, exclude in
				Array(fixedNodes.filter { !exclude.contains($0.domain()) }.prefix(count))
			},
			random: { 0.0 }
		)
		let t0: Int64 = 20_000_000
		for i in 0..<(fixedNodes.count * ENTRY_MAX_POSTS_PER_SEC) {
			let now = t0 + Int64(i) * 5
			let picked = try XCTUnwrap(pool.next(exclude: [], nowMs: now), "pick \(i) should succeed before all hit 15/s")
			pool.record(domain: picked.domain(), ms: 120.0, ok: true, nowMs: now)
		}
		// All 6 pool entries are now at 15 POST/s within the 1 s window; must fall back to in-band instead of nil.
		let overCap = pool.next(exclude: [], nowMs: t0 + 500)
		XCTAssertNotNil(overCap, "C1b all-at-cap must fall back to in-band entries instead of returning nil")
		if let overCap {
			XCTAssertTrue(fixedNodes.contains { $0.domain() == overCap.domain() })
		}
		// Only when every candidate is excluded/unavailable should next return nil.
		let allExcluded = Set(fixedNodes.map { $0.domain() })
		XCTAssertNil(pool.next(exclude: allExcluded, nowMs: t0 + 505))
	}

	func testNegCtrl2_FullTableFallbackDoesNotGrowPoolExcludesCoolingAndAvoidsLast() throws {
		let twentyFour = (0..<24).map { Node(d: "f\($0)") }
		let exclude: Set<String> = ["f0", "f1"]
		var seenFallbackExcludes: [Set<String>] = []
		var rIdx = 0
		let pool = VoiceEntryPool(
			pickCandidates: { count, ex in
				seenFallbackExcludes.append(ex)
				return Array(twentyFour.filter { !ex.contains($0.domain()) }.prefix(count))
			},
			random: {
				rIdx += 1
				return Double(rIdx % 7) / 7.0
			}
		)
		let t0: Int64 = 21_000_000
		var burned = Set<String>()
		for i in 0..<10 {
			let now = t0 + Int64(i) * 10
			let n = try XCTUnwrap(pool.next(exclude: exclude, nowMs: now))
			burned.insert(n.domain())
			pool.disqualify(domain: n.domain())
		}
		// Pick #11: put it on cooldown rather than disqualifying so tried reaches 12 and usable < 2.
		let cooled = try XCTUnwrap(pool.next(exclude: exclude, nowMs: t0 + 100))
		pool.record(domain: cooled.domain(), ms: 0, ok: false, httpStatus: 503, gotResponse: false, frameHadOtherSuccess: false, nowMs: t0 + 100)
		let sizeBeforeFallback = pool.size
		seenFallbackExcludes.removeAll()

		var prevDomain: String?
		for k in 0..<12 {
			let now = t0 + 120 + Int64(k) * 10
			let picked = try XCTUnwrap(pool.next(exclude: exclude, nowMs: now), "fallback pick \(k) must be non-nil")
			XCTAssertFalse(exclude.contains(picked.domain()))
			XCTAssertFalse(burned.contains(picked.domain()))
			XCTAssertNotEqual(picked.domain(), cooled.domain(), "fallback must skip cooling domain")
			if let prevDomain {
				XCTAssertNotEqual(picked.domain(), prevDomain, "fallback must avoid last when alternatives exist")
			}
			XCTAssertEqual(pool.size, sizeBeforeFallback, "full-table fallback must not append to pool.nodes")
			prevDomain = picked.domain()
		}
		XCTAssertTrue(
			seenFallbackExcludes.allSatisfy { $0.contains(cooled.domain()) },
			"fallback pickCandidates exclude must include cooling domains"
		)
	}

	func testNegCtrl3_RecordTransportFailureForNonPoolDomainIsIgnored() throws {
		let seven = (0..<7).map { Node(d: "g\($0)") }
		let pool = VoiceEntryPool(
			pickCandidates: { count, ex in
				Array(seven.filter { !ex.contains($0.domain()) }.prefix(count))
			},
			random: { 0.0 }
		)
		let t0: Int64 = 22_000_000
		// Initial refill stages g0...g5 (size 6); g6 is not in the pool yet.
		let first = try XCTUnwrap(pool.next(exclude: [], nowMs: t0))
		XCTAssertEqual(first.domain(), "g0")
		XCTAssertEqual(pool.size, 6)

		// Three counted transport failures for non-pool g6 must be ignored (neither cooled nor dropped).
		for step in 1...ENTRY_TRANSPORT_FAIL_LIMIT {
			pool.record(
				domain: "g6",
				ms: 0,
				ok: false,
				httpStatus: 503,
				gotResponse: false,
				frameHadOtherSuccess: true,
				nowMs: t0 + Int64(step) * 10
			)
		}

		for i in 0..<6 {
			pool.disqualify(domain: "g\(i)")
		}
		let refilled = pool.next(exclude: [], nowMs: t0 + 100)
		XCTAssertEqual(refilled?.domain(), "g6", "g6 was never in the pool, so transport failures must not cool or drop it")
	}

	func testNegCtrl4_ProbeSlotSkipsMinKeepExpansionWhenBelowRateCap() throws {
		let six = (0..<6).map { Node(d: "p\($0)") }
		var currentRandom = 0.0
		let pool = VoiceEntryPool(
			pickCandidates: { count, ex in
				Array(six.filter { !ex.contains($0.domain()) }.prefix(count))
			},
			random: { currentRandom }
		)
		let t0: Int64 = 23_000_000
		let latencies: [String: Double] = [
			"p0": 100.0, "p1": 100.0, "p2": 100.0,
			"p3": 500.0, "p4": 500.0,
		]
		// Pick 0 puts p0...p5 in nodes.
		let first = try XCTUnwrap(pool.next(exclude: [], nowMs: t0))
		if let lat = latencies[first.domain()] {
			pool.record(domain: first.domain(), ms: lat, ok: true, nowMs: t0)
		}
		// Picks 1...17 keep p5 excluded and cycle targets deterministically so p0...p4 each receive >= 3 samples.
		for i in 1..<18 {
			let now = t0 + Int64(i) * 10
			let target = "p\(i % 5)"
			let ex = Set(six.map { $0.domain() }.filter { $0 != target })
			let picked = try XCTUnwrap(pool.next(exclude: ex, nowMs: now))
			XCTAssertEqual(picked.domain(), target)
			if let lat = latencies[picked.domain()] {
				pool.record(domain: picked.domain(), ms: lat, ok: true, nowMs: now)
			}
		}
		// Picks 18...22 bring call-wide POST rate >= 16/s (minKeep >= 2) and leave last = "p2".
		currentRandom = 0.99
		for i in 18..<23 {
			let now = t0 + Int64(i) * 10
			let picked = try XCTUnwrap(pool.next(exclude: ["p5"], nowMs: now))
			if let lat = latencies[picked.domain()] {
				pool.record(domain: picked.domain(), ms: lat, ok: true, nowMs: now)
			}
		}
		// Pick 23 (23 % 8 == 7) is a probe slot for unmeasured p5 (< 15 POST/s); must not expand to minKeep >= 2.
		currentRandom = 0.99
		let probe = try XCTUnwrap(pool.next(exclude: [], nowMs: t0 + 230))
		XCTAssertEqual(probe.domain(), "p5", "probe slot under 15 POST/s must pick unmeasured p5 without minKeep expansion")
	}

	func testOkTrueWithNonBlankBusinessErrorDoesNotUpdateEwmaCoolOrDrop() throws {
		let six = (0..<6).map { Node(d: "e\($0)") }
		let pool = VoiceEntryPool(
			pickCandidates: { count, ex in
				Array(six.filter { !ex.contains($0.domain()) }.prefix(count))
			},
			random: { 0.0 }
		)
		let t0: Int64 = 30_000_000
		let fastDomains: Set<String> = ["e0", "e1"]
		// Warm all 6 nodes at low rate (120 ms interval) so EWMA is settled: e0=100, e1=120, e2..e5=500.
		for round in 0..<3 {
			for idx in 0..<six.count {
				let target = six[idx].domain()
				let now = t0 + Int64(round * six.count + idx) * 120
				let ex = Set(six.map { $0.domain() }.filter { $0 != target })
				let picked = try XCTUnwrap(pool.next(exclude: ex, nowMs: now))
				XCTAssertEqual(picked.domain(), target)
				let ms = target == "e0" ? 100.0 : (target == "e1" ? 120.0 : 500.0)
				pool.record(domain: target, ms: ms, ok: true, nowMs: now)
			}
		}

		// Record ok: true + non-blank businessError with extreme 90_000 ms latency across >3 fails.
		let base = t0 + 5_000
		for step in 1...(ENTRY_TRANSPORT_FAIL_LIMIT + 2) {
			pool.record(
				domain: "e0",
				ms: 90_000.0,
				ok: true,
				httpStatus: 200,
				gotResponse: true,
				businessError: "rate_limited",
				frameHadOtherSuccess: true,
				nowMs: base + Int64(step) * 20
			)
		}
		XCTAssertEqual(pool.size, 6, "ok: true + businessError must not drop entry")
		let immediate = try XCTUnwrap(pool.next(exclude: ["e1", "e2", "e3", "e4", "e5"], nowMs: base + 200))
		XCTAssertEqual(immediate.domain(), "e0", "ok: true + businessError must not cool entry")

		// Verify EWMA of e0 was not polluted to 90_000 ms (non-probe picks stay inside {e0, e1}).
		for step in 0..<6 {
			let pickT = base + 1_000 + Int64(step) * 150
			let picked = try XCTUnwrap(pool.next(exclude: [], nowMs: pickT))
			XCTAssertTrue(fastDomains.contains(picked.domain()), "e0 EWMA must remain unpolluted, got \(picked.domain())")
		}
	}

	func testHttp5xxIsTransportCoolsCountsAndDropsAtLimit() throws {
		let two = [Node(d: "s0"), Node(d: "s1")]
		let pool = VoiceEntryPool(
			pickCandidates: { count, ex in
				Array(two.filter { !ex.contains($0.domain()) }.prefix(count))
			},
			random: { 0.0 }
		)
		let t0: Int64 = 31_000_000
		let first = try XCTUnwrap(pool.next(exclude: [], nowMs: t0))
		XCTAssertEqual(first.domain(), "s0")
		XCTAssertEqual(pool.size, 2)
		pool.record(domain: "s0", ms: 200, ok: true, nowMs: t0)

		// Uncounted 5xx cools but does not count toward drop.
		for step in 0..<2 {
			let failT = t0 + 10 + Int64(step) * (ENTRY_TRANSPORT_COOLDOWN_MS + 10)
			pool.record(domain: "s0", ms: 0, ok: false, httpStatus: 502, gotResponse: true, frameHadOtherSuccess: false, nowMs: failT)
			XCTAssertEqual(pool.size, 2)
			XCTAssertNil(pool.next(exclude: ["s1"], nowMs: failT + 10))
			XCTAssertEqual(pool.next(exclude: ["s1"], nowMs: failT + ENTRY_TRANSPORT_COOLDOWN_MS)?.domain(), "s0")
		}

		// Three counted 5xx failures drop s0.
		let statuses = [500, 502, 503]
		let base = t0 + 20_000
		for (idx, status) in statuses.enumerated() {
			let failT = base + Int64(idx + 1) * (ENTRY_TRANSPORT_COOLDOWN_MS + 10)
			pool.record(domain: "s0", ms: 0, ok: false, httpStatus: status, gotResponse: true, frameHadOtherSuccess: true, nowMs: failT)
			if idx + 1 < ENTRY_TRANSPORT_FAIL_LIMIT {
				XCTAssertEqual(pool.size, 2)
				XCTAssertNil(pool.next(exclude: ["s1"], nowMs: failT + 10))
			} else {
				XCTAssertEqual(pool.size, 1)
			}
		}
		XCTAssertNil(pool.next(exclude: ["s1"], nowMs: base + 50_000))
	}

	func testOkTrueClearsActiveCooldown() throws {
		let two = [Node(d: "c0"), Node(d: "c1")]
		let pool = VoiceEntryPool(
			pickCandidates: { count, ex in
				Array(two.filter { !ex.contains($0.domain()) }.prefix(count))
			},
			random: { 0.0 }
		)
		let t0: Int64 = 32_000_000
		let first = try XCTUnwrap(pool.next(exclude: ["c1"], nowMs: t0))
		XCTAssertEqual(first.domain(), "c0")
		pool.record(domain: "c0", ms: 120, ok: true, nowMs: t0)
		pool.record(domain: "c0", ms: 0, ok: false, httpStatus: 503, frameHadOtherSuccess: false, nowMs: t0 + 10)
		XCTAssertNil(pool.next(exclude: ["c1"], nowMs: t0 + 500), "c0 must be cooling before expiry")

		pool.record(domain: "c0", ms: 150, ok: true, nowMs: t0 + 600)
		let cleared = try XCTUnwrap(
			pool.next(exclude: ["c1"], nowMs: t0 + 700),
			"ok: true must immediately clear active cooldown"
		)
		XCTAssertEqual(cleared.domain(), "c0")
	}

	func testInvalidLatencySamplesDoNotPolluteEwma() throws {
		let six = (0..<6).map { Node(d: "n\($0)") }
		let pool = VoiceEntryPool(
			pickCandidates: { count, ex in
				Array(six.filter { !ex.contains($0.domain()) }.prefix(count))
			},
			random: { 0.0 }
		)
		let t0: Int64 = 33_000_000
		for round in 0..<3 {
			for idx in 0..<six.count {
				let target = six[idx].domain()
				let now = t0 + Int64(round * six.count + idx) * 120
				let ex = Set(six.map { $0.domain() }.filter { $0 != target })
				_ = try XCTUnwrap(pool.next(exclude: ex, nowMs: now))
				let ms = target == "n0" ? 100.0 : (target == "n1" ? 120.0 : 500.0)
				pool.record(domain: target, ms: ms, ok: true, nowMs: now)
			}
		}

		let invalidBase = t0 + 5_000
		let invalidSamples: [Double] = [.nan, .infinity, -.infinity, -50.0]
		for (idx, badMs) in invalidSamples.enumerated() {
			pool.record(domain: "n0", ms: badMs, ok: true, nowMs: invalidBase + Int64(idx) * 20)
		}

		let fastBand: Set<String> = ["n0", "n1"]
		for step in 0..<6 {
			let pickT = invalidBase + 1_000 + Int64(step) * 150
			let picked = try XCTUnwrap(pool.next(exclude: [], nowMs: pickT))
			XCTAssertTrue(fastBand.contains(picked.domain()), "invalid latency must not evict n0 from fast keep band, got \(picked.domain())")
		}
	}

	func testCooldownDurationExactBoundaryAndExpiryReentry() throws {
		let two = [Node(d: "k0"), Node(d: "k1")]
		let pool = VoiceEntryPool(
			pickCandidates: { count, ex in
				Array(two.filter { !ex.contains($0.domain()) }.prefix(count))
			},
			random: { 0.0 }
		)
		let t0: Int64 = 34_000_000
		_ = try XCTUnwrap(pool.next(exclude: ["k1"], nowMs: t0))
		pool.record(domain: "k0", ms: 100, ok: true, nowMs: t0)
		let failAt = t0 + 50
		pool.record(domain: "k0", ms: 0, ok: false, httpStatus: 503, frameHadOtherSuccess: false, nowMs: failAt)

		XCTAssertNil(pool.next(exclude: ["k1"], nowMs: failAt))
		XCTAssertNil(pool.next(exclude: ["k1"], nowMs: failAt + ENTRY_TRANSPORT_COOLDOWN_MS - 1))
		let expired = try XCTUnwrap(pool.next(exclude: ["k1"], nowMs: failAt + ENTRY_TRANSPORT_COOLDOWN_MS))
		XCTAssertEqual(expired.domain(), "k0")
	}

	func testDefaultWallClockNowMsWorksForNextAndRecord() throws {
		let three = [Node(d: "w0"), Node(d: "w1"), Node(d: "w2")]
		let pool = VoiceEntryPool(
			pickCandidates: { count, ex in
				Array(three.filter { !ex.contains($0.domain()) }.prefix(count))
			},
			random: { 0.0 }
		)
		let first = try XCTUnwrap(pool.next(exclude: []))
		pool.record(domain: first.domain(), ms: 120.0, ok: true)
		pool.record(domain: first.domain(), ms: 0, ok: false, httpStatus: 503, frameHadOtherSuccess: false)
		let second = try XCTUnwrap(pool.next(exclude: []))
		XCTAssertNotEqual(second.domain(), first.domain())
	}

	func testNextOnlyDrivesPerEntryRateCapAndDynamicMinKeepExpansion() throws {
		// Part A: next()-only calls count toward per-entry 15 POST/s cap without calling record().
		let three = [Node(d: "r0"), Node(d: "r1"), Node(d: "r2")]
		let ratePool = VoiceEntryPool(
			pickCandidates: { count, ex in
				Array(three.filter { !ex.contains($0.domain()) }.prefix(count))
			},
			random: { 0.0 }
		)
		let t0: Int64 = 35_000_000
		for i in 0..<ENTRY_MAX_POSTS_PER_SEC {
			let picked = try XCTUnwrap(ratePool.next(exclude: ["r1", "r2"], nowMs: t0 + Int64(i) * 5))
			XCTAssertEqual(picked.domain(), "r0")
		}
		// Set last = "r2" via next() so avoiding last alone cannot skip "r0".
		let setLast = try XCTUnwrap(ratePool.next(exclude: ["r0", "r1"], nowMs: t0 + 90))
		XCTAssertEqual(setLast.domain(), "r2")
		// r0 is at 15 POST/s strictly from next() calls -> must pick r1 instead of r0.
		let nextUnderCap = try XCTUnwrap(ratePool.next(exclude: ["r2"], nowMs: t0 + 100))
		XCTAssertEqual(nextUnderCap.domain(), "r1")
		// Once the 1 s window slides past t0 + 1000, r0 is eligible again.
		let afterWindow = try XCTUnwrap(ratePool.next(exclude: ["r1", "r2"], nowMs: t0 + 1_100))
		XCTAssertEqual(afterWindow.domain(), "r0")

		// Part B: next()-only burst expands dynamic minKeep without calling record() during the rate window.
		let six = (0..<6).map { Node(d: "m\($0)") }
		var randVal = 0.0
		let expandPool = VoiceEntryPool(
			pickCandidates: { count, ex in
				Array(six.filter { !ex.contains($0.domain()) }.prefix(count))
			},
			random: { randVal }
		)
		let bt0: Int64 = 36_000_000
		// Establish steady latency band {m0, m1} (100/120 ms) vs {m2...m5} (500 ms).
		for round in 0..<3 {
			for idx in 0..<six.count {
				let target = six[idx].domain()
				let now = bt0 + Int64(round * six.count + idx) * 120
				let ex: Set<String> = (round == 0 && idx == 0)
					? []
					: Set(six.map { $0.domain() }.filter { $0 != target })
				let picked = try XCTUnwrap(expandPool.next(exclude: ex, nowMs: now))
				XCTAssertEqual(picked.domain(), target)
				let ms = target == "m0" ? 100.0 : (target == "m1" ? 120.0 : 500.0)
				expandPool.record(domain: target, ms: ms, ok: true, nowMs: now)
			}
		}
		// Wait 20 s so all warmup timestamps expire; from here onward ONLY next() is called (zero record() calls).
		let bt1 = bt0 + 20_000
		randVal = 0.99
		for idx in 0..<6 {
			let now = bt1 + Int64(idx) * 200
			let picked = try XCTUnwrap(expandPool.next(exclude: [], nowMs: now))
			XCTAssertTrue(["m0", "m1"].contains(picked.domain()), "low-rate next()-only pick \(idx) got \(picked.domain())")
		}
		// Burst 40 next()-only calls within 200 ms -> crosses call-wide threshold and expands minKeep >= 3.
		let bt2 = bt1 + 10_000
		var sawExpanded = false
		for idx in 0..<40 {
			let now = bt2 + Int64(idx) * 5
			randVal = 0.99
			let picked = try XCTUnwrap(expandPool.next(exclude: [], nowMs: now))
			if ["m2", "m3", "m4", "m5"].contains(picked.domain()) {
				sawExpanded = true
			}
		}
		XCTAssertTrue(sawExpanded, "next()-only call-wide burst must expand minKeep beyond {m0, m1}")
	}
}
