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
		for _ in 0..<50 {
			let node = pool.next(exclude: exclude)
			XCTAssertNotNil(node)
			XCTAssertFalse(exclude.contains(node!.domain()))
			pool.record(domain: node!.domain(), ms: means[node!.domain()]!, ok: true)
		}
		let before = pool.snapshot().map(\.domain)
		XCTAssertFalse(before.isEmpty)
		pool.record(domain: before[0], ms: 0, ok: false)
		XCTAssertFalse(pool.snapshot().contains { $0.domain == before[0] })
		for _ in 0..<20 {
			let node = pool.next(exclude: exclude)
			XCTAssertNotEqual(before[0], node?.domain())
		}
	}

	private func outOfOrder(useBand: Bool, callSeed: Int64) -> Double {
		seed = callSeed
		resetUniverse()
		let pool = VoiceEntryPool(pickCandidates: picker, random: rand)
		var arrivals: [(Double, Int)] = []
		for seq in 0..<750 {
			let domain: String
			if useBand {
				let node = pool.next(exclude: [])!
				domain = node.domain()
			} else {
				domain = universe[Int(rand() * Double(universe.count))].domain()
			}
			let post = means[domain]! + (rand() * 40.0 - 20.0)
			if useBand { pool.record(domain: domain, ms: post, ok: true) }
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
		_ = a.next(exclude: [])
		let b = VoiceEntryPool(pickCandidates: picker, random: rand)
		_ = b.next(exclude: [])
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
		for _ in 0..<600 {
			let node = pool.next(exclude: [])!
			pool.record(domain: node.domain(), ms: means[node.domain()]! + (rand() * 40.0 - 20.0), ok: true)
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
		for _ in 0..<30 {
			let n = pool.next(exclude: [])!
			pool.record(domain: n.domain(), ms: means[n.domain()]!, ok: true)
		}
		XCTAssertGreaterThan(pool.size, 0)
		let nextCall = VoiceEntryPool(pickCandidates: picker, random: rand)
		XCTAssertEqual(nextCall.size, 0)
		XCTAssertTrue(nextCall.snapshot().isEmpty)
	}
}
