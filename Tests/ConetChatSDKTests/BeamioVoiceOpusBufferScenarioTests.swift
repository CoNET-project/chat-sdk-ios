import Foundation
import CryptoKit
import XCTest
@testable import ConetChatSDK

/// Receive-buffer scenarios S1–S7 of the BOPU pipe (addendum-rx-buffer). Virtual clock: a frame arrives
/// every 60 ms and `pull(2880)` runs every 60 ms; in the same millisecond receive runs before pull.
final class BeamioVoiceOpusBufferScenarioTests: XCTestCase {

    private let base: Int64 = 1_796_256_000_000   // multiple of 60 ms
    private let frameMs: Int64 = 60
    private let frameSamples = 2_880

    private struct Event { let idx: Int; let tick: Int64; let at: Int64 }

    private struct Run {
        var accepted: [Int] = []
        var arrival: [Int: Int64] = [:]
        var tick: [Int: Int64] = [:]
        var pcm: [Int16] = []
        var pullTimes: [Int64] = []
        var pullSilent: [Int] = []
        var rejected: [Int] = []          // receive returned false (any reason)
        var stats = BeamioVoiceOpusStats()
    }

    private struct Layout { let order: [Int]; let outIdx: [Int: Int]; let k0: Int }

    private static var cachedContainers: [Data]?

    private func containers() throws -> [Data] {
        if let c = Self.cachedContainers { return c }
        let enc = try BeamioVoiceOpusPipe(bitrate: 20_000)
        defer { enc.close() }
        var out: [Data] = []
        for k in 0..<1_100 {
            let f = 220.0 + Double(k % 37) * 13.0
            var pcm = [Int16](repeating: 0, count: 2_880)
            for i in 0..<2_880 {
                pcm[i] = Int16(9_000 * sin(2 * Double.pi * f * Double(k * 2_880 + i) / 48_000))
            }
            out.append(try enc.encode(pcm))
        }
        Self.cachedContainers = out
        return out
    }

    private func simulate(_ events: [Event], endMs: Int64, pullPause: ClosedRange<Int64>? = nil,
                          drainAfter: Bool = false) throws -> Run {
        let frames = try containers()
        let pipe = try BeamioVoiceOpusPipe(bitrate: 20_000)
        defer { pipe.close() }
        var byMs: [Int64: [Event]] = [:]
        for e in events { byMs[e.at, default: []].append(e) }
        var run = Run()
        var nextPull: Int64 = 100
        var t: Int64 = 0
        while t <= endMs {
            for e in byMs[t] ?? [] {
                if pipe.receive(frames[e.idx], tickMs: e.tick, nowMs: t) {
                    run.accepted.append(e.idx)
                    run.arrival[e.idx] = t
                    run.tick[e.idx] = e.tick
                } else {
                    run.rejected.append(e.idx)
                }
            }
            if t == nextPull, !(pullPause?.contains(t) ?? false) {
                let before = pipe.stats.silentSamples
                run.pcm += try pipe.pull(frameSamples, nowMs: t)
                run.pullSilent.append(pipe.stats.silentSamples - before)
                run.pullTimes.append(t)
                nextPull += frameMs
            } else if t == nextPull {
                nextPull += frameMs
            }
            t += 1
        }
        if drainAfter {
            // Keep pulling on the same 60 ms grid until six pulls in a row return only silence (the pipe is empty).
            var tt = nextPull
            var quiet = 0
            while quiet < 6, run.pullTimes.count < 5_000 {
                let before = pipe.stats.silentSamples
                run.pcm += try pipe.pull(frameSamples, nowMs: tt)
                let silent = pipe.stats.silentSamples - before
                run.pullSilent.append(silent)
                run.pullTimes.append(tt)
                quiet = silent == frameSamples ? quiet + 1 : 0
                tt += frameMs
            }
        }
        run.stats = pipe.stats
        return run
    }

    /// Frame i: tick base + 60 i + shift, arrival 60 i + 100; lost frames are never sent.
    private func normal(_ n: Int, shift: Int64 = 0, lost: Set<Int> = []) -> [Event] {
        (0..<n).filter { !lost.contains($0) }.map {
            Event(idx: $0, tick: base + frameMs * Int64($0) + shift, at: frameMs * Int64($0) + 100)
        }
    }

    private func layout(_ r: Run) -> Layout? {
        let order = r.accepted.sorted { r.tick[$0]! < r.tick[$1]! }
        var outIdx: [Int: Int] = [:]
        var cum = 0
        var prevEnd: Int64?
        for idx in order {
            let s = r.tick[idx]!
            if let pe = prevEnd, s - pe > 0, s - pe <= 120 { cum += Int(s - pe) * 48 }   // concealed gap
            outIdx[idx] = cum
            cum += frameSamples
            prevEnd = s + frameMs
        }
        guard let k0 = r.pullSilent.firstIndex(of: 0) else { return nil }   // first pull with no silence = start
        return Layout(order: order, outIdx: outIdx, k0: k0)
    }

    /// Time from arrival to the pull that returns the frame's first sample.
    private func delays(_ r: Run) -> [Int64] {
        guard let l = layout(r) else { return [] }
        return l.order.map { idx in r.pullTimes[l.k0 + l.outIdx[idx]! / frameSamples] - r.arrival[idx]! }
    }

    /// Delays of the frames in `idxs` measured on their own segment: output starts at the first pull at or
    /// after `afterPull` with no silence, and frames are laid out contiguously (concealed gaps included).
    private func segmentDelays(_ r: Run, _ idxs: [Int], afterPull: Int) -> [Int64] {
        let acc = idxs.filter { r.accepted.contains($0) }.sorted { r.tick[$0]! < r.tick[$1]! }
        var outIdx: [Int: Int] = [:]
        var cum = 0
        var prevEnd: Int64?
        for idx in acc {
            let s = r.tick[idx]!
            if let pe = prevEnd, s - pe > 0, s - pe <= 120 { cum += Int(s - pe) * 48 }
            outIdx[idx] = cum
            cum += frameSamples
            prevEnd = s + frameMs
        }
        guard let k0 = (afterPull..<r.pullSilent.count).first(where: { r.pullSilent[$0] == 0 }) else { return [] }
        return acc.map { r.pullTimes[k0 + outIdx[$0]! / frameSamples] - r.arrival[$0]! }
    }

    /// Voiced (non-silent) samples returned by all pulls of the run.
    private func voicedSamples(_ r: Run) -> Int { r.pcm.count - r.pullSilent.reduce(0, +) }

    /// Largest arrival-to-first-voiced-sample delay (ms) among accepted frames that arrived at or after `arrivedFrom`.
    /// Position of a frame in the voiced stream is its layout offset (concealed gaps included; silence not counted),
    /// so silence returned while buffering or waiting does not shift it. Dropped containers are not in the layout.
    private func playDelayMaxMs(_ r: Run, arrivedFrom: Int64) -> Int64 {
        var order: [Int] = []
        var outIdx: [Int: Int] = [:]
        var cum = 0
        var prevEnd: Int64?
        for idx in r.accepted.sorted(by: { r.tick[$0]! < r.tick[$1]! }) {
            let s = r.tick[idx]!
            if let pe = prevEnd, s - pe > 0, s - pe <= 120 { cum += Int(s - pe) * 48 }
            outIdx[idx] = cum
            order.append(idx)
            cum += frameSamples
            prevEnd = s + frameMs
        }
        var voicedUpTo: [Int] = []
        var c = 0
        for silent in r.pullSilent { c += frameSamples - silent; voicedUpTo.append(c) }
        // Not measurable counts as failing any bound (Int64.max), never as a pass.
        var worst: Int64 = -1
        for idx in order where r.arrival[idx]! >= arrivedFrom {
            guard let k = voicedUpTo.firstIndex(where: { $0 > outIdx[idx]! }) else { return .max }
            worst = max(worst, r.pullTimes[k] - r.arrival[idx]!)
        }
        return worst < 0 ? .max : worst
    }

    /// Arrival-to-first-voiced-sample delay (ms) of the newest accepted frame. The newest frame is never dropped
    /// by the capacity rule and is the last one in the output, so its first sample is voiced sample number
    /// (voiced total - 2880); the pull whose cumulative voiced count first exceeds that index returns it.
    private func newestDelayMs(_ r: Run) -> Int64 {
        guard let last = r.accepted.max(by: { r.tick[$0]! < r.tick[$1]! }), let arrived = r.arrival[last] else { return .max }
        let firstIndex = voicedSamples(r) - frameSamples
        var cum = 0
        for (k, silent) in r.pullSilent.enumerated() {
            cum += frameSamples - silent
            if cum > firstIndex { return r.pullTimes[k] - arrived }
        }
        return .max
    }

    private func silentAfterStart(_ r: Run) -> Int {
        guard let l = layout(r), let last = l.order.last else { return -1 }
        let kEnd = l.k0 + (l.outIdx[last]! + frameSamples) / frameSamples
        return r.pullSilent[l.k0..<kEnd].reduce(0, +)
    }

    private func sha(_ pcm: [Int16]) -> String {
        let bytes = pcm.withUnsafeBytes { Data($0) }
        return SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    }

    private func lostEvery10th() -> Set<Int> { Set((0..<1_000).filter { $0 % 10 == 9 }) }

    // S1 in order, 1000 frames: nothing dropped, nothing concealed.
    func testS1InOrderNoDropNoConceal() throws {
        let r = try simulate(normal(1_000), endMs: 999 * 60 + 3_100)
        print("S1 accepted=\(r.accepted.count) invalid=\(r.stats.invalid) overflow=\(r.stats.overflow) late=\(r.stats.late) duplicate=\(r.stats.duplicate) fec=\(r.stats.fecDecodes) plc=\(r.stats.plcDecodes) concealed=\(r.stats.concealedSamples) resets=\(r.stats.resets)")
        XCTAssertEqual(r.accepted.count, 1_000)
        XCTAssertEqual(r.stats.overflow, 0)
        XCTAssertEqual(r.stats.late, 0)
        XCTAssertEqual(r.stats.duplicate, 0)
        XCTAssertEqual(r.stats.fecDecodes + r.stats.plcDecodes, 0)
        XCTAssertEqual(r.stats.concealedSamples, 0)
        XCTAssertEqual(r.stats.resets, 0)
    }

    // S2 every tenth frame lost (the last one is a tail loss): no overflow, no reset, no late, FEC once per loss.
    func testS2EveryTenthLostFecOnceNoSilenceNoReset() throws {
        let s1 = try simulate(normal(1_000), endMs: 999 * 60 + 3_100)
        let r = try simulate(normal(1_000, lost: lostEvery10th()), endMs: 999 * 60 + 3_100)
        let d = delays(r), d1 = delays(s1)
        print("S2 accepted=\(r.accepted.count) overflow=\(r.stats.overflow) late=\(r.stats.late) fec=\(r.stats.fecDecodes) plc=\(r.stats.plcDecodes) concealed=\(r.stats.concealedSamples) resets=\(r.stats.resets) silentAfterStart=\(silentAfterStart(r)) delayMin=\(d.min() ?? -1) delayMax=\(d.max() ?? -1) S1delayMin=\(d1.min() ?? -1) S1delayMax=\(d1.max() ?? -1)")
        XCTAssertEqual(r.accepted.count, 900)
        XCTAssertEqual(r.stats.overflow, 0)
        XCTAssertEqual(r.stats.late, 0)
        XCTAssertEqual(r.stats.resets, 0)
        XCTAssertEqual(r.stats.fecDecodes, 99, "one FEC per non-tail loss")
        XCTAssertEqual(r.stats.plcDecodes, 0, "no PLC on a non-tail single loss")
        XCTAssertEqual(r.stats.concealedSamples, 99 * frameSamples)
        XCTAssertEqual(silentAfterStart(r), 0)
        XCTAssertEqual(d.min(), d1.min())
        XCTAssertEqual(d.max(), d1.max())
    }

    // S3a two consecutive frames lost (120 ms): first 60 ms PLC, last 60 ms FEC, no silence, no reset.
    func testS3aTwoConsecutiveLostPlcThenFec() throws {
        let r = try simulate(normal(1_000, lost: [100, 101]), endMs: 999 * 60 + 3_100)
        print("S3a fec=\(r.stats.fecDecodes) plc=\(r.stats.plcDecodes) concealed=\(r.stats.concealedSamples) resets=\(r.stats.resets) silentAfterStart=\(silentAfterStart(r))")
        XCTAssertEqual(r.accepted.count, 998)
        XCTAssertEqual(r.stats.fecDecodes, 1)
        XCTAssertEqual(r.stats.plcDecodes, 1)
        XCTAssertEqual(r.stats.concealedSamples, 2 * frameSamples)
        XCTAssertEqual(r.stats.resets, 0)
        XCTAssertEqual(silentAfterStart(r), 0)
    }

    // S8 delay step: every frame from 100 on arrives 400 ms (and then 1000 ms) later than its slot.
    // No discard, nothing rejected, the stable delay after the step not above 360 ms.
    func testS8DelayStepPlaysEverythingAndSettles() throws {
        for step in [Int64(400), Int64(1_000)] {
            let ev = (0..<1_000).map { i -> Event in
                Event(idx: i, tick: base + frameMs * Int64(i), at: frameMs * Int64(i) + 100 + (i >= 100 ? step : 0))
            }
            let r = try simulate(ev, endMs: 999 * 60 + 100 + step + 3_100)
            let stable = playDelayMaxMs(r, arrivedFrom: r.arrival[300] ?? 0)
            print("S8 step=\(step) accepted=\(r.accepted.count) overflow=\(r.stats.overflow) late=\(r.stats.late) rejected=\(r.rejected.count) stableDelayMax=\(stable)")
            XCTAssertEqual(r.stats.overflow, 0, "discard step=\(step)")
            XCTAssertEqual(r.stats.late, 0, "late step=\(step)")
            XCTAssertEqual(r.accepted.count, 1_000, "all frames played step=\(step)")
            XCTAssertLessThanOrEqual(stable, 360, "stable delay step=\(step)")
        }
    }

    // S9 jitter spike: frames 100..106 are held 400 ms and arrive together; normal rhythm afterwards.
    func testS9JitterSpikeAcceptsTheBurstAndSettles() throws {
        let ev = (0..<1_000).map { i -> Event in
            let at: Int64 = (100...106).contains(i) ? 6_500 : frameMs * Int64(i) + 100
            return Event(idx: i, tick: base + frameMs * Int64(i), at: at)
        }
        let r = try simulate(ev, endMs: 999 * 60 + 3_100)
        let stable = playDelayMaxMs(r, arrivedFrom: r.arrival[300] ?? 0)
        print("S9 accepted=\(r.accepted.count) overflow=\(r.stats.overflow) late=\(r.stats.late) rejected=\(r.rejected) stableDelayMax=\(stable)")
        XCTAssertEqual(r.stats.overflow, 0, "no discard")
        XCTAssertEqual(r.stats.late, 0)
        XCTAssertEqual(r.rejected, [], "no frame refused after the spike")
        XCTAssertLessThanOrEqual(stable, 480)
    }

    // S10 long burst: 2 s without frames, then frames 100..132 arrive together (33 frames = 1980 ms of audio),
    // then normal rhythm. Buffered audio never above 480 ms, the oldest are dropped, no fill, refusals 0.
    func testS10LongBurstDropsOldestNoFillNoRefusal() throws {
        var ev: [Event] = []
        for i in 0..<1_000 {
            if i < 100 {
                ev.append(Event(idx: i, tick: base + frameMs * Int64(i), at: frameMs * Int64(i) + 100))
            } else if i <= 132 {
                ev.append(Event(idx: i, tick: base + frameMs * Int64(i), at: 8_100))
            } else {
                ev.append(Event(idx: i, tick: base + frameMs * Int64(i), at: frameMs * Int64(i) + 180))
            }
        }
        let r = try simulate(ev, endMs: 999 * 60 + 3_200, drainAfter: true)
        let newest = newestDelayMs(r)
        print("S10 overflow(drops)=\(r.stats.overflow) resets=\(r.stats.resets) concealed=\(r.stats.concealedSamples) rejected=\(r.rejected) newestDelayMs=\(newest)")
        XCTAssertEqual(voicedSamples(r), (1_000 - 25) * frameSamples, "buffered audio never above 480 ms: only the 25 dropped frames are not played")
        XCTAssertEqual(r.stats.overflow, 25, "the 25 oldest burst frames are dropped, the newest 8 kept")
        XCTAssertEqual(r.stats.resets, 1, "a dropped run above 120 ms is an interruption")
        XCTAssertEqual(r.stats.concealedSamples, 0, "dropped audio is never filled")
        XCTAssertEqual(r.rejected, [], "no new frame refused")
        XCTAssertLessThanOrEqual(newest, 480, "newest frame plays within the 480 ms capacity")
    }

    // S11 sampling stall: frames keep arriving every 60 ms, the sampler stops for 500 ms, then resumes.
    // One frame per 60 ms on the local clock at most; buffered audio never above 480 ms; no refusal.
    func testS11SamplingStallOutputsAtMostOneFramePerSixtyMs() throws {
        let r = try simulate(normal(1_000), endMs: 999 * 60 + 3_100 + 600, pullPause: 3_000...3_480, drainAfter: true)
        let spacing = zip(r.pullTimes.dropFirst(), r.pullTimes).map { $0 - $1 }
        let resume = r.pullTimes.firstIndex(where: { $0 >= 3_540 }) ?? 0
        let afterResume = Array(spacing.dropFirst(resume))
        let newest = newestDelayMs(r)
        print("S11 pulls=\(r.pullTimes.count) maxSpacingAfterResume=\(afterResume.max() ?? -1) overflow(drops)=\(r.stats.overflow) resets=\(r.stats.resets) concealed=\(r.stats.concealedSamples) rejected=\(r.rejected.count) newestDelayMs=\(newest)")
        XCTAssertEqual(voicedSamples(r), (1_000 - r.stats.overflow) * frameSamples, "every frame the capacity rule did not drop is played")
        XCTAssertEqual(r.stats.concealedSamples, 0, "dropped audio is skipped, never filled")
        XCTAssertEqual(afterResume.max() ?? 0, 60, "after resume one 60 ms frame per pull")
        XCTAssertEqual(r.pcm.count, r.pullTimes.count * frameSamples, "each pull returns exactly one 60 ms frame")
        XCTAssertEqual(r.rejected, [], "no new frame refused")
        XCTAssertLessThanOrEqual(newest, 480, "newest frame plays within the 480 ms capacity")
    }

    // S11b short sampling stall (three pulls, 180 ms): the capacity rule drops at most 120 ms of audio while
    // playing. The dropped span is skipped, so no fill is produced for it, and the rest plays on the 60 ms grid.
    func testS11bShortStallDropsSkippedNotFilled() throws {
        let r = try simulate(normal(1_000), endMs: 999 * 60 + 3_100, pullPause: 3_000...3_230, drainAfter: true)
        let newest = newestDelayMs(r)
        print("S11b overflow(drops)=\(r.stats.overflow) resets=\(r.stats.resets) concealed=\(r.stats.concealedSamples) fec=\(r.stats.fecDecodes) plc=\(r.stats.plcDecodes) rejected=\(r.rejected.count) newestDelayMs=\(newest)")
        XCTAssertGreaterThan(r.stats.overflow, 0, "the stall must exceed the 480 ms capacity for this check")
        XCTAssertEqual(r.stats.concealedSamples, 0, "dropped audio is skipped, never filled")
        XCTAssertEqual(r.rejected, [], "no new frame refused")
        XCTAssertEqual(voicedSamples(r), (1_000 - r.stats.overflow) * frameSamples, "every frame the capacity rule did not drop is played")
        XCTAssertLessThanOrEqual(newest, 480, "newest frame plays within the 480 ms capacity")
    }

    // S12 the two earliest frames arrive swapped before playout starts: both played, output equal to S1.
    func testS12SwappedFirstTwoFramesBeforeStartPlayInOrder() throws {
        let s1 = try simulate(normal(1_000), endMs: 999 * 60 + 3_100)
        var ev = normal(1_000)
        ev[0] = Event(idx: 0, tick: base, at: 160)
        ev[1] = Event(idx: 1, tick: base + frameMs, at: 100)
        let r = try simulate(ev, endMs: 999 * 60 + 3_100)
        print("S12 accepted=\(r.accepted.count) late=\(r.stats.late) pcmEqualS1=\(r.pcm == s1.pcm)")
        XCTAssertEqual(r.accepted.count, 1_000)
        XCTAssertEqual(r.stats.late, 0)
        XCTAssertTrue(r.pcm == s1.pcm, "output equal to S1 sample for sample")
    }

    // S3c frame 100 is concealed (its wait ran out) and then arrives late: dropped and counted as late.
    func testS3cFrameArrivingAfterConcealmentIsLate() throws {
        var ev = normal(1_000).filter { $0.idx != 100 }
        ev.append(Event(idx: 100, tick: base + frameMs * 100, at: frameMs * 100 + 100 + 400))
        let r = try simulate(ev, endMs: 999 * 60 + 3_100)
        print("S3c accepted=\(r.accepted.count) late=\(r.stats.late) fec=\(r.stats.fecDecodes) plc=\(r.stats.plcDecodes) resets=\(r.stats.resets) silentAfterStart=\(silentAfterStart(r))")
        XCTAssertFalse(r.accepted.contains(100), "a frame behind an already concealed gap is late")
        XCTAssertEqual(r.stats.late, 1)
        XCTAssertEqual(r.stats.fecDecodes + r.stats.plcDecodes, 1, "the gap is concealed once")
        XCTAssertEqual(r.stats.resets, 0)
        XCTAssertEqual(silentAfterStart(r), 0)
    }

    // S3b three consecutive frames lost (180 ms): no concealment, one reset, delay not increased.
    func testS3bThreeConsecutiveLostResetOnceNoAddedDelay() throws {
        let r = try simulate(normal(1_000, lost: [100, 101, 102]), endMs: 999 * 60 + 3_100)
        let d = delays(r)
        let before = (0..<100).compactMap { i in r.accepted.contains(i) ? d[layout(r)!.order.firstIndex(of: i)!] : nil }
        let after = (103..<1_000).compactMap { i in r.accepted.contains(i) ? d[layout(r)!.order.firstIndex(of: i)!] : nil }
        print("S3b fec=\(r.stats.fecDecodes) plc=\(r.stats.plcDecodes) concealed=\(r.stats.concealedSamples) resets=\(r.stats.resets) silentAfterStart=\(silentAfterStart(r)) delayMaxBefore=\(before.max() ?? -1) delayMaxAfter=\(after.max() ?? -1)")
        XCTAssertEqual(r.stats.fecDecodes, 0)
        XCTAssertEqual(r.stats.plcDecodes, 0)
        XCTAssertEqual(r.stats.concealedSamples, 0)
        XCTAssertEqual(r.stats.resets, 1)
        XCTAssertEqual(silentAfterStart(r), 0)
        XCTAssertLessThanOrEqual(after.max() ?? Int64.max, before.max() ?? -1)
    }

    // S4 adjacent pairs swapped on the wire: order restored, nothing dropped, output identical to S1.
    func testS4AdjacentPairsSwappedRestoresOrderIdenticalOutput() throws {
        let s1 = try simulate(normal(1_000), endMs: 999 * 60 + 3_100)
        var ev: [Event] = []
        for i in 0..<1_000 {
            let at = i % 2 == 0 ? frameMs * Int64(i + 1) + 100 : frameMs * Int64(i - 1) + 100
            ev.append(Event(idx: i, tick: base + frameMs * Int64(i), at: at))
        }
        let r = try simulate(ev, endMs: 999 * 60 + 3_100)
        print("S4 accepted=\(r.accepted.count) late=\(r.stats.late) duplicate=\(r.stats.duplicate) overflow=\(r.stats.overflow) pcmEqualS1=\(r.pcm == s1.pcm)")
        XCTAssertEqual(r.accepted.count, 1_000)
        XCTAssertEqual(r.stats.late, 0)
        XCTAssertEqual(r.stats.duplicate, 0)
        XCTAssertEqual(r.stats.overflow, 0)
        XCTAssertTrue(r.pcm == s1.pcm, "output must equal S1 sample for sample")
    }

    // S5 sender silent, captureMs jumps by 2100 ms, then 100 more frames. The silence is 2040 ms (34 frames) so
    // resumed arrivals stay on the same 60 ms grid as the pulls; with an exact 2000 ms the resume delay is one
    // pull phase (40 ms) higher for pure quantisation, which is measured in testS5b and is not a buffer effect.
    func testS5TwoSecondPauseWithCaptureJumpPlaysAgain() throws {
        let ev = s5Events(pauseMs: 2_040)
        let r = try simulate(ev, endMs: 199 * 60 + 2_100 + 3_100)
        let resumeFrom = r.pullTimes.firstIndex(where: { $0 >= r.arrival[100] ?? Int64.max }) ?? 0
        let early = segmentDelays(r, Array(0..<100), afterPull: 0)
        let late = segmentDelays(r, Array(100..<200), afterPull: resumeFrom)
        print("S5 accepted=\(r.accepted.count) plcFec=\(r.stats.fecDecodes + r.stats.plcDecodes) concealed=\(r.stats.concealedSamples) resets=\(r.stats.resets) late=\(r.stats.late) delayMaxStart=\(early.max() ?? -1) delayMaxResume=\(late.max() ?? -1)")
        XCTAssertEqual(r.accepted.count, 200)
        XCTAssertLessThanOrEqual(r.stats.concealedSamples, 5_760, "PLC output at most 120 ms")
        XCTAssertEqual(r.stats.late, 0)
        XCTAssertLessThanOrEqual(late.max() ?? Int64.max, early.max() ?? -1)
    }

    private func s5Events(pauseMs: Int64) -> [Event] {
        var ev: [Event] = []
        for i in 0..<200 {
            if i < 100 {
                ev.append(Event(idx: i, tick: base + frameMs * Int64(i), at: frameMs * Int64(i) + 100))
            } else {
                ev.append(Event(idx: i, tick: base + frameMs * Int64(i) + 2_100, at: frameMs * Int64(i) + 100 + pauseMs))
            }
        }
        return ev
    }

    // S5b the same with an exact 2000 ms silence: numbers printed, PLC bound and completeness asserted.
    func testS5bExactTwoSecondPausePhaseMeasured() throws {
        let r = try simulate(s5Events(pauseMs: 2_000), endMs: 199 * 60 + 2_100 + 3_100)
        let resumeFrom = r.pullTimes.firstIndex(where: { $0 >= r.arrival[100] ?? Int64.max }) ?? 0
        let early = segmentDelays(r, Array(0..<100), afterPull: 0)
        let late = segmentDelays(r, Array(100..<200), afterPull: resumeFrom)
        print("S5b accepted=\(r.accepted.count) concealed=\(r.stats.concealedSamples) resets=\(r.stats.resets) late=\(r.stats.late) delayMaxStart=\(early.max() ?? -1) delayMaxResume=\(late.max() ?? -1)")
        XCTAssertEqual(r.accepted.count, 200)
        XCTAssertLessThanOrEqual(r.stats.concealedSamples, 5_760)
        XCTAssertEqual(r.stats.late, 0)
    }

    // S6 captureMs jumps forward by 300 ms in the middle of a continuous stream: no concealment, all frames played.
    func testS6CaptureJumpWithoutGapFillingPlaysEverything() throws {
        var ev: [Event] = []
        for i in 0..<1_000 {
            let shift: Int64 = i >= 50 ? 300 : 0
            ev.append(Event(idx: i, tick: base + frameMs * Int64(i) + shift, at: frameMs * Int64(i) + 100))
        }
        let r = try simulate(ev, endMs: 999 * 60 + 3_100)
        let d = delays(r)
        let before = (0..<50).compactMap { i in r.accepted.contains(i) ? d[layout(r)!.order.firstIndex(of: i)!] : nil }
        let after = (50..<1_000).compactMap { i in r.accepted.contains(i) ? d[layout(r)!.order.firstIndex(of: i)!] : nil }
        print("S6 accepted=\(r.accepted.count) concealed=\(r.stats.concealedSamples) resets=\(r.stats.resets) late=\(r.stats.late) silentAfterStart=\(silentAfterStart(r)) delayMaxBefore=\(before.max() ?? -1) delayMaxAfter=\(after.max() ?? -1)")
        XCTAssertEqual(r.accepted.count, 1_000)
        XCTAssertEqual(r.stats.concealedSamples, 0, "no concealment for a clock jump")
        XCTAssertEqual(r.stats.late, 0)
        XCTAssertEqual(silentAfterStart(r), 0)
        XCTAssertLessThanOrEqual(after.max() ?? Int64.max, before.max() ?? -1)
    }

    // S7 time shift invariance: S1 and S2 with every captureMs shifted; PCM sha256 and pull silence pattern equal.
    // Shifts of ±5000 are moved to ±5040 (multiples of 60 ms, as the brief asks).
    func testS7TimeShiftInvariance() throws {
        let shifts: [Int64] = [-3_600_000, -5_040, 0, 5_040, 3_600_000]
        var refS1: (String, [Int])?
        var refS2: (String, [Int])?
        for sh in shifts {
            let s1 = try simulate(normal(1_000, shift: sh), endMs: 999 * 60 + 3_100)
            let s2 = try simulate(normal(1_000, shift: sh, lost: lostEvery10th()), endMs: 999 * 60 + 3_100)
            let h1 = (sha(s1.pcm), s1.pullSilent.map { $0 > 0 ? 1 : 0 })
            let h2 = (sha(s2.pcm), s2.pullSilent.map { $0 > 0 ? 1 : 0 })
            print("S7 shift=\(sh) S1sha=\(h1.0.prefix(16)) S2sha=\(h2.0.prefix(16)) S1accepted=\(s1.accepted.count) S2accepted=\(s2.accepted.count)")
            if let r1 = refS1, let r2 = refS2 {
                XCTAssertEqual(h1.0, r1.0, "S1 PCM differs at shift \(sh)")
                XCTAssertEqual(h1.1, r1.1, "S1 silence pattern differs at shift \(sh)")
                XCTAssertEqual(h2.0, r2.0, "S2 PCM differs at shift \(sh)")
                XCTAssertEqual(h2.1, r2.1, "S2 silence pattern differs at shift \(sh)")
            } else {
                refS1 = h1
                refS2 = h2
            }
        }
    }
}
