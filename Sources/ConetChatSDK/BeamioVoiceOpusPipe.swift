import Foundation
import CVoiceOpus

// MARK: - Public types

/// Explicit failures. Nothing is turned into silence without a counter or a throw.
enum BeamioVoiceOpusError: Error, Equatable {
    case badArgument(String)
    case closed
    case failed(String)
    case opus(Int32)
    case sampleCountMismatch(expected: Int, actual: Int)
}

struct BeamioVoiceOpusStats: Equatable {
    var invalid = 0           // rejected containers, bad time arguments, clock regressions
    var overflow = 0          // containers dropped (oldest first) by the 480 ms capacity
    var duplicate = 0         // timestamp already queued (exact or overlapping)
    var late = 0              // starts before the playout position
    var fecDecodes = 0        // decode_fec = 1 fills
    var plcDecodes = 0        // PLC fills
    var concealedSamples = 0  // samples generated for missing audio
    var silentSamples = 0     // zeros returned while buffering or waiting
    var resets = 0            // long gaps: decoder reset, no fill
    init() {}
}

// MARK: - Constants (48 kHz mono, 60 ms frames)

private enum BopuK {
    static let rate = 48_000
    static let msSamples = 48                 // samples per millisecond
    static let frameSamples = 2_880           // 60 ms
    static let encodeMaxBytes = 200
    static let packetMaxBytes = 1_275
    static let containerMaxBytes = 1_500
    static let headerBytes = 12
    static let maxContainerMs = 60
    static let frameMsSet = [20, 40, 60]
    // Opus buffer constants: 方案初值 (OPUS-3SDK.md, 热路径与验收). Keep them in this block only.
    static let prebufferMs = 300              // 方案初值：起播 300 ms
    static let capacityMs = 480               // 方案初值：合计容量 480 ms
    static let gapTailMs = 60
    static let gapMaxWaitMs = 180             // 方案初值：重排等待上限 180 ms
    static let concealMaxSamples = 5_760      // 120 ms
    static let pullMaxSamples = 9_600
    static let fecGridSamples = 120           // 2.5 ms
    static let timeMax: Int64 = 1 << 52   // holds Unix ms (~1.8e12); tickMs x 48 samples still fits in Int64
    static let bitrateRange = 16_000...24_000 // plan: CBR 16–24 kbps, default 20 kbps
}

// MARK: - BOPU v1 container

/// Layout (little-endian):
/// "BOPU" | version u8 =1 | flags u8 (bit0 = FEC, others 0) | frameMs u8 |
/// frameCount u8 | rate u32 = 48000 | repeated { len u16, packet[len] }
enum BeamioBopuCodec {
    static let magic: [UInt8] = [0x42, 0x4F, 0x50, 0x55]   // "BOPU"
    static let version: UInt8 = 1

    struct Parsed: Equatable {
        let frameMs: Int
        let fec: Bool
        let packets: [[UInt8]]
    }

    private static func bad(_ why: String) -> BeamioVoiceOpusError {
        .badArgument("container: " + why)
    }

    static func build(frameMs: Int, fec: Bool, packets: [[UInt8]]) throws -> [UInt8] {
        guard BopuK.frameMsSet.contains(frameMs) else { throw bad("frameMs") }
        guard (1...3).contains(packets.count),
              frameMs * packets.count <= BopuK.maxContainerMs else {
            throw bad("frameCount")
        }
        let rate = UInt32(BopuK.rate)
        var out: [UInt8] = magic
        out.append(version)
        out.append(fec ? 1 : 0)
        out.append(UInt8(frameMs))
        out.append(UInt8(packets.count))
        out.append(UInt8(rate & 0xFF))
        out.append(UInt8((rate >> 8) & 0xFF))
        out.append(UInt8((rate >> 16) & 0xFF))
        out.append(UInt8(rate >> 24))
        for p in packets {
            guard (1...BopuK.packetMaxBytes).contains(p.count) else { throw bad("packet length") }
            out.append(UInt8(p.count & 0xFF))
            out.append(UInt8(p.count >> 8))
            out += p
        }
        guard out.count <= BopuK.containerMaxBytes else { throw bad("total length") }
        return out
    }

    /// Strict parse: exact header, 1...3 frames, 1...1275 bytes each, no truncation, no trailing bytes.
    static func parse(_ b: [UInt8]) throws -> Parsed {
        guard b.count >= BopuK.headerBytes + 2, b.count <= BopuK.containerMaxBytes else {
            throw bad("size")
        }
        guard Array(b[0..<4]) == magic else { throw bad("magic") }
        guard b[4] == version else { throw bad("version") }
        let flags = b[5]
        guard flags & 0xFE == 0 else { throw bad("flags") }
        let frameMs = Int(b[6])
        guard BopuK.frameMsSet.contains(frameMs) else { throw bad("frameMs") }
        let frameCount = Int(b[7])
        guard (1...3).contains(frameCount), frameMs * frameCount <= BopuK.maxContainerMs else {
            throw bad("frameCount")
        }
        let rate: UInt32 = UInt32(b[8]) | (UInt32(b[9]) << 8)
            | (UInt32(b[10]) << 16) | (UInt32(b[11]) << 24)
        guard rate == UInt32(BopuK.rate) else { throw bad("rate") }

        var packets: [[UInt8]] = []
        var off = BopuK.headerBytes
        for _ in 0..<frameCount {
            guard off + 2 <= b.count else { throw bad("truncated length") }
            let len = Int(b[off]) | (Int(b[off + 1]) << 8)
            off += 2
            guard (1...BopuK.packetMaxBytes).contains(len) else { throw bad("packet length") }
            guard off + len <= b.count else { throw bad("truncated packet") }
            packets.append(Array(b[off..<(off + len)]))
            off += len
        }
        guard off == b.count else { throw bad("trailing bytes") }
        return Parsed(frameMs: frameMs, fec: flags & 1 == 1, packets: packets)
    }
}

// MARK: - Queued unit

/// One container: consecutive Opus packets starting at `startSamples` on the audio timeline.
private struct Chunk {
    let startSamples: Int64
    let frameMs: Int
    let fec: Bool
    let packets: [[UInt8]]
    let arrivalMs: Int64

    var packetSamples: Int { frameMs * BopuK.msSamples }
    var durSamples: Int { packetSamples * packets.count }
    var endSamples: Int64 { startSamples + Int64(durSamples) }
}

// MARK: - Pipe

/// Single-owner object: use only on its serial media queue. No locks, no timers.
/// `pull` is the clock: each call advances playout by the requested samples.
final class BeamioVoiceOpusPipe {
    private var encoder: OpaquePointer?
    private var decoder: OpaquePointer?
    private var closed = false
    private var failure: String?

    private var queue: [Chunk] = []          // undecoded, sorted by startSamples
    private var fifo: [Int16] = []           // decoded or concealed PCM not yet returned
    private var decodedEnd: Int64?           // timeline end of fifo; nil = re-anchor on next chunk
    private var playedEnd: Int64?            // timeline end of last decoded chunk (late guard)
    private var playing = false
    private var gapActive = false
    private var gapWaited = 0                // samples played out of the reserve while a head gap is open
    private var gapBudget = 0                // wait allowed for the open gap, frozen when it opens (samples)
    private var droppedRunSamples = 0        // audio dropped by the capacity rule since the last pull
    private var droppedRunReset = false      // the current dropped run already reset the decoder
    private var lastNowMs: Int64?

    private(set) var stats = BeamioVoiceOpusStats()
    /// Read-only: decoded audio not yet taken plus queued audio, in samples (tests and diagnostics).
    var bufferedAudioSamples: Int { fifo.count + queuedSamples }

    init(bitrate: Int = 20_000) throws {
        guard BopuK.bitrateRange.contains(bitrate) else {
            throw BeamioVoiceOpusError.badArgument("bitrate")
        }
        var enc: OpaquePointer? = nil
        let encRc = cvo_enc_create(Int32(bitrate), &enc)
        guard encRc == 0, let e = enc else {
            throw BeamioVoiceOpusError.opus(encRc)
        }
        var dec: OpaquePointer? = nil
        let decRc = cvo_dec_create(&dec)
        guard decRc == 0, let d = dec else {
            cvo_enc_destroy(e)
            throw BeamioVoiceOpusError.opus(decRc)
        }
        encoder = e
        decoder = d
    }

    deinit { close() }

    func close() {
        if let e = encoder { cvo_enc_destroy(e) }
        if let d = decoder { cvo_dec_destroy(d) }
        encoder = nil
        decoder = nil
        closed = true
        queue.removeAll()
        fifo.removeAll()
        decodedEnd = nil
        playedEnd = nil
        playing = false
        gapActive = false
        gapWaited = 0
        lastNowMs = nil
    }

    func lookahead() throws -> Int {
        guard !closed, let e = encoder else { throw BeamioVoiceOpusError.closed }
        let r = cvo_enc_lookahead(e)
        guard r >= 0 else { throw BeamioVoiceOpusError.opus(r) }
        return Int(r)
    }

    /// Encodes one 2880-sample mono 48 kHz frame into a one-frame BOPU container.
    func encode(_ pcm: [Int16]) throws -> Data {
        guard !closed, let e = encoder else { throw BeamioVoiceOpusError.closed }
        guard pcm.count == BopuK.frameSamples else {
            throw BeamioVoiceOpusError.badArgument("pcm must be 2880 samples")
        }
        var packet = [UInt8](repeating: 0, count: BopuK.encodeMaxBytes)
        let n: Int32 = pcm.withUnsafeBufferPointer { pin in
            packet.withUnsafeMutableBufferPointer { pout in
                cvo_enc_encode(e, pin.baseAddress, Int32(BopuK.frameSamples),
                               pout.baseAddress, Int32(pout.count))
            }
        }
        guard n > 0, Int(n) <= BopuK.encodeMaxBytes else { throw BeamioVoiceOpusError.opus(n) }
        let bytes = try BeamioBopuCodec.build(frameMs: 60, fec: true,
                                        packets: [Array(packet[0..<Int(n)])])
        return Data(bytes)
    }

    /// Queues one container at upstream-authenticated audio time `tickMs`, arriving at monotonic `nowMs`.
    /// Returns false on any rejection; the reason is counted in `stats`.
    @discardableResult
    func receive(_ data: Data, tickMs: Int64, nowMs: Int64) -> Bool {
        guard !closed, failure == nil else { return false }
        guard (0...BopuK.timeMax).contains(tickMs), (0...BopuK.timeMax).contains(nowMs) else {
            stats.invalid += 1
            return false
        }
        if let last = lastNowMs, nowMs < last {
            stats.invalid += 1
            return false
        }

        let parsed: BeamioBopuCodec.Parsed
        do {
            parsed = try BeamioBopuCodec.parse([UInt8](data))
        } catch {
            stats.invalid += 1
            return false
        }
        for packet in parsed.packets {
            guard packet.count <= BopuK.encodeMaxBytes,
                  let n = BeamioVoiceOpusPipe.opusSamples(packet),
                  n == parsed.frameMs * BopuK.msSamples else {
                stats.invalid += 1
                return false
            }
        }

        let chunk = Chunk(startSamples: tickMs * Int64(BopuK.msSamples),
                          frameMs: parsed.frameMs,
                          fec: parsed.fec,
                          packets: parsed.packets,
                          arrivalMs: nowMs)
        if let end = playedEnd, chunk.startSamples < end {
            stats.late += 1
            return false
        }
        for q in queue where chunk.startSamples < q.endSamples && q.startSamples < chunk.endSamples {
            stats.duplicate += 1
            return false
        }
        lastNowMs = nowMs
        let at = queue.firstIndex(where: { $0.startSamples > chunk.startSamples }) ?? queue.count
        queue.insert(chunk, at: at)
        enforceCapacity()
        return true
    }

    /// Returns exactly `samples` PCM samples. Buffering, waiting and underrun are zero-filled and counted in
    /// `stats.silentSamples`. Decoder failures throw and put the pipe into a failed state.
    func pull(_ samples: Int, nowMs: Int64) throws -> [Int16] {
        guard !closed else { throw BeamioVoiceOpusError.closed }
        if let why = failure { throw BeamioVoiceOpusError.failed(why) }
        guard (1...BopuK.pullMaxSamples).contains(samples) else {
            throw BeamioVoiceOpusError.badArgument("samples")
        }
        guard (0...BopuK.timeMax).contains(nowMs) else {
            throw BeamioVoiceOpusError.badArgument("nowMs")
        }
        if let last = lastNowMs, nowMs < last {
            throw BeamioVoiceOpusError.badArgument("nowMs moved backwards")
        }
        lastNowMs = nowMs
        droppedRunSamples = 0
        droppedRunReset = false

        if !playing {
            guard shouldStart(nowMs: nowMs) else { return silence(samples) }
            playing = true
        }

        do {
            try drain(need: samples)
        } catch {
            failure = String(describing: error)
            throw error
        }

        let take = min(samples, fifo.count)
        var out = Array(fifo.prefix(take))
        fifo.removeFirst(take)
        if gapActive { gapWaited += take }
        if take < samples {
            out += silence(samples - take)
        }
        if fifo.isEmpty && queue.isEmpty { enterBuffering() }
        return out
    }

    // MARK: - Internals

    private var queuedSamples: Int {
        queue.reduce(0) { $0 + $1.durSamples }
    }

    private func shouldStart(nowMs: Int64) -> Bool {
        if fifo.count + queuedSamples >= BopuK.prebufferMs * BopuK.msSamples { return true }
        guard let oldest = queue.map({ $0.arrivalMs }).min() else { return false }
        return nowMs - oldest >= Int64(BopuK.prebufferMs)
    }

    /// Keeps buffered audio at or below the 480 ms capacity by dropping the OLDEST audio. New frames are never refused.
    /// Dropped audio is skipped, never filled. A dropped run above 120 ms is an interruption: decoder reset.
    /// `stats.overflow` counts the queued containers dropped by this rule.
    private func enforceCapacity() {
        var excess = fifo.count + queuedSamples - BopuK.capacityMs * BopuK.msSamples
        guard excess > 0 else { return }
        var dropped = 0
        while excess > 0 {
            if !fifo.isEmpty {
                let k = min(excess, fifo.count)
                fifo.removeFirst(k)
                dropped += k
                excess -= k
            } else if let head = queue.first {
                queue.removeFirst()
                stats.overflow += 1
                dropped += head.durSamples
                excess -= head.durSamples
                if decodedEnd != nil { decodedEnd = head.endSamples }   // skip the dropped span, do not fill it
            } else {
                break
            }
        }
        droppedRunSamples += dropped
        if droppedRunSamples > BopuK.concealMaxSamples, !droppedRunReset, let d = decoder {
            _ = cvo_dec_reset(d)
            stats.resets += 1
            droppedRunReset = true
        }
    }

    /// Wait allowed for a head gap: min(180 ms, playable reserve - 60 ms). The reserve is the decoded audio
    /// before the gap (`fifo`); frames queued behind the gap are not reserve. Frozen when the gap opens.
    private func openGapBudget() -> Int {
        let reserveSamples = fifo.count
        let allowedSamples = max(0, reserveSamples - BopuK.gapTailMs * BopuK.msSamples)
        return min(BopuK.gapMaxWaitMs * BopuK.msSamples, allowedSamples)
    }

    private func drain(need: Int) throws {
        while let head = queue.first {
            let end = decodedEnd ?? head.startSamples
            let gap = head.startSamples - end
            guard gap >= 0 else { throw BeamioVoiceOpusError.failed("timeline overlap") }
            if gap == 0 {
                gapActive = false
                gapWaited = 0
                guard fifo.count < need else { return }
                try decodeHead()
            } else {
                if !gapActive {
                    gapActive = true
                    gapWaited = 0
                    gapBudget = openGapBudget()
                }
                // While the wait holds, this pull is served from the reserve (fifo >= need, no silence).
                // If this pull would overrun the budget, the gap is concealed now: the fill is appended after the
                // decoded audio, which is exactly where the gap sits.
                guard gapWaited + need > gapBudget else { return }
                gapActive = false
                gapWaited = 0
                try concealGap(before: head, gap: Int(gap))
            }
        }
    }

    /// Fills exactly the missing audio before `head`. The FEC frame (if the head carries FEC) is the frame
    /// immediately before head; the rest is bounded PLC. Gaps above 120 ms reset the decoder and are skipped.
    private func concealGap(before head: Chunk, gap: Int) throws {
        guard gap % BopuK.fecGridSamples == 0 else {
            throw BeamioVoiceOpusError.failed("gap is not on the 2.5 ms grid")
        }
        guard gap <= BopuK.concealMaxSamples else {
            try resetDecoder()
            stats.resets += 1
            decodedEnd = head.startSamples
            return
        }
        let fecLen = (head.fec && head.packetSamples <= gap) ? head.packetSamples : 0
        let plcLen = gap - fecLen
        if plcLen > 0 {
            let pcm = try decodeFrames(packet: nil, samples: plcLen, fec: false)
            fifo.append(contentsOf: pcm)
            stats.plcDecodes += 1
        }
        if fecLen > 0 {
            let pcm = try decodeFrames(packet: head.packets[0], samples: fecLen, fec: true)
            fifo.append(contentsOf: pcm)
            stats.fecDecodes += 1
        }
        stats.concealedSamples += gap
        decodedEnd = head.startSamples
    }

    private func decodeHead() throws {
        let head = queue.removeFirst()
        for packet in head.packets {
            let pcm = try decodeFrames(packet: packet, samples: head.packetSamples, fec: false)
            fifo.append(contentsOf: pcm)
        }
        decodedEnd = head.endSamples
        playedEnd = head.endSamples
    }

    /// Decodes into exactly `samples` slots. Any count mismatch is an error, never accepted.
    private func decodeFrames(packet: [UInt8]?, samples: Int, fec: Bool) throws -> [Int16] {
        guard let d = decoder else { throw BeamioVoiceOpusError.closed }
        var pcm = [Int16](repeating: 0, count: samples)
        let r: Int32
        if let p = packet {
            r = p.withUnsafeBufferPointer { pin in
                pcm.withUnsafeMutableBufferPointer { pout in
                    cvo_dec_decode(d, pin.baseAddress, Int32(pin.count),
                                   pout.baseAddress, Int32(samples), fec ? 1 : 0)
                }
            }
        } else {
            r = pcm.withUnsafeMutableBufferPointer { pout in
                cvo_dec_decode(d, nil, 0, pout.baseAddress, Int32(samples), 0)
            }
        }
        guard r >= 0 else { throw BeamioVoiceOpusError.opus(r) }
        guard Int(r) == samples else {
            throw BeamioVoiceOpusError.sampleCountMismatch(expected: samples, actual: Int(r))
        }
        return pcm
    }

    private func resetDecoder() throws {
        guard let d = decoder else { throw BeamioVoiceOpusError.closed }
        let rc = cvo_dec_reset(d)
        guard rc == 0 else { throw BeamioVoiceOpusError.opus(rc) }
    }

    /// Buffer ran dry with nothing queued: rebuffer 300 ms before the next start.
    private func enterBuffering() {
        playing = false
        decodedEnd = nil
        gapActive = false
        gapWaited = 0
    }

    private func silence(_ n: Int) -> [Int16] {
        stats.silentSamples += n
        return [Int16](repeating: 0, count: n)
    }

    static func opusSamples(_ packet: [UInt8]) -> Int? {
        let r: Int32 = packet.withUnsafeBufferPointer { buf in
            cvo_packet_samples(buf.baseAddress, Int32(buf.count))
        }
        return r > 0 ? Int(r) : nil
    }
}
