import Foundation

/// One bidirectional audio object per call generation (OPUS-3SDK 方案, iOS 端).
///
/// - `offerPCM` is the capture entry: one 2880-sample, 48 kHz mono frame becomes one BOPU v1 container
///   that the transport sends. Capture ticks must advance; a repeated or backwards tick is refused.
/// - `receive` takes an authenticated media container; `pull` returns PCM on the playout clock.
/// - `close` revokes the object and releases the codec state. Late results after close are never delivered.
///
/// Single owner: use only on the call's serial media queue. A new call generation creates a new object;
/// an old object is never reused for another generation.
final class BeamioVoiceOpusCallMedia {
    let generation: UInt64
    let bitrate: Int
    private let pipe: BeamioVoiceOpusPipe
    private var lastOfferTickMs: UInt64?
    private(set) var closed = false

    init(generation: UInt64, bitrate: Int = 20_000) throws {
        self.generation = generation
        self.bitrate = bitrate
        self.pipe = try BeamioVoiceOpusPipe(bitrate: bitrate)
    }

    /// Capture entry. Returns the one-frame BOPU v1 container to send. Throws on wrong rate, wrong size,
    /// a non-advancing tick, or after close.
    func offerPCM(_ pcm: [Int16], rate: Int, tickMs: UInt64) throws -> Data {
        guard !closed else { throw BeamioVoiceOpusError.closed }
        guard rate == 48_000 else { throw BeamioVoiceOpusError.badArgument("rate") }
        guard pcm.count == 2_880 else { throw BeamioVoiceOpusError.badArgument("pcm must be 2880 samples") }
        if let last = lastOfferTickMs, tickMs <= last {
            throw BeamioVoiceOpusError.badArgument("capture tick does not advance")
        }
        let container = try pipe.encode(pcm)
        lastOfferTickMs = tickMs
        return container
    }

    /// Authenticated inbound container at audio time `tickMs`, arriving at monotonic `nowMs`.
    @discardableResult
    func receive(_ frame: Data, tickMs: UInt64, nowMs: UInt64) -> Bool {
        guard !closed, tickMs <= UInt64(Int64.max), nowMs <= UInt64(Int64.max) else { return false }
        return pipe.receive(frame, tickMs: Int64(tickMs), nowMs: Int64(nowMs))
    }

    /// Returns exactly `samples` PCM samples on the playout clock.
    func pull(_ samples: Int, nowMs: UInt64) throws -> [Int16] {
        guard !closed else { throw BeamioVoiceOpusError.closed }
        guard nowMs <= UInt64(Int64.max) else { throw BeamioVoiceOpusError.badArgument("nowMs") }
        return try pipe.pull(samples, nowMs: Int64(nowMs))
    }

    func close() {
        guard !closed else { return }
        closed = true
        pipe.close()
    }
}
