import Foundation

/// One bidirectional audio object per call generation (OPUS-3SDK 方案, iOS 端).
///
/// - `offerPCM` is the capture entry: one 2880-sample, 48 kHz mono frame becomes one BOPU v1 container
///   that the host sends as kind 0. It works only while the committed audio codec is BOPU.
/// - `receive` takes an authenticated media container; `pull` returns PCM on the playout clock.
/// - Negotiation (CONTRACT-V4 3A.4): `markActive` starts the caps burst, `capsDue` returns the local caps text
///   when a burst send is due, `applyPeerCaps` takes an inbound caps text and may return one reply text.
///   A codec change becomes effective only at `frameBoundary()`, which the host calls before each captured frame.
/// - `close` revokes the object and releases the codec state. Late results after close are never delivered.
///
/// Single owner: use only on the call's serial media queue. A new call generation creates a new object;
/// an old object is never reused for another generation.
public final class BeamioVoiceOpusCallMedia {
    let generation: UInt64
    let bitrate: Int
    private let pipe: BeamioVoiceOpusPipe
    private var lastOfferTickMs: UInt64?
    private(set) var closed = false

    private var callId: String?
    private var sessionId: String?
    private var localAddress: String?
    private var burst: BeamioVoiceMediaNegotiation.CapsBurst?
    private var local = BeamioVoiceMediaNegotiation.Local()
    private var remote: BeamioVoiceMediaNegotiation.Declaration?
    private var pendingAudio: BeamioVoiceMediaNegotiation.AudioCodec = .bpcm
    private var committedAudio: BeamioVoiceMediaNegotiation.AudioCodec = .bpcm
    /// BV01 video decision: pending until `frameBoundary()`, like the audio codec.
    private var pendingVideoBV01 = false
    private var committedVideoBV01 = false
    private var repliedToFirstPeerCaps = false

    public init(generation: UInt64, bitrate: Int = 20_000) throws {
        self.generation = generation
        self.bitrate = bitrate
        self.pipe = try BeamioVoiceOpusPipe(bitrate: bitrate)
    }

    /// True only after `frameBoundary()` has committed a switch to BOPU. The host sends BPCM while this is false.
    public var audioUsesBOPU: Bool { committedAudio == .opus }

    /// True only after `frameBoundary()` has committed a BV01 (h264) video decision: both sides declare video 3 with
    /// h264 and this side can advertise BV01. False after `close()`. The host sends BV01 only while this is true.
    public var videoUsesBV01: Bool { !closed && committedVideoBV01 }

    /// Capture entry. Returns the one-frame BOPU v1 container to send. Throws on wrong rate, wrong size,
    /// a non-advancing tick, after close, or while the committed audio codec is not BOPU.
    public func offerPCM(_ pcm: [Int16], rate: Int, tickMs: UInt64) throws -> Data {
        guard !closed else { throw BeamioVoiceOpusError.closed }
        guard committedAudio == .opus else { throw BeamioVoiceOpusError.badArgument("audio codec is not BOPU") }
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
    public func receive(_ frame: Data, tickMs: UInt64, nowMs: UInt64) -> Bool {
        guard !closed, tickMs <= UInt64(Int64.max), nowMs <= UInt64(Int64.max) else { return false }
        return pipe.receive(frame, tickMs: Int64(tickMs), nowMs: Int64(nowMs))
    }

    /// Returns exactly `samples` PCM samples on the playout clock.
    public func pull(_ samples: Int, nowMs: UInt64) throws -> [Int16] {
        guard !closed else { throw BeamioVoiceOpusError.closed }
        guard nowMs <= UInt64(Int64.max) else { throw BeamioVoiceOpusError.badArgument("nowMs") }
        return try pipe.pull(samples, nowMs: Int64(nowMs))
    }

    /// Call became active. Starts the caps burst at offsets 0/500/1500/4000/8000 ms (contract 3A.4 D2).
    public func markActive(callId: String, sessionId: String, localAddress: String, nowMs: Int64) {
        guard !closed else { return }
        self.callId = callId
        self.sessionId = sessionId
        self.localAddress = localAddress
        burst = BeamioVoiceMediaNegotiation.CapsBurst(activeAtMs: nowMs)
    }

    /// Returns the local caps text when one burst send is due at `nowMs`, otherwise nil.
    public func capsDue(nowMs: Int64) -> String? {
        guard !closed, burst != nil, burst!.due(nowMs: nowMs) else { return nil }
        return localCapsText(atMs: nowMs)
    }

    /// Takes one inbound caps text that the host has already received on the kind 2 path.
    /// Returns the local caps text to send once (on the first valid peer caps), otherwise nil.
    /// The codec decision is pending until `frameBoundary()`.
    public func applyPeerCaps(_ text: String, peerFrom: String, nowMs: Int64) -> String? {
        guard !closed, let callId, let sessionId else { return nil }
        guard let decl = BeamioVoiceV4.mediaCapsDeclaration(
            text: text, callId: callId, sessionId: sessionId, peerFrom: peerFrom, active: burst != nil, nowMs: nowMs
        ) else { return nil }
        remote = decl
        let decision = BeamioVoiceMediaNegotiation.negotiate(local: local, remote: remote)
        pendingAudio = decision.audio
        pendingVideoBV01 = decision.video == .bv01H264 && BeamioVoiceBV01.canAdvertise()
        if repliedToFirstPeerCaps { return nil }
        repliedToFirstPeerCaps = true
        return localCapsText(atMs: nowMs)
    }

    /// Local Opus codec failed. Drops Opus from the local declaration and returns the caps text to re-announce.
    public func localAudioCodecFailed(nowMs: Int64) -> String? {
        guard !closed else { return nil }
        local.ready = false
        let decision = BeamioVoiceMediaNegotiation.negotiate(local: local, remote: remote)
        pendingAudio = decision.audio
        pendingVideoBV01 = decision.video == .bv01H264 && BeamioVoiceBV01.canAdvertise()
        return localCapsText(atMs: nowMs)
    }

    /// Applies the pending codec decision. Call before each captured frame. Returns `audioUsesBOPU` after the commit.
    @discardableResult
    public func frameBoundary() -> Bool {
        guard !closed else { return false }
        committedAudio = pendingAudio
        committedVideoBV01 = pendingVideoBV01
        return audioUsesBOPU
    }

    public func close() {
        guard !closed else { return }
        closed = true
        burst = nil
        committedVideoBV01 = false
        pipe.close()
    }

    private func localCapsText(atMs: Int64) -> String? {
        guard let callId, let sessionId, let localAddress else { return nil }
        return BeamioVoiceV4.localMediaCapsText(
            callId: callId, sessionId: sessionId, from: localAddress, atMs: atMs, opusReady: local.ready
        )
    }
}
