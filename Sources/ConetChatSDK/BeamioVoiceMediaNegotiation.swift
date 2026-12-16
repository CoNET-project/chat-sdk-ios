import Foundation

/// Media capability negotiation and caps burst schedule (CONTRACT-V4 3A.4, iOS 端).
/// Pure logic: no I/O, no timers, no stored state. The caller feeds the latest valid declarations in,
/// so a degraded declaration (a failed codec removed) converges on the next call.
enum BeamioVoiceMediaNegotiation {

    /// Caps burst after the media channel is active, relative to active (contract 3A.4 D2, must).
    static let capsBurstOffsetsMs: [Int64] = [0, 500, 1_500, 4_000, 8_000]

    enum AudioCodec: Equatable {
        case bpcm    // legacy audio, used until both sides agree on Opus
        case opus    // BOPU v1
    }

    enum VideoCodec: Equatable {
        case bjp2        // legacy video
        case bv01H264    // BV01 with H.264 (iOS only ships system H.264)
    }

    /// One side's declaration, already admitted by `BeamioVoiceV4.admitUnsignedMediaControl`.
    struct Declaration: Equatable {
        /// the integer `video` field (2 = legacy, 3 = BV01 capable)
        var videoVersion: Int
        /// codec names from `audioCodecs[]` (item field `codec`)
        var audioCodecs: [String]
        /// codec names from `videoCodecs[]` (item field `codec`)
        var videoCodecs: [String]
        /// `videoMaxFrag` and `videoMaxEdge` when present
        var videoMaxFrag: Int?
        var videoMaxEdge: Int?
    }

    struct Local: Equatable {
        var audioCodecs: [String] = ["opus"]
        var videoCodecs: [String] = ["h264"]
        var videoVersion: Int = 3
        var videoMaxFrag: Int = 4
        var videoMaxEdge: Int = 1_920
        /// local media is ready to switch (both channels up, no pending codec error)
        var ready: Bool = true
    }

    struct Result: Equatable {
        var audio: AudioCodec
        var video: VideoCodec
        var videoMaxFrag: Int
        var videoMaxEdge: Int
        /// the switch to BV01 needs a keyframe as its first frame
        var videoFirstFrameMustBeKeyframe: Bool
    }

    /// `remote == nil` (caps not yet received) starts on BPCM and BJP2.
    /// Otherwise a codec is used only when both sides list it. Fragment and edge limits take the smaller value.
    static func negotiate(local: Local, remote: Declaration?) -> Result {
        guard let remote else {
            return Result(audio: .bpcm, video: .bjp2,
                          videoMaxFrag: local.videoMaxFrag, videoMaxEdge: local.videoMaxEdge,
                          videoFirstFrameMustBeKeyframe: false)
        }
        let opusBoth = local.ready
            && local.audioCodecs.contains("opus")
            && remote.audioCodecs.contains("opus")
        let h264Both = local.ready
            && local.videoCodecs.contains("h264")
            && remote.videoCodecs.contains("h264")
            && remote.videoVersion >= 3
            && local.videoVersion >= 3
        let video: VideoCodec = h264Both ? .bv01H264 : .bjp2
        let frag = min(local.videoMaxFrag, remote.videoMaxFrag ?? local.videoMaxFrag)
        let edge = min(local.videoMaxEdge, remote.videoMaxEdge ?? local.videoMaxEdge)
        return Result(audio: opusBoth ? .opus : .bpcm,
                      video: video,
                      videoMaxFrag: frag,
                      videoMaxEdge: edge,
                      videoFirstFrameMustBeKeyframe: video == .bv01H264)
    }

    /// Tracks which caps burst sends are still due after active. Call `due(nowMs:)` on each tick.
    struct CapsBurst: Equatable {
        let activeAtMs: Int64
        private(set) var sent = 0

        init(activeAtMs: Int64) { self.activeAtMs = activeAtMs }

        /// Returns true once per scheduled send whose offset has passed. Sends are never back-filled
        /// before `activeAtMs`; a late tick sends the due ones in order, one per call.
        mutating func due(nowMs: Int64) -> Bool {
            guard sent < BeamioVoiceMediaNegotiation.capsBurstOffsetsMs.count else { return false }
            let at = activeAtMs + BeamioVoiceMediaNegotiation.capsBurstOffsetsMs[sent]
            guard nowMs >= at else { return false }
            sent += 1
            return true
        }

        var finished: Bool { sent == BeamioVoiceMediaNegotiation.capsBurstOffsetsMs.count }
    }
}
