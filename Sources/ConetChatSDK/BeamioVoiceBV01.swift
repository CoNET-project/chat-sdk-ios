import Foundation

/// BV01 video inner frame (CONTRACT-V4 §3A.2, kind=1). Header fields are little-endian.
/// Pure logic: packet codec, packetizer, reassembler and keyframe gate. No I/O and no clock of its own.
public enum BeamioVoiceBV01 {
    static let magic: [UInt8] = [0x42, 0x56, 0x30, 0x31] // "BV01"
    static let headerBytes = 24
    static let maxFragPayloadBytes = 8_880
    static let maxPacketBytes = 8_904
    static let maxFragCount = 4
    static let maxFrameBytes = 35_520
    static let maxEdge = 1_920
    static let reassemblyTimeoutMs: Int64 = 350
    static let keepLastIncompleteFrames = 3
    static let pliMinIntervalMs: Int64 = 1_000

    static let codecH264: UInt8 = 1
    static let codecVP8: UInt8 = 2
    static let flagKeyframe: UInt8 = 0x01
    static let flagConfig: UInt8 = 0x02
    static let reservedFlagsMask: UInt8 = 0xFC

    /// Host switch. Caps advertise BV01 (video 3, h264) only after the host's BV01 path is live.
    /// Until then the SDK keeps the legacy declaration (video 2, bjp2), so no peer is asked for frames it cannot read.
    public static var advertiseEnabled = false

    /// True only when the host switch is on AND this platform's H.264 encoder produced Baseline (profile_idc 66).
    /// The host must announce video 3 only through this check.
    static func canAdvertise() -> Bool {
        advertiseEnabled && BeamioVoiceH264Encoder.baselineSelfTestPassed
    }

    struct Fragment: Equatable {
        let codec: UInt8
        let flags: UInt8
        let fragIdx: Int
        let fragCnt: Int
        let width: Int
        let height: Int
        let frameId: UInt32
        let captureMs: UInt64
        let payload: [UInt8]
    }

    enum ParseError: String, Error, Equatable {
        case tooShort = "too_short"
        case oversize
        case badMagic = "bad_magic"
        case badCodec = "bad_codec"
        case reservedFlags = "reserved_flags"
        case badFragCnt = "bad_frag_cnt"
        case fragIdxOob = "frag_idx_oob"
        case badWidth = "bad_width"
        case badHeight = "bad_height"
        case badFragLen = "bad_frag_len"
    }

    /// Parses one kind=1 inner packet (24-byte header plus fragData). Invalid packets are dropped whole by the caller.
    static func parse(_ bytes: [UInt8]) -> Result<Fragment, ParseError> {
        if bytes.count < headerBytes { return .failure(.tooShort) }
        if bytes.count > maxPacketBytes { return .failure(.oversize) }
        if Array(bytes[0..<4]) != magic { return .failure(.badMagic) }
        let codec = bytes[4]
        if codec != codecH264 && codec != codecVP8 { return .failure(.badCodec) }
        let flags = bytes[5]
        if flags & reservedFlagsMask != 0 { return .failure(.reservedFlags) }
        let fragIdx = Int(bytes[6])
        let fragCnt = Int(bytes[7])
        if fragCnt < 1 || fragCnt > maxFragCount { return .failure(.badFragCnt) }
        if fragIdx >= fragCnt { return .failure(.fragIdxOob) }
        let width = Int(readLE16(bytes, 8))
        if width < 1 || width > maxEdge { return .failure(.badWidth) }
        let height = Int(readLE16(bytes, 10))
        if height < 1 || height > maxEdge { return .failure(.badHeight) }
        let fragLen = bytes.count - headerBytes
        if fragLen < 1 || fragLen > maxFragPayloadBytes { return .failure(.badFragLen) }
        return .success(Fragment(
            codec: codec, flags: flags, fragIdx: fragIdx, fragCnt: fragCnt,
            width: width, height: height,
            frameId: readLE32(bytes, 12), captureMs: readLE64(bytes, 16),
            payload: Array(bytes[headerBytes...])
        ))
    }

    /// Serializes one fragment into a kind=1 inner packet.
    static func serialize(_ f: Fragment) -> [UInt8] {
        var out = magic
        out.append(f.codec)
        out.append(f.flags)
        out.append(UInt8(f.fragIdx))
        out.append(UInt8(f.fragCnt))
        appendLE(&out, UInt64(f.width), bytes: 2)
        appendLE(&out, UInt64(f.height), bytes: 2)
        appendLE(&out, UInt64(f.frameId), bytes: 4)
        appendLE(&out, f.captureMs, bytes: 8)
        out.append(contentsOf: f.payload)
        return out
    }

    static func readLE16(_ b: [UInt8], _ o: Int) -> UInt16 {
        UInt16(b[o]) | (UInt16(b[o + 1]) << 8)
    }

    static func readLE32(_ b: [UInt8], _ o: Int) -> UInt32 {
        UInt32(readLE16(b, o)) | (UInt32(readLE16(b, o + 2)) << 16)
    }

    static func readLE64(_ b: [UInt8], _ o: Int) -> UInt64 {
        UInt64(readLE32(b, o)) | (UInt64(readLE32(b, o + 4)) << 32)
    }

    static func appendLE(_ out: inout [UInt8], _ value: UInt64, bytes: Int) {
        for i in 0..<bytes { out.append(UInt8((value >> (8 * UInt64(i))) & 0xFF)) }
    }
}

/// Sender side: splits one encoded frame into at most `maxFragCount` kind=1 packets.
enum BeamioVoiceBV01Packetizer {
    /// Returns nil when the frame cannot fit (empty, over `maxFrameBytes`, or needs more than `maxFragCount` fragments).
    /// The caller then downgrades the resolution (CONTRACT-V4 §3A.2 D6). Flags: keyframe bit on every fragment,
    /// config bit on fragment 0 only, so the reassembler's OR gives the frame flags.
    static func packetize(
        codec: UInt8, width: Int, height: Int, frameId: UInt32, captureMs: UInt64,
        keyframe: Bool, config: Bool, frame: [UInt8], maxFragCount: Int = BeamioVoiceBV01.maxFragCount
    ) -> [[UInt8]]? {
        if frame.isEmpty || frame.count > BeamioVoiceBV01.maxFrameBytes { return nil }
        let limit = min(maxFragCount, BeamioVoiceBV01.maxFragCount)
        let count = (frame.count + BeamioVoiceBV01.maxFragPayloadBytes - 1) / BeamioVoiceBV01.maxFragPayloadBytes
        if count > limit { return nil }
        let chunk = (frame.count + count - 1) / count
        var packets: [[UInt8]] = []
        for idx in 0..<count {
            let start = idx * chunk
            let end = min(frame.count, start + chunk)
            var flags: UInt8 = keyframe ? BeamioVoiceBV01.flagKeyframe : 0
            if config && idx == 0 { flags |= BeamioVoiceBV01.flagConfig }
            packets.append(BeamioVoiceBV01.serialize(BeamioVoiceBV01.Fragment(
                codec: codec, flags: flags, fragIdx: idx, fragCnt: count,
                width: width, height: height, frameId: frameId, captureMs: captureMs,
                payload: Array(frame[start..<end])
            )))
        }
        return packets
    }
}

/// Receiver side (§3A.2 重组): collects fragments per (callId, direction, frameId).
/// Timeout 350 ms from the first fragment, at most 3 incomplete frames (oldest evicted), duplicates idempotent,
/// slot or header conflicts drop the frame. Completed frames leave the table at once.
final class BeamioVoiceBV01Reassembler {
    struct CompletedFrame: Equatable {
        let frameId: UInt32
        let codec: UInt8
        let flags: UInt8
        let width: Int
        let height: Int
        let captureMs: UInt64
        let payload: [UInt8]
    }

    struct Gap: Equatable {
        let frameId: UInt32
        let reason: String
        let detail: String?
    }

    private struct Key: Hashable {
        let callId: String
        let direction: String
        let frameId: UInt32
    }

    private struct HeaderKey: Equatable {
        let codec: UInt8
        let width: Int
        let height: Int
        let fragCnt: Int
        let captureMs: UInt64
    }

    private struct Slot {
        let header: HeaderKey
        let firstAtMs: Int64
        let seq: UInt64
        var frags: [Int: [UInt8]] = [:]
        var flagsOr: UInt8 = 0
    }

    private var slots: [Key: Slot] = [:]
    private var nextSeq: UInt64 = 0

    init() {}

    /// Feeds one parsed fragment at `atMs`. Expired frames are swept first. Returns completed frames and gaps.
    func accept(
        callId: String, direction: String, fragment f: BeamioVoiceBV01.Fragment, atMs: Int64
    ) -> (completed: [CompletedFrame], gaps: [Gap]) {
        var gaps = expire(nowMs: atMs)
        let key = Key(callId: callId, direction: direction, frameId: f.frameId)
        let header = HeaderKey(codec: f.codec, width: f.width, height: f.height,
                               fragCnt: f.fragCnt, captureMs: f.captureMs)
        if var slot = slots[key] {
            if slot.header != header {
                slots.removeValue(forKey: key)
                gaps.append(Gap(frameId: f.frameId, reason: "conflict_drop", detail: "header_mismatch"))
                return (completed: [], gaps: gaps)
            }
            if let existing = slot.frags[f.fragIdx] {
                if existing != f.payload {
                    slots.removeValue(forKey: key)
                    gaps.append(Gap(frameId: f.frameId, reason: "conflict_drop", detail: "slot_conflict"))
                }
                return (completed: [], gaps: gaps)
            }
            slot.frags[f.fragIdx] = f.payload
            slot.flagsOr |= f.flags
            slots[key] = slot
        } else {
            var slot = Slot(header: header, firstAtMs: atMs, seq: nextSeq)
            nextSeq += 1
            slot.frags[f.fragIdx] = f.payload
            slot.flagsOr = f.flags
            slots[key] = slot
            while slots.count > BeamioVoiceBV01.keepLastIncompleteFrames {
                guard let oldest = slots.min(by: { $0.value.seq < $1.value.seq }) else { break }
                slots.removeValue(forKey: oldest.key)
                gaps.append(Gap(frameId: oldest.key.frameId, reason: "evicted_incomplete", detail: nil))
            }
        }
        guard let done = slots[key], done.frags.count == done.header.fragCnt else {
            return (completed: [], gaps: gaps)
        }
        slots.removeValue(forKey: key)
        var payload: [UInt8] = []
        for idx in 0..<done.header.fragCnt {
            payload.append(contentsOf: done.frags[idx] ?? [])
        }
        let frame = CompletedFrame(
            frameId: f.frameId, codec: done.header.codec, flags: done.flagsOr,
            width: done.header.width, height: done.header.height,
            captureMs: done.header.captureMs, payload: payload
        )
        return (completed: [frame], gaps: gaps)
    }

    /// Drops every incomplete frame whose first fragment is `timeout` ms old or more.
    func expire(nowMs: Int64) -> [Gap] {
        var gaps: [Gap] = []
        let stale = slots.filter { nowMs - $0.value.firstAtMs >= BeamioVoiceBV01.reassemblyTimeoutMs }
        for (key, _) in stale.sorted(by: { $0.value.seq < $1.value.seq }) {
            slots.removeValue(forKey: key)
            gaps.append(Gap(frameId: key.frameId, reason: "timeout_350ms", detail: nil))
        }
        return gaps
    }

    /// True while the frame is still being reassembled (a slot exists).
    func isOpen(callId: String, direction: String, frameId: UInt32) -> Bool {
        slots[Key(callId: callId, direction: direction, frameId: frameId)] != nil
    }

    /// Frame ids still being reassembled (incomplete).
    var openFrameIds: [UInt32] { slots.keys.map { $0.frameId } }
}

/// Frame-id continuity for one (callId, direction) stream (internal, pure logic; the caller supplies the clock).
/// Frame ids are u32 and monotonic per direction (CONTRACT-V4 §3A.2), so every comparison is modular: the signed
/// difference of the bit patterns. A skipped id is only a candidate gap. It is declared missing when it has not arrived
/// within the reassembly window (350 ms) after the later frame was seen, so a frame that arrives inside the window is
/// reordered and accepted. A frame at or behind the anchor that is neither open nor a candidate was already resolved
/// (completed, timed out or declared missing): it is late or duplicate and is dropped.
struct BeamioVoiceBV01FrameSequencer {
    /// Largest id distance still treated as continuity. Beyond it the stream is re-baselined and one gap is reported.
    static let maxContinuityJump: Int32 = 64

    struct Missing: Equatable {
        let frameId: UInt32
        let reason: String
    }

    private(set) var anchor: UInt32?
    private var candidates: [UInt32: Int64] = [:]

    /// Frame ids skipped so far that may still arrive inside the reassembly window.
    var candidateIds: [UInt32] { Array(candidates.keys) }

    /// Screens one fragment's frame id before reassembly. `isOpen` says the frame is still being reassembled.
    /// `accept == false` means a late or duplicate frame. `missing` lists the gaps decided by this arrival.
    mutating func screen(frameId: UInt32, atMs: Int64, isOpen: Bool) -> (accept: Bool, missing: [Missing]) {
        var out = expire(nowMs: atMs)
        guard let a = anchor else {
            anchor = frameId
            return (true, out)
        }
        let d = Int32(bitPattern: frameId &- a)
        if d > 0 {
            if d > Self.maxContinuityJump {
                candidates.removeAll()
                anchor = frameId
                out.append(Missing(frameId: frameId, reason: "frame_id_jump"))
                return (true, out)
            }
            var x = a &+ 1
            while x != frameId {
                if candidates[x] == nil { candidates[x] = atMs }
                x = x &+ 1
            }
            anchor = frameId
            return (true, out)
        }
        if isOpen { return (true, out) }
        if candidates.removeValue(forKey: frameId) != nil { return (true, out) }
        if d <= -Self.maxContinuityJump {
            candidates.removeAll()
            anchor = frameId
            out.append(Missing(frameId: frameId, reason: "frame_id_reset"))
            return (true, out)
        }
        return (false, out)
    }

    /// Declares candidates missing once they have been outstanding for the reassembly window, oldest id first.
    mutating func expire(nowMs: Int64) -> [Missing] {
        guard let a = anchor, !candidates.isEmpty else { return [] }
        let due = candidates
            .filter { nowMs - $0.value >= BeamioVoiceBV01.reassemblyTimeoutMs }
            .keys
            .sorted { Int32(bitPattern: $0 &- a) < Int32(bitPattern: $1 &- a) }
        for id in due { candidates.removeValue(forKey: id) }
        return due.map { Missing(frameId: $0, reason: "missing_frame_350ms") }
    }
}

/// Decoder gate (§3A.2): a keyframe is handed over only when complete and carrying its config.
/// A non-key frame without a reference is dropped until the next keyframe.
struct BeamioVoiceBV01KeyframeGate {
    private(set) var haveReference = false

    init() {}

    /// After a decode failure the reference is lost: wait for the next keyframe with configuration.
    mutating func expectKeyframe() {
        haveReference = false
    }

    mutating func admit(_ f: BeamioVoiceBV01Reassembler.CompletedFrame) -> Bool {
        let key = f.flags & BeamioVoiceBV01.flagKeyframe != 0
        let config = f.flags & BeamioVoiceBV01.flagConfig != 0
        if key {
            guard config else { return false }
            haveReference = true
            return true
        }
        return haveReference
    }
}
