import Foundation
import CoreFoundation

extension BeamioVoiceV4 {
    /// Result of the single public unsigned media-control gate (CONTRACT-V4 §3A.3 / iosSdkPublicGate).
    /// The host switches on this value as its callback; the SDK never advances signed control state.
    public enum UnsignedMediaControlAdmission: Equatable {
        case accepted(type: String)
        case rejected(reason: String)
    }

    private static let unsignedMediaControlTypes: Set<String> = [
        "voice_media_caps_v1",
        "voice_video_enable_v1",
        "voice_video_disable_v1",
        "voice_video_pli_v1",
    ]
    private static let unsignedMediaControlMaxBytes = 1024
    /// Drop idle per-call PLI gates after this many ms (call-end cleanup + TTL).
    static let unsignedMediaControlPliGateTtlMs: Int64 = 15 * 60 * 1_000
    /// Per-call PLI rate gates used only inside `admitUnsignedMediaControl` (≤1 / call / 1000 ms).
    private static let pliAdmitLock = NSLock()
    /// The PLI rate gate belongs to one call session: the key is the call id together with the session id,
    /// so an old call's end or a late callback of it cannot touch the gate of another session that reuses the call id.
    private struct PliGateKey: Hashable { let callId: String; let sessionId: String }
    private static var pliGatesBySession: [PliGateKey: MediaControlPliGate] = [:]

    /// After the call is active, admit one unsigned media-control JSON body.
    /// Naming: mirrors `admitControl` / `admitDecodedControl` for signed kind=2 frames, with
    /// `UnsignedMediaControl` naming the four §3A.3 types that must not touch signed seq / active / relays / hangup.
    /// Hosts call this once per decrypted kind=2 JSON text and act on the returned admission.
    /// PLI (`voice_video_pli_v1`) is rate-limited here: at most one accept per `callId` per 1000 ms.
    public static func admitUnsignedMediaControl(
        text: String,
        callId: String,
        sessionId: String,
        peerFrom: String,
        active: Bool,
        nowMs: Int64
    ) -> UnsignedMediaControlAdmission {
        let validated = validateUnsignedMediaControl(
            text: text,
            callId: callId,
            sessionId: sessionId,
            peerFrom: peerFrom,
            active: active,
            nowMs: nowMs
        )
        guard let type = validated.type else {
            return .rejected(reason: validated.reason ?? "unknown_type")
        }
        if type == "voice_video_pli_v1" {
            pliAdmitLock.lock()
            defer { pliAdmitLock.unlock() }
            pruneUnsignedMediaControlPliGatesLocked(nowMs: nowMs)
            let gateKey = PliGateKey(callId: callId, sessionId: sessionId)
            let gate = pliGatesBySession[gateKey] ?? MediaControlPliGate()
            pliGatesBySession[gateKey] = gate
            if gate.admit(role: .recv, atMs: nowMs) == .ignore {
                return .rejected(reason: "pli_rate_limited")
            }
        }
        return .accepted(type: type)
    }

    /// Drop the PLI rate gate of this one call session. When `nowMs` is set, also drop gates idle for
    /// `unsignedMediaControlPliGateTtlMs` (~15 min), which are expired whichever session owns them. Called from call-end, not by hosts.
    internal static func clearUnsignedMediaControlCall(callId: String, sessionId: String, nowMs: Int64? = nil) {
        pliAdmitLock.lock()
        defer { pliAdmitLock.unlock() }
        pliGatesBySession.removeValue(forKey: PliGateKey(callId: callId, sessionId: sessionId))
        if let nowMs {
            pruneUnsignedMediaControlPliGatesLocked(nowMs: nowMs)
        }
    }

    /// Drop every PLI rate gate. Called from session reset.
    internal static func clearAllUnsignedMediaControlCalls() {
        pliAdmitLock.lock()
        defer { pliAdmitLock.unlock() }
        pliGatesBySession.removeAll()
    }

    /// Caller must hold `pliAdmitLock`.
    private static func pruneUnsignedMediaControlPliGatesLocked(nowMs: Int64) {
        let stale = pliGatesBySession.filter { _, gate in
            nowMs - gate.lastTouchMs >= unsignedMediaControlPliGateTtlMs
        }.map(\.key)
        for key in stale {
            pliGatesBySession.removeValue(forKey: key)
        }
    }

    /// Pure validator aligned with `validateMediaControl` in media-codec-vectors.mjs.
    static func validateUnsignedMediaControl(
        text: String,
        callId: String,
        sessionId: String,
        peerFrom: String?,
        active: Bool,
        nowMs: Int64?
    ) -> (ok: Bool, type: String?, reason: String?) {
        if !active { return (false, nil, "before_active") }
        let byteCount = text.utf8.count
        if byteCount > unsignedMediaControlMaxBytes { return (false, nil, "oversize") }
        guard let data = text.data(using: .utf8) else { return (false, nil, "not_json") }
        let raw: Any
        do {
            // fragmentsAllowed: top-level primitives become not_object (not not_json).
            raw = try JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])
        } catch {
            return (false, nil, "not_json")
        }
        guard let obj = raw as? [String: Any], !(raw is NSArray) else {
            return (false, nil, "not_object")
        }
        guard let type = obj["type"] as? String, unsignedMediaControlTypes.contains(type) else {
            return (false, nil, "unknown_type")
        }
        guard let objCallId = obj["callId"] as? String, mediaControlHex32(objCallId) else {
            return (false, nil, "call_id_not_32_hex")
        }
        guard let objSessionId = obj["sessionId"] as? String, mediaControlHex32(objSessionId) else {
            return (false, nil, "session_id_not_32_hex")
        }
        if objCallId != callId { return (false, nil, "call_id_mismatch") }
        if objSessionId != sessionId { return (false, nil, "session_id_mismatch") }
        guard let from = obj["from"] as? String, mediaControlAddress(from) else {
            return (false, nil, "bad_from")
        }
        if let peerFrom, from != peerFrom { return (false, nil, "from_not_peer") }
        // `at` is the contract field. The legacy `timestamp` field is read only when `at` is absent (r2 compatibility).
        guard let at = mediaControlSafeInt(obj["at"] ?? obj["timestamp"]) else { return (false, nil, "bad_at") }
        let clock = nowMs ?? at
        if at < clock - framePastToleranceMs || at > clock + frameFutureToleranceMs {
            return (false, nil, "at_stale")
        }
        if type == "voice_video_enable_v1" {
            guard let v = mediaControlSafeInt(obj["v"]), v == 2 || v == 3 else {
                return (false, nil, "bad_v")
            }
        }
        if type == "voice_media_caps_v1" {
            if let reason = validateMediaCapsFields(obj) { return (false, nil, reason) }
        }
        return (true, type, nil)
    }

    private static func validateMediaCapsFields(_ obj: [String: Any]) -> String? {
        if obj["video"] is [Any] { return "forbidden_video_array" }
        if obj.index(forKey: "videoVersion") != nil { return "forbidden_video_version_key" }
        if obj.index(forKey: "audio") != nil { return "forbidden_audio_key" }
        guard let video = mediaControlSafeInt(obj["video"]), video == 2 || video == 3 else {
            return "bad_video_version"
        }
        if let audioCodecs = obj["audioCodecs"], !(audioCodecs is NSNull) {
            guard let items = audioCodecs as? [Any] else { return "bad_audio_codecs" }
            for item in items {
                if let bad = checkCodecItem(item, itemReason: "bad_audio_codecs_item") { return bad }
            }
        }
        if let videoCodecs = obj["videoCodecs"], !(videoCodecs is NSNull) {
            guard let items = videoCodecs as? [Any] else { return "bad_video_codecs" }
            for item in items {
                if let bad = checkCodecItem(item, itemReason: "bad_video_codecs_item") { return bad }
            }
        }
        if let raw = obj["opusFrameMsMax"], !(raw is NSNull) {
            guard let v = mediaControlSafeInt(raw), [20, 40, 60].contains(v) else {
                return "bad_opus_frame_ms_max"
            }
        }
        if let raw = obj["opusBitrateMaxBps"], !(raw is NSNull) {
            guard let v = mediaControlSafeInt(raw), (16_000...24_000).contains(v) else {
                return "bad_opus_bitrate_max"
            }
        }
        if let raw = obj["videoMaxFrag"], !(raw is NSNull) {
            guard let v = mediaControlSafeInt(raw), (1...4).contains(v) else {
                return "bad_video_max_frag"
            }
        }
        if let raw = obj["videoMaxEdge"], !(raw is NSNull) {
            guard let v = mediaControlSafeInt(raw), (1...1920).contains(v) else {
                return "bad_video_max_edge"
            }
        }
        return nil
    }

    private static func checkCodecItem(_ item: Any, itemReason: String) -> String? {
        if item is [Any] || item is String || item is NSNull { return itemReason }
        guard let dict = item as? [String: Any] else { return itemReason }
        guard dict["codec"] is String else { return itemReason }
        if dict.index(forKey: "frameMs") != nil { return "forbidden_codec_frame_ms" }
        if dict.index(forKey: "bitrateMaxBps") != nil { return "forbidden_codec_bitrate_max" }
        if let fmtp = dict["fmtp"], !(fmtp is NSNull) {
            if fmtp is [Any] || !(fmtp is [String: Any]) { return "bad_fmtp" }
        }
        return nil
    }

    private static func mediaControlHex32(_ text: String) -> Bool {
        guard text.utf8.count == 32 else { return false }
        return text.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    private static func mediaControlAddress(_ text: String) -> Bool {
        guard text.hasPrefix("0x"), text.utf8.count == 42 else { return false }
        let body = String(text.dropFirst(2))
        guard body.utf8.count == 40 else { return false }
        return body.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    private static func mediaControlSafeInt(_ value: Any?) -> Int64? {
        guard let n = value as? NSNumber, CFGetTypeID(n as CFTypeRef) != CFBooleanGetTypeID(),
              n.doubleValue.rounded() == n.doubleValue,
              n.doubleValue >= Double(-9_007_199_254_740_991), n.doubleValue <= Double(9_007_199_254_740_991),
              let raw = Int64(n.stringValue) else { return nil }
        return raw
    }

    /// Internal PLI rate gate (§3A.3 / 守则 §0A #17): at most one accept / force_keyframe
    /// per role per 1000 ms. Hosts must not hold this type; rate limiting for unsigned PLI
    /// runs inside `admitUnsignedMediaControl` (per callId, recv role).
    final class MediaControlPliGate {
        enum Role: String {
            case recv
            case send
        }
        enum Action: String, Equatable {
            case accept
            case ignore
            case forceKeyframe = "force_keyframe"
        }
        static let minIntervalMs: Int64 = 1_000
        private let lock = NSLock()
        private var lastByRole: [String: Int64] = [:]
        /// Last admit or touch time (for per-call TTL eviction).
        private(set) var lastTouchMs: Int64 = 0

        init() {}

        /// Admit one PLI event for `role` at `atMs`. Returns accept/force_keyframe or ignore.
        func admit(role: Role, atMs: Int64) -> Action {
            lock.lock(); defer { lock.unlock() }
            lastTouchMs = atMs
            let key = role.rawValue
            if let last = lastByRole[key], atMs - last < Self.minIntervalMs {
                return .ignore
            }
            lastByRole[key] = atMs
            return role == .recv ? .accept : .forceKeyframe
        }
    }
}

// MARK: - Media capability negotiation glue (CONTRACT-V4 3A.3 / 3A.4, iOS)
extension BeamioVoiceV4 {
    private static let knownCodecNames: Set<String> = ["opus", "bpcm", "h264", "vp8", "bjp2"]

    /// Reads the codec names of an admitted `audioCodecs[]` or `videoCodecs[]`.
    /// An absent (or null) list returns `absentDefault`; unknown codec names are ignored (contract 3A.3).
    private static func capsCodecNames(_ raw: Any?, absentDefault: [String]) -> [String] {
        guard let raw, !(raw is NSNull) else { return absentDefault }
        guard let items = raw as? [Any] else { return [] }
        var names: [String] = []
        for item in items {
            guard let dict = item as? [String: Any], let codec = dict["codec"] as? String,
                  knownCodecNames.contains(codec) else { continue }
            names.append(codec)
        }
        return names
    }

    /// Declaration of an already admitted caps text, or nil when it does not pass `validateUnsignedMediaControl`
    /// for this call. A missing `audioCodecs` is read as `bpcm` only (D2 legacy). Legacy `audio`／`videoVersion` never reach here.
    static func mediaCapsDeclaration(
        text: String,
        callId: String,
        sessionId: String,
        peerFrom: String,
        active: Bool,
        nowMs: Int64
    ) -> BeamioVoiceMediaNegotiation.Declaration? {
        let validated = validateUnsignedMediaControl(
            text: text, callId: callId, sessionId: sessionId, peerFrom: peerFrom, active: active, nowMs: nowMs
        )
        guard validated.ok, validated.type == "voice_media_caps_v1",
              let data = text.data(using: .utf8),
              let obj = (try? JSONSerialization.jsonObject(with: data, options: [])) as? [String: Any],
              let video = mediaControlSafeInt(obj["video"]), video == 2 || video == 3
        else { return nil }
        var frag: Int64?
        if let raw = obj["videoMaxFrag"], !(raw is NSNull) { frag = mediaControlSafeInt(raw) }
        var edge: Int64?
        if let raw = obj["videoMaxEdge"], !(raw is NSNull) { edge = mediaControlSafeInt(raw) }
        return BeamioVoiceMediaNegotiation.Declaration(
            videoVersion: Int(video),
            audioCodecs: capsCodecNames(obj["audioCodecs"], absentDefault: ["bpcm"]),
            videoCodecs: capsCodecNames(obj["videoCodecs"], absentDefault: []),
            videoMaxFrag: frag.map { Int($0) },
            videoMaxEdge: edge.map { Int($0) }
        )
    }

    /// Local `voice_media_caps_v1` text. Opus is listed only while the local Opus codec is ready.
    /// The video part stays legacy (`video` 2, `bjp2`), so this package never asks for BV01.
    static func localMediaCapsText(
        callId: String,
        sessionId: String,
        from: String,
        atMs: Int64,
        opusReady: Bool,
        bv01: Bool = BeamioVoiceBV01.advertiseEnabled
    ) -> String {
        var audio: [[String: Any]] = [["codec": "bpcm"]]
        if opusReady { audio.insert(["codec": "opus"], at: 0) }
        var obj: [String: Any] = [
            "type": "voice_media_caps_v1",
            "callId": callId,
            "sessionId": sessionId,
            "from": from,
            "at": atMs,
            "audioCodecs": audio,
            "videoCodecs": [["codec": "bjp2"]],
            "video": 2,
            "opusFrameMsMax": 60,
            "opusBitrateMaxBps": 24_000,
        ]
        if bv01 {
            // BV01 is announced only while the host's BV01 path is live (CONTRACT-V4 3A.3 / 3A.4).
            obj["videoCodecs"] = [["codec": "h264"], ["codec": "bjp2"]]
            obj["video"] = 3
            obj["videoMaxFrag"] = BeamioVoiceBV01.maxFragCount
            obj["videoMaxEdge"] = BeamioVoiceBV01VideoSender.edgeLadder[0]
        }
        let data = (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])) ?? Data()
        return String(decoding: data, as: UTF8.self)
    }
}

// MARK: - BV01 enable and PLI builders (CONTRACT-V4 3A.3, unsigned kind=2)
extension BeamioVoiceV4 {
    /// `voice_video_enable_v1` with `v: 3` (BV01 intent). Unsigned; sent after the call is active.
    public static func videoEnableText(callId: String, sessionId: String, from: String, atMs: Int64) -> String {
        mediaControlJSON([
            "type": "voice_video_enable_v1", "callId": callId, "sessionId": sessionId,
            "from": from, "at": atMs, "v": 3,
        ])
    }

    /// `voice_video_pli_v1` (keyframe request). Unsigned; the receiver rate-limits it to one per 1000 ms.
    public static func videoPliText(callId: String, sessionId: String, from: String, atMs: Int64) -> String {
        mediaControlJSON([
            "type": "voice_video_pli_v1", "callId": callId, "sessionId": sessionId,
            "from": from, "at": atMs,
        ])
    }

    private static func mediaControlJSON(_ obj: [String: Any]) -> String {
        let data = (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])) ?? Data()
        return String(decoding: data, as: UTF8.self)
    }
}
