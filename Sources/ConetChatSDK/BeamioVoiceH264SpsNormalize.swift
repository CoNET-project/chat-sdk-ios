import Foundation

/// r3d: normalizes the SPS inline in each keyframe before BV01 packetization.
/// A Baseline (profile_idc 66) SPS without bitstream_restriction gets one with max_num_reorder_frames 0,
/// so the receiver does not wait for reordering frames. Every other SPS byte is kept. Internal only (no public symbol).
/// Any parse problem, a non-66 profile or an SPS that already carries bitstream_restriction returns the input unchanged.
enum BeamioVoiceH264SpsNormalizer {
    struct Info: Equatable {
        var profileIdc: UInt8
        var constraintFlags: UInt8
        var levelIdc: UInt8
        var maxNumRefFrames: Int
        var vuiPresent: Bool
        var hrdPresent: Bool
        var bitstreamRestriction: Bool
        var maxNumReorderFrames: Int?
        var maxDecFrameBuffering: Int?
        /// Bits [0, vui_parameters_present_flag) of the RBSP as 0/1 values, for field-by-field comparison.
        var preVuiBits: [UInt8]
    }

    private enum Fail: Error { case eof, bad }

    private static let highProfiles: Set<UInt8> = [100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135]

    /// Rewrites every Baseline SPS inside an Annex-B access unit. Other NAL units are copied byte for byte.
    static func normalizeAnnexB(_ annexB: [UInt8]) -> [UInt8] {
        let n = annexB.count
        var starts: [Int] = []
        var k = 0
        while k + 2 < n {
            if annexB[k] == 0, annexB[k + 1] == 0, annexB[k + 2] == 1 {
                starts.append(k)
                k += 3
            } else {
                k += 1
            }
        }
        guard !starts.isEmpty else { return annexB }
        var out: [UInt8] = Array(annexB[0..<starts[0]])
        for (idx, s) in starts.enumerated() {
            let bodyStart = s + 3
            let nextS = idx + 1 < starts.count ? starts[idx + 1] : n
            var bodyEnd = nextS
            if idx + 1 < starts.count {
                // Zeros right before the next start code belong to that start code (4-byte form).
                while bodyEnd > bodyStart && annexB[bodyEnd - 1] == 0 { bodyEnd -= 1 }
            }
            let body = Array(annexB[bodyStart..<bodyEnd])
            let isSps = (body.first ?? 0) & 0x1F == 7
            out += annexB[s..<bodyStart]
            out += isSps ? normalizeSps(body) : body
            out += annexB[bodyEnd..<nextS]
        }
        return out
    }

    /// Parses an SPS NAL unit (header byte included) for inspection. Nil when it is not a parsable SPS.
    static func inspect(nal: [UInt8]) -> Info? {
        guard nal.count >= 4, nal[0] & 0x1F == 7 else { return nil }
        let rbsp = unescapeRBSP(nal[1...])
        return try? layout(rbsp).info
    }

    /// Returns the SPS NAL unit with the Baseline VUI bitstream_restriction, or the input when no rewrite applies.
    static func normalizeSps(_ nal: [UInt8]) -> [UInt8] {
        guard nal.count >= 4, nal[0] & 0x1F == 7 else { return nal }
        let rbsp = unescapeRBSP(nal[1...])
        guard let lay = try? layout(rbsp), lay.info.profileIdc == 66, !lay.info.bitstreamRestriction else { return nal }
        // The rewrite is only safe when the flag is the last syntax element before the stop bit.
        let flagPos = lay.restrictionFlagPos ?? lay.vuiFlagPos
        guard lastOneBit(rbsp) == flagPos + 1 else { return nal }
        var w = BitWriter()
        // Keep every bit before the restriction flag: with a VUI present that includes all VUI fields and HRD.
        let cut = lay.restrictionFlagPos ?? lay.vuiFlagPos
        for i in 0..<cut { w.put(bit(rbsp, i)) }
        if lay.restrictionFlagPos == nil {
            w.put(1) // vui_parameters_present_flag
            for _ in 0..<8 { w.put(0) } // aspect, overscan, video signal, chroma loc, timing, nal hrd, vcl hrd, pic_struct
        }
        w.put(1) // bitstream_restriction_flag
        w.put(1) // motion_vectors_over_pic_boundaries_flag
        w.ue(2) // max_bytes_per_pic_denom
        w.ue(1) // max_bits_per_mb_denom
        w.ue(16) // log2_max_mv_length_horizontal
        w.ue(16) // log2_max_mv_length_vertical
        w.ue(0) // max_num_reorder_frames
        w.ue(max(1, lay.info.maxNumRefFrames)) // max_dec_frame_buffering
        w.trailing()
        return [nal[0]] + escapeRBSP(w.bytes())
    }

    // MARK: - Layout

    private struct Layout {
        var info: Info
        var vuiFlagPos: Int
        var restrictionFlagPos: Int?
    }

    private static func layout(_ r: [UInt8]) throws -> Layout {
        var br = BitReader(bytes: r)
        let profile = UInt8(try br.u(8))
        let constraint = UInt8(try br.u(8))
        let level = UInt8(try br.u(8))
        guard !highProfiles.contains(profile) else { throw Fail.bad }
        _ = try br.ue() // seq_parameter_set_id
        _ = try br.ue() // log2_max_frame_num_minus4
        let pocType = try br.ue()
        if pocType == 0 {
            _ = try br.ue()
        } else if pocType == 1 {
            _ = try br.bit()
            _ = try br.se()
            _ = try br.se()
            let cycle = try br.ue()
            guard cycle <= 255 else { throw Fail.bad }
            for _ in 0..<cycle { _ = try br.se() }
        } else if pocType != 2 {
            throw Fail.bad
        }
        let maxRef = try br.ue()
        _ = try br.bit() // gaps_in_frame_num_value_allowed_flag
        _ = try br.ue() // pic_width_in_mbs_minus1
        _ = try br.ue() // pic_height_in_map_units_minus1
        if try br.bit() == 0 { _ = try br.bit() } // frame_mbs_only_flag, mb_adaptive_frame_field_flag
        _ = try br.bit() // direct_8x8_inference_flag
        if try br.bit() == 1 {
            for _ in 0..<4 { _ = try br.ue() } // frame cropping offsets
        }
        let vuiFlagPos = br.pos
        let vuiPresent = try br.bit() == 1
        var info = Info(profileIdc: profile, constraintFlags: constraint, levelIdc: level, maxNumRefFrames: maxRef,
                        vuiPresent: vuiPresent, hrdPresent: false, bitstreamRestriction: false,
                        maxNumReorderFrames: nil, maxDecFrameBuffering: nil,
                        preVuiBits: (0..<vuiFlagPos).map { bit(r, $0) })
        guard vuiPresent else { return Layout(info: info, vuiFlagPos: vuiFlagPos, restrictionFlagPos: nil) }
        if try br.bit() == 1 { // aspect_ratio_info_present_flag
            if try br.u(8) == 255 { _ = try br.u(16); _ = try br.u(16) }
        }
        if try br.bit() == 1 { _ = try br.bit() } // overscan
        if try br.bit() == 1 { // video_signal_type_present_flag
            _ = try br.u(3)
            _ = try br.bit()
            if try br.bit() == 1 { _ = try br.u(24) }
        }
        if try br.bit() == 1 { _ = try br.ue(); _ = try br.ue() } // chroma_loc_info
        if try br.bit() == 1 { _ = try br.u(32); _ = try br.u(32); _ = try br.bit() } // timing
        let nalHrd = try br.bit() == 1
        if nalHrd { try hrd(&br) }
        let vclHrd = try br.bit() == 1
        if vclHrd { try hrd(&br) }
        if nalHrd || vclHrd { _ = try br.bit() } // low_delay_hrd_flag
        _ = try br.bit() // pic_struct_present_flag
        let restrictionPos = br.pos
        let restriction = try br.bit() == 1
        info.hrdPresent = nalHrd || vclHrd
        info.bitstreamRestriction = restriction
        if restriction {
            _ = try br.bit()
            _ = try br.ue()
            _ = try br.ue()
            _ = try br.ue()
            _ = try br.ue()
            info.maxNumReorderFrames = try br.ue()
            info.maxDecFrameBuffering = try br.ue()
        }
        return Layout(info: info, vuiFlagPos: vuiFlagPos, restrictionFlagPos: restrictionPos)
    }

    private static func hrd(_ br: inout BitReader) throws {
        let cnt = try br.ue()
        guard cnt <= 31 else { throw Fail.bad }
        _ = try br.u(4)
        _ = try br.u(4)
        for _ in 0...cnt {
            _ = try br.ue()
            _ = try br.ue()
            _ = try br.bit()
        }
        _ = try br.u(5)
        _ = try br.u(5)
        _ = try br.u(5)
        _ = try br.u(5)
    }

    // MARK: - Bits and emulation prevention

    static func unescapeRBSP<C: Collection>(_ bytes: C) -> [UInt8] where C.Element == UInt8 {
        var out: [UInt8] = []
        var zeros = 0
        for x in bytes {
            if zeros >= 2 && x == 3 {
                zeros = 0
                continue
            }
            out.append(x)
            zeros = x == 0 ? zeros + 1 : 0
        }
        return out
    }

    static func escapeRBSP(_ rbsp: [UInt8]) -> [UInt8] {
        var out: [UInt8] = []
        var zeros = 0
        for x in rbsp {
            if zeros >= 2 && x <= 3 {
                out.append(3)
                zeros = 0
            }
            out.append(x)
            zeros = x == 0 ? zeros + 1 : 0
        }
        return out
    }

    private static func bit(_ bytes: [UInt8], _ i: Int) -> UInt8 {
        (bytes[i >> 3] >> UInt8(7 - (i & 7))) & 1
    }

    private static func lastOneBit(_ bytes: [UInt8]) -> Int? {
        var i = bytes.count * 8 - 1
        while i >= 0 {
            if bit(bytes, i) == 1 { return i }
            i -= 1
        }
        return nil
    }

    private struct BitReader {
        let bytes: [UInt8]
        var pos = 0

        mutating func bit() throws -> Int {
            guard pos < bytes.count * 8 else { throw Fail.eof }
            let b = Int(BeamioVoiceH264SpsNormalizer.bit(bytes, pos))
            pos += 1
            return b
        }

        mutating func u(_ n: Int) throws -> Int {
            var v = 0
            for _ in 0..<n { v = (v << 1) | (try bit()) }
            return v
        }

        mutating func ue() throws -> Int {
            var zeros = 0
            while try bit() == 0 {
                zeros += 1
                guard zeros <= 31 else { throw Fail.bad }
            }
            return (1 << zeros) - 1 + (try u(zeros))
        }

        mutating func se() throws -> Int {
            let k = try ue()
            return k % 2 == 1 ? (k + 1) / 2 : -(k / 2)
        }
    }

    private struct BitWriter {
        private(set) var bits: [UInt8] = []

        mutating func put(_ b: UInt8) { bits.append(b == 0 ? 0 : 1) }

        mutating func u(_ v: Int, _ n: Int) {
            for i in stride(from: n - 1, through: 0, by: -1) { put(UInt8((v >> i) & 1)) }
        }

        mutating func ue(_ v: Int) {
            let x = v + 1
            var len = 0
            while (x >> len) > 1 { len += 1 }
            u(0, len)
            u(x, len + 1)
        }

        mutating func trailing() {
            put(1)
            while bits.count % 8 != 0 { put(0) }
        }

        func bytes() -> [UInt8] {
            var out: [UInt8] = []
            var i = 0
            while i < bits.count {
                var b: UInt8 = 0
                for k in 0..<8 { b = (b << 1) | bits[i + k] }
                out.append(b)
                i += 8
            }
            return out
        }
    }
}
