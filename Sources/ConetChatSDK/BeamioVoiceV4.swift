import Foundation
import CryptoKit
import CoreFoundation

/// Strict V4 call material. All methods are local: the host owns transport, UI and call lifecycle.
public enum BeamioVoiceV4 {
    public static let maxChatBytes = 16_384
    public static let framePastToleranceMs: Int64 = 30_000 // provisional until T_sys is frozen
    public static let frameFutureToleranceMs: Int64 = 5_000 // provisional until T_sys is frozen
    public static let cvc2SeqOffset = 4 // 24-byte plaintext header, not an outer field
    private static let safeMax: Int64 = 9_007_199_254_740_991
    private static let offerKeys: Set<String> = ["type","proto","callId","sessionId","from","to","codec","createdAt","expiresAt","timestamp","cv","cV","sig"]
    private static let acceptKeys: Set<String> = ["type","proto","callId","sessionId","from","to","createdAt","expiresAt","ev","eV","cv_pay","cV_pay","ev_pay","eV_pay","sig"]
    private static let controlKeys: Set<String> = ["type","proto","callId","sessionId","from","to","createdAt","expiresAt","timestamp"]
    private static let channelRequired: Set<String> = ["sid","key","wk","temp","tempPgpFpr","auth"]
    private static let payKeys: Set<String> = ["role","temp","notAfter","maxBytes","maxSeconds","sig"]
    public static let chatTypes: Set<String> = ["voice_call_offer_v1","voice_call_accept_v1","voice_call_ringing_v1","voice_call_reject_v1","voice_call_timeout_v1","voice_end_v1"]

    private static func keys(_ object: [String: Any], _ expected: Set<String>) -> Bool { Set(object.keys) == expected }
    private static func withinSize(_ object: [String: Any]) -> Bool {
        guard let data = try? JSONSerialization.data(withJSONObject: object) else { return false }
        return data.count <= maxChatBytes
    }
    private static func string(_ object: [String: Any], _ name: String) -> String? { object[name] as? String }
    private static func integer(_ value: Any?) -> Int64? {
        guard let n = value as? NSNumber, CFGetTypeID(n as CFTypeRef) != CFBooleanGetTypeID(),
              n.doubleValue >= 0, n.doubleValue <= Double(safeMax), n.doubleValue.rounded() == n.doubleValue,
              let raw = Int64(n.stringValue), raw <= safeMax else { return nil }
        return raw
    }
    private static func number(_ object: [String: Any], _ name: String) -> Int64? { integer(object[name]) }
    private static func hex(_ text: String?, count: Int) -> Bool {
        guard let text, text.utf8.count == count else { return false }
        return text.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
    private static func address(_ text: String?) -> Bool {
        guard let text, text.hasPrefix("0x") else { return false }
        return hex(String(text.dropFirst(2)), count: 40)
    }
    private static func signature(_ text: String?) -> Bool {
        guard let text, text.hasPrefix("0x") else { return false }
        return hex(String(text.dropFirst(2)), count: 130)
    }
    private static func base64(_ text: String?) -> Bool {
        guard let text, !text.isEmpty, let bytes = Data(base64Encoded: text) else { return false }
        return bytes.base64EncodedString() == text
    }
    private static func digest(_ text: String) -> String {
        SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }
    private static func signed(_ canonical: String?, signature sig: String?, expected: String) -> Bool {
        guard let canonical, signature(sig), let sig, address(expected) else { return false }
        return BeamioNativeEthSigner.recoverEip191Address(message: canonical, signature: sig) == expected
    }
    /// EOA signs the exact canonical bytes. A different active account fails before signing.
    public static func signAccountCanonical(_ canonical: String, expectedEoa: String,
                                            completion: @escaping (Result<String, Error>) -> Void) {
        BeamioConetChatSignBroker.requestEip191(message: canonical, timeout: 10,
                                                expectedEoa: expectedEoa, completion: completion)
    }
    private static func line(_ name: String, _ value: String) -> String { "\(name):\(value)" }

    public static func authCanonical(callId: String, sessionId: String, role: String, channel: [String: Any]) -> String? {
        guard let auth = channel["auth"] as? [String: Any], let temp = string(channel,"temp"),
              let fpr = string(channel,"tempPgpFpr"), let from = string(auth,"from"),
              let until = number(auth,"validUntil") else { return nil }
        return ["CoNET voice_pgp_auth_v1",line("callId",callId),line("sessionId",sessionId),line("channel",role),
                line("temp",temp),line("tempPgpFpr",fpr),line("from",from),line("validUntil",String(until))].joined(separator:"\n")
    }
    private static func channelLine(_ role: String, _ channel: [String: Any]) -> String? {
        guard let sid = string(channel,"sid"), let key = string(channel,"key"), let wk = string(channel,"wk"),
              let temp = string(channel,"temp"), let fpr = string(channel,"tempPgpFpr") else { return nil }
        let armorHash = (channel["tempPgpArmor"] as? String).map(digest) ?? ""
        return "role:\(role) sid:\(sid) key:\(key) wk:\(wk) temp:\(temp) tempPgpFpr:\(fpr) armorSha256:\(armorHash)"
    }
    private static func channelsDigest(_ object: [String: Any], roles: [String]) -> String? {
        var rows: [String] = []
        for role in roles {
            guard let channel = object[role] as? [String: Any], let row = channelLine(role,channel) else { return nil }
            rows.append(row)
        }
        return digest(rows.joined(separator:"\n"))
    }
    public static func offerCanonical(_ offer: [String: Any]) -> String? {
        guard let call = string(offer,"callId"), let session = string(offer,"sessionId"),
              let from = string(offer,"from"), let to = string(offer,"to"), let codec = string(offer,"codec"),
              let created = number(offer,"createdAt"), let expires = number(offer,"expiresAt"),
              let timestamp = number(offer,"timestamp"), let chans = channelsDigest(offer, roles:["cv","cV"]) else { return nil }
        return ["CoNET voice_call_offer_v4",line("callId",call),line("sessionId",session),line("from",from),line("to",to),
                line("createdAt",String(created)),line("expiresAt",String(expires)),line("timestamp",String(timestamp)),
                line("codec",codec),line("chansDigest",chans)].joined(separator:"\n")
    }
    public static func payCanonical(_ pay: [String: Any]) -> String? {
        guard let temp = string(pay,"temp"), let after = number(pay,"notAfter"), let bytes = number(pay,"maxBytes"),
              let seconds = number(pay,"maxSeconds") else { return nil }
        return ["conet.voice.sse.pay.v3","temp=\(temp)","notAfter=\(after)","maxBytes=\(bytes)","maxSeconds=\(seconds)"].joined(separator:"\n")
    }
    private static func payDigest(_ accept: [String: Any]) -> String? {
        var rows: [String] = []
        for role in ["cv","cV","ev","eV"] {
            guard let pay = accept[role + "_pay"] as? [String: Any], let temp = string(pay,"temp"),
                  let after = number(pay,"notAfter"), let bytes = number(pay,"maxBytes"),
                  let seconds = number(pay,"maxSeconds"), let sig = string(pay,"sig") else { return nil }
            rows.append("role:\(role) temp:\(temp) notAfter:\(after) maxBytes:\(bytes) maxSeconds:\(seconds) sig:\(sig)")
        }
        return digest(rows.joined(separator:"\n"))
    }
    public static func acceptCanonical(_ accept: [String: Any], offer: [String: Any]) -> String? {
        guard let call = string(accept,"callId"), let session = string(accept,"sessionId"),
              let from = string(accept,"from"), let to = string(accept,"to"),
              let created = number(accept,"createdAt"), let expires = number(accept,"expiresAt"),
              let offerSig = string(offer,"sig"), let chans = channelsDigest(accept, roles:["ev","eV"]),
              let pays = payDigest(accept) else { return nil }
        return ["CoNET voice_call_accept_v4",line("callId",call),line("sessionId",session),line("from",from),line("to",to),
                line("offerSigSha256",digest(offerSig)),line("chansDigest",chans),line("payDigest",pays),
                line("createdAt",String(created)),line("expiresAt",String(expires))].joined(separator:"\n")
    }

    private static func validChannel(_ channel: [String: Any], role: String, call: String, session: String,
                                     owner: String, expires: Int64, now: Int64) -> Bool {
        let fields = Set(channel.keys)
        guard fields == channelRequired || fields == channelRequired.union(["tempPgpArmor"]),
              let sid = string(channel,"sid"), hex(sid,count:32), base64(string(channel,"key")), base64(string(channel,"wk")),
              address(string(channel,"temp")), let fpr = string(channel,"tempPgpFpr"),
              let auth = channel["auth"] as? [String: Any], keys(auth,["from","validUntil","sig"]),
              string(auth,"from") == owner, let until = number(auth,"validUntil"), now <= until, until <= expires else { return false }
        if let armor = channel["tempPgpArmor"] as? String {
            guard hex(fpr,count:40), BeamioVoiceEphemeral.fingerprint(armor:armor) == fpr else { return false }
        } else if !fpr.isEmpty { return false }
        return signed(authCanonical(callId:call,sessionId:session,role:role,channel:channel),
                      signature:string(auth,"sig"),expected:owner)
    }
    public static func verifyOffer(_ offer: [String: Any], recipient: String, nowMs: Int64) -> Bool {
        guard withinSize(offer), keys(offer,offerKeys), string(offer,"type") == "voice_call_offer_v1", number(offer,"proto") == 4,
              let call = string(offer,"callId"), hex(call,count:32), let session = string(offer,"sessionId"), hex(session,count:32),
              let from = string(offer,"from"), address(from), let to = string(offer,"to"), address(to), to == recipient,
              let codec = string(offer,"codec"), !codec.isEmpty, !codec.contains("\n"),
              let created = number(offer,"createdAt"), let expires = number(offer,"expiresAt"),
              let timestamp = number(offer,"timestamp"), timestamp == created, created <= nowMs + 300_000,
              nowMs <= expires, created <= expires, nowMs >= 0 else { return false }
        var seen = Set([call,session])
        for role in ["cv","cV"] {
            guard let channel = offer[role] as? [String: Any], let sid = string(channel,"sid"),
                  seen.insert(sid).inserted, validChannel(channel,role:role,call:call,session:session,owner:from,expires:expires,now:nowMs) else { return false }
        }
        return signed(offerCanonical(offer),signature:string(offer,"sig"),expected:from)
    }
    public static func verifyAccept(_ accept: [String: Any], offer: [String: Any], recipient: String, nowMs: Int64) -> Bool {
        guard withinSize(accept), keys(accept,acceptKeys), string(accept,"type") == "voice_call_accept_v1", number(accept,"proto") == 4,
              let caller = string(offer,"from"), let callee = string(offer,"to"),
              verifyOffer(offer,recipient:callee,nowMs:nowMs), string(accept,"from") == callee,
              string(accept,"to") == caller, recipient == caller,
              let call = string(offer,"callId"), string(accept,"callId") == call,
              let session = string(offer,"sessionId"), string(accept,"sessionId") == session,
              let expires = number(offer,"expiresAt"), number(accept,"expiresAt") == expires,
              let created = number(accept,"createdAt"), created <= nowMs + 300_000, created <= expires else { return false }
        var seen = Set([call,session])
        for role in ["cv","cV","ev","eV"] {
            let source = role.hasPrefix("c") ? offer : accept
            guard let channel = source[role] as? [String: Any], let sid = string(channel,"sid"), seen.insert(sid).inserted else { return false }
            if role.hasPrefix("e"), !validChannel(channel,role:role,call:call,session:session,owner:callee,expires:expires,now:nowMs) { return false }
            guard let pay = accept[role + "_pay"] as? [String: Any], keys(pay,payKeys), string(pay,"role") == role,
                  string(pay,"temp") == string(channel,"temp"), let after = number(pay,"notAfter"),
                  after >= nowMs / 1000, after <= expires / 1000,
                  signed(payCanonical(pay),signature:string(pay,"sig"),expected:callee) else { return false }
        }
        return signed(acceptCanonical(accept,offer:offer),signature:string(accept,"sig"),expected:callee)
    }
    public static func validChatShape(_ object: [String: Any]) -> Bool {
        guard withinSize(object), let type = string(object,"type"), chatTypes.contains(type), number(object,"proto") == 4,
              let call = string(object,"callId"), hex(call,count:32), let session = string(object,"sessionId"), hex(session,count:32),
              address(string(object,"from")), address(string(object,"to")), number(object,"createdAt") != nil,
              number(object,"expiresAt") != nil else { return false }
        if type == "voice_call_offer_v1" { return keys(object,offerKeys) && signature(string(object,"sig")) &&
            !(string(object,"codec") ?? "").isEmpty && !(string(object,"codec") ?? "").contains("\n") &&
            number(object,"timestamp") == number(object,"createdAt") && offerCanonical(object) != nil && structuralChannels(object,["cv","cV"]) }
        if type == "voice_call_accept_v1" { return keys(object,acceptKeys) && signature(string(object,"sig")) &&
            structuralChannels(object,["ev","eV"]) && ["cv","cV","ev","eV"].allSatisfy { role in
            guard let pay = object[role + "_pay"] as? [String: Any] else { return false }
            return keys(pay,payKeys) && string(pay,"role") == role && address(string(pay,"temp")) && number(pay,"notAfter") != nil && number(pay,"maxBytes") != nil && number(pay,"maxSeconds") != nil && signature(string(pay,"sig"))
        } }
        var expected = controlKeys
        if type == "voice_call_reject_v1" || type == "voice_call_timeout_v1" { expected.insert("reason") }
        guard keys(object,expected), number(object,"timestamp") != nil else { return false }
        if type == "voice_call_reject_v1" { return ["declined","busy"].contains(string(object,"reason") ?? "") }
        if type == "voice_call_timeout_v1" { return string(object,"reason") == "timeout" }
        return true
    }
    private static func structuralChannels(_ object: [String: Any], _ roles: [String]) -> Bool {
        roles.allSatisfy { role in
            guard let channel = object[role] as? [String: Any], let sid = string(channel,"sid"),
                  let auth = channel["auth"] as? [String: Any], let fpr = string(channel,"tempPgpFpr") else { return false }
            let fields = Set(channel.keys)
            return (fields == channelRequired || fields == channelRequired.union(["tempPgpArmor"])) && hex(sid,count:32) &&
                base64(string(channel,"key")) && base64(string(channel,"wk")) && address(string(channel,"temp")) &&
                keys(auth,["from","validUntil","sig"]) && address(string(auth,"from")) && number(auth,"validUntil") != nil &&
                signature(string(auth,"sig")) && (channel["tempPgpArmor"] == nil ? fpr.isEmpty : hex(fpr,count:40)) &&
                (channel["tempPgpArmor"] == nil || (channel["tempPgpArmor"] as? String) != nil)
        }
    }
    public static func frameCanonical(_ frame: [String: Any]) -> String? {
        guard let type = string(frame,"type"), let call = string(frame,"callId"), let session = string(frame,"sessionId"),
              let from = string(frame,"from"), let at = number(frame,"at"), let seq = number(frame,"seq") else { return nil }
        return ["CoNET voice_frame_v2",line("type",type),line("callId",call),line("sessionId",session),line("from",from),line("at",String(at)),line("seq",String(seq))].joined(separator:"\n")
    }
    /// Reads only the decrypted 24-byte media header. The CVC2 outer chunk has no sequence field.
    public static func mediaSequence(decrypted: [UInt8]) -> UInt32? {
        guard decrypted.count >= 24, decrypted[0] == 2 else { return nil }
        return decrypted[cvc2SeqOffset..<(cvc2SeqOffset + 4)].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
    }
    public final class MediaReplayWindow {
        private let lock = NSLock()
        private var highest: UInt32?
        private var seen: Set<UInt32> = []
        public init() {}
        /// Allows bounded reordering; never treats a wrapped sequence as a fresh frame.
        public func admit(_ sequence: UInt32) -> Bool {
            lock.lock(); defer { lock.unlock() }
            if let highest, sequence < highest, highest - sequence >= 64 { return false }
            guard seen.insert(sequence).inserted else { return false }
            if highest == nil || sequence > highest! { highest = sequence }
            if let highest { seen = seen.filter { highest - $0 < 64 } }
            return true
        }
    }
    public final class FrameSequence {
        private var accepted: Int64 = 0
        private let lock = NSLock()
        private let callId: String
        private let sessionId: String
        private let peer: String
        private let channelSid: String
        private let direction: String
        /// Bind the verifier to the authenticated call and the actual incoming relay channel.
        public init(callId: String, sessionId: String, peer: String, channelSid: String, direction: String) {
            self.callId = callId
            self.sessionId = sessionId
            self.peer = peer
            self.channelSid = channelSid
            self.direction = direction
        }
        /// A verified end returns true exactly once; the caller ends media and forgets local keys immediately.
        public func admit(_ frame: [String: Any], channelSid observedSid: String, direction observedDirection: String, nowMs: Int64) -> Bool {
            lock.lock(); defer { lock.unlock() }
            guard keys(frame,["type","callId","sessionId","from","at","seq","sig"]), string(frame,"type") == "voice_end_v1",
                  string(frame,"callId") == callId, string(frame,"sessionId") == sessionId, string(frame,"from") == peer,
                  observedSid == channelSid, observedDirection == direction, direction == "incoming",
                  hex(callId,count:32), hex(sessionId,count:32), hex(channelSid,count:32), address(peer),
                  let at = number(frame,"at"), at >= nowMs - framePastToleranceMs, at <= nowMs + frameFutureToleranceMs,
                  let seq = number(frame,"seq"), seq > accepted,
                  signed(frameCanonical(frame),signature:string(frame,"sig"),expected:peer) else { return false }
            accepted = seq
            return true
        }
    }
}
