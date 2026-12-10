import Foundation
import CryptoKit
import CoreFoundation

/// Holds the live dependencies used by Voice V4 verification. Tests construct an isolated verifier.
struct BeamioVoiceV4Verifier {
    let watcher: BeamioGuardianNodeWatch
    let sign: (_ message: String, _ expectedEoa: String) -> String?

    static let live = BeamioVoiceV4Verifier(watcher: .shared, sign: { message, callee in
        try? BeamioConetChatSignBroker.requestEip191Sync(message: message, expectedEoa: callee).get()
    })

    func relayKeyCheckPasses(_ channel: [String: Any], recipient: String, peer: String? = nil) -> Bool {
        BeamioVoiceV4.relayKeyCheckPassesImpl(channel, recipient: recipient, peer: peer, watcher: watcher)
    }
    func relayKeyID(_ channel: [String: Any]) -> String? {
        BeamioVoiceV4.relayKeyIDImpl(channel, watcher: watcher)
    }
    func offerRelayKeyCheckPasses(_ offer: [String: Any], recipient: String) -> Bool {
        BeamioVoiceV4.offerRelayKeyCheckPassesImpl(offer, recipient: recipient, watcher: watcher)
    }
    func relayArmorFormatOK(_ armor: String) -> Bool {
        BeamioVoiceV4.relayArmorFormatOK(armor, now: watcher.now())
    }
    func verifyOfferFailureCode(_ offer: [String: Any], recipient: String, nowMs: Int64) -> String? {
        BeamioVoiceV4.verifyOfferFailureCodeImpl(offer, recipient: recipient, nowMs: nowMs, watcher: watcher)
    }
    func verifyOffer(_ offer: [String: Any], recipient: String, nowMs: Int64) -> Bool {
        verifyOfferFailureCode(offer, recipient: recipient, nowMs: nowMs) == nil
    }
    func verifyAcceptFailureCode(_ accept: [String: Any], offer: [String: Any], recipient: String, nowMs: Int64) -> String? {
        BeamioVoiceV4.verifyAcceptFailureCodeImpl(accept, offer: offer, recipient: recipient, nowMs: nowMs, watcher: watcher)
    }
    func verifyAccept(_ accept: [String: Any], offer: [String: Any], recipient: String, nowMs: Int64) -> Bool {
        verifyAcceptFailureCode(accept, offer: offer, recipient: recipient, nowMs: nowMs) == nil
    }
    func buildVerifiedAccept(offer: [String: Any], ev: [String: Any], eV: [String: Any], callee: String,
                             generation: String, currentGeneration: () -> String?, createdAt: Int64, nowMs: Int64)
        -> Result<[String: Any], BeamioVoiceV4.AcceptBuildError> {
        BeamioVoiceV4.buildVerifiedAcceptImpl(offer: offer, ev: ev, eV: eV, callee: callee,
            generation: generation, currentGeneration: currentGeneration, createdAt: createdAt, nowMs: nowMs,
            sign: { message in sign(message, callee) }, watcher: watcher)
    }
    func buildVerifiedAcceptWithSigner(offer: [String: Any], ev: [String: Any], eV: [String: Any], callee: String,
                                       generation: String, currentGeneration: () -> String?, createdAt: Int64, nowMs: Int64)
        -> Result<[String: Any], BeamioVoiceV4.AcceptBuildError> {
        BeamioVoiceV4.buildVerifiedAcceptWithSignerImpl(offer: offer, ev: ev, eV: eV, callee: callee,
            generation: generation, currentGeneration: currentGeneration, createdAt: createdAt, nowMs: nowMs,
            sign: { message in sign(message, callee) }, watcher: watcher)
    }
    func verifyReceivedAccept(originalOffer: [String: Any], bridgedOffer: [String: Any], accept: [String: Any],
                              localEoa: String, generation: String, currentGeneration: () -> String?, nowMs: Int64) -> Bool {
        BeamioVoiceV4.verifyReceivedAcceptImpl(originalOffer: originalOffer, bridgedOffer: bridgedOffer,
            accept: accept, localEoa: localEoa, generation: generation, currentGeneration: currentGeneration,
            nowMs: nowMs, watcher: watcher)
    }
}

/// Strict V4 call material. All methods are local: the host owns transport, UI and call lifecycle.
public enum BeamioVoiceV4 {
    public static let maxChatBytes = 16_384
    public static let framePastToleranceMs: Int64 = 60_000 // r2 §8, inclusive
    public static let frameFutureToleranceMs: Int64 = 5_000 // r2 §8, inclusive
    public static let cvc2SeqOffset = 4 // 24-byte plaintext header, not an outer field
    private static let safeMax: Int64 = 9_007_199_254_740_991
    private static let offerKeys: Set<String> = ["type","proto","callId","sessionId","from","to","codec","createdAt","expiresAt","timestamp","cv","cV","sig"]
    private static let acceptKeys: Set<String> = ["type","proto","callId","sessionId","from","to","createdAt","expiresAt","ev","eV","sig"]
    private static let controlKeys: Set<String> = ["type","proto","callId","sessionId","from","to","createdAt","expiresAt","timestamp"]
    /// Every offer `cv`/`cV` and accept `ev`/`eV` channel carries `relayArmor`, the armor of the sender's own
    /// receiving relay. No channel carries a relay label, and no channel or accept carries a pay.
    private static let channelRequired: Set<String> = ["sid","key","wk","temp","tempPgpFpr","auth","relayArmor"]
    public static let chatTypes: Set<String> = ["voice_call_offer_v1","voice_call_accept_v1","voice_call_ringing_v1","voice_call_reject_v1","voice_call_timeout_v1","voice_end_v1"]

    private static let readyKeys: Set<String> = ["type","callId","sessionId","from","at","seq","voiceRelay","videoRelay","sig"]
    private static let endKeys: Set<String> = ["type","callId","sessionId","from","at","seq","sig"]
    private static let readyType = "voice_channel_ready_v3"
    private static let endType = "voice_end_v1"

    /// Relay node identifier: upper-case host label, 1 to 63 bytes, no leading or trailing hyphen.
    public static func validRelay(_ text: String?) -> Bool {
        guard let text, (1...63).contains(text.utf8.count) else { return false }
        let bytes = Array(text.utf8)
        guard let first = bytes.first, let last = bytes.last, first != 45, last != 45 else { return false }
        return bytes.allSatisfy { (48...57).contains($0) || (65...90).contains($0) || $0 == 45 }
    }

    /// Relay table verdict for one signed ready announcement. Same order and rules as the Android shell table:
    /// invalid identifiers are INVALID; a seq not above the adopted seq is STALE; while nothing is adopted yet, a seeded
    /// accept relay must match the first announcement (§5.4), otherwise INVALID; everything else is ADOPT.
    enum RelayVerdict: Equatable { case adopt, stale, invalid }

    static func relayVerdict(announceSeq: Int64, adoptedSeq: Int64, voiceRelay: String?, videoRelay: String?,
                             seedVoice: String?, seedVideo: String?) -> RelayVerdict {
        guard validRelay(voiceRelay), validRelay(videoRelay) else { return .invalid }
        if announceSeq <= adoptedSeq { return .stale }
        if adoptedSeq == 0, validRelay(seedVoice), validRelay(seedVideo),
           voiceRelay != seedVoice || videoRelay != seedVideo { return .invalid }
        return .adopt
    }
    /// Closed set of one channel: the same for offer `cv`/`cV` and accept `ev`/`eV`.
    private static func channelFieldsOK(_ channel: [String: Any]) -> Bool {
        let fields = Set(channel.keys)
        return fields == channelRequired || fields == channelRequired.union(["tempPgpArmor"])
    }
    /// The announced relay is an armor text present in the channel; its format and infrastructure check are judged separately.
    private static func relayArmorText(_ channel: [String: Any]) -> String? {
        guard let armor = string(channel, "relayArmor"), !armor.isEmpty else { return nil }
        return armor
    }
    /// The failure value of a relay-key check (A1-2) for offer and accept verification.
    static let relayKeyCheckFailed = "relay_key_check_failed"
    /// The relay-key check of one channel's `relayArmor`: a usable armor, not the recipient's own mailbox node key, not the peer's
    /// mailbox route key from `setRoutes` when present, and present in the infrastructure node table (local cache, one on-demand refresh).
    fileprivate static func relayKeyCheckPassesImpl(_ channel: [String: Any], recipient: String, peer: String?,
                                    watcher: BeamioGuardianNodeWatch) -> Bool {
        guard let armor = relayArmorText(channel), relayArmorFormatOK(armor, now: watcher.now()) else { return false }
        if let mailbox = ownMailboxArmor(recipient), sameKey(armor, mailbox, watcher: watcher) { return false }
        if let peer, let peerMailbox = BeamioConetChatModule.peerMailboxRouteArmor(eoa: peer), sameKey(armor, peerMailbox, watcher: watcher) {
            return false
        }
        return watcher.relayKeyPasses(armor: armor)
    }
    /// Format of an announced relay armor: at most 8192 bytes, exactly one public key block, no secret packets, one primary key and one usable encryption subkey.
    static func relayArmorFormatOK(_ armor: String, now: Date) -> Bool {
        let beginPublic = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
        let endPublic = "-----END PGP PUBLIC KEY BLOCK-----"
        let beginCount = armor.components(separatedBy: beginPublic).count - 1
        let endCount = armor.components(separatedBy: endPublic).count - 1
        guard armor.utf8.count <= 8192,
              !armor.contains("PRIVATE KEY"),
              beginCount == 1, endCount == 1,
              armor.contains(beginPublic),
              let packets = BeamioPGPFingerprint.publicKeyPackets(armor: armor)
        else { return false }
        guard packets.filter({ $0.tag == 6 }).count == 1, packets.allSatisfy({ $0.tag != 5 && $0.tag != 7 }) else { return false }
        return BeamioPGPFingerprint.encryptionSubkeyFingerprint(armor: armor, now: now) != nil
    }
    /// The recipient's own mailbox route key, when this device holds it.
    private static func ownMailboxArmor(_ recipient: String) -> String? {
        let armor = BeamioChatPgpKeychain.loadRoutePublicArmor(eoa: recipient)
        return armor.contains("BEGIN PGP PUBLIC KEY") ? armor : nil
    }
    fileprivate static func sameKey(_ a: String, _ b: String, watcher: BeamioGuardianNodeWatch) -> Bool {
        guard let ka = watcher.keyIDHex(armor: a), let kb = watcher.keyIDHex(armor: b) else { return a == b }
        return ka == kb
    }
    /// The `voiceRelay` / `videoRelay` value of a channel's announced relay: the upper-case keyID of its `relayArmor`.
    fileprivate static func relayKeyIDImpl(_ channel: [String: Any], watcher: BeamioGuardianNodeWatch) -> String? {
        guard let armor = relayArmorText(channel), let id = watcher.keyIDHex(armor: armor) else { return nil }
        return id.uppercased()
    }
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
        var row = "role:\(role) sid:\(sid) key:\(key) wk:\(wk) temp:\(temp) tempPgpFpr:\(fpr) armorSha256:\(armorHash)"
        guard let armor = relayArmorText(channel) else { return nil }
        row += " relayArmorSha256:\(digest(armor))"
        return row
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
    public static func acceptCanonical(_ accept: [String: Any], offer: [String: Any]) -> String? {
        guard let call = string(accept,"callId"), let session = string(accept,"sessionId"),
              let from = string(accept,"from"), let to = string(accept,"to"),
              let created = number(accept,"createdAt"), let expires = number(accept,"expiresAt"),
              let offerSig = string(offer,"sig"), let chans = channelsDigest(accept, roles:["ev","eV"]) else { return nil }
        return ["CoNET voice_call_accept_v4",line("callId",call),line("sessionId",session),line("from",from),line("to",to),
                line("offerSigSha256",digest(offerSig)),line("chansDigest",chans),
                line("createdAt",String(created)),line("expiresAt",String(expires))].joined(separator:"\n")
    }

    private static func validChannel(_ channel: [String: Any], role: String, call: String, session: String,
                                     owner: String, expires: Int64, now: Int64) -> Bool {
        guard channelFieldsOK(channel), relayArmorText(channel) != nil,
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
    /// Wire shape, closed set and EIP-191 only — no infrastructure relay-key check.
    /// Safe on any queue (including the main thread). Internal for inbound admission and preconnect reject.
    static func verifyOfferWireFailureCode(_ offer: [String: Any], recipient: String, nowMs: Int64) -> String? {
        guard withinSize(offer) else { return "too_large" }
        guard keys(offer, offerKeys), string(offer, "type") == "voice_call_offer_v1", number(offer, "proto") == 4
        else { return "shape" }
        guard let call = string(offer, "callId"), hex(call, count: 32) else { return "call_id" }
        guard let session = string(offer, "sessionId"), hex(session, count: 32) else { return "session_id" }
        guard let from = string(offer, "from"), address(from) else { return "from" }
        guard let to = string(offer, "to"), address(to) else { return "to" }
        // callId == sessionId is an identity reject (shared vector failureCode "identity").
        guard call != session, address(from), address(to) else { return "identity" }
        guard to == recipient, address(recipient) else { return "recipient" }
        guard let codec = string(offer, "codec"), !codec.isEmpty else { return "codec" }
        if codec.contains("\n") || codec.contains("\r") { return "codec" }
        guard let created = number(offer, "createdAt"),
              let expires = number(offer, "expiresAt"),
              let timestamp = number(offer, "timestamp"),
              timestamp == created,
              created <= nowMs + 300_000,
              nowMs <= expires,
              created <= expires,
              nowMs >= 0
        else { return "time" }
        guard let cv = offer["cv"] as? [String: Any], let cV = offer["cV"] as? [String: Any] else { return "channel" }
        let sidCv = string(cv, "sid")
        let sidCV = string(cV, "sid")
        if Set([call, session, sidCv, sidCV].compactMap { $0 }).count != 4 { return "channel_sid" }
        guard validChannel(cv, role: "cv", call: call, session: session, owner: from, expires: expires, now: nowMs),
              validChannel(cV, role: "cV", call: call, session: session, owner: from, expires: expires, now: nowMs)
        else { return "channel" }
        guard signed(offerCanonical(offer), signature: string(offer, "sig"), expected: from) else { return "signature" }
        return nil
    }

    /// Relay-key check of an offer's `cv`/`cV` after wire verification has passed.
    /// Blocks for at most 8 seconds on an on-demand infrastructure-table refresh; must not be called on the main thread.
    fileprivate static func offerRelayKeyCheckPassesImpl(_ offer: [String: Any], recipient: String,
                                         watcher: BeamioGuardianNodeWatch) -> Bool {
        guard let from = string(offer, "from"),
              let cv = offer["cv"] as? [String: Any],
              let cV = offer["cV"] as? [String: Any]
        else { return false }
        return relayKeyCheckPassesImpl(cv, recipient: recipient, peer: from, watcher: watcher)
            && relayKeyCheckPassesImpl(cV, recipient: recipient, peer: from, watcher: watcher)
    }

    /// Named reject codes align with Android `VoiceV4Wire.verifyOffer` for shared admission vectors.
    /// `nil` means accept. Wire fields and the EIP-191 sign domain are unchanged.
    /// May block for at most 8 seconds on an on-demand infrastructure-table refresh; must not be called on the main thread.
    public static func verifyOfferFailureCode(_ offer: [String: Any], recipient: String, nowMs: Int64) -> String? {
        BeamioVoiceV4Verifier.live.verifyOfferFailureCode(offer, recipient: recipient, nowMs: nowMs)
    }

    fileprivate static func verifyOfferFailureCodeImpl(_ offer: [String: Any], recipient: String, nowMs: Int64,
                                      watcher: BeamioGuardianNodeWatch) -> String? {
        if let err = verifyOfferWireFailureCode(offer, recipient: recipient, nowMs: nowMs) { return err }
        guard offerRelayKeyCheckPassesImpl(offer, recipient: recipient, watcher: watcher) else { return relayKeyCheckFailed }
        return nil
    }

    /// Offer verification as a failure value: `nil` means accept. `relay_key_check_failed` (A1-2) is the relay-key check of `cv`/`cV`.
    /// May block for at most 8 seconds on an on-demand infrastructure-table refresh; must not be called on the main thread.
    public static func verifyOffer(_ offer: [String: Any], recipient: String, nowMs: Int64) -> Bool {
        BeamioVoiceV4Verifier.live.verifyOffer(offer, recipient: recipient, nowMs: nowMs)
    }

    fileprivate static func verifyOfferImpl(_ offer: [String: Any], recipient: String, nowMs: Int64,
                           watcher: BeamioGuardianNodeWatch) -> Bool {
        verifyOfferFailureCodeImpl(offer, recipient: recipient, nowMs: nowMs, watcher: watcher) == nil
    }
    /// Accept verification as a failure value: `nil` means accept. `relay_key_check_failed` (A1-2) is the relay-key check of `ev`/`eV`;
    /// every other refusal, including a signature that does not verify, carries `accept_invalid` (a silent drop for the host).
    /// May block for at most 8 seconds on an on-demand infrastructure-table refresh; must not be called on the main thread.
    public static func verifyAcceptFailureCode(_ accept: [String: Any], offer: [String: Any], recipient: String, nowMs: Int64) -> String? {
        BeamioVoiceV4Verifier.live.verifyAcceptFailureCode(accept, offer: offer, recipient: recipient, nowMs: nowMs)
    }

    fileprivate static func verifyAcceptFailureCodeImpl(_ accept: [String: Any], offer: [String: Any], recipient: String, nowMs: Int64,
                                        watcher: BeamioGuardianNodeWatch) -> String? {
        guard let parts = acceptChannelsVerifiedImpl(accept, offer: offer, recipient: recipient, nowMs: nowMs, watcher: watcher) else { return "accept_invalid" }
        // Peer mailbox = accept callee's `routerArmoredPublicKey` from setRoutes (when present).
        guard relayKeyCheckPassesImpl(parts.ev, recipient: recipient, peer: parts.callee, watcher: watcher),
              relayKeyCheckPassesImpl(parts.eV, recipient: recipient, peer: parts.callee, watcher: watcher) else {
            return relayKeyCheckFailed
        }
        // Accept-relay seed: a verified accept leaves its ev/eV relay identifiers in the SDK, for the caller's first ready (seeded only to the accept's callee).
        if let voice = relayKeyIDImpl(parts.ev, watcher: watcher), let video = relayKeyIDImpl(parts.eV, watcher: watcher) {
            BeamioVoiceV4CallStage.retainAcceptRelays(callId: parts.call, sessionId: parts.session, voice: voice, video: video,
                                                      callee: parts.callee, nowMs: nowMs)
        }
        return nil
    }

    public static func verifyAccept(_ accept: [String: Any], offer: [String: Any], recipient: String, nowMs: Int64) -> Bool {
        BeamioVoiceV4Verifier.live.verifyAccept(accept, offer: offer, recipient: recipient, nowMs: nowMs)
    }

    fileprivate static func verifyAcceptImpl(_ accept: [String: Any], offer: [String: Any], recipient: String, nowMs: Int64,
                             watcher: BeamioGuardianNodeWatch) -> Bool {
        verifyAcceptFailureCodeImpl(accept, offer: offer, recipient: recipient, nowMs: nowMs, watcher: watcher) == nil
    }

    /// The accept checks before the relay-key check: shape, the verified offer, closed channels and the accept signature. Nil when any fails.
    fileprivate static func acceptChannelsVerifiedImpl(_ accept: [String: Any], offer: [String: Any], recipient: String, nowMs: Int64,
                                               watcher: BeamioGuardianNodeWatch)
        -> (ev: [String: Any], eV: [String: Any], call: String, session: String, callee: String)? {
        guard withinSize(accept), keys(accept,acceptKeys), string(accept,"type") == "voice_call_accept_v1", number(accept,"proto") == 4,
              let caller = string(offer,"from"), let callee = string(offer,"to"),
              verifyOfferImpl(offer,recipient:callee,nowMs:nowMs, watcher: watcher), string(accept,"from") == callee,
              string(accept,"to") == caller, recipient == caller,
              let call = string(offer,"callId"), string(accept,"callId") == call,
              let session = string(offer,"sessionId"), string(accept,"sessionId") == session,
              let expires = number(offer,"expiresAt"), number(accept,"expiresAt") == expires,
              let created = number(accept,"createdAt"), created <= nowMs + 300_000, created <= expires else { return nil }
        var seen = Set([call,session])
        for role in ["cv","cV","ev","eV"] {
            let source = role.hasPrefix("c") ? offer : accept
            guard let channel = source[role] as? [String: Any], let sid = string(channel,"sid"), seen.insert(sid).inserted else { return nil }
            if role.hasPrefix("e"), !validChannel(channel,role:role,call:call,session:session,owner:callee,expires:expires,now:nowMs) { return nil }
        }
        guard signed(acceptCanonical(accept,offer:offer),signature:string(accept,"sig"),expected:callee),
              let ev = accept["ev"] as? [String: Any], let eV = accept["eV"] as? [String: Any]
        else { return nil }
        return (ev, eV, call, session, callee)
    }

    public enum AcceptBuildError: Error, Equatable {
        case staleGeneration, invalidOffer, invalidChannels, signingFailed, invalidAccept, relay
    }

    /// The host supplies its live wait-ledger generation. It must retain the signed result
    /// and reuse it for retries; this method never sends a chat callback or opens media.
    public static func buildVerifiedAccept(offer: [String: Any], ev: [String: Any], eV: [String: Any],
                                           callee: String, generation: String,
                                           currentGeneration: () -> String?, createdAt: Int64,
                                           nowMs: Int64) -> Result<[String: Any], AcceptBuildError> {
        BeamioVoiceV4Verifier.live.buildVerifiedAccept(offer: offer, ev: ev, eV: eV, callee: callee,
            generation: generation, currentGeneration: currentGeneration, createdAt: createdAt, nowMs: nowMs)
    }

    fileprivate static func buildVerifiedAcceptImpl(offer: [String: Any], ev: [String: Any], eV: [String: Any],
                                    callee: String, generation: String,
                                    currentGeneration: () -> String?, createdAt: Int64,
                                    nowMs: Int64, sign: (String) -> String?, watcher: BeamioGuardianNodeWatch) -> Result<[String: Any], AcceptBuildError> {
        // The accept is built only for a call whose caller key verdict passed (the listen path or the shell's entry). Otherwise it is refused
        // with the offer's own refusal, so no new refusal value is needed on this side.
        guard BeamioCallerKeyJudge.admitsAccept(localEoa: callee, offer: offer) else { return .failure(.invalidOffer) }
        return buildVerifiedAcceptWithSignerImpl(offer: offer, ev: ev, eV: eV, callee: callee,
            generation: generation, currentGeneration: currentGeneration, createdAt: createdAt,
            nowMs: nowMs, sign: sign, watcher: watcher)
    }

    /// Internal implementation used by the injected verifier for production and vector signing.
    fileprivate static func buildVerifiedAcceptWithSignerImpl(offer: [String: Any], ev: [String: Any], eV: [String: Any],
                                    callee: String, generation: String,
                                    currentGeneration: () -> String?, createdAt: Int64,
                                    nowMs: Int64, sign: (String) -> String?,
                                    watcher: BeamioGuardianNodeWatch) -> Result<[String: Any], AcceptBuildError> {
        guard hex(generation, count: 32), currentGeneration() == generation else { return .failure(.staleGeneration) }
        guard callee == string(offer, "to"), verifyOfferImpl(offer, recipient: callee, nowMs: nowMs, watcher: watcher),
              let caller = string(offer, "from"), let call = string(offer, "callId"),
              let session = string(offer, "sessionId"), let expires = number(offer, "expiresAt"),
              createdAt >= 0, createdAt <= safeMax, createdAt <= nowMs + 300_000,
              createdAt <= expires, nowMs <= expires else { return .failure(.invalidOffer) }
        let unsignedKeys: Set<String> = ["sid", "key", "wk", "temp", "tempPgpFpr", "tempPgpArmor"]
        // `relayArmor` is carried in ev/eV; a missing or unusable armor is its own refusal, other key drift is invalidChannels.
        guard Set(ev.keys).subtracting(["relayArmor"]) == unsignedKeys, Set(eV.keys).subtracting(["relayArmor"]) == unsignedKeys else {
            return .failure(.invalidChannels)
        }
        guard relayArmorText(ev) != nil, relayArmorText(eV) != nil else { return .failure(.relay) }
        guard let evSid = string(ev, "sid"), let eVSid = string(eV, "sid"),
              hex(evSid, count: 32), hex(eVSid, count: 32), evSid != eVSid,
              let cv = offer["cv"] as? [String: Any], let cV = offer["cV"] as? [String: Any],
              let cvSid = string(cv, "sid"), let cVSid = string(cV, "sid"),
              Set([call, session, cvSid, cVSid, evSid, eVSid]).count == 6 else {
            return .failure(.invalidChannels)
        }
        for source in [ev, eV] {
            guard let key = Data(base64Encoded: string(source, "key") ?? ""), key.count == 32,
                  let wk = Data(base64Encoded: string(source, "wk") ?? ""), wk.count == 32,
                  address(string(source, "temp")),
                  let fpr = string(source, "tempPgpFpr"), hex(fpr, count: 40),
                  let armor = string(source, "tempPgpArmor"),
                  BeamioVoiceEphemeral.fingerprint(armor: armor) == fpr else {
                return .failure(.invalidChannels)
            }
        }
        var accept: [String: Any] = ["type": "voice_call_accept_v1", "proto": 4,
            "callId": call, "sessionId": session, "from": callee, "to": caller,
            "createdAt": createdAt, "expiresAt": expires]
        for (role, source) in [("ev", ev), ("eV", eV)] {
            var channel = source
            channel["auth"] = ["from": callee, "validUntil": expires]
            guard let canonical = authCanonical(callId: call, sessionId: session,
                                                 role: role, channel: channel) else { return .failure(.invalidChannels) }
            guard currentGeneration() == generation else { return .failure(.staleGeneration) }
            guard let sig = sign(canonical), signed(canonical, signature: sig, expected: callee) else {
                return .failure(.signingFailed)
            }
            guard currentGeneration() == generation else { return .failure(.staleGeneration) }
            channel["auth"] = ["from": callee, "validUntil": expires, "sig": sig]
            accept[role] = channel
        }
        guard let canonical = acceptCanonical(accept, offer: offer) else { return .failure(.invalidAccept) }
        guard currentGeneration() == generation else { return .failure(.staleGeneration) }
        guard let sig = sign(canonical), signed(canonical, signature: sig, expected: callee) else {
            return .failure(.signingFailed)
        }
        guard currentGeneration() == generation else { return .failure(.staleGeneration) }
        accept["sig"] = sig
        guard verifyAcceptImpl(accept, offer: offer, recipient: caller, nowMs: nowMs, watcher: watcher) else {
            return .failure(.invalidAccept)
        }
        return .success(accept)
    }

    /// For voiceV4AcceptReady. Hash the signed text bytes, not decoded signature bytes.
    public static func offerSignatureSHA256(_ offer: [String: Any]) -> String? {
        guard signature(string(offer, "sig")), let sig = string(offer, "sig") else { return nil }
        return digest(sig)
    }

    /// Caller-side voiceV4AcceptReceived gate. `originalOffer` must come from the host's
    /// in-memory call ledger; the bridge copy is compared before either object is trusted.
    public static func verifyReceivedAccept(originalOffer: [String: Any], bridgedOffer: [String: Any],
                                            accept: [String: Any], localEoa: String,
                                            generation: String, currentGeneration: () -> String?,
                                            nowMs: Int64) -> Bool {
        BeamioVoiceV4Verifier.live.verifyReceivedAccept(originalOffer: originalOffer, bridgedOffer: bridgedOffer,
            accept: accept, localEoa: localEoa, generation: generation, currentGeneration: currentGeneration, nowMs: nowMs)
    }

    fileprivate static func verifyReceivedAcceptImpl(originalOffer: [String: Any], bridgedOffer: [String: Any],
                                     accept: [String: Any], localEoa: String,
                                     generation: String, currentGeneration: () -> String?,
                                     nowMs: Int64, watcher: BeamioGuardianNodeWatch) -> Bool {
        guard hex(generation, count: 32), currentGeneration() == generation,
              string(originalOffer, "from") == localEoa,
              let originalBytes = try? JSONSerialization.data(withJSONObject: originalOffer, options: [.sortedKeys]),
              let bridgedBytes = try? JSONSerialization.data(withJSONObject: bridgedOffer, options: [.sortedKeys]),
              originalBytes == bridgedBytes,
              let callee = string(originalOffer, "to"),
              verifyOfferImpl(originalOffer, recipient: callee, nowMs: nowMs, watcher: watcher),
              verifyAcceptImpl(accept, offer: originalOffer, recipient: localEoa, nowMs: nowMs, watcher: watcher),
              currentGeneration() == generation else { return false }
        return true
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
            structuralChannels(object,["ev","eV"]) }
        var expected = controlKeys
        if type == "voice_call_reject_v1" || type == "voice_call_timeout_v1" { expected.insert("reason") }
        guard keys(object,expected), number(object,"timestamp") != nil else { return false }
        if type == "voice_call_reject_v1" { return ["declined","busy"].contains(string(object,"reason") ?? "") }
        if type == "voice_call_timeout_v1" { return string(object,"reason") == "timeout" }
        return true
    }

    /// Syntax gate only (Android `VoiceV4Wire.acceptShape`). Host still runs `verifyReceivedAccept`.
    public static func acceptShape(_ accept: [String: Any], localEoa: String, nowMs: Int64) -> Bool {
        guard withinSize(accept), keys(accept, acceptKeys), number(accept, "proto") == 4,
              string(accept, "type") == "voice_call_accept_v1",
              let call = string(accept, "callId"), hex(call, count: 32),
              let session = string(accept, "sessionId"), hex(session, count: 32),
              address(string(accept, "from")),
              let to = string(accept, "to"), to == localEoa, address(localEoa),
              let created = number(accept, "createdAt"),
              let expires = number(accept, "expiresAt"),
              created <= nowMs + 300_000, nowMs <= expires, expires >= created,
              signature(string(accept, "sig"))
        else { return false }
        for role in ["ev", "eV"] {
            guard let channel = accept[role] as? [String: Any] else { return false }
            guard channelFieldsOK(channel), relayArmorText(channel) != nil,
                  let sid = string(channel, "sid"), hex(sid, count: 32),
                  address(string(channel, "temp")),
                  base64(string(channel, "key")), base64(string(channel, "wk")),
                  let auth = channel["auth"] as? [String: Any], keys(auth, ["from", "validUntil", "sig"])
            else { return false }
        }
        return true
    }

    /// Pre-connection control gate (Android `VoiceV4PreconnectGuard.valid`). No inner signature recover.
    public static func preconnectControlValid(
        _ signal: [String: Any], authenticatedFrom: String, localEoa: String, nowMs: Int64
    ) -> Bool {
        guard let type = string(signal, "type") else { return false }
        var expected = controlKeys
        switch type {
        case "voice_call_ringing_v1", "voice_end_v1":
            break
        case "voice_call_reject_v1", "voice_call_timeout_v1":
            expected.insert("reason")
        default:
            return false
        }
        guard keys(signal, expected), number(signal, "proto") == 4,
              let call = string(signal, "callId"), hex(call, count: 32),
              let session = string(signal, "sessionId"), hex(session, count: 32),
 // (Android): the outer recovery returns the EIP-55 checksum form, the inner `from` is lower case. Compare without case.
              string(signal, "from")?.lowercased() == authenticatedFrom.lowercased(), address(authenticatedFrom.lowercased()),
              string(signal, "to") == localEoa, address(localEoa),
              let created = number(signal, "createdAt"),
              let expires = number(signal, "expiresAt"),
              number(signal, "timestamp") != nil,
              created <= nowMs + 300_000, expires >= created, nowMs <= expires
        else { return false }
        switch type {
        case "voice_call_reject_v1":
            return ["declined", "busy"].contains(string(signal, "reason") ?? "")
        case "voice_call_timeout_v1":
            return string(signal, "reason") == "timeout"
        default:
            return true
        }
    }

    /// Closed-set shape for after-connect `voice_end_v1` (Android `shapeValid` before recipient/time).
    static func afterConnectEndShapeOK(_ signal: [String: Any]) -> Bool {
        guard string(signal, "type") == endType, keys(signal, controlKeys), number(signal, "proto") == 4,
              let call = string(signal, "callId"), hex(call, count: 32),
              let session = string(signal, "sessionId"), hex(session, count: 32),
              let from = string(signal, "from")?.lowercased(), address(from),
              let to = string(signal, "to"), address(to),
              number(signal, "createdAt") != nil,
              number(signal, "expiresAt") != nil,
              number(signal, "timestamp") != nil
        else { return false }
        return true
    }

    /// After-connect `voice_end_v1` gate. Handed over only when the authenticated sender is the other
    /// party of this call (`peer`), `to` is this account, and the window holds, with the pre-connect closed set (nine keys, proto 4, no reason).
    /// The call ids are matched by the caller through the retained row. Ringing, reject and timeout are never admitted here.
    static func afterConnectEndValid(
        _ signal: [String: Any], authenticatedFrom: String, peer: String, localEoa: String, nowMs: Int64
    ) -> Bool {
        guard !peer.isEmpty, afterConnectEndShapeOK(signal),
              let from = string(signal, "from")?.lowercased(),
              from == authenticatedFrom.lowercased(), authenticatedFrom.lowercased() == peer.lowercased(),
              string(signal, "to") == localEoa,
              let created = number(signal, "createdAt"),
              let expires = number(signal, "expiresAt"),
              created <= nowMs + 300_000, expires >= created, nowMs <= expires
        else { return false }
        return true
    }

    private static func structuralChannels(_ object: [String: Any], _ roles: [String]) -> Bool {
        roles.allSatisfy { role in
            guard let channel = object[role] as? [String: Any], let sid = string(channel,"sid"),
                  let auth = channel["auth"] as? [String: Any], let fpr = string(channel,"tempPgpFpr") else { return false }
            return channelFieldsOK(channel) && relayArmorText(channel) != nil && hex(sid,count:32) &&
                base64(string(channel,"key")) && base64(string(channel,"wk")) && address(string(channel,"temp")) &&
                keys(auth,["from","validUntil","sig"]) && address(string(auth,"from")) && number(auth,"validUntil") != nil &&
                signature(string(auth,"sig")) && (channel["tempPgpArmor"] == nil ? fpr.isEmpty : hex(fpr,count:40)) &&
                (channel["tempPgpArmor"] == nil || (channel["tempPgpArmor"] as? String) != nil)
        }
    }
    public static func frameCanonical(_ frame: [String: Any]) -> String? {
        guard let type = string(frame,"type"), let call = string(frame,"callId"), let session = string(frame,"sessionId"),
              let from = string(frame,"from"), let at = number(frame,"at"), let seq = number(frame,"seq") else { return nil }
        var rows = ["CoNET voice_frame_v2",line("type",type),line("callId",call),line("sessionId",session),line("from",from),line("at",String(at)),line("seq",String(seq))]
        if type == readyType {
            guard let voiceRelay = string(frame,"voiceRelay"), let videoRelay = string(frame,"videoRelay") else { return nil }
            rows.append(line("voiceRelay", voiceRelay))
            rows.append(line("videoRelay", videoRelay))
        }
        return rows.joined(separator:"\n")
    }
    /// Relays from a verified ready frame, handed to the host (internal SDK API, not a bridge field).
    public struct ReadyRelays: Equatable {
        public let voiceRelay: String
        public let videoRelay: String
    }
    public struct DecodedCVC2 {
        public let sid: String
        public let channel: String
        public let kind: UInt8
        public let role: UInt8
        public let sequence: UInt32
        public let payload: Data
    }
    private static func hexBytes(_ text: String) -> Data? {
        guard hex(text, count: 32) else { return nil }
        var output = Data()
        for offset in stride(from: 0, to: 32, by: 2) {
            let first = text.index(text.startIndex, offsetBy: offset)
            guard let byte = UInt8(text[first..<text.index(first, offsetBy: 2)], radix: 16) else { return nil }
            output.append(byte)
        }
        return output
    }
    /// Decode the relay literal after the caller has bound this sid/key/wk to a verified offer or accept.
    /// L and MAC are checked before AES-GCM; no replay state advances on a failed decode.
    public static func decodeCVC2(literal: Data, sid: String, keyBase64: String, wkBase64: String,
                                  channel: String) -> DecodedCVC2? {
        guard literal.count >= 292, literal.count <= 8996,
              literal.count >= 36, (literal.count - 36).isMultiple(of: 256),
              literal.prefix(4) == Data("CVC2".utf8),
              let locator = hexBytes(sid), literal.subdata(in: 4..<20) == locator,
              let wk = Data(base64Encoded: wkBase64), wk.count == 32, wk.base64EncodedString() == wkBase64,
              ["cv", "cV", "ev", "eV"].contains(channel) else { return nil }
        let blob = literal.subdata(in: 36..<literal.count)
        let actualMac = Data(HMAC<SHA256>.authenticationCode(for: locator + blob,
            using: SymmetricKey(data: wk)).prefix(16))
        let suppliedMac = literal.subdata(in: 20..<36)
        var mismatch: UInt8 = 0
        for index in 0..<16 { mismatch |= actualMac[index] ^ suppliedMac[index] }
        guard mismatch == 0 else { return nil }
        return decodeRelayBlob(blob: blob, sid: sid, keyBase64: keyBase64, channel: channel)
    }
    /// Decode SSE `B` only after the original SI has admitted the literal's L/MAC and
    /// forwarded it on this verified, locally owned sid. The host supplies the key and
    /// channel from the signed offer/accept; GCM authenticates the original CVC2|L AAD.
    /// This function does not advance any replay window.
    public static func decodeRelayBlob(blob: Data, sid: String, keyBase64: String,
                                       channel: String) -> DecodedCVC2? {
        guard ["cv", "cV", "ev", "eV"].contains(channel),
              blob.count >= 256, blob.count <= 8960, blob.count.isMultiple(of: 256),
              let locator = hexBytes(sid),
              let key = Data(base64Encoded: keyBase64), key.count == 32,
              key.base64EncodedString() == keyBase64 else { return nil }
        let expectedRole: UInt8 = channel.hasPrefix("c") ? 1 : 0
        let expectedMediaKind: UInt8 = channel.hasSuffix("V") ? 1 : 0
        guard let nonce = try? AES.GCM.Nonce(data: blob.prefix(12)),
              let box = try? AES.GCM.SealedBox(nonce: nonce,
                ciphertext: blob.subdata(in: 12..<(blob.count - 16)), tag: blob.suffix(16)),
              let plain = try? AES.GCM.open(box, using: SymmetricKey(data: key),
                authenticating: Data("CVC2".utf8) + locator),
              plain.count >= 28,
              plain[0] == 2, plain[1] <= 2, (plain[1] == 2 || plain[1] == expectedMediaKind),
              plain[2] == expectedRole,
              plain[3] == 0, plain[20] == 0, plain[21] == 0,
              plain[22] == 0, plain[23] == 1 else { return nil }
        let seq = plain[4..<8].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        guard seq < UInt32.max else { return nil }
        let payloadLength = plain[24..<28].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        guard payloadLength <= 8904, Int(payloadLength) <= plain.count - 28 else { return nil }
        let end = 28 + Int(payloadLength)
        guard plain[end...].allSatisfy({ $0 == 0 }) else { return nil }
        return DecodedCVC2(sid: sid, channel: channel, kind: plain[1], role: plain[2], sequence: seq,
                           payload: plain.subdata(in: 28..<end))
    }
    /// Reads only a valid decrypted 24-byte media header. The CVC2 outer chunk has no sequence field.
    public static func mediaSequence(decrypted: [UInt8]) -> UInt32? {
        guard decrypted.count >= 24, decrypted[0] == 2, decrypted[1] <= 2, decrypted[2] <= 1,
              decrypted[3] == 0, decrypted[20] == 0, decrypted[21] == 0,
              decrypted[22] == 0, decrypted[23] == 1 else { return nil }
        let seq = decrypted[cvc2SeqOffset..<(cvc2SeqOffset + 4)].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        return seq == UInt32.max ? nil : seq
    }
    public final class MediaReplayWindow {
        public static let positions: UInt32 = 64
        private let lock = NSLock()
        private var highest: UInt32?
        private var seen: Set<UInt32> = []
        public init() {}
        /// Allows bounded reordering; never treats a wrapped sequence as a fresh frame.
        public func admit(_ sequence: UInt32) -> Bool {
            lock.lock(); defer { lock.unlock() }
            if sequence == UInt32.max { return false }
            if let highest, sequence < highest, highest - sequence >= Self.positions { return false }
            guard seen.insert(sequence).inserted else { return false }
            if highest == nil || sequence > highest! { highest = sequence }
            if let highest { seen = seen.filter { highest - $0 < Self.positions } }
            return true
        }
    }
    public final class FrameSequence {
        public enum ControlKind: Equatable { case ready, end }
        private var accepted: Int64 = 0
        private var ended = false
        private var highestHeader: UInt32?
        private var seenHeaders: Set<UInt32> = []
        private var lastReady: ReadyRelays?
        /// Accept relays the first ready must match (§5.4). Internal seam only; no public setter is added (see receipt).
        internal var peerSeed: ReadyRelays?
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
            // The seed is the accept relays this SDK verified for the same call and session, and only when peer is that accept's callee (internal).
            if let seed = BeamioVoiceV4CallStage.acceptRelays(callId: callId, sessionId: sessionId, peer: peer) {
                peerSeed = ReadyRelays(voiceRelay: seed.voice, videoRelay: seed.video)
            }
        }
        private func headerAdmissible(_ sequence: UInt32) -> Bool {
            guard sequence < UInt32.max, !seenHeaders.contains(sequence) else { return false }
            if let highestHeader, sequence < highestHeader, highestHeader - sequence >= MediaReplayWindow.positions { return false }
            return true
        }
        private func commitHeader(_ sequence: UInt32) {
            seenHeaders.insert(sequence)
            if highestHeader == nil || sequence > highestHeader! { highestHeader = sequence }
            if let highestHeader { seenHeaders = seenHeaders.filter { highestHeader - $0 < MediaReplayWindow.positions } }
        }
        /// Admit authenticated media into the same per-channel header replay window used by controls.
        public func admitDecodedMedia(_ decoded: DecodedCVC2) -> Bool {
            lock.lock(); defer { lock.unlock() }
            guard !ended, decoded.sid == channelSid, decoded.kind <= 1,
                  headerAdmissible(decoded.sequence) else { return false }
            commitHeader(decoded.sequence)
            return true
        }
        /// Atomic r2 entry: the decoder has verified L/MAC/GCM/header, and the signed JSON in its
        /// payload must pass before either the header or control sequence is committed.
        public func admitDecodedControl(_ decoded: DecodedCVC2, channelSid observedSid: String,
                                        direction observedDirection: String, nowMs: Int64) -> ControlKind? {
            lock.lock(); defer { lock.unlock() }
            guard !ended, decoded.sid == channelSid, decoded.kind == 2,
                  headerAdmissible(decoded.sequence),
                  let frame = try? JSONSerialization.jsonObject(with: decoded.payload) as? [String: Any],
                  let result = admitSignedLocked(frame, channelSid: observedSid,
                    direction: observedDirection, nowMs: nowMs) else { return nil }
            commitHeader(decoded.sequence)
            return result
        }
        /// Body-only compatibility entry. Hosts must use admitDecodedControl for r2 CVC2 frames.
        public func admitControl(_ frame: [String: Any], channelSid observedSid: String,
                                 direction observedDirection: String, nowMs: Int64) -> ControlKind? {
            lock.lock(); defer { lock.unlock() }
            return admitSignedLocked(frame, channelSid: observedSid, direction: observedDirection, nowMs: nowMs)
        }
        /// Latest relays from an admitted ready frame; nil until one is verified.
        public func readyRelays() -> ReadyRelays? {
            lock.lock(); defer { lock.unlock() }
            return lastReady
        }
        private func admitSignedLocked(_ frame: [String: Any], channelSid observedSid: String,
                                      direction observedDirection: String, nowMs: Int64) -> ControlKind? {
            guard !ended, let type = string(frame,"type"), [readyType, endType].contains(type),
                  keys(frame, type == readyType ? readyKeys : endKeys),
                  string(frame,"callId") == callId, string(frame,"sessionId") == sessionId, string(frame,"from") == peer,
                  observedSid == channelSid, observedDirection == direction, direction == "incoming",
                  hex(callId,count:32), hex(sessionId,count:32), hex(channelSid,count:32), address(peer),
                  nowMs >= 0, nowMs <= safeMax,
                  let at = number(frame,"at"), at >= nowMs - framePastToleranceMs, at <= nowMs + frameFutureToleranceMs,
                  let seq = number(frame,"seq"),
                  signed(frameCanonical(frame),signature:string(frame,"sig"),expected:peer) else { return nil }
            if type == endType {
                guard seq > accepted else { return nil }
                accepted = seq
                ended = true
                return .end
            }
            // Only an ADOPT verdict changes the table; STALE and INVALID leave all state unchanged.
            guard BeamioVoiceV4.relayVerdict(announceSeq: seq, adoptedSeq: accepted,
                                             voiceRelay: string(frame,"voiceRelay"), videoRelay: string(frame,"videoRelay"),
                                             seedVoice: peerSeed?.voiceRelay, seedVideo: peerSeed?.videoRelay) == .adopt else { return nil }
            accepted = seq
            lastReady = ReadyRelays(voiceRelay: string(frame,"voiceRelay") ?? "", videoRelay: string(frame,"videoRelay") ?? "")
            return .ready
        }
        /// Compatibility entry for callers only interested in a verified end.
        public func admit(_ frame: [String: Any], channelSid observedSid: String,
                          direction observedDirection: String, nowMs: Int64) -> Bool {
            admitControl(frame, channelSid: observedSid, direction: observedDirection, nowMs: nowMs) == .end
        }
    }
}
