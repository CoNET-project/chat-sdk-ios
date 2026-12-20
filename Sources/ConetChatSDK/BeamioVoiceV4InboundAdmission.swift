import Foundation

/// Product gate for inbound Voice V4 chat signals (protocol 5A).
///
/// Used by `BeamioConetChatModule.admitsVerifiedVoiceInbound` / `handleInbound` and unit tests.
/// Returns nil when the signal is admitted; otherwise a stable failureCode.
///
/// Accept path is shape-only (`BeamioVoiceV4.acceptShape`); host `verifyReceivedAccept`
/// remains outside this gate. Control frames require a live retained preconnect call
/// (`BeamioVoiceV4CallStage.isRetainedPreconnect` / hasRetained + isPreconnect).
/// Product code never clears call stage here.
public enum BeamioVoiceV4InboundAdmission {
	/// nil = admit; otherwise failureCode.
	public static func admit(
		_ body: [String: Any],
		outerFrom: String,
		localEoa: String,
		nowMs: Int64
	) -> String? {
		guard let type = body["type"] as? String else { return "shape" }
		if BeamioVoiceMailboxGuard.isVoiceName(type),
		   !BeamioVoiceMailboxGuard.allowedChatTypes.contains(type),
		   type != BeamioVoiceMailboxGuard.voiceMessageType
		{
			return "unknown_voice_type"
		}
		switch type {
		case "voice_call_offer_v1":
			return admitOffer(body, outerFrom: outerFrom, localEoa: localEoa, nowMs: nowMs)
		case "voice_call_accept_v1":
			return admitAccept(body, outerFrom: outerFrom, localEoa: localEoa, nowMs: nowMs)
		case "voice_call_reject_v1", "voice_call_ringing_v1", "voice_call_timeout_v1", "voice_end_v1":
			return admitControl(body, outerFrom: outerFrom, localEoa: localEoa, nowMs: nowMs)
		default:
			return nil
		}
	}

	/// The signals whose expired copy may be confirmed to the mailbox. An accept is not one of them.
	private static let expiryConfirmableTypes: Set<String> = [
		"voice_call_offer_v1", "voice_call_ringing_v1", "voice_call_reject_v1", "voice_call_timeout_v1", "voice_end_v1",
	]

	/// True when the signed `expiresAt` of this signal has passed and nothing else is wrong with it: the same gate, judged at the signal's own
	/// `createdAt`, admits it. That gate also requires `createdAt` <= `expiresAt`, so an expired signal cannot be dated ahead of this clock;
	/// its `timestamp` must not be either (the gate does not tie the one of a control to `createdAt`).
	/// A control also needs its retained call to name the signer as the other party. The answer is a proof: whatever cannot be shown
	/// (no retained call, an ended call, a malformed field) is false. It retains nothing and changes no verdict of `admit`.
	/// Ask before `admit`: the lookup of `admit` drops a retained call whose offer has expired.
	static func refusedOnlyByExpiry(
		_ body: [String: Any], outerFrom: String, localEoa: String, nowMs: Int64
	) -> Bool {
		guard let type = body["type"] as? String, expiryConfirmableTypes.contains(type),
		      let createdAt = int64(body["createdAt"]), let expiresAt = int64(body["expiresAt"]), nowMs > expiresAt,
		      let timestamp = int64(body["timestamp"]), timestamp <= nowMs
		else { return false }
		if type == "voice_call_offer_v1" {
			return offerFailureCode(body, outerFrom: outerFrom, localEoa: localEoa, nowMs: createdAt) == nil
		}
		guard admitControl(body, outerFrom: outerFrom, localEoa: localEoa, nowMs: createdAt) == nil,
		      let callId = body["callId"] as? String, let sessionId = body["sessionId"] as? String,
		      let peer = BeamioVoiceV4CallStage.peer(callId: callId, sessionId: sessionId), !peer.isEmpty
		else { return false }
		return peer.caseInsensitiveCompare(outerFrom) == .orderedSame
	}

	/// The checks of an inbound offer. Pure: nothing is retained here.
	private static func offerFailureCode(
		_ offer: [String: Any], outerFrom: String, localEoa: String, nowMs: Int64
	) -> String? {
		guard let claimed = offer["from"] as? String,
		      claimed.caseInsensitiveCompare(outerFrom) == .orderedSame
		else { return "inner_from_mismatch" }
		// Wire + closed set only. Infrastructure relay-key check runs after busy/key on a background queue.
		return BeamioVoiceV4.verifyOfferWireFailureCode(offer, recipient: localEoa, nowMs: nowMs)
	}

	private static func admitOffer(
		_ offer: [String: Any], outerFrom: String, localEoa: String, nowMs: Int64
	) -> String? {
		if let err = offerFailureCode(offer, outerFrom: outerFrom, localEoa: localEoa, nowMs: nowMs) {
			return err
		}
		if let callId = offer["callId"] as? String,
		   let sessionId = offer["sessionId"] as? String,
		   let expiresAt = int64(offer["expiresAt"])
		{
			BeamioVoiceV4CallStage.retain(
				callId: callId, sessionId: sessionId, expiresAt: expiresAt, owner: localEoa, peer: outerFrom
			)
		}
		return nil
	}

	private static func admitAccept(
		_ accept: [String: Any], outerFrom: String, localEoa: String, nowMs: Int64
	) -> String? {
 // the outer address is the EIP-55 checksum form, the inner `from` may be lower case. Compare without case, as the offer does.
		guard let innerFrom = accept["from"] as? String, innerFrom.caseInsensitiveCompare(outerFrom) == .orderedSame else { return "inner_from_mismatch" }
		if BeamioVoiceV4.acceptShape(accept, localEoa: localEoa, nowMs: nowMs) { return nil }
		if (accept["to"] as? String) != localEoa { return "recipient" }
		if let expires = int64(accept["expiresAt"]), nowMs > expires { return "time" }
		return "shape"
	}

	private static func admitControl(
		_ signal: [String: Any], outerFrom: String, localEoa: String, nowMs: Int64
	) -> String? {
		guard let innerFrom = signal["from"] as? String, innerFrom.caseInsensitiveCompare(outerFrom) == .orderedSame else { return "inner_from_mismatch" }
		guard let callId = signal["callId"] as? String,
		      let sessionId = signal["sessionId"] as? String
		else { return "shape" }
		if !BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: nowMs) {
			return "session"
		}
		// The retained call belongs to one account: another account's entry is not handed to this one.
		if !BeamioVoiceV4CallStage.isOwned(callId: callId, sessionId: sessionId, by: localEoa) {
			return "session"
		}
		// Android VoiceV4InboundAdmission: once not preconnect (answered / active), only after-connect end codes apply.
		if !BeamioVoiceV4CallStage.isPreconnect(callId: callId, sessionId: sessionId) {
			return admitAnsweredEnd(signal, outerFrom: outerFrom, localEoa: localEoa, callId: callId, sessionId: sessionId, nowMs: nowMs)
		}
		if BeamioVoiceV4.preconnectControlValid(
			signal, authenticatedFrom: outerFrom, localEoa: localEoa, nowMs: nowMs
		) {
			return nil
		}
		if (signal["to"] as? String) != localEoa { return "recipient" }
		if let expires = int64(signal["expiresAt"]), nowMs > expires { return "time" }
		return "shape"
	}

	/// After-connect end gate (Android `admitAnsweredEnd`): after answer, only `voice_end_v1` from the peer in window, with closed-set shape.
	/// Named failure codes match the shared vectors (`recipient` / `time` / `shape` / `not_preconnect`).
	private static func admitAnsweredEnd(
		_ signal: [String: Any],
		outerFrom: String,
		localEoa: String,
		callId: String,
		sessionId: String,
		nowMs: Int64
	) -> String? {
		guard (signal["type"] as? String) == "voice_end_v1" else { return "not_preconnect" }
		let peer = BeamioVoiceV4CallStage.peer(callId: callId, sessionId: sessionId) ?? ""
		guard !peer.isEmpty, peer.caseInsensitiveCompare(outerFrom) == .orderedSame else { return "not_preconnect" }
		if BeamioVoiceV4.afterConnectEndValid(
			signal, authenticatedFrom: outerFrom, peer: peer, localEoa: localEoa, nowMs: nowMs
		) {
			return nil
		}
		// Same order as Android admitAnsweredEnd: shape → recipient → time (after type/peer).
		if !BeamioVoiceV4.afterConnectEndShapeOK(signal) { return "shape" }
		if (signal["to"] as? String) != localEoa { return "recipient" }
		return "time"
	}

	private static func int64(_ value: Any?) -> Int64? {
		if let n = value as? Int64 { return n }
		if let n = value as? Int { return Int64(n) }
		if let n = value as? NSNumber { return n.int64Value }
		return nil
	}
}
