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

	private static func admitOffer(
		_ offer: [String: Any], outerFrom: String, localEoa: String, nowMs: Int64
	) -> String? {
		guard let claimed = offer["from"] as? String,
		      claimed.caseInsensitiveCompare(outerFrom) == .orderedSame
		else { return "inner_from_mismatch" }
		if let err = BeamioVoiceV4.verifyOfferFailureCode(offer, recipient: localEoa, nowMs: nowMs) {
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
		// After connect (media authenticated, the call is active): only the F7 voice_end_v1 of the other party is handed over (protocol 5A).
		// Ringing, reject and timeout stay refused, and so does a voice_end that fails any of the four conditions.
		if BeamioVoiceV4CallStage.isActive(callId: callId, sessionId: sessionId) {
			let peer = BeamioVoiceV4CallStage.peer(callId: callId, sessionId: sessionId) ?? ""
			if BeamioVoiceV4.afterConnectEndValid(
				signal, authenticatedFrom: outerFrom, peer: peer, localEoa: localEoa, nowMs: nowMs
			) {
				return nil
			}
			return "not_preconnect"
		}
		if !BeamioVoiceV4CallStage.isPreconnect(callId: callId, sessionId: sessionId) {
			return "not_preconnect"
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

	private static func int64(_ value: Any?) -> Int64? {
		if let n = value as? Int64 { return n }
		if let n = value as? Int { return Int64(n) }
		if let n = value as? NSNumber { return n.int64Value }
		return nil
	}
}
