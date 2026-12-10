import Foundation

/// Keeps plain chat voice signaling on the frozen V4 wire shape before signing or posting
/// (Android `VoiceV4OutgoingGuard`). Internal to the SDK — not a host bridge command.
struct BeamioVoiceV4OutgoingGuard {
	let verifier: BeamioVoiceV4Verifier
	static let live = BeamioVoiceV4OutgoingGuard(verifier: .live)

	/// nil = allow send; otherwise a stable failure code (`bad_voice_signal`).
	func check(payload: String, localEoa: String, targetEoa: String, nowMs: Int64) -> String? {
		guard let signal = BeamioConetChatCallSignal.classify(payload) else {
 // Android `malformedVoice` (VoiceV4OutgoingGuard.kt:12): the text pattern judges only a payload that does not parse as a JSON
			// object. A parsed object is judged by its top-level type alone: voice_message_v1 passes, another type that starts with "voice" is
			// refused, and no type passes. The voice bubble wire (voice_message_v1, top-level or nested) is never refused by the text pattern.
			if let data = payload.data(using: .utf8),
			   let raw = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
			{
				if let type = raw["type"] as? String, type != "voice_message_v1", type.hasPrefix("voice") {
					return "bad_voice_signal"
				}
				return nil
			}
			if payload.range(of: #""type"\s*:\s*"voice"#, options: .regularExpression) != nil {
				return "bad_voice_signal"
			}
			return nil
		}
		guard payload.utf8.count <= 16_384,
		      let obj = BeamioConetChatCallSignal.signalObject(payload)
		else { return "bad_voice_signal" }
		guard (obj["from"] as? String) == localEoa,
		      (obj["to"] as? String) == targetEoa
		else { return "bad_voice_signal" }
		if ["reject", "end", "timeout", "ringing"].contains(signal.kind),
		   !BeamioVoiceV4CallStage.isRetainedPreconnect(
		   	callId: signal.callId, sessionId: signal.sessionId, nowMs: nowMs
		   )
		{
			return "bad_voice_signal"
		}
		let valid: Bool
		switch signal.kind {
		case "offer":
			let ok = verifier.verifyOffer(obj, recipient: targetEoa, nowMs: nowMs)
			if ok, let expiresAt = Self.int64(obj["expiresAt"]) {
				BeamioVoiceV4CallStage.retain(
					callId: signal.callId, sessionId: signal.sessionId, expiresAt: expiresAt, owner: localEoa, peer: targetEoa
				)
			}
			valid = ok
		case "reject", "end", "timeout", "ringing":
			valid = BeamioVoiceV4.preconnectControlValid(
				obj, authenticatedFrom: localEoa, localEoa: targetEoa, nowMs: nowMs
			)
		default:
			// Plain accept has no retained-offer pay verification here.
			valid = false
		}
		return valid ? nil : "bad_voice_signal"
	}

	private static func int64(_ value: Any?) -> Int64? {
		if let n = value as? Int64 { return n }
		if let n = value as? Int { return Int64(n) }
		if let n = value as? NSNumber { return n.int64Value }
		return nil
	}
}
