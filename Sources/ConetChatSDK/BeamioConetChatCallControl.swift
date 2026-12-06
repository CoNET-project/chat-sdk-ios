import Foundation

/// Call control carried as an ordinary Chat message (the peer's mailbox copy of
/// `voice_end_v1` / `voice_call_timeout_v1`). The module recognises it and hands
/// it to the shell's call layer (`BeamioConetChatModule.callControlObserver`);
/// Android uses the same rules.
///
/// A signal reaches the shell only when it is the object that admission judged: the message is an envelope, the signer of
/// its outer EIP-191 signature (recovered by the module) equals the envelope `from`, the first call signal of the signed `text`
/// is an end or a timeout, and its inner `from` equals the envelope `from`. The type, callId and sessionId handed over are read
/// from that same object. Anything else is dropped: no hand-over and no state change (the message is still an ordinary line).
public enum BeamioConetChatCallControl {
	public struct Signal {
		public var type: String
		public var callId: String
		public var sessionId: String
		/// The inner `from`, lower case, as the signal carries it (empty when it carries none).
		public var from: String = ""
	}

	public enum Verdict: Equatable {
		/// `from` is the verified envelope sender (lower case).
		case deliver(type: String, callId: String, sessionId: String, from: String)
		case drop(String)
	}

	private static let addressForm = try! NSRegularExpression(pattern: "^0x[0-9a-f]{40}$")

	private static func isAddress(_ text: String) -> Bool {
		addressForm.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)) != nil
	}

	private static func isControlKind(_ kind: String) -> Bool {
		kind == "end" || kind == "timeout"
	}

	/// The envelope object of a decrypted line, when it carries a signature field. Parsed as the call signal is (a leading BOM of a string is kept).
	private static func outerObject(_ plaintext: String) -> [String: Any]? {
		guard let outer = BeamioConetChatCallSignal.parseStrict(plaintext) as? [String: Any], outer["signMessage"] != nil
		else { return nil }
		return outer
	}

	/// The gate. `plaintext` is the decrypted line, `signer` the address recovered from the outer signature over `text` (nil when it did not verify).
	public static func admit(plaintext: String, signer: String?) -> Verdict {
		guard let outer = outerObject(plaintext), let text = outer["text"] as? String else { return .drop("not_envelope") }
		return judge(plaintext: plaintext, signer: signer, hit: BeamioConetChatCallSignal.hit(in: text))
	}

	/// The gate with the call signal already found in the signed text. The module passes the hit that admission judged, so the object that is
	/// handed over is the object that was admitted. Internal.
	static func judge(plaintext: String, signer: String?, hit: BeamioConetChatCallSignal.Hit?) -> Verdict {
		guard let outer = outerObject(plaintext), outer["text"] is String else { return .drop("not_envelope") }
		let outerFrom = ((outer["from"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
		guard isAddress(outerFrom) else { return .drop("no_envelope_from") }
		let who = (signer ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
		guard !who.isEmpty else { return .drop("unverified") }
		guard who == outerFrom else { return .drop("signer_mismatch") }
		guard let hit, isControlKind(hit.signal.kind) else { return .drop("not_control") }
		let innerFrom = ((hit.object["from"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
		guard !innerFrom.isEmpty else { return .drop("no_inner_from") }
		guard innerFrom == outerFrom else { return .drop("inner_from_mismatch") }
		return .deliver(type: hit.signal.type, callId: hit.signal.callId, sessionId: hit.signal.sessionId, from: outerFrom)
	}

	/// The call-control signal of a decrypted line: the first call signal of the line, when it is an end or a timeout.
	public static func parse(_ line: String) -> Signal? {
		guard let hit = BeamioConetChatCallSignal.hit(in: line), isControlKind(hit.signal.kind) else { return nil }
		let from = ((hit.object["from"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
		return Signal(type: hit.signal.type, callId: hit.signal.callId, sessionId: hit.signal.sessionId, from: from)
	}
}
