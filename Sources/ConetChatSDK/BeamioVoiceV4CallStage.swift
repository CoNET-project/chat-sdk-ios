import Foundation

/// Host-owned lifecycle marker. Chat voice_end / reject / ringing / timeout are
/// valid only before channel activation (Android `VoiceV4CallStage`).
public enum BeamioVoiceV4CallStage {
	private static let lock = NSLock()
	private static var active = Set<String>()
	private static var ended = [String]()
	private static let sid = try! NSRegularExpression(pattern: "^[0-9a-f]{32}$")

	private static func key(callId: String, sessionId: String) -> String? {
		guard matches(sid, callId), matches(sid, sessionId) else { return nil }
		return "\(callId):\(sessionId)"
	}

	private static func matches(_ regex: NSRegularExpression, _ text: String) -> Bool {
		let range = NSRange(text.startIndex..<text.endIndex, in: text)
		return regex.firstMatch(in: text, range: range)?.range.length == text.utf16.count
	}

	public static func markActive(callId: String, sessionId: String) {
		lock.lock()
		defer { lock.unlock() }
		guard let k = key(callId: callId, sessionId: sessionId), !ended.contains(k) else { return }
		active.insert(k)
	}

	public static func markEnded(callId: String, sessionId: String) {
		lock.lock()
		defer { lock.unlock() }
		guard let k = key(callId: callId, sessionId: sessionId) else { return }
		active.remove(k)
		ended.removeAll { $0 == k }
		ended.append(k)
		while ended.count > 1000 { ended.removeFirst() }
	}

	public static func isPreconnect(callId: String, sessionId: String) -> Bool {
		lock.lock()
		defer { lock.unlock() }
		guard let k = key(callId: callId, sessionId: sessionId) else { return false }
		return !active.contains(k) && !ended.contains(k)
	}

	public static func clear() {
		lock.lock()
		defer { lock.unlock() }
		active.removeAll()
		ended.removeAll()
	}
}
