import Foundation

/// Call-signal classification per the spec's `src/call-signal.ts` (shared
/// vectors `callSignal`), for protocol v1 `event:callSignal` (P3). Kept apart
/// from `BeamioConetChatCallControl`, which the module still uses for the shell's
/// call layer; aligning the two is left to whoever owns call control.
public enum BeamioConetChatCallSignal {
	public struct Signal: Equatable {
		/// `offer` | `accept` | `reject` | `end` | `timeout` | `ringing`.
		public var kind: String
		public var type: String
		public var callId: String
		public var sessionId: String
		/// `voice_call_reject_v1` only: `busy` when `reason == "busy"`, else `declined`.
		public var rejectReason: String? = nil
	}

	public static let kinds: [String: String] = [
		"voice_call_offer_v1": "offer",
		"voice_call_accept_v1": "accept",
		"voice_call_reject_v1": "reject",
		"voice_end_v1": "end",
		"voice_call_timeout_v1": "timeout",
		// Wake receipt: the callee's device is ringing (callee → caller mailbox, NoPush).
		"voice_call_ringing_v1": "ringing",
	]

	private static let maxDepth = 8

	/// The call signal inside a decrypted Chat line, or nil.
	public static func classify(_ line: String) -> Signal? {
		walk(line, depth: 0)?.signal
	}

	/// The first call signal of `text` (the walk of `classify`), with the JSON object it matched. Admission and delivery use this one hit.
	public static func hit(in text: String) -> Hit? {
		walk(text, depth: 0)
	}

	/// The JSON object that `classify` matched (offer / accept / reject / end / …), or nil.
	/// Used by realtime inbound to run `BeamioVoiceV4.verifyOffer` on the same body the shell will hand over.
	public static func signalObject(_ line: String) -> [String: Any]? {
		walk(line, depth: 0)?.object
	}

	private static func parseJson(_ text: String) -> Any? {
		let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
		guard t.hasPrefix("{") || t.hasPrefix("[") else { return nil }
		return parseStrict(t)
	}

	/// The JSON value of `raw`, with a leading U+FEFF of every string (value and key) kept, as the Android reference keeps it. Nil when the text is
	/// not JSON. Foundation's parse drops such a BOM, so the first character of each string literal that is a BOM is replaced by a stand-in
	/// (`freeStandIn`) before the parse, and the BOM is put back after it. Internal.
	static func parseStrict(_ raw: String) -> Any? {
		guard let staged = standInLeadingBoms(raw), let data = staged.text.data(using: .utf8),
		      let parsed = try? JSONSerialization.jsonObject(with: data)
		else { return nil }
		return restoreLeadingBoms(parsed, standIn: staged.standIn)
	}

	/// `raw` with the first character of each string literal replaced by the stand-in when that character is a U+FEFF (raw or `﻿`), and the
	/// stand-in that was used. Quotes and escapes are copied. Nil when every private-use scalar occurs in the text. Internal.
	static func standInLeadingBoms(_ raw: String) -> (text: String, standIn: Unicode.Scalar)? {
		let s = Array(raw.unicodeScalars)
		guard let standIn = freeStandIn(s) else { return nil }
		var out = String.UnicodeScalarView()
		var inString = false
		var atStart = false
		var i = 0
		while i < s.count {
			let c = s[i]
			if !inString {
				if c == "\"" { inString = true; atStart = true }
				out.append(c)
				i += 1
				continue
			}
			if c == "\"" {
				inString = false
				out.append(c)
				i += 1
				continue
			}
			if atStart {
				atStart = false
				let first = leadingScalar(s, i)
				if first.value == 0xFEFF {
					out.append(standIn)
					i += first.width
					continue
				}
			}
			if c == "\\", i + 1 < s.count {
				out.append(c)
				out.append(s[i + 1])
				i += 2
				continue
			}
			out.append(c)
			i += 1
		}
		return (String(out), standIn)
	}

	/// The first private-use scalar (U+E000 to U+F8FF) that neither the text nor its `\uXXXX` escapes contain, so that a stand-in cannot be read as a
	/// character of the text. Nil when all of them occur. Conservative: an escaped backslash followed by `uXXXX` also counts as an escape.
	private static func freeStandIn(_ s: [Unicode.Scalar]) -> Unicode.Scalar? {
		var used = Set<UInt32>()
		for (i, c) in s.enumerated() {
			if (0xE000...0xF8FF).contains(c.value) { used.insert(c.value) }
			if c == "\\" {
				let e = leadingScalar(s, i)
				if e.width == 6, (0xE000...0xF8FF).contains(e.value) { used.insert(e.value) }
			}
		}
		for v in 0xE000...0xF8FF where !used.contains(UInt32(v)) {
			return Unicode.Scalar(UInt32(v))
		}
		return nil
	}

	/// The scalar at `i` and the characters it spans: a `\uXXXX` escape with four hex digits is one scalar of six characters.
	private static func leadingScalar(_ s: [Unicode.Scalar], _ i: Int) -> (value: UInt32, width: Int) {
		if i + 5 < s.count, s[i] == "\\", s[i + 1] == "u" {
			var v: UInt32 = 0
			var hex = true
			for k in (i + 2)...(i + 5) {
				guard let d = Character(s[k]).hexDigitValue else { hex = false; break }
				v = v * 16 + UInt32(d)
			}
			if hex { return (v, 6) }
		}
		return (s[i].value, 1)
	}

	/// Puts the BOM back in front of every string (value and key) that starts with the stand-in.
	private static func restoreLeadingBoms(_ value: Any, standIn: Unicode.Scalar) -> Any {
		if let text = value as? String { return restoredText(text, standIn: standIn) }
		if let arr = value as? [Any] { return arr.map { restoreLeadingBoms($0, standIn: standIn) } }
		if let obj = value as? [String: Any] {
			var out: [String: Any] = [:]
			for (key, v) in obj { out[restoredText(key, standIn: standIn)] = restoreLeadingBoms(v, standIn: standIn) }
			return out
		}
		return value
	}

	private static func restoredText(_ text: String, standIn: Unicode.Scalar) -> String {
		guard text.unicodeScalars.first == standIn else { return text }
		var scalars = text.unicodeScalars
		scalars.removeFirst()
		return "\u{FEFF}" + String(scalars)
	}

	/// Padded standard base64 only (whitespace removed), decoding to UTF-8. Strict: the bytes must be valid UTF-8, and a leading BOM is kept
	/// (`String(data:encoding:)` drops it).
	private static func decodeBase64Utf8(_ text: String) -> String? {
		let compact = text.components(separatedBy: .whitespacesAndNewlines).joined()
		guard !compact.isEmpty, compact.count % 4 == 0,
		      compact.range(of: "^[A-Za-z0-9+/]+={0,2}$", options: .regularExpression) != nil,
		      let data = Data(base64Encoded: compact)
		else { return nil }
		let decoded = String(decoding: data, as: UTF8.self)
		return Array(decoded.utf8) == Array(data) ? decoded : nil
	}

	private static func parseString(_ raw: String) -> Any? {
		let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
		if t.hasPrefix("{") || t.hasPrefix("[") { return parseJson(t) }
		guard let decoded = decodeBase64Utf8(t) else { return nil }
		return parseJson(decoded)
	}

	private static func trimmed(_ v: Any?) -> String {
		(v as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
	}

	/// A call signal found by `hit(in:)`: its classification and the JSON object it was read from.
	public struct Hit {
		public var signal: Signal
		public var object: [String: Any]
	}

	private static func walk(_ value: Any, depth: Int) -> Hit? {
		guard depth < maxDepth else { return nil }
		if let text = value as? String {
			guard let parsed = parseString(text) else { return nil }
			return walk(parsed, depth: depth + 1)
		}
		if let arr = value as? [Any] {
			for v in arr { if let hit = walk(v, depth: depth + 1) { return hit } }
			return nil
		}
		guard let obj = value as? [String: Any] else { return nil }
		if let type = obj["type"] as? String, let kind = kinds[type] {
			let callId = trimmed(obj["callId"])
			let sessionId = trimmed(obj["sessionId"])
			if callId.isEmpty && sessionId.isEmpty { return nil }
			let rejectReason: String? = type == "voice_call_reject_v1"
				? ((obj["reason"] as? String) == "busy" ? "busy" : "declined")
				: nil
			return Hit(
				signal: Signal(kind: kind, type: type, callId: callId, sessionId: sessionId, rejectReason: rejectReason),
				object: obj
			)
		}
		if let inner = obj["text"] as? String, let hit = walk(inner, depth: depth + 1) { return hit }
		// siblings in key order, so that the same text gives the same hit in every process
		for k in obj.keys.sorted() where k != "text" {
			guard let v = obj[k] else { continue }
			if v is [String: Any] || v is [Any], let hit = walk(v, depth: depth + 1) { return hit }
		}
		return nil
	}
}
