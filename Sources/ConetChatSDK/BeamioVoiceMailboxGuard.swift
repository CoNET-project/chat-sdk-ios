import Foundation

/// The voice guard of the signed chat mailbox (v109 section 122, project owner's requirement): audio, video, the channel controls and the
/// relay commands never go through the chat mailbox. A mailbox entry (`send`, `sendGroup`, `mailboxCommand`, `ownMailboxCommand`, and the shared
/// `postSignedMailboxCommand`) is refused with `not_supported` when
///  - a `command` or a `type` of the message starts with `voice`, in any letter case, and is not one of the pre-connection control messages of the exact
///    table `allowedChatTypes` (those travel by the chat route, as `send`); or
///  - an object of the message carries a media field (`frame`, `frameId`, `blob`, `chunk`, `chunkIndex`, `chunkCount`, `mediaKind`), whatever its name, or an
///    allowed control message carries a `payload` or a `sid` next to it.
/// `mailboxCommand` and `ownMailboxCommand` have no allowed name: the pre-connection control messages are chat lines, not router commands.
enum BeamioVoiceMailboxGuard {
	/// V4 is a hard cutover: old proto, absent proto and unknown keys are refused before any mailbox send.
	static let allowedChatTypes = BeamioVoiceV4.chatTypes

	/// The chat voice message (v137 section 157.3): a reference to stored audio, not call media, so it is not under the call-media guard. A chat line may carry
	/// it, checked against its manifest: exactly these keys, with these types. No router command may.
	static let voiceMessageType = "voice_message_v1"
	private static let manifestStrings: Set<String> = ["type", "key", "iv", "mime", "fragmentHash"]
	private static let manifestIntegers: Set<String> = ["durationMs", "sizeBytes"]

	/// The media fields of section 122.3 and 157.3 (`payload` and `sid` count only beside a voice name).
	static let mediaFields: Set<String> = ["frame", "frameId", "blob", "chunk", "chunkIndex", "chunkCount", "mediaKind", "dataUrl"]

	/// Depth limits (rule (b)). A chat line may nest up to `chatHardCap` layers; a router command keeps `commandMaxDepth`.
	/// The whole plaintext is layer 0 (the same count as Android `BeamioVoiceInboundGuard.kt:9`). Depth alone never refuses below the limit; reaching it refuses the whole line.
	private static let chatHardCap = 32
	private static let commandMaxDepth = 8

	static func isVoiceName(_ text: String) -> Bool { text.lowercased().hasPrefix("voice") }

	/// A router command of `mailboxCommand` / `ownMailboxCommand` / `postSignedMailboxCommand`: no voice name at all.
	static func refusesCommand(_ command: [String: Any]) -> Bool {
		refuses(object: command, allowChatTypes: false, depth: 0)
	}

	/// A chat line of `send` or `sendGroup` (its payload or body text): voice names only from the table, and no media field.
	static func refusesChatText(_ text: String) -> Bool {
		return refuses(value: text, allowChatTypes: true, depth: 0)
	}

	/// Removes leading byte order marks (U+FEFF) before the JSON parse (Android).
	static func stripLeadingBOM(_ text: String) -> String {
		var out = text
		while out.hasPrefix("\u{FEFF}") { out.removeFirst() }
		return out
	}

	/// Standard base64 in the strict form of Android `BeamioVoiceInboundGuard.kt:102–108`: whitespace removed, `^[A-Za-z0-9+/]+={0,2}$`, a length that is a
	/// multiple of 4, and UTF-8 text. The URL-safe alphabet and unpadded forms are not decoded.
	private static func strictBase64Utf8(_ text: String) -> String? {
		let compact = String(text.filter { !$0.isWhitespace })
		guard !compact.isEmpty, compact.count % 4 == 0,
		      compact.range(of: #"^[A-Za-z0-9+/]+={0,2}$"#, options: .regularExpression) != nil,
		      let data = Data(base64Encoded: compact) else { return nil }
		return String(data: data, encoding: .utf8)
	}

	/// Private-use sentinel: Foundation `JSONSerialization` strips U+FEFF from string values (Android `org.json` keeps it).
	/// Protect before parse, restore after, so a BOM before standard base64 still fails the alphabet check.
	private static let bomSentinel = "\u{E000}"

	private static func protectBOM(_ text: String) -> String {
		text.replacingOccurrences(of: "\u{FEFF}", with: bomSentinel)
	}

	private static func restoreBOMInTree(_ value: Any) -> Any {
		if let text = value as? String {
			return text.replacingOccurrences(of: bomSentinel, with: "\u{FEFF}")
		}
		if let array = value as? [Any] {
			return array.map { restoreBOMInTree($0) }
		}
		if let object = value as? [String: Any] {
			return Dictionary(uniqueKeysWithValues: object.map { ($0.key, restoreBOMInTree($0.value)) })
		}
		return value
	}

	/// The JSON value of `text` (an object or an array), or nil. Preserves U+FEFF inside string values.
	private static func jsonValue(_ text: String) -> Any? {
		guard let data = protectBOM(text).data(using: .utf8) else { return nil }
		guard let parsed = try? JSONSerialization.jsonObject(with: data) else { return nil }
		return restoreBOMInTree(parsed)
	}

	/// ASCII space / tab / CR / LF only. Foundation's `.whitespacesAndNewlines` also strips U+FEFF, which must stay for the
	/// base64 alphabet test (Android keeps the BOM so `eyJ…` is not decoded).
	private static let asciiWhitespace = CharacterSet(charactersIn: " \t\r\n")

	private static func refuses(value: Any, allowChatTypes: Bool, depth: Int) -> Bool {
		let limit = allowChatTypes ? chatHardCap : commandMaxDepth
		guard depth < limit else { return true }
		if let text = value as? String {
			// ASCII whitespace only for the first cut. A leading BOM is skipped for JSON (Android parseJson),
			// but kept for the base64 alphabet test — BOM is outside A–Za–z0–9+/=, so the text is not decoded.
			let trimmed = text.trimmingCharacters(in: asciiWhitespace)
			if let parsed = jsonValue(stripLeadingBOM(trimmed)) {
				if let object = parsed as? [String: Any], let name = object["type"] as? String,
				   isVoiceName(name), stripLeadingBOM(trimmed).utf8.count > BeamioVoiceV4.maxChatBytes { return true }
				return refuses(value: parsed, allowChatTypes: allowChatTypes, depth: depth + 1)
			}
			if let decoded = strictBase64Utf8(trimmed),
			   let parsed = jsonValue(stripLeadingBOM(decoded).trimmingCharacters(in: asciiWhitespace)) {
				return refuses(value: parsed, allowChatTypes: allowChatTypes, depth: depth + 1)
			}
			return false
		}
		if let array = value as? [Any] {
			return array.contains { refuses(value: $0, allowChatTypes: allowChatTypes, depth: depth + 1) }
		}
		guard let object = value as? [String: Any] else { return false }
		return refuses(object: object, allowChatTypes: allowChatTypes, depth: depth)
	}

	/// The manifest of a `voice_message_v1` (v137 section 157.3; the PWA's generator, voiceMessage.ts, sends exactly these seven keys, all of them): the seven
	/// keys and no other; strings for type, key, iv, mime and fragmentHash (key and iv standard base64, fragmentHash `0x` and 64 hex); whole non-negative
	/// numbers for durationMs and sizeBytes. It judges what this device sends. What arrives and is already stored is shown as it is (no check here).
	private static func isManifest(_ object: [String: Any]) -> Bool {
		guard Set(object.keys) == manifestStrings.union(manifestIntegers) else { return false }
		for key in manifestStrings { guard let text = object[key] as? String, !text.isEmpty else { return false } }
		// key and iv: standard base64 with padding; fragmentHash: `0x` and 64 hex characters (a keccak-256 digest, 66 characters in all)
		for key in ["key", "iv"] {
			guard let text = object[key] as? String, let data = Data(base64Encoded: text), !data.isEmpty, data.base64EncodedString() == text else { return false }
		}
		guard let hash = object["fragmentHash"] as? String, hash.utf8.count == 66, hash.hasPrefix("0x"),
		      hash.dropFirst(2).allSatisfy({ $0.isASCII && $0.isHexDigit }) else { return false }
		for key in manifestIntegers {
			guard let number = object[key] as? NSNumber, CFGetTypeID(number as CFTypeRef) != CFBooleanGetTypeID(),
			      number.doubleValue >= 0, number.doubleValue == number.doubleValue.rounded() else { return false }
		}
		return true
	}

	private static func refuses(object: [String: Any], allowChatTypes: Bool, depth: Int) -> Bool {
		if object.keys.contains(where: { mediaFields.contains($0) }) { return true }
		var voiceNamed = false
		for key in ["command", "type"] {
			guard let name = object[key] as? String, isVoiceName(name) else { continue }
			// the chat voice message: only as a chat line, and only with its manifest
			if allowChatTypes, key == "type", name == voiceMessageType {
				if !isManifest(object) { return true }
				continue
			}
			voiceNamed = true
			// Name membership only (Android BeamioVoiceInboundGuard). Shape is checked by admission / verifyOffer, not here.
			if !(allowChatTypes && allowedChatTypes.contains(name)) { return true }
		}
		// an allowed control message carries no media: nothing named payload or sid beside it
		if voiceNamed, object["payload"] != nil || object["sid"] != nil { return true }
		for (_, nested) in object where nested is [String: Any] || nested is [Any] || nested is String {
			if refuses(value: nested, allowChatTypes: allowChatTypes, depth: depth + 1) { return true }
		}
		return false
	}
}
