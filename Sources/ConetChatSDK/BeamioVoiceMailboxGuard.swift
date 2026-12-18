import Foundation

/// The voice guard of the signed chat mailbox (v109 section 122, project owner's requirement): audio, video, the channel controls and the
/// relay commands never go through the chat mailbox. A mailbox entry (`send`, `sendGroup`, `mailboxCommand`, `ownMailboxCommand`, and the shared
/// `postSignedMailboxCommand`) is refused with `not_supported` when
///  - a `command` or a `type` of the message starts with `voice`, in any letter case, and is not one of the pre-connection control messages of the exact
///    table `allowedChatTypes` (those travel by the chat route, as `send`); or
///  - outside the checked single chat attachment (a picture, a video or a pdf, one file, see refusesChatText), an object carries a media field (`frame`, `frameId`, `blob`, `chunk`, `chunkIndex`, `chunkCount`, `mediaKind`), whatever its name, or an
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

	/// Only the ordinary single-image reference may carry its image marker. Inspect a copy without that
	/// marker under the no-control rule, including nested strings. The original signed text is untouched.
	static func refusesChatText(_ text: String) -> Bool {
		if let root = jsonValue(stripLeadingBOM(text)) as? [String: Any] {
			if chatFileDirect(root) {
				return refuses(value: chatFileWithoutMediaKind(root), allowChatTypes: false, depth: 0)
			}
			if chatFileEnvelope(root), let signed = root["text"] as? String,
			   let inner = jsonValue(stripLeadingBOM(signed)) as? [String: Any], chatFileDirect(inner) {
				guard let data = try? JSONSerialization.data(withJSONObject: chatFileWithoutMediaKind(inner), options: [.sortedKeys]),
				      let body = String(data: data, encoding: .utf8) else { return true }
				var copy = root
				copy["text"] = body
				return refuses(value: copy, allowChatTypes: false, depth: 0)
			}
		}
		return refuses(value: text, allowChatTypes: true, depth: 0)
	}

	/// The one-line log entry of a refused inbound line (C3): the name of its `type` or `command` only, never its content. A name outside the plain
	/// form (letters, digits, underscore, at most 64) is logged as `unnamed`; a line that does not parse as an object is `unparsed`.
	static func refusedTypeName(_ text: String) -> String {
		guard let root = jsonValue(stripLeadingBOM(text)) as? [String: Any] else { return "unparsed" }
		var object = root
		// a signed envelope carries the chat line as a JSON string in `text`
		if root["type"] == nil, root["command"] == nil, let signed = root["text"] as? String,
		   let inner = jsonValue(stripLeadingBOM(signed)) as? [String: Any] {
			object = inner
		}
		let name = (object["type"] as? String) ?? (object["command"] as? String)
		guard let name, !name.isEmpty, name.utf8.count <= 64,
		      name.unicodeScalars.allSatisfy({ ($0.value >= 0x30 && $0.value <= 0x39) || ($0.value >= 0x41 && $0.value <= 0x5A)
		      	|| ($0.value >= 0x61 && $0.value <= 0x7A) || $0.value == 0x5F })
		else { return "unnamed" }
		return name
	}

	private static let chatImageMimes: Set<String> = [
		"jpeg", "jpg", "pjpeg", "png", "apng", "gif", "webp", "avif", "bmp", "tiff",
		"heic", "heif", "x-icon", "vnd.microsoft.icon"
	]

	/// The three kinds the PWA sends for a single file (src/utils/chatFileMessage.ts, encryptChatFiles): image, video and pdf.
	private static let chatFileKinds: Set<String> = ["image", "video", "pdf"]

	/// The MIME of a chat file attachment for its kind, judged as the PWA produces it (src/utils/chatFileMessage.ts, encryptChatFiles):
	/// the PWA marks `image` for a type with the prefix `image/` and keeps the listed raster types here; it marks `video` for a raw type with the
	/// prefix `video/` (the case-sensitive startsWith), and keeps that type; it marks `pdf` for the type `application/pdf` or for a `.pdf` name, and
	/// keeps the raw type (or `application/pdf` when the raw type is empty). Any pairing the PWA cannot produce is refused.
	private static func chatFileMimeFits(kind: String, mime: String, name: String) -> Bool {
		switch kind {
		case "image":
			return mime.hasPrefix("image/") && chatImageMimes.contains(String(mime.dropFirst(6)))
		case "video":
			return mime.hasPrefix("video/")
		case "pdf":
			return mime == "application/pdf" || (!mime.isEmpty && name.lowercased().hasSuffix(".pdf"))
		default:
			return false
		}
	}

	private static func chatFileDirect(_ d: [String: Any]) -> Bool {
		guard Set(d.keys) == Set(["sendId", "from", "text", "createdAt", "fileMessage"]),
		      (d["from"] as? String) == "me", (d["text"] as? String) == "",
		      let sendId = d["sendId"] as? String, sendId.utf8.count == 36, UUID(uuidString: sendId) != nil,
		      chatImagePositive(d["createdAt"]),
		      let fm = d["fileMessage"] as? [String: Any] else { return false }
		return chatFileAttachment(fm)
	}

	private static func chatFileEnvelope(_ e: [String: Any]) -> Bool {
		let required: Set<String> = ["timestamp", "from", "signMessage", "text"]
		let keys = Set(e.keys)
		guard keys.isSuperset(of: required), keys.isSubset(of: required.union(["_beamioPgpArmorHash"])),
		      chatImagePositive(e["timestamp"]),
		      let from = e["from"] as? String, chatImageHex(from, digits: 40),
		      let sig = e["signMessage"] as? String, chatImageHex(sig, digits: 130),
		      e["text"] is String else { return false }
		guard let hash = e["_beamioPgpArmorHash"] else { return true }
		return (hash as? String).map { chatImageHex($0, digits: 64) } ?? false
	}

	private static func chatFileAttachment(_ fm: [String: Any]) -> Bool {
		let required: Set<String> = ["type", "mediaKind", "mime", "key", "iv", "fragmentHash", "count", "sizeBytes", "name", "files"]
		let keys = Set(fm.keys)
		guard keys.isSuperset(of: required), keys.isSubset(of: required.union(["previewName", "width", "height"])),
		      (fm["type"] as? String) == "file_message_v1",
		      let kind = fm["mediaKind"] as? String, chatFileKinds.contains(kind),
		      let key = fm["key"] as? String, chatImageBase64(key, bytes: 32),
		      let iv = fm["iv"] as? String, chatImageBase64(iv, bytes: 12),
		      let fragment = fm["fragmentHash"] as? String, chatImageHex(fragment, digits: 64),
		      chatImageSafeInt(fm["count"]) == 1,
		      let size = chatImageSafeInt(fm["sizeBytes"]), size > 0,
		      let name = fm["name"] as? String, chatImageName(name),
		      let mime = fm["mime"] as? String, chatFileMimeFits(kind: kind, mime: mime, name: name),
		      let files = fm["files"] as? [Any], files.count == 1,
		      let file = files.first as? [String: Any], Set(file.keys) == Set(["name", "sizeBytes"]),
		      (file["name"] as? String) == name, chatImageSafeInt(file["sizeBytes"]) == size
		else { return false }
		if fm["previewName"] != nil, (fm["previewName"] as? String) != "." + name + ".preview.jpg" { return false }
		let dims = [fm["width"], fm["height"]]
		return dims.allSatisfy { $0 == nil } || dims.allSatisfy(chatImagePositive)
	}

	private static func chatFileWithoutMediaKind(_ d: [String: Any]) -> [String: Any] {
		var copy = d
		if var fm = d["fileMessage"] as? [String: Any] {
			fm.removeValue(forKey: "mediaKind")
			copy["fileMessage"] = fm
		}
		return copy
	}

	private static func chatImageSafeInt(_ v: Any?) -> Int? {
		guard let n = v as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() else { return nil }
		let d = n.doubleValue
		guard d.rounded(.towardZero) == d, abs(d) <= 9007199254740991 else { return nil }
		return Int(d)
	}

	private static func chatImagePositive(_ v: Any?) -> Bool {
		return (chatImageSafeInt(v) ?? 0) > 0
	}

	private static func chatImageHex(_ s: String, digits: Int) -> Bool {
		let b = Array(s.utf8)
		return b.count == digits + 2 && b[0] == 0x30 && b[1] == 0x78
			&& b.dropFirst(2).allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x41 && $0 <= 0x46) || ($0 >= 0x61 && $0 <= 0x66) }
	}

	private static func chatImageBase64(_ s: String, bytes: Int) -> Bool {
		guard let d = Data(base64Encoded: s) else { return false }
		return d.count == bytes && d.base64EncodedString() == s
	}

	private static func chatImageName(_ s: String) -> Bool {
		return !s.isEmpty && s != "." && s != ".." && !s.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7F || $0 == "/" || $0 == "\\" }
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

	/// The JSON value of `text` (an object or an array), or nil. Preserves leading U+FEFF inside
	/// string literals (raw and `\uFEFF`), using the shared CallSignal stand-in (dynamic private-use
	/// scalar, not a hard-coded `\u{E000}`).
	private static func jsonValue(_ text: String) -> Any? {
		BeamioConetChatCallSignal.parseStrict(text)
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
