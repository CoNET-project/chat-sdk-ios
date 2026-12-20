import Foundation

// chat.fileUpload.v1 / chatFileUpload: chat PDF, video and voice-message uploads (single file).
// The wire is chatImageUpload's, plus a `kind` field ("pdf", "video" or "voice"). The transfer engine is ChatImageUpload
// with the file wire (ChatImageUpload.Wire.file); the image command is unchanged.
enum ChatFileUpload {
	static let name = "chatFileUpload"
	static let capability = "chat.fileUpload.v1"
	/// Declared in hello right after `capability`. Recognition only: the page sends kind "voice" only when this name is declared. It is not a command.
	static let voiceCapability = "chat.voiceUpload.v1"
	/// The only accepted `kind` values. Any other value, or a missing one, is refused. Each lane accepts its own subset (ChatImageUpload.Wire).
	static let kinds: Set<String> = ["pdf", "video", "voice"]
	/// The one kind that takes the voice lane: a voice message, or a single audio file picked from the files. The comparison is on the exact string.
	static let voiceKind = "voice"
}

// The host owns one instance for the lifetime of a single trusted main document. It has two lanes, each with its own tickets,
// reqId dedupe and engine: the pdf and video lane, and the voice lane. They never share state.
public final class ChatFileDocument {
	/// The pdf and video lane.
	let document: ChatImageDocument
	/// The voice lane.
	let voiceDocument: ChatImageDocument
	public init() {
		document = ChatImageDocument(wire: ChatImageUpload.Wire.file)
		voiceDocument = ChatImageDocument(wire: ChatImageUpload.Wire.voiceFile)
	}
	public func invalidate() {
		document.invalidate()
		voiceDocument.invalidate()
	}
	/// The lane of one body. Only the string "voice" takes the voice lane. Any other body, a missing or invalid kind included,
	/// takes the pdf and video lane, which refuses it as before.
	func lane(for body: [String: Any]) -> ChatImageDocument {
		if let kind = body["kind"] as? String, kind == ChatFileUpload.voiceKind { return voiceDocument }
		return document
	}
}
