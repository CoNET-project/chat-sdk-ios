import Foundation

// chat.fileUpload.v1 / chatFileUpload: chat PDF and video only.
// The wire is chatImageUpload's, plus a `kind` field ("pdf" or "video"). The transfer engine is ChatImageUpload
// with the file wire (ChatImageUpload.Wire.file); the image command is unchanged.
enum ChatFileUpload {
	static let name = "chatFileUpload"
	static let capability = "chat.fileUpload.v1"
	/// The only accepted `kind` values. Any other value, or a missing one, is refused.
	static let kinds: Set<String> = ["pdf", "video"]
}

// The host owns one instance for the lifetime of a single trusted main document. It has its own tickets and reqId
// dedupe, so it never shares state with the image document.
public final class ChatFileDocument {
	let document: ChatImageDocument
	public init() { document = ChatImageDocument(wire: ChatImageUpload.Wire.file) }
	public func invalidate() { document.invalidate() }
}
