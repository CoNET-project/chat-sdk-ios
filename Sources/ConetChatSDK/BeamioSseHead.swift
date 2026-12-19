import Foundation

/// Parses the response head of one event-stream attempt. A pure value type with no socket, so the fallback
/// decision and the per-attempt reset can be tested on their own.
struct SseHeadParser {
	enum Step: Equatable {
		case needMore
		case open(chunked: Bool)
		/// Before the 2xx header: the caller decides whether the attempt falls back to https.
		case preOpenFailure(String)
		/// A non-2xx answer over https: no fallback.
		case rejected(String)
	}

	/// Largest head accepted before the blank line that ends it.
	static let headLimit = 64 * 1024

	/// Bytes received for this attempt: the head until `open`, then the body bytes that followed it.
	private(set) var buffer = Data()

	/// Starts a new attempt: clears the buffer and every decision of the previous attempt.
	mutating func begin(plain: Bool) {
		buffer = Data()
	}

	mutating func feed(_ data: Data, plain: Bool) -> Step {
		buffer.append(data)
		let terminator = Data("\r\n\r\n".utf8)
		guard let end = buffer.range(of: terminator) else {
			return buffer.count > Self.headLimit ? .preOpenFailure("connect:bad_response") : .needMore
		}
		let headText = String(data: buffer[..<end.lowerBound], encoding: .utf8) ?? ""
		buffer.removeSubrange(..<end.upperBound)
		let lines = headText.components(separatedBy: "\r\n")
		let parts = (lines.first ?? "").split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
		guard parts.count >= 2, parts[0].hasPrefix("HTTP/"), let status = Int(parts[1]) else {
			return .preOpenFailure("connect:bad_status_line")
		}
		guard (200 ..< 300).contains(status) else {
			if plain { return .preOpenFailure("HTTP \(status)") }
			if (300 ..< 400).contains(status) { return .rejected("redirect_refused") }
			if status == 101 { return .rejected("upgrade_refused") }
			return .rejected("HTTP \(status)")
		}
		let headers = lines.dropFirst().map { $0.lowercased() }
		// A plain 2xx opens a stream only when it is an event stream; anything else is an interception.
		if plain, !(headers.first { $0.hasPrefix("content-type:") } ?? "").contains("text/event-stream") {
			return .preOpenFailure("intercepted")
		}
		let chunked = headers.contains { $0.hasPrefix("transfer-encoding:") && $0.contains("chunked") }
		return .open(chunked: chunked)
	}
}
