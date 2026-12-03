import Foundation

/// The namespace shared by SI relay and CoNET RPC HTTPS requests.
public enum BeamioConetOrigin {
	private static let suffix = ".conet.network"

	private static func isLabel(_ value: Substring) -> Bool {
		func alphanumeric(_ byte: UInt8) -> Bool {
			(48...57).contains(byte) || (97...122).contains(byte)
		}
		let bytes = value.utf8
		guard bytes.count <= 63, let first = bytes.first, let last = bytes.last,
		      alphanumeric(first), alphanumeric(last), !value.hasPrefix("xn--") else { return false }
		return bytes.allSatisfy { alphanumeric($0) || $0 == 45 }
	}

	/// DNS names are case-insensitive. Reject ports, user info, escapes, IDNs
	/// and suffix look-alikes using the parsed, percent-encoded host.
	public static func httpsHost(of url: URL) -> String? {
		guard let parts = URLComponents(url: url, resolvingAgainstBaseURL: false),
		      parts.scheme?.lowercased() == "https", parts.port == nil,
		      parts.user == nil, parts.password == nil, parts.fragment == nil,
		      let text = parts.string, let hostRange = parts.rangeOfHost, text[hostRange.upperBound...].first != ":",
		      let host = parts.percentEncodedHost?.lowercased(), host.utf8.count <= 253,
		      host.hasSuffix(suffix), host != String(suffix.dropFirst()),
		      host.split(separator: ".", omittingEmptySubsequences: false).allSatisfy(isLabel)
		else { return nil }
		return host
	}

	public static func httpsURL(_ raw: String) -> URL? {
		guard raw.utf8.allSatisfy({ (33...126).contains($0) }),
		      let url = URL(string: raw), httpsHost(of: url) != nil else { return nil }
		return url
	}

	/// Guardian's domain field is a single label (the route key ID).
	public static func relayURL(routeID: String) -> URL? {
		guard routeID.utf8.allSatisfy({ $0 < 128 }), isLabel(Substring(routeID.lowercased())) else { return nil }
		var parts = URLComponents()
		parts.scheme = "https"
		parts.host = routeID.lowercased() + suffix
		parts.path = "/post"
		guard let url = parts.url, httpsHost(of: url) == parts.host else { return nil }
		return url
	}

	final class NoRedirect: NSObject, URLSessionTaskDelegate, Sendable {
		func urlSession(_ session: URLSession, task: URLSessionTask,
		                willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
		                completionHandler: @escaping (URLRequest?) -> Void) {
			completionHandler(nil)
		}
	}

	static let session = URLSession(configuration: .ephemeral, delegate: NoRedirect(), delegateQueue: nil)

	/// The caller receives a 3xx response as-is and must require HTTP success.
	public static func dataTask(with request: URLRequest,
	                            completionHandler: @escaping @Sendable (Data?, URLResponse?, Error?) -> Void) -> URLSessionDataTask? {
		guard let url = request.url, httpsHost(of: url) != nil else { return nil }
		#if BEAMIO_TEST_HOOKS
		if ProcessInfo.processInfo.environment["BEAMIO_ISOLATED_V4_TEST"] == "1" { return nil }
		#endif
		return session.dataTask(with: request, completionHandler: completionHandler)
	}
}
