import CryptoKit
import Foundation
import ObjectiveC
import XCTest
@testable import ConetChatSDK

/// A local stand-in for the three services the history store talks to (the IPFS write and read endpoints, the chain RPC and the index
/// pointer API). It keeps the uploads by content hash, exactly as the store addresses them. Test-only: `URLProtocol` is registered for the
/// test and removed afterwards. No product code is changed. Every host is `stub.invalid`; nothing leaves the process.
final class StubChatBackend: URLProtocol {
	static let host = "stub.invalid"
	private static let lock = NSLock()
	private static var uploadsByHash: [String: String] = [:]
	private static var rpcUnavailable = false
	private struct RpcOverride {
		let statusCode: Int?
		let body: Data?
		let error: Error?
	}
	private static var rpcResponder: ((String) -> RpcOverride?)?
	/// The request record for the source coverage of the log scan (SRC-8,): method and path only, never a body.
	private static var requests: [String] = []

	static func reset() {
		lock.lock()
		uploadsByHash = [:]
		rpcUnavailable = false
		rpcResponder = nil
		requests = []
		lock.unlock()
	}

	static func setRpcUnavailable(_ unavailable: Bool) {
		lock.lock()
		rpcUnavailable = unavailable
		lock.unlock()
	}

	private static func rpcIsUnavailable() -> Bool {
		lock.lock()
		defer { lock.unlock() }
		return rpcUnavailable
	}

	static func setRpcResponder(_ responder: ((String) -> (statusCode: Int?, body: Data?, error: Error?)?)?) {
		lock.lock()
		if let responder {
			rpcResponder = { call in
				guard let value = responder(call) else { return nil }
				return RpcOverride(statusCode: value.statusCode, body: value.body, error: value.error)
			}
		} else {
			rpcResponder = nil
		}
		lock.unlock()
	}

	private static func responseOverride(_ call: String) -> RpcOverride? {
		lock.lock()
		defer { lock.unlock() }
		return rpcResponder?(call)
	}

	/// The requests this stub answered, as `METHOD path`, in order. Bodies are not recorded.
	static func requestLog() -> [String] {
		lock.lock()
		defer { lock.unlock() }
		return requests
	}

	private static func recordRequest(_ entry: String) {
		lock.lock()
		requests.append(entry)
		lock.unlock()
	}

	static func upload(_ hash: String) -> String? {
		lock.lock()
		defer { lock.unlock() }
		return uploadsByHash[hash]
	}

	static func count() -> Int {
		lock.lock()
		defer { lock.unlock() }
		return uploadsByHash.count
	}

	static func seedUpload(_ hash: String, image: String) {
		store(image)
	}

	private static func store(_ image: String) {
		lock.lock()
		uploadsByHash[Keccak256.hexUtf8(image)] = image
		lock.unlock()
	}

	override class func canInit(with request: URLRequest) -> Bool {
		request.url?.host == host
	}

	override class func canonicalRequest(for request: URLRequest) -> URLRequest {
		request
	}

	override func startLoading() {
		guard let url = request.url else {
			client?.urlProtocol(self, didFailWithError: URLError(.badURL))
			return
		}
		var status = 200
		var data = Data("{}".utf8)
		Self.recordRequest("\(request.httpMethod ?? "GET") \(url.path)")
		if (request.httpMethod ?? "GET") == "POST" {
			let json = (Self.bodyJSON(request) as? [String: Any]) ?? [:]
			switch url.path {
			case "/ipfs-write/storageFragment":
				if let image = json["image"] as? String { Self.store(image) }
			case "/api/setChatIndexPointer":
				break
			case "/rpc":
				let call = ((json["params"] as? [Any])?.first as? [String: Any])?["data"] as? String ?? ""
				if let override = Self.responseOverride(call) {
					if let error = override.error {
						client?.urlProtocol(self, didFailWithError: error)
						return
					}
					status = override.statusCode ?? 200
					data = override.body ?? Data()
				} else if Self.rpcIsUnavailable() {
					status = 503
					data = Data()
				} else {
					data = Self.rpcResponse(json)
				}
			default:
				status = 404
			}
		} else if url.path == "/ipfs/getFragment" {
			let hash = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.first { $0.name == "hash" }?.value
			if let hash, let image = Self.upload(hash) {
				data = Data(image.utf8)
			} else {
				status = 404
				data = Data()
			}
		} else {
			status = 404
			data = Data()
		}
		let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"])!
		client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
		client?.urlProtocol(self, didLoad: data)
		client?.urlProtocolDidFinishLoading(self)
	}

	override func stopLoading() {}

	private static func bodyJSON(_ request: URLRequest) -> Any? {
		var data = request.httpBody
		if data == nil, let stream = request.httpBodyStream {
			stream.open()
			var buffer = [UInt8](repeating: 0, count: 4096)
			var collected = Data()
			while stream.hasBytesAvailable {
				let n = stream.read(&buffer, maxLength: buffer.count)
				if n <= 0 { break }
				collected.append(buffer, count: n)
			}
			stream.close()
			data = collected
		}
		guard let data else { return nil }
		return try? JSONSerialization.jsonObject(with: data)
	}

	/// `getPointer(address)` answers an empty pointer (no index yet); `nonceOf(address)` answers zero.
	private static func rpcResponse(_ json: [String: Any]) -> Data {
		let params = json["params"] as? [Any]
		let call = (params?.first as? [String: Any])?["data"] as? String ?? ""
		let result: String
		if call.hasPrefix("0x6bd15a9f") {
			result = "0x" + String(repeating: "0", count: 64 * 4)
		} else {
			result = "0x" + String(repeating: "0", count: 64)
		}
		let body: [String: Any] = ["jsonrpc": "2.0", "id": json["id"] ?? NSNull(), "result": result]
		return (try? JSONSerialization.data(withJSONObject: body)) ?? Data()
	}
}
