import CryptoKit
import Foundation
import ObjectiveC
import XCTest
@testable import ConetChatSDK


/// W4 on the write side. Two entries are appended
/// through the production store. The captured uploads are read back through the production read point, and the first fragment is also opened
/// with the vector key D-04 and the second with D-05. Needs DERIVATION_VECTORS; skipped without it.
final class FragmentWriteRoundTripTests: XCTestCase {
	private let peer = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	private var savedBrokerStore: BeamioChatWalletKeyStoring?
	private var savedNativeStore: BeamioChatWalletKeyStoring?

	override func setUp() {
		super.setUp()
		StubChatBackend.reset()
		URLProtocol.registerClass(StubChatBackend.self)
		EphemeralConfigurationStub.install()
		savedBrokerStore = BeamioConetChatSignBroker.keyStore
		savedNativeStore = BeamioNativeWallet.keyStore
	}

	override func tearDown() {
		EphemeralConfigurationStub.remove()
		URLProtocol.unregisterClass(StubChatBackend.self)
		// SRC-8 record: the requests the stub answered in this test, method and path only.
		print("SRC-8 stub requests (METHOD path, no bodies): \(StubChatBackend.requestLog())")
		StubChatBackend.reset()
		if let savedBrokerStore { BeamioConetChatSignBroker.keyStore = savedBrokerStore }
		if let savedNativeStore { BeamioNativeWallet.keyStore = savedNativeStore }
		super.tearDown()
	}

	private func vectorRoot() throws -> [String: Any] {
		guard let path = try VectorFileResolver.path("DERIVATION_VECTORS") else {
			throw XCTSkip("set DERIVATION_VECTORS to interface/protocol/derivation-vectors.v1.json")
		}
		let data = try Data(contentsOf: URL(fileURLWithPath: path))
		return try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
	}

	private func expectOf(_ cases: [[String: Any]], _ id: String) throws -> [String: Any] {
		let found = try XCTUnwrap(cases.first { $0["id"] as? String == id }, "case \(id) is missing")
		return try XCTUnwrap(found["expect"] as? [String: Any], "case \(id) has no expect")
	}

	private func append(_ store: BeamioConetChatHistoryStore, sendId: String, body: String) -> Bool? {
		let done = expectation(description: "append \(sendId)")
		var result: Bool?
		store.append(entry: ["sendId": sendId, "peer": peer, "dir": "out", "body": body, "ts": NSNumber(value: 1_700_000_000_000 as Int64)]) { ok in
			result = ok
			done.fulfill()
		}
		wait(for: [done], timeout: 30)
		return result
	}

	private func rawRecord(_ dict: [String: Any]) throws -> BeamioConetChatLocalStore.RawIndexRecord {
		BeamioConetChatLocalStore.RawIndexRecord(
			seq: try XCTUnwrap(dict["seq"] as? Int),
			cid: try XCTUnwrap(dict["cid"] as? String),
			prevCid: try XCTUnwrap(dict["prevCid"] as? String),
			ts: try XCTUnwrap((dict["ts"] as? NSNumber)?.int64Value),
			peer: try XCTUnwrap(dict["peer"] as? String),
			dir: try XCTUnwrap(dict["dir"] as? String),
			sendId: try XCTUnwrap(dict["sendId"] as? String),
			revision: 0,
			deleted: false
		)
	}
}

/// Test-only: the history store builds its session from `URLSessionConfiguration.ephemeral` and does not list protocol classes, so a
/// `URLProtocol` registered with `registerClass` alone does not see its requests (checked by a probe: DNS error). While the stub is installed,
/// the ephemeral configuration factory returns a configuration that lists the stub. The swap is removed in tearDown. No product code changes.
extension URLSessionConfiguration {
	@objc class func fragmentStubEphemeralConfiguration() -> URLSessionConfiguration {
		let config = fragmentStubEphemeralConfiguration()
		config.protocolClasses = [StubChatBackend.self] + (config.protocolClasses ?? [])
		return config
	}
}

enum EphemeralConfigurationStub {
	private static var swapped = false

	static func install() {
		guard !swapped else { return }
		guard let original = class_getClassMethod(URLSessionConfiguration.self, NSSelectorFromString("ephemeralSessionConfiguration")),
		      let replacement = class_getClassMethod(URLSessionConfiguration.self, #selector(URLSessionConfiguration.fragmentStubEphemeralConfiguration))
		else { return }
		method_exchangeImplementations(original, replacement)
		swapped = true
	}

	static func remove() {
		guard swapped else { return }
		guard let original = class_getClassMethod(URLSessionConfiguration.self, NSSelectorFromString("ephemeralSessionConfiguration")),
		      let replacement = class_getClassMethod(URLSessionConfiguration.self, #selector(URLSessionConfiguration.fragmentStubEphemeralConfiguration))
		else { return }
		method_exchangeImplementations(original, replacement)
		swapped = false
	}
}
