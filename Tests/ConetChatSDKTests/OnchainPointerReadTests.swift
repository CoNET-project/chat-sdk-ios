import Foundation
import XCTest
@_private(sourceFile: "BeamioConetChatHistoryStore.swift") @testable import ConetChatSDK

final class OnchainPointerReadTests: XCTestCase {
	private var eoa = ""
	private var keys: ChatLocalMemoryWalletKeyStore!
	private var restoreGate: (() -> Void)?
	private var oldNative: BeamioChatWalletKeyStoring?
	private var oldBroker: BeamioChatWalletKeyStoring?

	override func setUp() {
		super.setUp()
		StubChatBackend.reset()
		URLProtocol.registerClass(StubChatBackend.self)
		EphemeralConfigurationStub.install()
		oldNative = BeamioNativeWallet.keyStore
		oldBroker = BeamioConetChatSignBroker.keyStore
		let key = [UInt8](repeating: 0x11, count: 32)
		eoa = BeamioNativeEthSigner.address(privateKey: key)!.lowercased()
		keys = ChatLocalMemoryWalletKeyStore()
		_ = keys.write(eoa: eoa, key: Data(key))
		BeamioNativeWallet.keyStore = keys
		BeamioConetChatSignBroker.keyStore = keys
		restoreGate = WalletG2Gate.enter(account: eoa)
	}

	override func tearDown() {
		EphemeralConfigurationStub.remove()
		URLProtocol.unregisterClass(StubChatBackend.self)
		StubChatBackend.reset()
		restoreGate?()
		if let oldNative { BeamioNativeWallet.keyStore = oldNative }
		if let oldBroker { BeamioConetChatSignBroker.keyStore = oldBroker }
		super.tearDown()
	}

	private func makeStore() -> BeamioConetChatHistoryStore {
		BeamioConetChatHistoryStore(eoa: eoa, chainId: 224422, conetRpcUrl: "https://stub.invalid/rpc",
			ipfsBaseUrl: "https://stub.invalid/ipfs", ipfsWriteBaseUrl: nil,
			apiBaseUrl: "https://stub.invalid/api", registryAddress: "0x1234567890123456789012345678901234567890",
			openPgp: nil, log: { _, _ in })
	}

	private func readyStore() throws -> BeamioConetChatHistoryStore {
		let store = makeStore()
		let done = expectation(description: "prepared")
		store.prepare { ok in XCTAssertTrue(ok); done.fulfill() }
		wait(for: [done], timeout: 10)
		return store
	}

	private func pointer(_ words: [String]) -> String { "0x" + words.joined() }
	private func word(_ value: UInt64) -> String { String(format: "%064llx", value) }
	private func rpcBody(_ result: String) -> Data {
		(try? JSONSerialization.data(withJSONObject: ["jsonrpc": "2.0", "id": 1, "result": result])) ?? Data()
	}
	private func setPointer(_ result: String) {
		StubChatBackend.setRpcResponder { call in
			guard call.hasPrefix("0x6bd15a9f") else { return nil }
			return (200, self.rpcBody(result), nil)
		}
	}

	func testOnchainPointer258NormalHistoryRestoresRecords() throws {
		let store = try readyStore()
		let master = try XCTUnwrap(BeamioNativeWallet.historyMaster(eoa: eoa, chainId: 224422))
		let prev = "0x" + BeamioChatLocalCrypto.hex(BeamioConetChatHistoryStore.hkdf(master: master, info: "frag-genesis", length: 32))
		let body = "synthetic history record"
		let fragKey = BeamioFragmentKeys.key(master: master, seq: 0, prevCid: prev)
		let fragment = try BeamioConetChatHistoryStore.aesGcmEncrypt(key: fragKey, plaintext: Data(body.utf8))
		let cid = Keccak256.hexUtf8(fragment)
		StubChatBackend.seedUpload(cid, image: fragment)
		let rec = BeamioConetChatHistoryStore.IndexRecord(seq: 0, cid: cid, prevCid: prev, ts: 0, peer: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", dir: "in", sendId: "synthetic-1", preview: body)
		let json = try JSONSerialization.data(withJSONObject: ["v": 1, "eoa": eoa, "updatedAt": 1, "records": BeamioConetChatHistoryStore.encodeRecords([rec])])
		let indexCipher = try BeamioConetChatHistoryStore.aesGcmEncrypt(key: BeamioConetChatHistoryStore.hkdf(master: master, info: "index-enc", length: 32), plaintext: json)
		let indexHash = Keccak256.hexUtf8(indexCipher)
		StubChatBackend.seedUpload(indexHash, image: indexCipher)
		let assembled = pointer([String(indexHash.dropFirst(2)), word(0), word(0), word(9)])
		XCTAssertEqual(assembled.count, 258, "assembled pointer must be 258 characters")
		setPointer(assembled)
		guard case .available(let parsed?) = store.readOnchainPointer() else { return XCTFail("four-word pointer should be available") }
		XCTAssertEqual(parsed.indexHash, indexHash)
		XCTAssertEqual(parsed.ts, 0)
		XCTAssertEqual(parsed.seq, 0)
		let loaded = expectation(description: "loaded")
		var outcome: BeamioConetChatHistoryStore.LoadOutcome?
		var buffers: [(entries: [BeamioConetChatHistoryStore.Entry], tail: Bool)] = []
		store.load(options: nil, emitBuffer: { _, entries, tail in buffers.append((entries, tail)) }) { outcome = $0; loaded.fulfill() }
		wait(for: [loaded], timeout: 15)
		XCTAssertEqual(outcome, .complete)
		XCTAssertTrue(buffers.contains { $0.tail && $0.entries.contains { $0.body == body } })
		let read = expectation(description: "read")
		store.read(options: nil) { result in
			guard case .complete(let entries) = result else { XCTFail("history read must complete"); read.fulfill(); return }
			XCTAssertEqual(entries.map(\.body), [body]); read.fulfill()
		}
		wait(for: [read], timeout: 10)
	}

	func testOnchainPointer258AllZeroConfirmedEmptyHistory() throws {
		let store = try readyStore()
		setPointer("0x" + String(repeating: "0", count: 256))
		guard case .available(nil) = store.readOnchainPointer() else { return XCTFail("258 zero characters mean a confirmed empty history") }
		let loaded = expectation(description: "loaded")
		var outcome: BeamioConetChatHistoryStore.LoadOutcome?
		var buffers: [([BeamioConetChatHistoryStore.Entry], Bool)] = []
		store.load(options: nil, emitBuffer: { _, entries, tail in buffers.append((entries, tail)) }) { outcome = $0; loaded.fulfill() }
		wait(for: [loaded], timeout: 10)
		XCTAssertEqual(outcome, .complete); XCTAssertEqual(buffers.count, 1); XCTAssertTrue(buffers[0].0.isEmpty && buffers[0].1)
		let read = expectation(description: "read")
		store.read(options: nil) { result in guard case .complete(let rows) = result else { XCTFail("confirmed empty history should complete"); read.fulfill(); return }; XCTAssertTrue(rows.isEmpty); read.fulfill() }
		wait(for: [read], timeout: 5)
		let requests = StubChatBackend.requestLog()
		XCTAssertFalse(requests.contains { $0.contains("/ipfs/getFragment") })
		XCTAssertFalse(requests.contains { $0.contains("/api/setChatIndexPointer") })
	}

	func testOnchainPointerStrict258RejectsOtherLengths() throws {
		let store = try readyStore()
		for value in ["0x" + String(repeating: "0", count: 192), "0x" + String(repeating: "0", count: 320), "0x" + String(repeating: "0", count: 198), "0x" + String(repeating: "0", count: 128), "0x"] {
			setPointer(value)
			if case .unavailable = store.readOnchainPointer() {} else { XCTFail("wrong length must be unavailable: \(value.count)") }
		}
	}

	func testOnchainPointerRpcFailureAndMalformedReturnUnavailable() throws {
		let store = try readyStore()
		let valid = pointer([String(repeating: "1", count: 64), word(1), word(2), word(3)])
		let invalids = ["0x" + String(repeating: "０", count: 256), pointer([String(repeating: "1", count: 64), String(repeating: "1", count: 64), word(0), word(0)]), pointer([String(repeating: "1", count: 64), word(1), String(repeating: "1", count: 64), word(0)]), pointer([String(repeating: "1", count: 64), word(0), word(0), String(repeating: "1", count: 64)])]
		for bad in invalids { setPointer(bad); if case .unavailable = store.readOnchainPointer() {} else { XCTFail("malformed pointer must be unavailable") } }
		StubChatBackend.setRpcResponder { _ in (503, Data(), nil) }
		if case .unavailable = store.readOnchainPointer() {} else { XCTFail("HTTP failure must be unavailable") }
		StubChatBackend.setRpcResponder { _ in (200, Data(#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"stub"}}"#.utf8), nil) }
		if case .unavailable = store.readOnchainPointer() {} else { XCTFail("JSON-RPC error must be unavailable") }
		StubChatBackend.setRpcResponder { _ in (nil, nil, URLError(.timedOut)) }
		if case .unavailable = store.readOnchainPointer() {} else { XCTFail("timeout must be unavailable") }
		setPointer(valid)
		let load = expectation(description: "unavailable load")
		var loadResult: BeamioConetChatHistoryStore.LoadOutcome?
		var buffers: [Bool] = []
		StubChatBackend.setRpcResponder { _ in (503, Data(), nil) }
		store.load(options: nil, emitBuffer: { _, _, _ in buffers.append(true) }) { loadResult = $0; load.fulfill() }
		wait(for: [load], timeout: 10)
		XCTAssertEqual(loadResult, .sourceUnavailable); XCTAssertTrue(buffers.isEmpty)
		let read = expectation(description: "unavailable read")
		store.read(options: nil) { result in if case .sourceUnavailable = result {} else { XCTFail("unavailable source must stay unavailable") }; read.fulfill() }
		wait(for: [read], timeout: 30)
	}
}
