import XCTest
@testable import ConetChatSDK

/// Trust of the CoNET infrastructure node table the SDK keeps (protocol B6 §3, items ③ and ④): per-row keyID check,
/// same-block pages, empty and halved tables, failed reads, the storage-root cross-check, and the internal relay-key check.
/// The chain is a stub in-process; nothing here reaches a real RPC.
final class GuardianNodeTableTrustTests: XCTestCase {
	private typealias Node = BeamioChatPgpKeychain.SiNode
	private typealias Row = (domain: String, armor: String, ip: String)

	private var watch: BeamioGuardianNodeWatch { BeamioGuardianNodeWatch.shared }
	private var table: [Node] = []
	private var storeCalls: [[Node]] = []
	private var now = Date(timeIntervalSince1970: 1_800_000_000)
	private var chain = GuardianChainStub()

	override func setUp() {
		super.setUp()
		table = []
		storeCalls = []
		now = Date(timeIntervalSince1970: 1_800_000_000)
		chain = GuardianChainStub()
		watch.resetState()
		BeamioGuardianNodeWatch.clock = { [unowned self] in self.now }
		BeamioGuardianNodeWatch.pageSize = 2
		BeamioGuardianNodeWatch.retryPause = { _ in }
		let stub = chain
		BeamioGuardianNodeWatch.rpcTransport = { endpoint, method, params in stub.answer(endpoint, method, params) }
		BeamioGuardianNodeWatch.tableLoad = { [unowned self] in self.table }
		BeamioGuardianNodeWatch.tableStore = { [unowned self] nodes, _ in
			self.storeCalls.append(nodes)
			self.table = nodes
			return true
		}
		BeamioGuardianNodeWatch.onRosterArrived = {}
		BeamioGuardianNodeWatch.onNodesChanged = { _ in }
	}

	override func tearDown() {
		chain.hangBlockNumber = nil
		watch.resetState()
		BeamioGuardianNodeWatch.clock = { Date() }
		BeamioGuardianNodeWatch.pageSize = 100
		BeamioGuardianNodeWatch.retryPause = { Thread.sleep(forTimeInterval: Double($0)) }
		BeamioGuardianNodeWatch.rpcTransport = nil
		BeamioGuardianNodeWatch.tableLoad = { BeamioChatPgpKeychain.loadSiNodes() }
		BeamioGuardianNodeWatch.tableStore = { BeamioChatPgpKeychain.storeChainRoster(nodes: $0, mailboxIp: $1) }
		BeamioGuardianNodeWatch.onRosterArrived = { BeamioConetChatModule.rosterArrived() }
		BeamioGuardianNodeWatch.onNodesChanged = { BeamioEntryPool.shared.nodesChanged(removed: $0) }
		super.tearDown()
	}

	// MARK: - Per-row checks

	func testRowWhoseKeyIDIsNotItsDomainIsDropped() throws {
		let keys = try keys(2)
		let (a, b) = (keys[0], keys[1])
		chain.rows = [row(a, ip(1)), (domain: keyID(a), armor: b, ip: ip(2))]
		watch.pollNow(reason: "test")
		XCTAssertEqual(table.map(\.ip), [ip(1)], "a row whose key's keyID is not its domain must be dropped")
	}

	func testRowWithAnUnparseableArmorIsDropped() throws {
		let a = try keys(1)[0]
		chain.rows = [row(a, ip(1)), (domain: "0000000000000000", armor: "not a pgp key", ip: ip(2))]
		watch.pollNow(reason: "test")
		XCTAssertEqual(table.map(\.ip), [ip(1)], "a row whose PGP field is not a key must be dropped")
	}

	// MARK: - Whole-table checks

	func testAnEmptyChainTableIsNeverStored() throws {
		let a = try keys(1)[0]
		table = [node(a, ip(1)), node(a, ip(2)), node(a, ip(3))]
		chain.rows = []
		watch.pollNow(reason: "test")
		XCTAssertEqual(table.map(\.ip), [ip(1), ip(2), ip(3)], "an empty read must not replace the local table")
		XCTAssertTrue(storeCalls.isEmpty, "an empty read must not reach the store")
	}

	func testAHalvedTableIsRefusedUntilASecondReadTwentyMinutesLater() throws {
		let a = try keys(1)[0]
		table = (1 ... 20).map { node(a, ip($0)) }
		chain.rows = (101 ... 109).map { row(a, ip($0)) }
		watch.pollNow(reason: "test")
		XCTAssertEqual(table.count, 20, "a drop below half of a 20+ table waits for a second read")
		now = now.addingTimeInterval(21 * 60)
		watch.pollNow(reason: "test")
		XCTAssertEqual(table.count, 9, "the same count again 20 minutes later is accepted")
	}

	func testAFailedPageKeepsTheLocalTable() throws {
		let a = try keys(1)[0]
		table = [node(a, ip(1)), node(a, ip(2)), node(a, ip(3))]
		chain.rows = (11 ... 15).map { row(a, ip($0)) }
		chain.failPageAt = [2]
		watch.pollNow(reason: "test")
		XCTAssertEqual(table.map(\.ip), [ip(1), ip(2), ip(3)], "a page that fails voids the whole read")
		XCTAssertTrue(storeCalls.isEmpty)
	}

	func testEveryPageIsReadAtTheSameBlock() throws {
		let a = try keys(1)[0]
		chain.rows = (11 ... 15).map { row(a, ip($0)) }
		watch.pollNow(reason: "test")
		let pinned = "0x" + String(chain.head - 2, radix: 16)
		XCTAssertFalse(chain.blockTags.isEmpty)
		XCTAssertTrue(chain.blockTags.allSatisfy { $0 == pinned }, "every page must be pinned to the same block (head - 2)")
		XCTAssertEqual(table.count, 5)
	}

	func testADisagreeingSecondRpcStoresNothing() throws {
		let a = try keys(1)[0]
		chain.rows = [row(a, ip(1)), row(a, ip(2))]
		chain.secondRoot = "0x" + String(repeating: "2", count: 64)
		watch.pollNow(reason: "test")
		XCTAssertTrue(table.isEmpty, "a storage root the second RPC does not confirm must not be stored")
		XCTAssertTrue(storeCalls.isEmpty)
	}

	// MARK: - Relay-key check (internal)

	func testARelayKeyInTheTableIsPassedWithoutARefresh() throws {
		let a = try keys(1)[0]
		table = [node(a, ip(1))]
		XCTAssertTrue(BeamioGuardianNodeWatch.relayKeyPasses(armor: a))
		XCTAssertEqual(chain.blockNumberCalls, 0, "a hit must not refresh the table")
	}

	func testARelayKeyMissRefreshesOnceAndPassesAfterTheRefresh() throws {
		let a = try keys(1)[0]
		chain.rows = [row(a, ip(1))]
		XCTAssertTrue(BeamioGuardianNodeWatch.relayKeyPasses(armor: a))
		XCTAssertEqual(chain.blockNumberCalls, 1, "a miss refreshes the table once")
		XCTAssertEqual(table.map(\.ip), [ip(1)])
	}

	func testARelayKeyMissWithAFailedRefreshIsRefused() throws {
		let a = try keys(1)[0]
		chain.rows = [row(a, ip(1))]
		chain.proofFails = true
		XCTAssertFalse(BeamioGuardianNodeWatch.relayKeyPasses(armor: a), "no table and a failed refresh is not a pass")
		XCTAssertTrue(table.isEmpty)
	}

	func testAKeyNotOnTheChainIsRefusedAfterTheRefresh() throws {
		let keys = try keys(2)
		let (a, b) = (keys[0], keys[1])
		table = [node(a, ip(1))]
		chain.rows = [row(a, ip(1))]
		XCTAssertFalse(BeamioGuardianNodeWatch.relayKeyPasses(armor: b))
		XCTAssertEqual(chain.blockNumberCalls, 1, "the miss is refreshed once before the answer")
	}

	func testTheRelayKeyWaitIsCappedAtEightSeconds() throws {
		let a = try keys(1)[0]
		chain.rows = [row(a, ip(1))]
		chain.hangBlockNumber = 9
		let started = Date()
		XCTAssertFalse(BeamioGuardianNodeWatch.relayKeyPasses(armor: a))
		let waited = Date().timeIntervalSince(started)
		XCTAssertGreaterThanOrEqual(waited, 7.5, "the check waits for the refresh up to 8 seconds")
		XCTAssertLessThan(waited, 8.9, "the check does not wait past 8 seconds")
	}

	// MARK: - Without eth_getProof

	func testWithoutGetProofTheLocalTableIsKeptAndNothingIsWritten() throws {
		let a = try keys(2)
		table = [node(a[0], ip(1))]
		chain.rows = [row(a[0], ip(1)), row(a[1], ip(2))]
		chain.proofUnsupported = true
		watch.pollNow(reason: "test")
		XCTAssertEqual(table.map(\.ip), [ip(1)], "a chain table is not written when eth_getProof is unavailable")
		XCTAssertTrue(storeCalls.isEmpty)
	}

	func testWithoutGetProofAColdStartWritesNoTable() throws {
		let a = try keys(1)
		chain.rows = [row(a[0], ip(1))]
		chain.proofUnsupported = true
		watch.pollNow(reason: "test")
		XCTAssertTrue(table.isEmpty)
		XCTAssertTrue(storeCalls.isEmpty)
	}

	// MARK: - Helpers

	private static var cachedArmors: [String] = []

	/// Real PGP public armors from the native layer (generated once per run). Skipped where X-19 is not linked.
	private func keys(_ n: Int) throws -> [String] {
		try XCTSkipUnless(BeamioPGPNative.linked, "X-19 is not linked in this build; the iOS simulator runs this case")
		while Self.cachedArmors.count < n {
			let pair = try BeamioPGPNative.generateKeyPair(name: "guardian table trust \(Self.cachedArmors.count)").get()
			Self.cachedArmors.append(pair.publicArmor)
		}
		return Array(Self.cachedArmors.prefix(n))
	}

	/// The key ID of an armor as the chain domain writes it: the last 16 hex digits of the encryption subkey's v4 fingerprint.
	private func keyID(_ armor: String) -> String {
		String((BeamioPGPFingerprint.encryptionSubkeyFingerprint(armor: armor) ?? "").suffix(16))
	}

	private func row(_ armor: String, _ ip: String) -> Row {
		(domain: keyID(armor), armor: armor, ip: ip)
	}

	private func node(_ armor: String, _ ip: String) -> Node {
		Node(ip: ip, domain: keyID(armor), region: "test", armoredPublicKey: armor)
	}

	private func ip(_ i: Int) -> String { "203.0.113.\(i)" }
}

/// The chain as the watcher sees it: head, storage roots per endpoint, and `getAllNodes` pages. Test-only.
private final class GuardianChainStub {
	var head = 0x200
	var primaryRoot = "0x" + String(repeating: "1", count: 64)
	var secondRoot: String?
	var rows: [(domain: String, armor: String, ip: String)] = []
	var failPageAt: Set<Int> = []
	var proofFails = false
	var proofUnsupported = false
	var hangBlockNumber: TimeInterval?
	private(set) var blockNumberCalls = 0
	private(set) var blockTags: [String] = []

	func answer(_ endpoint: String, _ method: String, _ params: [Any]) -> BeamioGuardianNodeWatch.RpcResult {
		switch method {
		case "eth_blockNumber":
			blockNumberCalls += 1
			if let hang = hangBlockNumber { Thread.sleep(forTimeInterval: hang) }
			return .ok("0x" + String(head, radix: 16))
		case "eth_getProof":
			if proofUnsupported { return .unsupported }
			if proofFails { return .failed }
			let second = endpoint == BeamioGuardianNodeWatch.rpcs[1]
			return .ok(["storageHash": second ? (secondRoot ?? primaryRoot) : primaryRoot])
		case "eth_call":
			blockTags.append(params.count > 1 ? (params[1] as? String ?? "") : "")
			guard let call = params.first as? [String: Any], let data = call["data"] as? String else { return .failed }
			let body = data.dropFirst(10)
			guard let start = Int(body.prefix(64), radix: 16), let length = Int(body.dropFirst(64).prefix(64), radix: 16) else {
				return .failed
			}
			if failPageAt.contains(start) { return .failed }
			let end = min(start + length, rows.count)
			let slice = start < end ? Array(rows[start ..< end]) : []
			return .ok(GuardianABI.encodeNodes(slice))
		default:
			return .failed
		}
	}
}

/// ABI for `getAllNodes` pages: `(uint256 id, string PGP, string PGPKey, string ip_addr, string region)[]`.
private enum GuardianABI {
	static func word(_ value: Int) -> Data {
		var out = Data(count: 32)
		var v = value
		for i in stride(from: 31, through: 0, by: -1) {
			out[i] = UInt8(v & 0xff)
			v >>= 8
		}
		return out
	}

	/// A dynamic string tail: length word, then the bytes padded to 32.
	static func str(_ bytes: Data) -> Data {
		let rest = bytes.count % 32
		return word(bytes.count) + bytes + Data(count: rest == 0 ? 0 : 32 - rest)
	}

	static func encodeNodes(_ rows: [(domain: String, armor: String, ip: String)]) -> String {
		let tuples = rows.map(encodeTuple)
		var heads = Data()
		var offset = rows.count * 32
		for t in tuples {
			heads += word(offset)
			offset += t.count
		}
		let array = word(rows.count) + heads + tuples.reduce(Data(), +)
		let full = word(32) + array
		return "0x" + full.map { String(format: "%02x", $0) }.joined()
	}

	private static func encodeTuple(_ r: (domain: String, armor: String, ip: String)) -> Data {
		let pgp = Data(Data(r.armor.utf8).base64EncodedString().utf8)
		let tails = [str(pgp), str(Data(r.domain.utf8)), str(Data(r.ip.utf8)), str(Data("test".utf8))]
		var head = word(0)
		var offset = 5 * 32
		for t in tails {
			head += word(offset)
			offset += t.count
		}
		return head + tails.reduce(Data(), +)
	}
}
