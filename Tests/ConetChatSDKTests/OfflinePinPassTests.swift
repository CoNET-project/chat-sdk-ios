import Foundation
import XCTest
@testable import ConetChatSDK

/// The offline pass of an incoming call (H46 r5, PLAN r2 §4.1): both nodes used up their retries on transport failures and never answered with a
/// record, and the local pin of the caller is a readable `openpgp:` fingerprint on chain 224422. Then `pass_same`, with nothing written. Any other
/// state is unconfirmed. The retry sleeps are no-ops; the chain is the shared mock transport; synthetic addresses only.
final class OfflinePinPassTests: XCTestCase {
	private let local = "0x2222222222222222222222222222222222222222"
	private let caller = "0x1111111111111111111111111111111111111111"
	private let now = Date(timeIntervalSince1970: 1_800_000_000)
	private let chain = CallKeyChainMock()
	private var savedTransport: (URL, Data) -> Result<Data, Error> = { _, _ in .failure(AddressPGPChain.ReadError.unconfigured) }

	override func setUp() {
		super.setUp()
		savedTransport = AddressPGPChain.transport
		chain.install()
		chain.exists = false
		chain.readable = false
		chain.chainIdHex = "0x36ca6"
		BeamioCallerKeyJudge.forgetVerdicts()
		_ = BeamioCallKeyStore.remove(eoa: local)
	}

	override func tearDown() {
		AddressPGPChain.transport = savedTransport
		_ = BeamioCallKeyStore.remove(eoa: local)
		BeamioCallerKeyJudge.forgetVerdicts()
		super.tearDown()
	}

	/// Pins `fingerprint` for the caller on `pinChainId`.
	private func pin(_ fingerprint: String, pinChainId: Int = 224422) {
		let contact = BeamioCallKeyStore.Contact(fp: fingerprint, encFp: "0", recordKeyId: "0", chainId: pinChainId, pinnedAt: 1, via: "first_contact", prev: nil)
		let doc = BeamioCallKeyStore.Document(eoa: local, updatedAt: 1, contacts: [:], pendingNotes: [])
		_ = BeamioCallKeyStore.save(BeamioCallKeyStore.withPinned(doc, peer: caller, contact: contact))
	}

	private func judge(offlineAllowed: Bool, callId: String = UUID().uuidString) -> BeamioCallerKeyJudge.Verdict {
		let done = expectation(description: "judged")
		var got = BeamioCallerKeyJudge.Verdict.denyMismatch
		start(callId: callId, offlineAllowed: offlineAllowed) { verdict in
			got = verdict
			done.fulfill()
		}
		wait(for: [done], timeout: 20)
		return got
	}

	private func start(callId: String, offlineAllowed: Bool, completion: @escaping (BeamioCallerKeyJudge.Verdict) -> Void) {
		BeamioCallerKeyJudge.judgeAsync(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1",
		                                profile: AddressPGPChain.noSleep(AddressPGPChain.standardProfile), offlineAllowed: offlineAllowed,
		                                completion: completion)
	}

	/// Counts the chain requests and holds them until `open` when `held` is true.
	private func gate(held: Bool) -> (count: () -> Int, open: () -> Void) {
		let condition = NSCondition()
		var closed = held
		var calls = 0
		let inner = AddressPGPChain.transport
		AddressPGPChain.transport = { url, body in
			condition.lock()
			calls += 1
			while closed { condition.wait() }
			condition.unlock()
			return inner(url, body)
		}
		return ({ condition.lock(); defer { condition.unlock() }; return calls },
		        { condition.lock(); closed = false; condition.broadcast(); condition.unlock() })
	}

	private var validPin: String { "openpgp:" + String(repeating: "ab", count: 20) }

	/// The pin is a valid one, both nodes are down: pass_same, and the account's file is byte for byte the same.
	func testBothDownPinHitPassesAndWritesNothing() {
		pin(validPin)
		let before = String(describing: BeamioCallKeyStore.load(eoa: local))
		XCTAssertEqual(judge(offlineAllowed: true), .passSame)
		XCTAssertEqual(String(describing: BeamioCallKeyStore.load(eoa: local)), before, "the offline pass does not write or update the pin")
	}

	/// No pin, both nodes down: unconfirmed.
	func testBothDownPinMissingIsRefused() {
		XCTAssertEqual(judge(offlineAllowed: true), .unconfirmed)
	}

	/// A broken pin is refused: not `openpgp:`, too short, not hex, or pinned on another chain.
	func testBothDownBrokenPinIsRefused() {
		pin("0x" + String(repeating: "ab", count: 20))
		XCTAssertEqual(judge(offlineAllowed: true), .unconfirmed, "no openpgp: prefix")
		pin("openpgp:abcd")
		XCTAssertEqual(judge(offlineAllowed: true), .unconfirmed, "too short")
		pin("openpgp:" + String(repeating: "zz", count: 20))
		XCTAssertEqual(judge(offlineAllowed: true), .unconfirmed, "not hex")
		pin(validPin, pinChainId: 1)
		XCTAssertEqual(judge(offlineAllowed: true), .unconfirmed, "pinned on another chain")
	}

	/// The offline pass is only for the verified incoming path: with it off, a valid pin is not enough.
	func testOfflinePassIsOffOutsideTheVerifiedPath() {
		pin(validPin)
		XCTAssertEqual(judge(offlineAllowed: false), .unconfirmed)
	}

	/// A node that answers with another chain id is an answer, not an outage: no offline pass, even with a valid pin.
	func testWrongChainAnswerDoesNotPassOffline() {
		pin(validPin)
		chain.readable = true
		chain.chainIdHex = "0x1"
		XCTAssertEqual(judge(offlineAllowed: true), .unconfirmed)
	}

	/// A valid chain answer that does not match is a deny, whatever the pin says: the offline pass never overrides a read answer.
	func testValidChainAnswerDenyOverridesAValidPin() {
		pin(validPin)
		chain.readable = true
		chain.exists = false
		XCTAssertEqual(judge(offlineAllowed: true), .denyMismatch)
	}

	// MARK: - no offline pass after a record was read or an answer was bad

	func testNoOfflinePassAfterARecordReadOrABadAnswer() {
		pin(validPin)
		chain.readable = true
		chain.exists = true
		chain.armor = CallKeySynthetic.singleSubkeyKey().armor
		chain.keyID = "0000000000000001"
		chain.searchKeyFails = true
		XCTAssertEqual(judge(offlineAllowed: true), .unconfirmed, "the record was read, then the route failed")
		chain.searchKeyFails = false
		chain.keysAnswer = "0x1234"
		XCTAssertEqual(judge(offlineAllowed: true), .unconfirmed, "a record of the wrong shape")
		chain.keysAnswer = nil
		chain.exists = false
		chain.searchKeyAnswer = "0x00"
		XCTAssertEqual(judge(offlineAllowed: false), .denyMismatch, "a readable record still decides")
		chain.searchKeyAnswer = nil
		let saved = AddressPGPChain.shellEndpoint
		AddressPGPChain.shellEndpoint = URL(string: "http://not-https.example.invalid")
		defer { AddressPGPChain.shellEndpoint = saved }
		XCTAssertEqual(judge(offlineAllowed: true), .unconfirmed, "a fault of this device")
	}

	/// A record read once closes the offline pass for every later round of the same call.
	func testARecordReadOnceClosesTheOfflinePassForLaterRounds() {
		pin(validPin)
		let callId = UUID().uuidString
		chain.readable = true
		chain.exists = true
		chain.armor = CallKeySynthetic.singleSubkeyKey().armor
		chain.searchKeyFails = true
		XCTAssertEqual(judge(offlineAllowed: true, callId: callId), .unconfirmed)
		chain.readable = false
		XCTAssertEqual(judge(offlineAllowed: true, callId: callId), .unconfirmed, "both nodes down now, but a record was read for this call")
	}

	/// The system's resolver error, the case of the outage itself, is a transport failure.
	func testAResolverErrorOnBothNodesPassesWithAPin() {
		pin(validPin)
		AddressPGPChain.transport = { _, _ in .failure(URLError(.cannotFindHost)) }
		XCTAssertEqual(judge(offlineAllowed: true), .passSame)
	}

	// MARK: - the three orders of an unverified and a verified entry

	private func ordered(_ first: Bool, _ second: Bool) -> [BeamioCallerKeyJudge.Verdict] {
		pin(validPin)
		let callId = UUID().uuidString
		let held = gate(held: true)
		let both = expectation(description: "both answered")
		both.expectedFulfillmentCount = 2
		var got: [BeamioCallerKeyJudge.Verdict] = []
		for allowed in [first, second] {
			start(callId: callId, offlineAllowed: allowed) { verdict in
				got.append(verdict)
				both.fulfill()
			}
		}
		held.open()
		wait(for: [both], timeout: 20)
		return got
	}

	func testAVerifiedEntryJoiningAnUnverifiedRoundSettlesItAsAPass() {
		XCTAssertEqual(ordered(false, true), [.passSame, .passSame], "no waiter hears unconfirmed ahead of the pass")
	}

	func testAnUnverifiedEntryJoiningAVerifiedRoundHearsItsPass() {
		XCTAssertEqual(ordered(true, false), [.passSame, .passSame])
	}

	func testTwoUnverifiedEntriesStayUnconfirmed() {
		XCTAssertEqual(ordered(false, false), [.unconfirmed, .unconfirmed])
	}

	func testAVerifiedEntryAfterAnUnverifiedRoundJudgesItsPinWithNoRead() {
		pin(validPin)
		let callId = UUID().uuidString
		XCTAssertEqual(judge(offlineAllowed: false, callId: callId), .unconfirmed)
		let held = gate(held: false)
		XCTAssertEqual(judge(offlineAllowed: true, callId: callId), .passSame)
		XCTAssertEqual(held.count(), 0, "no second chain read")
		XCTAssertEqual(BeamioCallerKeyJudge.keptVerdict(localEoa: local, callerEoa: caller, callId: callId, sessionId: "s1"), .passSame)
	}

	/// What an unverified round saw is dropped with the account: the verified entry then reads for itself.
	func testAnAccountChangeDropsWhatTheUnverifiedRoundSaw() {
		pin(validPin)
		let callId = UUID().uuidString
		XCTAssertEqual(judge(offlineAllowed: false, callId: callId), .unconfirmed)
		BeamioCallerKeyJudge.forgetVerdicts()
		let held = gate(held: false)
		XCTAssertEqual(judge(offlineAllowed: true, callId: callId), .passSame)
		XCTAssertGreaterThan(held.count(), 0)
	}

}
