import Foundation
import XCTest
@testable import ConetChatSDK

/// The route of the caller key judgement is the caller's own mailbox route on chain: `searchKey(callerEoa)`, read at the same block as `_pgpKeys`
/// (route method A). The judgement runs through `judgeAsync`, the entry both I-2 call sites use, against the mock node. Test only.
final class CallKeyRouteJudgementTests: XCTestCase {
	private let local = "0x3333333333333333333333333333333333333333"
	private let caller = "0x4444444444444444444444444444444444444444"
	private let chain = CallKeyChainMock()
	private var savedTransport: (URL, Data) -> Result<Data, Error> = { _, _ in .failure(AddressPGPChain.ReadError.unconfigured) }
	private let key = CallKeySynthetic.singleSubkeyKey()

	override func setUp() {
		super.setUp()
		savedTransport = AddressPGPChain.transport
		chain.install()
		chain.chainIdHex = "0x36ca6"
		chain.exists = true
		chain.armor = key.armor
		chain.keyID = String(key.subkeyFp.suffix(16))
		chain.routeArmor = CallKeySynthetic.routeArmorText
		chain.searchKeyFails = false
		chain.searchKeyAnswer = nil
		chain.keysAnswer = nil
		BeamioCallerKeyJudge.forgetVerdicts()
		_ = BeamioCallKeyStore.remove(eoa: local.lowercased())
	}

	override func tearDown() {
		AddressPGPChain.transport = savedTransport
		_ = BeamioCallKeyStore.remove(eoa: local.lowercased())
		BeamioCallerKeyJudge.forgetVerdicts()
		super.tearDown()
	}

	/// The verdict of one inbound offer from the caller, through `judgeAsync`. Each call has its own callId, so no kept verdict answers it.
	private func verdict() -> BeamioCallerKeyJudge.Verdict? {
		let done = expectation(description: "verdict")
		var out: BeamioCallerKeyJudge.Verdict?
		BeamioCallerKeyJudge.judgeAsync(callerEoa: caller, localEoa: local, callId: UUID().uuidString, sessionId: "session-one") { v in
			out = v
			done.fulfill()
		}
		wait(for: [done], timeout: 10)
		return out
	}

	private func pinnedContact() -> BeamioCallKeyStore.Contact? {
		guard case .loaded(let doc) = BeamioCallKeyStore.load(eoa: local.lowercased()) else { return nil }
		return doc.contacts[caller.lowercased()]
	}

	// MARK: - the route decides

	/// A caller with a key on chain and no route is unconfirmed: the judgement neither passes nor denies, and it writes no pin.
	func testAKeyWithAnEmptyRouteIsUnconfirmedAndWritesNoPin() {
		chain.routeArmor = nil
		XCTAssertEqual(verdict(), .unconfirmed)
		XCTAssertNil(pinnedContact())
	}

	/// A caller with a key and a route on chain passes on first contact, and the pin is written.
	func testAKeyWithARouteOnFirstContactPassesFirstContact() {
		XCTAssertEqual(verdict(), .passFirstContact)
		XCTAssertNotNil(pinnedContact())
	}

	/// No record on chain is a proven mismatch, whatever the route says: the record check comes before the route check.
	func testANoRecordOnChainIsDenyMismatchWithoutARoute() {
		chain.exists = false
		chain.routeArmor = nil
		XCTAssertEqual(verdict(), .denyMismatch)
		XCTAssertNil(pinnedContact())
	}

	/// A `searchKey` call that fails is unconfirmed, not a pass on the other evidence.
	func testASearchKeyFailureIsUnconfirmedAndWritesNoPin() {
		chain.searchKeyFails = true
		XCTAssertEqual(verdict(), .unconfirmed)
		XCTAssertNil(pinnedContact())
	}

	/// A route that cannot be decoded as a public-key armor is unconfirmed, as an empty route is.
	func testAnUndecodableRouteIsUnconfirmed() {
		chain.routeArmor = "not an armor"
		XCTAssertEqual(verdict(), .unconfirmed)
		XCTAssertNil(pinnedContact())
	}

	// MARK: - the read: the caller, and the block of the record

	/// The route is read for the caller, not for the local account, at the same block as the record.
	func testTheRouteIsReadForTheCallerAtTheRecordBlock() throws {
		XCTAssertEqual(verdict(), .passFirstContact)
		let search = try XCTUnwrap(chain.searchKeyCalls.last)
		let keys = try XCTUnwrap(chain.keysCalls.last)
		XCTAssertEqual(search.eoa, String(caller.dropFirst(2)).lowercased())
		XCTAssertEqual(search.block, keys.block)
		XCTAssertNotEqual(search.block, "latest")
	}
}
