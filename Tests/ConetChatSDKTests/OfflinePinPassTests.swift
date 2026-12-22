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
	private var savedSleep: (TimeInterval) -> Void = { _ in }

	override func setUp() {
		super.setUp()
		savedTransport = AddressPGPChain.transport
		savedSleep = AddressPGPChain.retrySleep
		AddressPGPChain.retrySleep = { _ in }
		chain.install()
		chain.exists = false
		chain.readable = false
		chain.chainIdHex = "0x36ca6"
		BeamioCallerKeyJudge.forgetVerdicts()
		_ = BeamioCallKeyStore.remove(eoa: local)
	}

	override func tearDown() {
		AddressPGPChain.transport = savedTransport
		AddressPGPChain.retrySleep = savedSleep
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

	private func judge(offlineAllowed: Bool) -> BeamioCallerKeyJudge.Verdict {
		BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: UUID().uuidString, sessionId: "s1", now: now, offlineAllowed: offlineAllowed)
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
}
