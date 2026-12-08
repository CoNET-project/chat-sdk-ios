import Foundation
import XCTest
@testable import ConetChatSDK

/// An account switch keeps every account's caller key file and drops only the in-process verdicts. The explicit identity clear removes the
/// owner's caller key file and the verdicts. The chain transport is a failing mock, so no test reaches a node. Synthetic addresses only.
final class AccountSwitchCallKeysTests: XCTestCase {
	private let account = "0x0000000000000000000000000000000000000003"
	private let other = "0x0000000000000000000000000000000000000004"
	private let caller = "0x0000000000000000000000000000000000000009"
	private let now = Date(timeIntervalSince1970: 1_800_000_000)
	private let pinnedFp = "openpgp:" + String(repeating: "a", count: 40)
	private var savedTransport: (URL, Data) -> Result<Data, Error> = { _, _ in .failure(AddressPGPChain.ReadError.unconfigured) }

	override func setUp() {
		super.setUp()
		savedTransport = AddressPGPChain.transport
		AddressPGPChain.transport = { _, _ in .failure(AddressPGPChain.ReadError.unconfigured) }
		resetAll()
	}

	override func tearDown() {
		resetAll()
		AddressPGPChain.transport = savedTransport
		super.tearDown()
	}

	private func resetAll() {
		flushInboxIO()
		_ = BeamioCallKeyStore.remove(eoa: account)
		_ = BeamioCallKeyStore.remove(eoa: other)
		BeamioCallerKeyJudge.forgetVerdicts()
		BeamioInboxOwner.remove()
		_ = BeamioConetChatInboxStore.clear()
		_ = BeamioConetChatCallLedger.clear()
		BeamioConetChatModule.gossipRetry.clear()
	}

	private func flushInboxIO(rounds: Int = 4) {
		for _ in 0..<rounds {
			let e = expectation(description: "inbox IO round")
			BeamioInboxIO.perform(generation: BeamioInboxIO.generation, { true }) { _ in e.fulfill() }
			wait(for: [e], timeout: 10)
		}
	}

	/// Pins the caller's fingerprint in the account's caller key file.
	private func pin(_ eoa: String) {
		let doc = BeamioCallKeyStore.Document(eoa: eoa, updatedAt: 1, contacts: [caller: BeamioCallKeyStore.Contact(
			fp: pinnedFp, encFp: "", recordKeyId: "", chainId: 224422, pinnedAt: 1, via: "first_contact", prev: nil)], pendingNotes: [])
		XCTAssertTrue(BeamioCallKeyStore.save(doc))
	}

	private func pinnedFingerprint(_ eoa: String) -> String? {
		guard case .loaded(let doc) = BeamioCallKeyStore.load(eoa: eoa) else { return nil }
		return doc.contacts[caller]?.fp
	}

	/// Judges one call on the account, which caches the verdict in process (the transport fails, so the verdict is unconfirmed and kept).
	private func keepVerdict(on eoa: String, callId: String) {
		_ = BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: eoa, callId: callId, sessionId: "s1", now: now)
	}

	private func keptVerdict(on eoa: String, callId: String) -> BeamioCallerKeyJudge.Verdict? {
		BeamioCallerKeyJudge.keptVerdict(localEoa: eoa, callerEoa: caller, callId: callId, sessionId: "s1", now: now)
	}

	/// A switch leaves the old account's caller key file in place; switching back reads the same pinned key.
	func testAnAccountSwitchKeepsTheOldAccountsCallKeysAndSwitchingBackReadsThem() {
		XCTAssertTrue(BeamioInboxOwner.write(account))
		pin(account)
		XCTAssertTrue(BeamioConetChatModule.enterIdentity(other))
		XCTAssertEqual(BeamioInboxOwner.read(), .account(other))
		XCTAssertEqual(pinnedFingerprint(account), pinnedFp, "the old account's caller key file survives the switch")

		XCTAssertTrue(BeamioConetChatModule.enterIdentity(account))
		XCTAssertEqual(BeamioInboxOwner.read(), .account(account))
		XCTAssertEqual(pinnedFingerprint(account), pinnedFp, "switching back reads the original pinned key")
	}

	/// J688 (Peter J587「只隔离、不删」): a switch keeps the in-process verdicts of every account. The cache key carries the local EOA, so the
	/// verdict of the account switched away stays kept, and it is still there after switching back.
	func testAccountSwitchKeepsVerdicts() {
		XCTAssertTrue(BeamioInboxOwner.write(account))
		keepVerdict(on: account, callId: "c-switch")
		XCTAssertNotNil(keptVerdict(on: account, callId: "c-switch"), "the verdict is kept before the switch")
		XCTAssertTrue(BeamioConetChatModule.enterIdentity(other))
		XCTAssertNotNil(keptVerdict(on: account, callId: "c-switch"), "the verdict of the account switched away is kept")
		XCTAssertTrue(BeamioConetChatModule.enterIdentity(account))
		XCTAssertNotNil(keptVerdict(on: account, callId: "c-switch"), "switching back still finds the verdict")
	}

	/// The explicit identity clear removes the owner's caller key file and the in-process verdicts.
	func testExplicitClearForgetsVerdicts() {
		XCTAssertTrue(BeamioInboxOwner.write(account))
		pin(account)
		keepVerdict(on: account, callId: "c-clear")
		XCTAssertNotNil(keptVerdict(on: account, callId: "c-clear"))
		let done = expectation(description: "explicit clear")
		var cleared = false
		BeamioConetChatModule.clearInboundState { ok in
			cleared = ok
			done.fulfill()
		}
		wait(for: [done], timeout: 10)
		XCTAssertTrue(cleared)
		XCTAssertNil(pinnedFingerprint(account), "the owner's caller key file is removed by the explicit clear")
		XCTAssertNil(keptVerdict(on: account, callId: "c-clear"), "the verdicts are dropped by the explicit clear")
	}
}
