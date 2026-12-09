import Foundation
import XCTest
@testable import ConetChatSDK

/// A lock (`destroy`) keeps the retained calls of the account, and the call stage is cleared only by an identity clear,
/// an account switch, or isolation. A retained entry belongs to one account, and a control frame is not handed to another.
final class CallStageLockRetentionTests: SecurityFakeTestCase {
	private let callId = String(repeating: "5", count: 32)
	private let sessionId = String(repeating: "2", count: 32)
	private let accountA = "0x" + String(repeating: "a", count: 40)
	private let accountB = "0x" + String(repeating: "b", count: 40)
	private let caller = "0x" + String(repeating: "c", count: 40)

	override func setUp() {
		super.setUp()
		BeamioVoiceV4CallStage.clear()
	}

	override func tearDown() {
		BeamioVoiceV4CallStage.clear()
		super.tearDown()
	}

	private func nowMs() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

	/// Retains a call of `owner` that does not expire within the test.
	private func retainCall(owner: String, callId: String? = nil) {
		BeamioVoiceV4CallStage.retain(
			callId: callId ?? self.callId, sessionId: sessionId, expiresAt: nowMs() + 60_000, owner: owner)
	}

	/// The cancel of the caller for `account`, in the shape the cold-cancel test admits. Returns the admission failure code, nil when admitted.
	private func admitCancel(to account: String, callId: String? = nil) -> String? {
		let now = nowMs()
		let body: [String: Any] = [
			"type": "voice_end_v1", "proto": 4, "callId": callId ?? self.callId, "sessionId": sessionId,
			"from": caller, "to": account, "createdAt": now, "expiresAt": now + 60_000, "timestamp": now,
		]
		return BeamioVoiceV4InboundAdmission.admit(body, outerFrom: caller, localEoa: account, nowMs: nowMs())
	}

	func testDestroyKeepsTheRetainedCallOfTheSameAccount() {
		BeamioConetChatModule.setNativeGateForTests(account: accountA, sessionReady: true)
		retainCall(owner: accountA)
		BeamioConetChatModule.destroy()
		XCTAssertTrue(BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: nowMs()),
		              "a lock does not clear the retained call")
	}

	func testAfterDestroyAndSameAccountInitTheCancelIsAdmitted() {
		BeamioConetChatModule.setNativeGateForTests(account: accountA, sessionReady: true)
		retainCall(owner: accountA)
		BeamioConetChatModule.destroy()
		XCTAssertFalse(BeamioConetChatModule.callStageClearOnInit(runningEoa: nil, nextEoa: accountA),
		               "the same account after a lock keeps the call stage")
		XCTAssertNil(admitCancel(to: accountA), "the cancel of the retained call is admitted")
	}

	/// The same account written in another letter case (checksum form) after a lock keeps the retained call: the comparison is not case sensitive.
	func testAfterDestroyAndChecksumCaseOfTheSameAccountKeepsTheCall() {
		let mixed = "0x" + String(repeating: "Ab", count: 20)
		BeamioConetChatModule.setNativeGateForTests(account: mixed.lowercased(), sessionReady: true)
		retainCall(owner: mixed.lowercased())
		BeamioConetChatModule.destroy()
		XCTAssertFalse(BeamioConetChatModule.callStageClearOnInit(runningEoa: nil, nextEoa: mixed),
		               "a checksum-case spelling of the locked account does not clear the call stage")
		XCTAssertTrue(BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: nowMs()),
		              "the retained call survives the same-account init in another letter case")
	}

	func testAfterDestroyAndOtherAccountInitTheRetainedCallIsGone() {
		BeamioConetChatModule.setNativeGateForTests(account: accountA, sessionReady: true)
		retainCall(owner: accountA)
		BeamioConetChatModule.destroy()
		if BeamioConetChatModule.callStageClearOnInit(runningEoa: nil, nextEoa: accountB) {
			BeamioVoiceV4CallStage.clear()
		}
		XCTAssertFalse(BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: nowMs()),
		               "an init of another account after a lock clears the call stage")
	}

	/// A logout ends every voice registration: `lockAll(reason: .logout)` drops the channel keys (`BeamioVoiceEphemeral.clearAll()`), so the
	/// signature for the channel is refused after it. Before the logout the same channel signs.
	func testALogoutEndsTheRegistration() {
		let sid = String(repeating: "7", count: 32)
		let wk = Data(repeating: 1, count: 32).base64EncodedString()
		BeamioVoiceEphemeral.clearAll()
		guard case .registered = BeamioVoiceEphemeral.enroll(sid: sid, expiresAt: BeamioVoiceEphemeral.now() + 600) else {
			return XCTFail("the registration is made before the logout")
		}
		XCTAssertTrue(voiceSigns(sid: sid, wk: wk), "the channel signs before the logout")
		BeamioPasscodeSession.shared.lockAll(reason: .logout)
		XCTAssertFalse(voiceSigns(sid: sid, wk: wk), "a logout ends the voice registration")
		BeamioVoiceEphemeral.clearAll()
	}

	private func voiceSigns(sid: String, wk: String) -> Bool {
		if case .success = BeamioVoiceEphemeral.sign(sid: sid, wk: wk, relayKeyId: "r1", timestamp: 1) { return true }
		return false
	}

	/// A lock keeps the call key: the temporary voice key still signs the listen while the wallet is locked, and no wallet key is
	/// available to sign with (no session, no bundle). Ported from the same-named case of the retired `ShellPasscodeCommandTests`.
	func testTheWalletKeyIsStillRefusedWhileLockedAndTheCallKeyIsNot() {
		let sid = String(repeating: "8", count: 32)
		let wk = Data(repeating: 2, count: 32).base64EncodedString()
		BeamioVoiceEphemeral.clearAll()
		guard case .registered = BeamioVoiceEphemeral.enroll(sid: sid, expiresAt: BeamioVoiceEphemeral.now() + 600) else {
			return XCTFail("the registration is made before the lock")
		}
		BeamioPasscodeSession.shared.lockAll(reason: .lock)
		XCTAssertTrue(voiceSigns(sid: sid, wk: wk), "the call key signs the listen while the wallet is locked")
		XCTAssertNil(BeamioPasscodeSession.shared.bundle(eoa: accountA), "no wallet key is available to sign with")
		BeamioVoiceEphemeral.clearAll()
	}

	func testARetainedCallOfAnotherAccountIsNotAdmitted() {
		retainCall(owner: accountA)
		XCTAssertEqual(admitCancel(to: accountB), "session", "the call of account A is not handed to account B")
		XCTAssertNil(admitCancel(to: accountA), "the owner account is still admitted")
	}

	func testIdentityClearStillClearsEverything() {
		retainCall(owner: accountA)
		BeamioVoiceV4CallStage.clear()
		XCTAssertFalse(BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: nowMs()))
	}

	func testAccountSwitchStillClearsEverything() {
		retainCall(owner: accountA)
		XCTAssertTrue(BeamioConetChatModule.callStageClearOnInit(runningEoa: accountA, nextEoa: accountB),
		              "a switch from A to B clears the call stage")
		BeamioVoiceV4CallStage.clear()
		XCTAssertFalse(BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: nowMs()))
	}

	func testMarkEndedAfterDestroyStays() {
		BeamioConetChatModule.setNativeGateForTests(account: accountA, sessionReady: true)
		retainCall(owner: accountA)
		BeamioVoiceV4CallStage.markEnded(callId: callId, sessionId: sessionId)
		BeamioConetChatModule.destroy()
		retainCall(owner: accountA)
		XCTAssertFalse(BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: nowMs()),
		               "a call ended before the lock stays ended")
	}

	func testDestroyThenOutgoingCallStaysPreconnect() {
		BeamioConetChatModule.setNativeGateForTests(account: accountA, sessionReady: true)
		retainCall(owner: accountA)
		BeamioConetChatModule.destroy()
		XCTAssertTrue(BeamioVoiceV4CallStage.isRetainedPreconnect(callId: callId, sessionId: sessionId, nowMs: nowMs()),
		              "the outgoing call is still preconnect after the lock")
	}

	/// Negative control: a retained call past its expiry is not kept by the lock and is not admitted.
	func testNegativeControlExpiredCallIsNotKeptByLock() {
		BeamioConetChatModule.setNativeGateForTests(account: accountA, sessionReady: true)
		BeamioVoiceV4CallStage.retain(callId: callId, sessionId: sessionId, expiresAt: nowMs() - 1, owner: accountA)
		BeamioConetChatModule.destroy()
		XCTAssertFalse(BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: nowMs()))
	}

	/// Negative control: a cancel for another call id is not admitted for the retained call.
	func testNegativeControlOtherCallIdIsNotAdmitted() {
		BeamioConetChatModule.setNativeGateForTests(account: accountA, sessionReady: true)
		retainCall(owner: accountA)
		BeamioConetChatModule.destroy()
		XCTAssertEqual(admitCancel(to: accountA, callId: String(repeating: "7", count: 32)), "session")
	}
}
