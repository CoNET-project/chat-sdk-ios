import XCTest
@testable import ConetChatSDK

final class NativeAccountJudgementTestsIndependent: XCTestCase {
	/// The native answer, reduced to what the mapping reads. `has` is G1 `g1_uninitialized` or G2 `unlocked`/`locked` (with the account key).
	enum Status { case noKey, has, unreadable, notReady }
	/// The mnemonic residue on the native side (`mnemonic:<eoa>`, or the native record): readable, absent, or a read error.
	enum Mnemonic { case readable, absent, error }
	enum Side: Equatable { case has, unknown(String), confirmedNone }

	/// The mapping of Y.107 (final) with Y.108. has: a readable mnemonic or a has-status. unknown: a read error, a storage-derived lock, not ready,
	/// a missing or non-boolean kPresent on no_key (Y.108 第 2 項), or a snapshot not yet known. confirmed_none: no_key, the reads succeeded,
	/// and no recoverable mnemonic. kPresent never blocks onboarding (Y.107 第 4 項), so its value does not change the result.
	static func judge(snapshotUnknown: Bool, status: Status?, kPresent: Bool?, mnemonic: Mnemonic?, readError: Bool = false) -> Side {
		if snapshotUnknown { return .unknown("snapshot_unknown") }
		if status == .has || mnemonic == .readable { return .has }
		if mnemonic == .error || readError { return .unknown("read_error") }
		switch status {
		case .unreadable?, .notReady?:
			return .unknown("unreadable")
		case .noKey?:
			// 25.52Y.155 (c) and (b): a missing or non-boolean kPresent is unknown; kPresent true does not judge no account.
			guard let present = kPresent else { return .unknown("kpresent_missing") }
			if present { return .unknown("kpresent_true") }
			return .confirmedNone
		case .has?:
			return .has
		case nil:
			return .unknown("no_status")
		}
	}

	// MARK: - TS rows of the vector file (inputs as named there)

	func testTS01NoKeyWithKPresentFalseIsConfirmedNone() {
		XCTAssertEqual(Self.judge(snapshotUnknown: false, status: .noKey, kPresent: false, mnemonic: .absent), .confirmedNone)
	}

	func testTS02G1UninitializedIsHas() {
		XCTAssertEqual(Self.judge(snapshotUnknown: false, status: .has, kPresent: nil, mnemonic: nil), .has)
	}

	func testTS03G2UnlockedOrLockedIsHas() {
		XCTAssertEqual(Self.judge(snapshotUnknown: false, status: .has, kPresent: nil, mnemonic: nil), .has)
	}

	func testTS04UnreadableIsUnknownNotOnboarding() {
		XCTAssertEqual(Self.judge(snapshotUnknown: false, status: .unreadable, kPresent: nil, mnemonic: nil), .unknown("unreadable"))
	}

	func testTS05SnapshotUnknownIsUnknown() {
		XCTAssertEqual(Self.judge(snapshotUnknown: true, status: .unreadable, kPresent: nil, mnemonic: nil), .unknown("snapshot_unknown"))
	}

	/// TS-06 (25.52Y.155 (b)): no_key with kPresent true, the read succeeds: unknown, never a confirmed absence. Read from the v2 vector file.
	func testTS06NoKeyWithKPresentTrueIsUnknown() throws {
		let data = try BundledVectorFile.data(resource: "pgp-migration-vectors.v3")
		let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
		let rows = try XCTUnwrap(root["nativeMnemonicTriStateCases"] as? [[String: Any]])
		let row = try XCTUnwrap(rows.first { $0["id"] as? String == "TS-06" })
		let input = try XCTUnwrap(row["input"] as? [String: Any])
		XCTAssertEqual(input["ws"] as? String, "no_key")
		XCTAssertEqual(input["kPresent"] as? Bool, true)
		XCTAssertEqual(row["expect"] as? String, "unknown", "TS-06 expects unknown (Y.155)")
		let side = Self.judge(snapshotUnknown: input["snapshotUnknown"] as? Bool ?? false, status: .noKey,
		                      kPresent: input["kPresent"] as? Bool, mnemonic: nil)
		guard case .unknown = side else { return XCTFail("TS-06: \(side) is not unknown") }
	}

	/// kPresent missing or not a boolean on no_key is unknown (25.52Y.155 (c)); a false kPresent without a copy stays confirmed absent (a).
	func testKPresentMissingOrNonBooleanIsUnknownAndFalseIsConfirmedNone() {
		XCTAssertEqual(Self.judge(snapshotUnknown: false, status: .noKey, kPresent: nil, mnemonic: nil), .unknown("kpresent_missing"))
		XCTAssertEqual(Self.judge(snapshotUnknown: false, status: .noKey, kPresent: false, mnemonic: nil), .confirmedNone)
	}

	func testTS07MnemonicReadableWithoutKeyIsHas() {
		XCTAssertEqual(Self.judge(snapshotUnknown: false, status: .noKey, kPresent: false, mnemonic: .readable), .has)
	}

	/// The residue rows give no walletStatus; the model takes no_key with kPresent false, the state of a device with no key record.
	func testTS08CommitOnlyResidueIsConfirmedNone() {
		XCTAssertEqual(Self.judge(snapshotUnknown: false, status: .noKey, kPresent: false, mnemonic: .absent, readError: false), .confirmedNone)
	}

	func testTS09NothingLeftIsConfirmedNone() {
		XCTAssertEqual(Self.judge(snapshotUnknown: false, status: .noKey, kPresent: false, mnemonic: .absent, readError: false), .confirmedNone)
	}

	func testTS10MnemonicReadErrorIsUnknown() {
		XCTAssertEqual(Self.judge(snapshotUnknown: false, status: .noKey, kPresent: false, mnemonic: .error), .unknown("read_error"))
	}

	/// Y.108 第 2 項: a no_key answer whose kPresent is missing is unknown, never confirmed_none.
	func testNoKeyWithoutKPresentIsUnknown() {
		XCTAssertEqual(Self.judge(snapshotUnknown: false, status: .noKey, kPresent: nil, mnemonic: .absent), .unknown("kpresent_missing"))
	}

	// MARK: - kPresent on the SDK's G0 identityPublic answer (25.52Y.90 第 1, 3, 4 項)

	/// The field is added only with the capability pair declared. Without it the answer is the plain no_key ack, as before.
	func testKPresentIsOmittedWhilePairNotDeclared() {
		let body: [String: Any] = ["type": "identityPublic", "reqId": 7]
		let answer = BeamioConetChatModule.identityPublicNoKeyAnswer(body, declared: false)
		XCTAssertEqual(answer?["error"] as? String, "no_key")
		XCTAssertEqual(answer?["ok"] as? Bool, false)
		XCTAssertNil(answer?["kPresent"], "identity.kpresent.v1 is not declared: no kPresent")
	}

	// MARK: - walletStatus through the SDK entry (ro35 row 28)

	private func walletStatusResult(reqId: Int) -> [String: Any]? {
		var events: [[String: Any]] = []
		BeamioConetChatModule.handleCommand(["type": "walletStatus", "reqId": reqId]) { payload in
			if let event = payload["event"] as? [String: Any] { events.append(event) }
		}
		let drained = expectation(description: "main queue drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 2)
		return (events.first { $0["reqId"] as? Int == reqId })?["result"] as? [String: Any]
	}

	/// ro35 row 28 (25.52Y.39 第 9 項 (b)): a walletStatus read failure answers unreadable and never locked. The phrase is valid, so only the failed read
	/// decides it. The record is not deleted.
	func testWalletStatusReadFailureIsUnreadableNotLocked() {
		NativeAccountPointerIsolation.begin()
		let eoa = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
		let keyBytes = Data(repeating: 0x11, count: 32)
		let savedStore = BeamioNativeWallet.keyStore
		let failing = KeyAccountLevelCheckTests.OwnerStore()
		failing.keys[eoa] = keyBytes
		failing.unreadable = [eoa]
		failing.mnemonicStates[eoa] = .valid
		BeamioNativeWallet.keyStore = failing
		BeamioNativeAccountPointer.set(eoa)
		BeamioConetChatSignBroker.setSignerEoa(eoa)
		BeamioConetChatModule.setNativeGateForTests(account: eoa, sessionReady: true)
		defer {
			BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
			BeamioConetChatSignBroker.clearSigner()
			BeamioNativeWallet.keyStore = savedStore
			NativeAccountPointerIsolation.end()
		}
		let result = walletStatusResult(reqId: 9500)
		XCTAssertEqual(result?["status"] as? String, "not_ready", "\(String(describing: result))")
		XCTAssertEqual(result?["notReadyReason"] as? String, "unreadable", "a read failure is unreadable")
		XCTAssertNotEqual(result?["status"] as? String, "locked", "a read failure is never reported as locked")
		XCTAssertEqual(failing.keys[eoa], keyBytes, "the record is not deleted")
	}

	/// An invalid reqId is not answered (no event), as before.
	func testAnInvalidReqIdGivesNoAnswer() {
		XCTAssertNil(BeamioConetChatModule.identityPublicNoKeyAnswer(["type": "identityPublic", "reqId": NSNull()], declared: true))
	}
}
