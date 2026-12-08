import XCTest
@testable import ConetChatSDK

/// J70 Q1: the bridge sends no failureClass for a corrupt, undecryptable or invalid backup. The page reads a missing class on a
/// failed state as the generic failure row (nativePgpRestore.ts:96, 100, 103). The fine name stays inside the SDK for the
/// first-identity coordinator only.
final class FailureClassOmissionTests: XCTestCase {

	func testAuthenticationFailureSendsNoFailureClassButKeepsItsCode() {
		let evaluation = BeamioPGPRestoreCommands.failedInternal("authentication_failed", code: "pgp_backup_undecryptable")
		let result = BeamioPGPRestoreCommands.evaluationResult(evaluation)
		// add1 / J751: a failed restore answers the 无数据 values; the class stays internal.
		XCTAssertEqual(result["state"] as? String, "undetermined")
		XCTAssertFalse(result.keys.contains("failureClass"), "the bridge carries no class key (omitted, J70 Q1)")
		XCTAssertEqual(result["code"] as? String, "not_ready")
		XCTAssertNil(result["uiKey"] as? String)
		XCTAssertNil(evaluation.failureClass)
		XCTAssertEqual(evaluation.internalFailure, "authentication_failed")
	}

	func testInvalidPrivateSendsNoFailureClassButKeepsItsCode() {
		let evaluation = BeamioPGPRestoreCommands.failedInternal("invalid_private", code: "pgp_backup_invalid")
		let result = BeamioPGPRestoreCommands.evaluationResult(evaluation)
		XCTAssertFalse(result.keys.contains("failureClass"))
		XCTAssertEqual(result["state"] as? String, "undetermined")
		XCTAssertEqual(result["code"] as? String, "not_ready")
		XCTAssertEqual(evaluation.internalFailure, "invalid_private")
	}

	/// F5 (J751 / J769): no failureClass key on any restore result, the fine class stays inside the SDK as internalFailure.
	func testBackupMissingKeepsItsClassInternalAndSendsNoKey() {
		let evaluation = BeamioPGPRestoreCommands.failed("backup_missing", code: "pgp_backup_missing")
		let result = BeamioPGPRestoreCommands.evaluationResult(evaluation)
		XCTAssertFalse(result.keys.contains("failureClass"), "F5: no failureClass key")
		XCTAssertEqual(evaluation.internalFailure, "backup_missing")
		XCTAssertNil(evaluation.failureClass)
	}
}
