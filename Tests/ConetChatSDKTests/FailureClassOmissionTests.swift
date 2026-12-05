import XCTest
@testable import ConetChatSDK

/// J70 Q1: the bridge sends no failureClass for a corrupt, undecryptable or invalid backup. The page reads a missing class on a
/// failed state as the generic failure row (nativePgpRestore.ts:96, 100, 103). The fine name stays inside the SDK for the
/// first-identity coordinator only.
final class FailureClassOmissionTests: XCTestCase {

	func testAuthenticationFailureSendsNoFailureClassButKeepsItsCode() {
		let evaluation = BeamioPGPRestoreCommands.failedInternal("authentication_failed", code: "pgp_backup_undecryptable")
		let result = BeamioPGPRestoreCommands.evaluationResult(evaluation)
		XCTAssertEqual(result["state"] as? String, "failed")
		XCTAssertFalse(result.keys.contains("failureClass"), "the bridge carries no class key (omitted, J70 Q1)")
		XCTAssertEqual(result["code"] as? String, "pgp_backup_undecryptable")
		XCTAssertNil(evaluation.failureClass)
		XCTAssertEqual(evaluation.internalFailure, "authentication_failed")
	}

	func testInvalidPrivateSendsNoFailureClassButKeepsItsCode() {
		let evaluation = BeamioPGPRestoreCommands.failedInternal("invalid_private", code: "pgp_backup_invalid")
		let result = BeamioPGPRestoreCommands.evaluationResult(evaluation)
		XCTAssertFalse(result.keys.contains("failureClass"))
		XCTAssertEqual(result["code"] as? String, "pgp_backup_invalid")
		XCTAssertEqual(evaluation.internalFailure, "invalid_private")
	}

	func testBackupMissingStillSendsItsClass() {
		let evaluation = BeamioPGPRestoreCommands.failed("backup_missing", code: "pgp_backup_missing")
		let result = BeamioPGPRestoreCommands.evaluationResult(evaluation)
		XCTAssertEqual(result["failureClass"] as? String, "backup_missing")
		XCTAssertNil(evaluation.internalFailure)
	}
}
