import XCTest
@testable import ConetChatSDK

final class BackupDisplayTestsIndependent: XCTestCase {
	private let account = "0x00000000000000000000000000000000000000a1"
	private var savedStore: BeamioChatWalletKeyStoring?

	override func setUpWithError() throws {
		try super.setUpWithError()
		let probe = "0x00000000000000000000000000000000000000f1"
		let writable = BeamioRecoveryBackupFlag.confirmRecoveryBackup(eoa: probe)
		BeamioRecoveryBackupFlag.clear(eoa: probe)
		try XCTSkipUnless(writable, "the Keychain cannot be written in this test host (errSecMissingEntitlement, -34018)")
		BeamioRecoveryBackupFlag.clear(eoa: account)
		savedStore = BeamioNativeWallet.keyStore
	}

	override func tearDown() {
		BeamioRecoveryBackupFlag.clear(eoa: account)
		BeamioNativeWallet.keyStore = savedStore ?? BeamioPasscodeWalletStore.standard
		super.tearDown()
	}

	/// Confirm sets the flag, per account.
	func testConfirmSetsTheFlagForTheAccount() {
		XCTAssertFalse(BeamioRecoveryBackupFlag.isRecoveryBackupConfirmed(eoa: account))
		XCTAssertTrue(BeamioRecoveryBackupFlag.confirmRecoveryBackup(eoa: account))
		XCTAssertTrue(BeamioRecoveryBackupFlag.isRecoveryBackupConfirmed(eoa: account))
		XCTAssertFalse(BeamioRecoveryBackupFlag.isRecoveryBackupConfirmed(eoa: "0x00000000000000000000000000000000000000a2"))
	}
}
