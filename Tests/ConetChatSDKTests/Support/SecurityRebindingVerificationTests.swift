import XCTest
import Security
// Pattern for a test that calls a private SDK member: the private import is per file and needs -enable-private-imports
// (set by scripts/run-sdk-ios-tests.sh). Here it reaches BeamioPasscodeKeychainHardware.createSecureEnclaveKey.
@_private(sourceFile: "BeamioPasscodeKeychain.swift") @testable import ConetChatSDK

/// Verifies the Security rebinding in the real package: the SDK's own Keychain calls reach the fake, the Secure Enclave
/// request is refused, the SDK falls back to the Keychain item path, and software keys pass through to the real function.
/// These cases belong to the support layer; they are not part of the 2526-case ledger.
final class SecurityRebindingVerificationTests: SecurityFakeTestCase {
	private let eoa = "0x00000000000000000000000000000000000000c1"

	func testSDKFallbackKeychainPathGoesThroughTheFake() {
		let hw = BeamioPasscodeKeychainHardware(seTagPrefix: "verify.se.", fallbackService: "verify.fallback.")
		XCTAssertTrue(hw.createKey(eoa: eoa), "the fallback item is written through SecItemAdd")
		XCTAssertTrue(hw.hasKey(eoa: eoa), "the item is read back through SecItemCopyMatching")
		XCTAssertEqual(hw.keyState(eoa: eoa), .present)
		XCTAssertGreaterThanOrEqual(SecurityFakeStore.count("add"), 1)
		XCTAssertGreaterThanOrEqual(SecurityFakeStore.count("copy"), 1)
	}

	func testSecureEnclaveRequestIsRefusedAndTheSDKFallsBackCleanly() {
		let hw = BeamioPasscodeKeychainHardware(seTagPrefix: "verify.se.", fallbackService: "verify.fallback.")
		XCTAssertFalse(hw.createSecureEnclaveKey(eoa: eoa), "the Secure Enclave request is refused by the fake")
		XCTAssertEqual(SecurityFakeStore.count("createRandomKey.se"), 1, "SecKeyCreateRandomKey saw the Secure Enclave token")
		XCTAssertTrue(hw.createKey(eoa: eoa), "the fallback path still writes the key")
	}

	func testSoftwareKeyRequestPassesThroughToTheRealFunction() {
		let attrs: [String: Any] = [
			kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
			kSecAttrKeySizeInBits as String: 256,
		]
		var err: Unmanaged<CFError>?
		XCTAssertNotNil(SecKeyCreateRandomKey(attrs as CFDictionary, &err), "a software key is created by the real function")
		XCTAssertEqual(SecurityFakeStore.count("createRandomKey.passthrough"), 1)
	}
}
