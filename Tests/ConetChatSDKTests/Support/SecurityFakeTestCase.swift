import XCTest

/// Base class for tests that run the SDK's Keychain paths against the Security fake (see `SecurityFakes`).
/// setUp installs the rebinding and fails the test when a symbol was not rebound in any image; tearDown restores
/// the real symbols and empties the fake store.
class SecurityFakeTestCase: XCTestCase {
	override func setUp() {
		super.setUp()
		SecurityFakeStore.reset()
		MnemonicSeed.resetDefaultDirectory()
		let counts = SecurityFakes.install()
		for name in SecurityFakes.symbols where (counts[name] ?? 0) == 0 {
			XCTFail("symbol \(name) was not rebound in the test host")
		}
	}

	override func tearDown() {
		SecurityFakes.uninstall()
		SecurityFakeStore.reset()
		MnemonicSeed.resetDefaultDirectory()
		super.tearDown()
	}
}
