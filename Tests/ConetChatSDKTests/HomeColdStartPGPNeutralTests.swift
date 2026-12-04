#if BEAMIO_TEST_HOOKS
import XCTest
@testable import ConetChatSDK

/// Protocol 3 (P-G, T13): while the first-identity run of an account holds the write slot, a page's restore gets a neutral busy answer, never a
/// terminal `not_ready`. Synthetic account only; no chain, no server, no keychain outside the memory store.
final class HomeColdStartPGPNeutralTests: XCTestCase {
	private let eoa = "0x00000000000000000000000000000000000000c3"

	/// T13: the run holds the write slot; the page's restore writes nothing and answers `busy` (state `undetermined`), not `not_ready`.
	func testT13RestoreWhileTheRunHoldsTheWriteSlotIsBusyNotNotReady() {
		XCTAssertTrue(BeamioPGPIdentityCreate.beginWrite(eoa: eoa))
		defer { BeamioPGPIdentityCreate.endWrite(eoa: eoa) }
		let result = BeamioPGPRestoreCommands.writeLocal(eoa: eoa, evaluation: BeamioPGPRestoreCommands.retry())
		XCTAssertEqual(result.code, "busy")
		XCTAssertEqual(result.state, "undetermined")
		XCTAssertNotEqual(result.code, "not_ready")
	}
}
#endif
