import Foundation
@testable import ConetChatSDK

/// PY.18 (r3rz): a creation page opens only when the creation admission holds. The tests that open it run with a device state that admits it:
/// the legacy store confirmed empty, no latched write failure. The pointer, the native key and the page copies are cleared by each test's own isolation.
///
/// TK replacement (stage 2, batch 1): `BeamioShellRecord.testDeviceOverride` was removed from Sources in 182da35. The admitting state is written
/// into the production device store (`BeamioShellRecord.productionDevice`) by `install` and again by `remove`, so each install starts from the same state.
///
/// Fidelity change (project condition, stage 2 batch 2): at 5b38b38 the override was an in-memory `Device` that lived only for the test and was dropped by
/// `remove`. Now the state is the production file store under Application Support, so it persists in the simulator sandbox between runs; `remove` leaves
/// the admitting state in that file (the pre-test content is not restored). Only the simulator may run this: a device build does not compile.
/// Every caller calls `install` in setUp (or setUpWithError) and `remove` in tearDown; checked for all 20 callers at stage 2 batch 2.
#if os(iOS) && !targetEnvironment(simulator)
#error("AdmittedCreationDevice is a simulator-only test replacement (it writes the production device-state file).")
#endif

enum AdmittedCreationDevice {
	private static var savedKeyStore: BeamioChatWalletKeyStoring?

	private static var admittingState: BeamioShellRecord.DeviceState {
		BeamioShellRecord.DeviceState(accountEstablished: false, legacyUnreadable: false, legacyConfirmedAbsent: true, legacyFound: false)
	}

	/// Also an empty native key store: the keychain of a device (or a simulator) keeps keys of earlier runs, which would refuse the admission.
	static func install() {
		BeamioShellRecord.productionDevice.update { $0 = admittingState }
		BeamioShellRecord.setLegacyReportWriteFailed(false)
		savedKeyStore = BeamioNativeWallet.keyStore
		BeamioNativeWallet.keyStore = MemoryNativeKeyStore()
	}

	static func remove() {
		BeamioShellRecord.productionDevice.update { $0 = admittingState }
		BeamioNativeWallet.keyStore = savedKeyStore ?? BeamioPasscodeWalletStore.standard
		savedKeyStore = nil
	}
}
