import Foundation
@testable import ConetChatSDK

/// PY.18 (r3rz): a creation page opens only when the creation admission holds. The tests that open it run with a device state that admits it:
/// the legacy store confirmed empty, no latched write failure. The pointer, the native key and the page copies are cleared by each test's own isolation.
///
/// TK replacement (stage 2, batch 1): `BeamioShellRecord.testDeviceOverride` was removed from Sources in 182da35. The admitting state is written
/// into the production device store (`BeamioShellRecord.productionDevice`) by `install` and again by `remove`, so each install starts from the same state.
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
