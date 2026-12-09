@_private(sourceFile: "BeamioConetChatModule.swift") @testable import ConetChatSDK

/// Test-target seams for the chat module: the state they set is private in the product file, so this helper uses a private import.
extension BeamioConetChatModule {
	/// Test seam: sets the device record account and whether this session has completed `init`.
	/// `synced`: true sets this run's account as an accepted `pwaWalletSync` does (the gate passes); false leaves the run unsynced with only the persistent pointer.
	static func setNativeGateForTests(account: String?, sessionReady: Bool, synced: Bool = true) {
		accountCreateLock.lock()
		finishedAccountCreateKeys.removeAll()
		accountCreateLock.unlock()
		if let account { BeamioNativeAccountPointer.set(account) } else { BeamioNativeAccountPointer.clear() }
		if let account, synced { BeamioNativeAccountPointer.acceptRun(account) } else { BeamioNativeAccountPointer.dropRun() }
		lock.lock()
		if let account, sessionReady {
			let s = Session()
			s.eoa = account.lowercased()
			s.ready = true
			drainHistoryWaits()
			session = s
		} else {
			session = nil
		}
		lock.unlock()
	}

	/// The session now current, for the tests of the listen guard and the call-key entry.
	static func currentSessionForTests() -> Session? { currentSession() }
}
