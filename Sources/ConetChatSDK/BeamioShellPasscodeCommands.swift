import Foundation

/// Helpers retained after the shell passcode bridge commands were retired (Peter J246 / D74续6).
/// The five write commands (`passcodeProvision`, `passcodeUnlock`, `passcodeChange`, `passcodeDisable`,
/// `nativeRepairProvide`) are no longer registered; the bridge answers `unknown_command`.
/// `nativeIdentityCheck` stays: public-address match only, no Keychain passcode read or write.
public enum BeamioShellPasscodeCommands {
	/// Empty: the five write commands are retired. Kept so call sites that once gated on this set compile.
	public static let names: Set<String> = []

	/// Fields that other commands must not carry (legacy refusal path; Module no longer routes write commands here).
	static let credentialFields: Set<String> = ["phrase", "passcode", "oldPasscode", "newPasscode"]

	/// Allowed fields for `nativeIdentityCheck` only.
	static let allowedFields: [String: Set<String>] = [
		"nativeIdentityCheck": ["type", "reqId", "eoa"],
	]

	static let pageReqIdRange: Range<Int> = 7_000_000_000_000 ..< 7_500_000_000_000

	/// First protocol credential field that a non-passcode command carries, or nil. Names only.
	static func strayCredentialField(type: String, body: [String: Any]) -> String? {
		guard type != "nativeIdentityCheck" else { return nil }
		return credentialFields.sorted().first { body[$0] != nil }
	}

#if BEAMIO_TEST_HOOKS
	/// Test hook: no-op (repair pending state removed with the write commands).
	static func resetForTests() {}
#endif

	/// Answers `nativeIdentityCheck` only. Other types are ignored (caller must not dispatch them here).
	static func handle(_ body: [String: Any], emit: @escaping ([String: Any]) -> Void) {
		let type = String(body["type"] as? String ?? "")
		guard type == "nativeIdentityCheck", let allowed = allowedFields[type] else { return }
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else {
			emit(BeamioChatRouteRegister.ackEnvelope(reqId: NSNull(), result: nil, error: "bad_request"))
			return
		}
		func fail(_ code: String) {
			emit(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: code))
		}
		if body.keys.contains(where: { BeamioConetChatModule.pageCredentialFields.contains($0) }) {
			fail("key_over_bridge_refused")
			return
		}
		if body.keys.contains(where: { !allowed.contains($0) }) {
			fail("bad_request")
			return
		}
		guard let reqInt = echo as? Int, pageReqIdRange.contains(reqInt),
		      let eoaRaw = body["eoa"] as? String, let eoa = normalizedEoa(eoaRaw) else {
			fail("bad_request")
			return
		}
		switch nativeIdentityMatch(eoa: eoa) {
		case .some(let match):
			emit(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: ["match": match], error: nil))
		case .none:
			fail("not_ready")
		}
	}

	/// The address the unlocked native key derives, compared with `eoa`. nil while the native session is not unlocked (or cannot be read).
	static func nativeIdentityMatch(eoa: String) -> Bool? {
		guard case .value(let pointed) = BeamioNativeAccountPointer.read() else { return nil }
		let session = BeamioPasscodeSession.shared
		var key: [UInt8]
		switch session.appState(eoa: pointed) {
		case .unlocked:
			guard let bundle = session.bundle(eoa: pointed) else { return nil }
			key = [UInt8](bundle)
		case .noPasscode:
			guard let data = BeamioNativeWallet.keyStore.read(eoa: pointed) else { return nil }
			key = [UInt8](data)
		default:
			return nil
		}
		defer { BeamioNativeWallet.wipe(&key) }
		guard let derived = BeamioNativeEthSigner.address(privateKey: key)?.lowercased() else { return nil }
		return derived == eoa
	}

	static var callMismatchEffective = true
	static var callMismatchCode: String { callMismatchEffective ? "call_mismatch" : "bad_request" }

	/// A call id: 8 to 128 characters of letters, digits, `_` and `-`.
	static func validCallId(_ raw: Any?) -> String? {
		guard let text = raw as? String, (8 ... 128).contains(text.utf8.count),
		      text.utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x41 && $0 <= 0x5A) || ($0 >= 0x61 && $0 <= 0x7A) || $0 == 0x5F || $0 == 0x2D })
		else { return nil }
		return text
	}

	static func normalizedEoa(_ raw: String) -> String? {
		let lower = raw.lowercased()
		guard lower.hasPrefix("0x"), lower.utf8.count == 42, lower.dropFirst(2).allSatisfy({ $0.isHexDigit }) else { return nil }
		return lower
	}
}

/// Device-bound mnemonic header. Not a bridge command: the session still reads and writes this item after the six passcode commands retired.
enum BeamioShellMnemonicItem {
	static func header(eoa: String) -> Data {
		Data("{\"eoa\":\"\(eoa.lowercased())\",\"mode\":\"passcode\",\"v\":3}".utf8)
	}

	/// True when `data` is the header of `owner`. It carries no blob.
	static func isHeader(_ data: Data, owner: String) -> Bool {
		guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return false }
		return obj["mode"] as? String == "passcode" && obj["eoa"] as? String == owner.lowercased() && (obj["v"] as? Int) == 3 && obj["blob"] == nil
	}

	/// After a passcode record is written: the item becomes the header. A failure is not a failure of the write: the old item is still readable and the
	/// new record is valid, so both are consistent and the next start repeats this step (§7.4 step 5).
	static func migrate(eoa: String) {
		guard let store = BeamioNativeWallet.keyStore as? BeamioPasscodeWalletStore else { return }
		_ = store.writeMnemonicHeader(eoa: eoa)
	}

	/// Puts the phrase back into the device-bound item (disable). True only when it reads back as written. A store without items has nothing to restore.
	static func restoreDeviceBound(eoa: String, phrase: Data) -> Bool {
		guard let store = BeamioNativeWallet.keyStore as? BeamioPasscodeWalletStore else { return true }
		return store.writeDeviceBoundMnemonic(eoa: eoa, phrase: phrase)
	}
}
