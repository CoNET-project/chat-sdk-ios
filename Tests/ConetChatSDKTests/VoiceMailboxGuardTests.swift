import XCTest
@testable import ConetChatSDK

/// The voice guard of the signed chat mailbox (v109 section 122): every entry refuses a voice name that is not a pre-connection control message, and every
/// media field. Synthetic data only.
final class VoiceMailboxGuardTests: XCTestCase {
	private typealias Guard = BeamioVoiceMailboxGuard

	private func line(_ inner: [String: Any]) -> String {
		let text = String(data: try! JSONSerialization.data(withJSONObject: inner, options: [.sortedKeys]), encoding: .utf8)!
		return String(data: try! JSONSerialization.data(withJSONObject: ["timestamp": 1, "text": text, "from": "0x01", "signMessage": "0x00"], options: [.sortedKeys]), encoding: .utf8)!
	}

	func testTheControlMessagesOfTheTableAreLetThroughAsChatLines() {
		let wireURL = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Resources/voice-v4/vectors/wire/offer-accept.json")
		let wire = try! JSONSerialization.jsonObject(with: Data(contentsOf: wireURL)) as! [String: Any]
		for (type, key) in [("voice_call_offer_v1","offer"),("voice_call_accept_v1","accept")] {
			XCTAssertFalse(Guard.refusesChatText(line(wire[key] as! [String: Any])), type)
		}
		for type in Guard.allowedChatTypes.subtracting(["voice_call_offer_v1","voice_call_accept_v1"]) {
			var signal: [String: Any] = ["type":type,"proto":4,"callId":String(repeating:"a",count:32),
				"sessionId":String(repeating:"b",count:32),"from":"0x" + String(repeating:"1",count:40),
				"to":"0x" + String(repeating:"2",count:40),"createdAt":1000,"expiresAt":2000,"timestamp":1000]
			if type == "voice_call_reject_v1" { signal["reason"] = "declined" }
			if type == "voice_call_timeout_v1" { signal["reason"] = "timeout" }
			XCTAssertFalse(Guard.refusesChatText(line(signal)), type)
		}
		XCTAssertFalse(Guard.refusesChatText("hello"), "an ordinary text")
		XCTAssertFalse(Guard.refusesChatText(line(["type": "chat", "text": "voice mail is nice"])), "the word in a text is not a name")
		XCTAssertFalse(Guard.refusesChatText(""))
	}

	private let manifest: [String: Any] = ["type": "voice_message_v1", "key": "AAECAwQFBgcICQoLDA0ODw==", "iv": "AAECAwQFBgcICQoL", "mime": "audio/mp4", "durationMs": 4200, "sizeBytes": 31337,
	                                         "fragmentHash": "0x" + String(repeating: "ab", count: 32)]

	// MARK: - the entries

	private final class KeyStore: BeamioChatWalletKeyStoring {
		var keys: [String: Data] = [:]
		func write(eoa: String, key: Data) -> Bool { keys[eoa.lowercased()] = key; return true }
		func read(eoa: String) -> Data? { keys[eoa.lowercased()] }
		func enumerateKeyOwners() -> [String]? { Array(keys.keys) }
		func delete(eoa: String) { keys[eoa.lowercased()] = nil }
		// Since the mnemonic ownership rule (Y.163 items 31 and 32) the account check lists mnemonic items; this double holds each key's account as a valid one.
		func enumerateMnemonicCreations() -> [BeamioChatKeyCreation]? { enumerateKeyOwners()?.map { BeamioChatKeyCreation(owner: $0, created: nil) } }
		func mnemonicAccountState(owner: String) -> BeamioMnemonicAccountState { (enumerateKeyOwners() ?? []).contains { $0.lowercased() == owner.lowercased() } ? .valid : .absent }
		func migrationMarkerExists(eoa: String) -> Bool { false }
		func setMigrationMarker(eoa: String) -> Bool { true }
	}

	private func answer(_ body: [String: Any]) -> [String: Any]? {
		var ack: [String: Any]?
		let done = expectation(description: "ack")
		BeamioConetChatModule.handleCommand(body) { out in
			let event = (out["event"] as? [String: Any]) ?? out
			if event["type"] as? String == "ack", ack == nil { ack = event; done.fulfill() }
		}
		wait(for: [done], timeout: 10)
		return ack
	}

	func testEveryMailboxEntryAnswersNotSupported() {
		NativeAccountPointerIsolation.begin()
		let saved = BeamioNativeWallet.keyStore
		defer { BeamioNativeWallet.keyStore = saved; NativeAccountPointerIsolation.end() }
		let key = [UInt8](repeating: 0x11, count: 32)
		let account = BeamioNativeEthSigner.address(privateKey: key)!.lowercased()
		let store = KeyStore()
		_ = store.write(eoa: account, key: Data(key))
		BeamioNativeWallet.keyStore = store
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: true)
		XCTAssertEqual(BeamioConetChatModule.nativeGate(), .g2)
		let router = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----"
		var n = 900
		func send(_ fields: [String: Any]) -> [String: Any]? { n += 1; var b = fields; b["reqId"] = n; return answer(b) }
		let media = ["type": "voice_frame_v1", "callId": "c", "frame": "x"] as [String: Any]
		let mediaText = String(data: try! JSONSerialization.data(withJSONObject: media), encoding: .utf8)!
		let cases: [(String, [String: Any])] = [
			("send", ["type": "send", "to": ["routerArmoredPublicKey": router], "payload": line(media)]),
			("send bare", ["type": "send", "to": ["routerArmoredPublicKey": router], "payload": mediaText]),
			("sendGroup", ["type": "sendGroup", "request": ["roster": ["members": []], "body": line(media)]]),
			("mailboxCommand voice_", ["type": "mailboxCommand", "routerArmoredPublicKey": router, "command": ["command": "voice_uplink", "payload": "AAAA"]]),
			("mailboxCommand case", ["type": "mailboxCommand", "routerArmoredPublicKey": router, "command": ["command": "VOICE_OFFER_FETCH"]]),
			("mailboxCommand media", ["type": "mailboxCommand", "routerArmoredPublicKey": router, "command": ["command": "x", "blob": "A"]]),
			("ownMailboxCommand", ["type": "ownMailboxCommand", "command": ["command": "voice_offer_store"]]),
		]
		for (label, body) in cases {
			let ack = send(body)
			XCTAssertEqual(ack?["ok"] as? Bool, false, label)
			XCTAssertEqual(ack?["error"] as? String, "not_supported", label)
		}
	}
}
