import XCTest
@testable import ConetChatSDK

/// The pre-connect reject prepared by the SDK for the host. The inbound offer is the shared wire vector (its signatures and channel
/// digests are fixed); the caller's chain record is the mock chain. The caller's temporary private key comes from the shared
/// cross-language vector, so the sealed reject is opened here with the key the caller would hold. Test only: no real node.
final class VoiceV4PreconnectRejectTests: XCTestCase {
	private let local = "0x1563915e194d8cfba1943570603f7606a3115508"
	private let caller = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
	/// The offer's createdAt, in seconds. The offer is valid from here until its expiry.
	private let fixedNow = Date(timeIntervalSince1970: 1_796_256_000)
	private let createdMs: Int64 = 1_796_256_000_000
	private let expiresMs: Int64 = 1_796_256_900_000

	private let chain = CallKeyChainMock()
	private var savedTransport: (URL, Data) -> Result<Data, Error> = { _, _ in .failure(AddressPGPChain.ReadError.unconfigured) }
	private var callerKey = CallKeySynthetic.singleSubkeyKey()
	private var nodeWatch: BeamioGuardianNodeWatch!

	override func setUp() {
		super.setUp()
		nodeWatch = VoiceV4R7RelayFixture.install((try? VoiceV4R7RelayFixture.infrastructureNodes()) ?? [])
		savedTransport = AddressPGPChain.transport
		BeamioCallerKeyJudge.forgetVerdicts()
		_ = BeamioCallKeyStore.remove(eoa: local)
		_ = BeamioCallKeyStore.remove(eoa: caller)
		callerKey = CallKeySynthetic.singleSubkeyKey()
		chain.exists = true
		chain.keyID = String(callerKey.subkeyFp.suffix(16)).uppercased()
		chain.armor = callerKey.armor
		chain.readable = true
		chain.routeArmor = CallKeySynthetic.routeArmorText
		chain.install()
	}

	override func tearDown() {
		AddressPGPChain.transport = savedTransport
		BeamioCallerKeyJudge.forgetVerdicts()
		_ = BeamioCallKeyStore.remove(eoa: local)
		_ = BeamioCallKeyStore.remove(eoa: caller)
		BeamioNativeAccountPointer.clear()
		nodeWatch = nil
		super.tearDown()
	}

	// MARK: - Fixtures

	/// A bundled vector, e.g. "wire/offer-accept.json". Read from the test bundle (not from the source path, which the test host cannot read).
	private func vector(_ relativePath: String) throws -> [String: Any] {
		let resource = (relativePath as NSString).deletingPathExtension
		let name = (resource as NSString).lastPathComponent
		let dir = "voice-v4/vectors/" + (resource as NSString).deletingLastPathComponent
		let url = try XCTUnwrap(
			Bundle.module.url(forResource: name, withExtension: "json", subdirectory: dir),
			"bundled \(dir)/\(name).json"
		)
		return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
	}

	/// The offer of the shared wire vector.
	private func sharedOffer() throws -> [String: Any] {
		let wire = try vector("wire/offer-accept.json")
		return try XCTUnwrap(wire["offer"] as? [String: Any])
	}

	/// The caller's temporary private key for the `cv` channel, from the shared cross-language vector. Its fingerprint must be the offer's `cv.tempPgpFpr`.
	private func callerChannelPrivateKey(offer: [String: Any]) throws -> String {
		let cases = try XCTUnwrap(try vector("ephemeral/pgp-cross-language.json")["cases"] as? [[String: Any]])
		let cv = try XCTUnwrap(cases.first { $0["role"] as? String == "cv" })
		let cvChannel = try XCTUnwrap(offer["cv"] as? [String: Any])
		XCTAssertEqual(cv["fingerprint"] as? String, cvChannel["tempPgpFpr"] as? String)
		return try XCTUnwrap(cv["privateKey"] as? String)
	}

	/// Opens the sealed text with the caller's channel key and returns the inner JSON object, or nil when it does not decrypt.
	private func open(_ text: String, privateArmor: String) -> [String: Any]? {
		guard case .plain(let data) = BeamioPGPNative.decryptArmoredText(privateArmor: privateArmor, armoredMessage: text) else { return nil }
		return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
	}

	/// Runs the preparation with the given account and clock, waits for the completion, and checks it ran on the main queue.
	private func prepare(
		offer: [String: Any], reason: String = "declined", account: String? = nil, now: Date? = nil
	) -> VoiceV4PreparedReject? {
		let done = expectation(description: "prepared")
		var result: VoiceV4PreparedReject?
		BeamioConetChatModule.preparePreconnectReject(offer: offer, reason: reason, local: account ?? local, now: now ?? fixedNow,
			verifier: VoiceV4R7RelayFixture.verifier(nodeWatch)) { value in
			XCTAssertTrue(Thread.isMainThread, "the completion must run on the main queue")
			result = value
			done.fulfill()
		}
		wait(for: [done], timeout: 20)
		return result
	}

	// MARK: - Passing judgement

	func testAcceptedOfferSealsTheTenKeyDeclinedRejectToTheCallerChannelKey() throws {
		let offer = try sharedOffer()
		let prepared = try XCTUnwrap(prepare(offer: offer))

		XCTAssertEqual(prepared.localEoa, local)
		// The chain-route decoder (BeamioOwnRouteCheck.decodeSearchKeyResult) trims the armor, so the route is compared in that form.
		XCTAssertEqual(prepared.callerRoute, CallKeySynthetic.routeArmorText.trimmingCharacters(in: .whitespacesAndNewlines))
		XCTAssertEqual(prepared.callerUserPgp, callerKey.armor)

		let inner = try XCTUnwrap(open(prepared.text, privateArmor: try callerChannelPrivateKey(offer: offer)))
		XCTAssertEqual(Set(inner.keys), ["type", "proto", "callId", "sessionId", "from", "to", "createdAt", "expiresAt", "timestamp", "reason"])
		XCTAssertEqual(inner["type"] as? String, "voice_call_reject_v1")
		XCTAssertEqual(inner["proto"] as? Int, 4)
		XCTAssertEqual(inner["callId"] as? String, offer["callId"] as? String)
		XCTAssertEqual(inner["sessionId"] as? String, offer["sessionId"] as? String)
		XCTAssertEqual(inner["from"] as? String, local)
		XCTAssertEqual(inner["to"] as? String, caller)
		XCTAssertEqual((inner["createdAt"] as? NSNumber)?.int64Value, createdMs)
		XCTAssertEqual((inner["expiresAt"] as? NSNumber)?.int64Value, expiresMs)
		XCTAssertEqual((inner["timestamp"] as? NSNumber)?.int64Value, createdMs)
		XCTAssertEqual(inner["reason"] as? String, "declined")
	}

	func testTheSealedRejectPassesTheCallerSideAdmission() throws {
		let offer = try sharedOffer()
		let prepared = try XCTUnwrap(prepare(offer: offer))
		let inner = try XCTUnwrap(open(prepared.text, privateArmor: try callerChannelPrivateKey(offer: offer)))
		XCTAssertTrue(BeamioVoiceV4.preconnectControlValid(inner, authenticatedFrom: local, localEoa: caller, nowMs: createdMs))
	}

	func testBusyReasonIsSealedWithBusyAndPassesTheCallerSideAdmission() throws {
		let offer = try sharedOffer()
		let prepared = try XCTUnwrap(prepare(offer: offer, reason: "busy"))
		let inner = try XCTUnwrap(open(prepared.text, privateArmor: try callerChannelPrivateKey(offer: offer)))
		XCTAssertEqual(inner["reason"] as? String, "busy")
		XCTAssertTrue(BeamioVoiceV4.preconnectControlValid(inner, authenticatedFrom: local, localEoa: caller, nowMs: createdMs))
	}

	func testTheSealedTextDoesNotOpenWithTheOtherChannelKey() throws {
		let offer = try sharedOffer()
		let prepared = try XCTUnwrap(prepare(offer: offer))
		let otherKey = try otherChannelPrivateKey()
		XCTAssertNil(open(prepared.text, privateArmor: otherKey))
	}

	/// The `cV` channel private key of the same vector: the reject is sealed to `cv` only.
	private func otherChannelPrivateKey() throws -> String {
		let cases = try XCTUnwrap(try vector("ephemeral/pgp-cross-language.json")["cases"] as? [[String: Any]])
		return try XCTUnwrap(cases.first { $0["role"] as? String == "cV" }?["privateKey"] as? String)
	}

	// MARK: - Nothing is prepared

	func testDenyMismatchPreparesNothing() throws {
		chain.exists = false
		let offer = try sharedOffer()
		XCTAssertNil(prepare(offer: offer))
	}

	/// A mismatch first found by the preparation is told to the shell, once, like one found by any other round.
	func testADenyFoundByThePreparationIsAnnouncedOnce() throws {
		let saved = BeamioConetChatModule.callKeyVerdictObserver
		defer { BeamioConetChatModule.callKeyVerdictObserver = saved }
		var heard: [String] = []
		BeamioConetChatModule.callKeyVerdictObserver = { _, _, _, verdict in heard.append(verdict) }
		chain.exists = false
		let offer = try sharedOffer()
		XCTAssertNil(prepare(offer: offer))
		XCTAssertNil(prepare(offer: offer))
		let done = expectation(description: "main queue drained")
		DispatchQueue.main.async { done.fulfill() }
		wait(for: [done], timeout: 5)
		XCTAssertEqual(heard, ["deny_mismatch"])
	}

	func testUnconfirmedPreparesNothing() throws {
		chain.readable = false
		let offer = try sharedOffer()
		XCTAssertNil(prepare(offer: offer))
	}

	func testAnEmptyCallerRouteIsUnconfirmedAndPreparesNothing() throws {
		chain.routeArmor = nil
		let offer = try sharedOffer()
		XCTAssertNil(prepare(offer: offer))
	}

	func testAnOfferAddressedToAnotherAccountPreparesNothing() throws {
		let offer = try sharedOffer()
		XCTAssertNil(prepare(offer: offer, account: "0x3333333333333333333333333333333333333333"))
	}

	func testAnEmptyAccountPreparesNothing() throws {
		let offer = try sharedOffer()
		XCTAssertNil(prepare(offer: offer, account: ""))
	}

	func testAnExpiredOfferPreparesNothing() throws {
		let offer = try sharedOffer()
		let afterExpiry = Date(timeIntervalSince1970: Double(expiresMs) / 1000 + 1)
		XCTAssertNil(prepare(offer: offer, now: afterExpiry))
	}

	func testAnOfferWithABadSignaturePreparesNothing() throws {
		var offer = try sharedOffer()
		let signature = try XCTUnwrap(offer["sig"] as? String)
		let last = signature.last!
		offer["sig"] = String(signature.dropLast()) + (last == "0" ? "1" : "0")
		XCTAssertNil(prepare(offer: offer))
	}

	/// F-1: an offer that fails only the relay-key check still prepares declined / busy (A1-1).
	/// An empty Guardian table makes the shared wire offer's relayArmor fail the check while the wire signature stays valid.
	func testRelayKeyCheckFailureStillPreparesDeclinedAndBusy() throws {
		nodeWatch = VoiceV4R7RelayFixture.install([])
		let offer = try sharedOffer()
		let nowMs = Int64(fixedNow.timeIntervalSince1970 * 1000)
		XCTAssertEqual(
			VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOfferFailureCode(offer, recipient: local, nowMs: nowMs),
			BeamioVoiceV4.relayKeyCheckFailed
		)
		XCTAssertNotNil(prepare(offer: offer, reason: "declined"), "relay_key_check_failed still seals declined")
		XCTAssertNotNil(prepare(offer: offer, reason: "busy"), "relay_key_check_failed still seals busy")
		// Restore the infrastructure table for any later assertions in this test method.
		nodeWatch = VoiceV4R7RelayFixture.install((try? VoiceV4R7RelayFixture.infrastructureNodes()) ?? [])
	}

	func testAReasonOutsideTheClosedSetPreparesNothing() throws {
		let offer = try sharedOffer()
		for reason in ["timeout", "", "Declined", "no_answer"] {
			XCTAssertNil(prepare(offer: offer, reason: reason), "reason \(reason)")
		}
	}

	func testACallerKeyChangedAfterTheJudgementPreparesNothing() throws {
		let offer = try sharedOffer()
		XCTAssertNotNil(prepare(offer: offer))

		// The pin of this caller now names another key. The judgement's cached pass must not carry the reject to that key.
		guard case .loaded(let document) = BeamioCallKeyStore.load(eoa: local) else {
			return XCTFail("the judgement should have stored the pin")
		}
		let other = Array(repeating: "a", count: 40).joined()
		let contact = BeamioCallKeyStore.Contact(
			fp: "openpgp:" + other, encFp: "", recordKeyId: "", chainId: 224422, pinnedAt: 1, via: "first_contact", prev: nil
		)
		XCTAssertTrue(BeamioCallKeyStore.save(BeamioCallKeyStore.withPinned(document, peer: caller, contact: contact)))
		XCTAssertNil(prepare(offer: offer))
	}

	/// The verdict guard on its own. The caller's pin still equals the primary fingerprint of the chain record, so the record cross-check
	/// passes, but the only encryption subkey is revoked: the judgement denies (the pinned binding is not usable). Only the verdict refuses.
	func testARevokedCallerSubkeyRefusesOnTheVerdictAlone() throws {
		let offer = try sharedOffer()
		XCTAssertNotNil(prepare(offer: offer), "the first judgement pins the caller's primary key")
		// The cached pass of the first judgement must not answer for the revoked key.
		BeamioCallerKeyJudge.forgetVerdicts()
		let revoked = revokedSubkeyArmor()
		// Same primary key, so the pin still matches the record; only the subkey differs.
		XCTAssertEqual(BeamioPGPFingerprint.fingerprint(armor: revoked), callerKey.primaryFp)
		chain.armor = revoked
		XCTAssertNil(prepare(offer: offer))
	}

	/// The caller's key as `CallKeySynthetic.singleSubkeyKey` builds it, with a subkey revocation (0x28) after the binding. Test only.
	private func revokedSubkeyArmor() -> String {
		let primary = CallKeySynthetic.keyBody(creation: 1_700_000_000, material: 3)
		let subkey = CallKeySynthetic.keyBody(creation: 1_700_000_000, material: 9)
		let revocation: [UInt8] = [4, 0x28, 22, 8, 0, 0, 0, 0, 0, 0]
		var packets = CallKeySynthetic.packet(6, primary) + CallKeySynthetic.packet(13, Array("alice".utf8))
		packets += CallKeySynthetic.packet(2, CallKeySynthetic.bindingSignature(flags: 0x03))
		packets += CallKeySynthetic.packet(14, subkey)
		packets += CallKeySynthetic.packet(2, CallKeySynthetic.signedBinding(flags: 0x0C, primaryMaterial: 3, primary: primary, subkey: subkey))
		packets += CallKeySynthetic.packet(2, revocation)
		return "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + Data(packets).base64EncodedString() + "\n=AAAA\n-----END PGP PUBLIC KEY BLOCK-----\n"
	}

	func testThePublicEntryPreparesNothingForAnEmptyAccount() throws {
		BeamioNativeAccountPointer.set("")
		let offer = try sharedOffer()
		let done = expectation(description: "public entry")
		var result: VoiceV4PreparedReject?
		BeamioConetChatModule.voiceV4PreparePreconnectReject(offer: offer, reason: "declined") { value in
			result = value
			done.fulfill()
		}
		wait(for: [done], timeout: 20)
		XCTAssertNil(result)
	}
}
