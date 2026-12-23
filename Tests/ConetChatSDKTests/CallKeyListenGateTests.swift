import Foundation
import XCTest
@testable import ConetChatSDK

/// The listen path and the accept entry act on the caller key verdict. The offer is the shared positive vector (a valid signature for the
/// local account), routed through the routing seam. The chain is a mock transport. Negative cases: deny_mismatch, unconfirmed, and an
/// accept without a passing verdict. Synthetic addresses only.
final class CallKeyListenGateTests: XCTestCase {
	private struct Announced {
		let callId: String
		let sessionId: String
		let from: String
		let verdict: String
	}

	private let local = "0x1563915e194d8cfba1943570603f7606a3115508"
	private let caller = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
	private let callId = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
	private let sessionId = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
	private let nowMs: Int64 = 1_796_256_001_000
	private let generation = String(repeating: "a", count: 32)
	private var savedTransport: (URL, Data) -> Result<Data, Error> = { _, _ in .failure(AddressPGPChain.ReadError.unconfigured) }
	private let chain = CallKeyChainMock()
	private var offer: [String: Any] = [:]
	private var announced: [Announced] = []
	private var onAnnounced: (() -> Void)?
	private var hashCount = 0
	private var nodeWatch: BeamioGuardianNodeWatch!

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()   // in-memory pointer defaults: no persistent account leaks in from an earlier run
		nodeWatch = VoiceV4R7RelayFixture.install((try? VoiceV4R7RelayFixture.infrastructureNodes()) ?? [])
		savedTransport = AddressPGPChain.transport
		chain.install()
		chain.readable = true
		chain.exists = false
		BeamioCallerKeyJudge.forgetVerdicts()
		BeamioNativeAccountPointer.setRunAccountForTests(nil)   // no account is synced at the start of each test
		_ = BeamioCallKeyStore.remove(eoa: local)
		_ = BeamioInboxOwner.remove()
		BeamioVoiceV4CallStage.clear()
		_ = BeamioConetChatInboxStore.clear()
		BeamioConetChatCallLedger.clear()
		BeamioConetChatModule.callControlObserver = nil
		announced = []
		BeamioConetChatModule.callKeyVerdictObserver = { [unowned self] callId, sessionId, from, verdict in
			self.announced.append(Announced(callId: callId, sessionId: sessionId, from: from, verdict: verdict))
			self.onAnnounced?()
		}
		offer = try! positiveOffer()
	}

	override func tearDown() {
		settle()
		AddressPGPChain.transport = savedTransport
		BeamioConetChatModule.callKeyVerdictObserver = nil
		_ = BeamioCallKeyStore.remove(eoa: local)
		_ = BeamioInboxOwner.remove()
		BeamioCallerKeyJudge.forgetVerdicts()
		_ = BeamioConetChatInboxStore.clear()
		BeamioVoiceV4CallStage.clear()
		BeamioConetChatCallLedger.clear()
		nodeWatch = nil
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	// MARK: - helpers

	private func positiveOffer() throws -> [String: Any] {
		let url = try XCTUnwrap(
			Bundle.module.url(forResource: "offer-admission-shared", withExtension: "json", subdirectory: "voice-v4/vectors/wire"),
			"bundled voice-v4/vectors/wire/offer-admission-shared.json"
		)
		let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
		let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
		let row = try XCTUnwrap(cases.first(where: { ($0["id"] as? String) == "positive_v4_offer" }))
		return try XCTUnwrap(row["offer"] as? [String: Any])
	}

	private func compact(_ value: Any) -> String {
		String(decoding: try! JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]), as: UTF8.self)
	}

	/// Routes one verified offer frame from the caller through the routing seam, as the listen path receives it. Returns the armor hash.
	private func routeOffer(_ offer: [String: Any], signer: String? = nil, account: String? = nil) -> String {
		hashCount += 1
		let hash = "0x" + String(format: "%064x", hashCount)
		let from = signer ?? caller
		let plaintext = compact(["timestamp": 1, "text": compact(offer), "from": from, "signMessage": "0x00"])
		let session = BeamioConetChatModule.Session()
		session.eoa = account ?? local
		session.ready = true
		var verifier = VoiceV4R7RelayFixture.verifier(nodeWatch)
		verifier.judgementTiming = .noSleep   // the retries of an unreachable node take no real time here
		BeamioConetChatModule.InboundRouter(verifier: verifier).routeVerifiedFrame(
			session: session, plaintext: plaintext, from: from, armorHash: hash,
			armor: "-----BEGIN PGP MESSAGE-----\nsynthetic\n-----END PGP MESSAGE-----", viaDomain: "d",
			generation: BeamioInboxIO.generation, nowMs: nowMs
		)
		return hash
	}

	/// Installs the waiter before the trigger runs: the verdict is announced on the main queue, after this test code returns to the run loop.
	private func awaitVerdict(_ trigger: () -> Void) {
		let done = expectation(description: "verdict announced")
		var count = 0
		onAnnounced = {
			count += 1
			if count == 1 { done.fulfill() }
		}
		trigger()
		wait(for: [done], timeout: 10)
		onAnnounced = nil
	}

	/// After a passing key verdict the module still runs the relay-key check on a background queue before it stores the offer.
	/// Wait until that hop has written the inbox row (or delivered it silentBusy after a relay failure).
	private func awaitInboxRecord(armorHash: String) {
		let done = expectation(description: "inbox holds the offer")
		func poll() {
			if BeamioConetChatInboxStore.hasRecord(armorHash: armorHash) {
				done.fulfill()
				return
			}
			BeamioInboxIO.perform(generation: BeamioInboxIO.generation, { true }) { _ in
				DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) { poll() }
			}
		}
		poll()
		wait(for: [done], timeout: 15)
	}

	private func settle(rounds: Int = 6) {
		for _ in 0..<rounds {
			let done = expectation(description: "inbox IO round")
			BeamioInboxIO.perform(generation: BeamioInboxIO.generation, { true }) { _ in done.fulfill() }
			wait(for: [done], timeout: 10)
		}
	}

	/// The chain record of the caller names the subkey of `key` (its 16-hex key ID suffix) and carries its armor.
	private func recordNames(_ key: (armor: String, primaryFp: String, subkeyFp: String)) {
		chain.exists = true
		chain.armor = key.armor
		chain.keyID = String(key.subkeyFp.suffix(16))
	}

	// MARK: - listen path

	/// Guide 第七十二款④ (H46 ruling 569bfabc, item 1): an unconfirmed offer is announced, the window closes, and the offer never reaches the page.
	/// The call stage is kept, so the one recheck can still build the call if it passes. Without a passing verdict no call is built, and the
	/// recheck runs exactly once: two judgements in all, the first and the recheck.
	func testAnUnconfirmedOfferIsClosedAndNeverReachesThePage() {
		chain.readable = false
		let counter = ReadCounter()
		AddressPGPChain.transport = counter.install(over: AddressPGPChain.transport)
		let oneJudgement = readsOfOneJudgement(counter)
		let start = counter.count
		var hash = ""
		awaitVerdict { hash = routeOffer(offer) }
		XCTAssertEqual(announced.map { $0.verdict }, ["unconfirmed"])
		XCTAssertEqual(announced.first?.callId, callId)
		XCTAssertEqual(announced.first?.sessionId, sessionId)
		waitForReads(counter, start + 2 * oneJudgement)
		RunLoop.current.run(until: Date().addingTimeInterval(0.2))
		XCTAssertEqual(counter.count - start, 2 * oneJudgement, "the recheck runs exactly once: the first judgement and one more")
		XCTAssertEqual(announced.map { $0.verdict }, ["unconfirmed"], "the recheck's unconfirmed is not announced again")
		let made = VoiceV4R7RelayFixture.verifier(nodeWatch).buildVerifiedAccept(
			offer: offer, ev: [:], eV: [:], callee: local, generation: generation,
			currentGeneration: { self.generation }, createdAt: 1_796_256_000_000, nowMs: nowMs
		)
		guard case .failure(let error) = made else {
			return XCTFail("an accept was built without a passing caller key verdict")
		}
		XCTAssertEqual(error, .invalidOffer, "no passing verdict, no call")
		settle()
		XCTAssertFalse(BeamioConetChatInboxStore.hasRecord(armorHash: hash))
		XCTAssertTrue(BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: nowMs), "unconfirmed keeps the call stage")
	}

	/// H46 ruling item 2: the first verdict is announced at once, before the recheck reads the chain. The chain reads at the announcement are
	/// exactly one judgement's worth; the recheck comes after.
	func testAnUnconfirmedFirstVerdictIsAnnouncedBeforeTheRecheckStarts() {
		chain.readable = false
		let counter = ReadCounter()
		AddressPGPChain.transport = counter.install(over: AddressPGPChain.transport)
		let oneJudgement = readsOfOneJudgement(counter)
		let start = counter.count
		var readsAtAnnounce: Int?
		let announcedNow = expectation(description: "first verdict announced")
		onAnnounced = {
			if readsAtAnnounce == nil {
				readsAtAnnounce = counter.count
				announcedNow.fulfill()
			}
		}
		_ = routeOffer(offer)
		wait(for: [announcedNow], timeout: 10)
		onAnnounced = nil
		XCTAssertEqual(readsAtAnnounce, start + oneJudgement, "at the announcement the recheck has not read the chain yet")
		XCTAssertEqual(announced.map { $0.verdict }, ["unconfirmed"])
		waitForReads(counter, start + 2 * oneJudgement)
		XCTAssertGreaterThan(counter.count, start + oneJudgement, "the recheck runs after the announcement")
	}

	/// H46 ruling item 1, the pass side: an unconfirmed first verdict and a passing recheck. The pass is announced and the offer is handed over; the call
	/// stage is still kept after the unconfirmed verdict, which is what lets this pass build the call.
	func testAnUnconfirmedOfferRechecksIntoAPassThatIsDelivered() {
		chain.readable = false
		var hash = ""
		onAnnounced = { [unowned self] in
			// The first verdict is announced before the recheck starts: the chain answers from now on.
			if self.announced.count == 1 {
				self.chain.readable = true
				self.recordNames(CallKeySynthetic.singleSubkeyKey())
			}
		}
		hash = routeOffer(offer)
		let deadline = Date().addingTimeInterval(10)
		while announced.count < 2, Date() < deadline {
			RunLoop.current.run(until: Date().addingTimeInterval(0.02))
		}
		onAnnounced = nil
		XCTAssertEqual(announced.map { $0.verdict }, ["unconfirmed", "pass_first_contact"], "the recheck's pass is announced after the unconfirmed one")
		awaitInboxRecord(armorHash: hash)
		XCTAssertTrue(BeamioConetChatInboxStore.hasRecord(armorHash: hash), "the passing recheck hands the offer over")
		XCTAssertTrue(BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: nowMs), "the call stage survived the unconfirmed verdict")
	}

	/// Chain reads of one judgement alone, on the same unreachable chain. The listen path's first judgement reads the same number.
	private func readsOfOneJudgement(_ counter: ReadCounter) -> Int {
		let before = counter.count
		_ = BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: "probe-\(callId)", sessionId: sessionId, now: Date(),
		                               profile: AddressPGPChain.noSleep(AddressPGPChain.standardProfile))
		return counter.count - before
	}

	/// Spins the run loop until the chain has been read `target` times, or 10 seconds pass.
	private func waitForReads(_ counter: ReadCounter, _ target: Int) {
		let deadline = Date().addingTimeInterval(10)
		while counter.count < target, Date() < deadline {
			RunLoop.current.run(until: Date().addingTimeInterval(0.02))
		}
	}

	func testADenyMismatchOfferIsClosedAndNeverReachesThePage() {
		let key = CallKeySynthetic.singleSubkeyKey()
		chain.exists = true
		chain.armor = key.armor
		chain.keyID = "0000000000000001"
		var hash = ""
		awaitVerdict { hash = routeOffer(offer) }
		XCTAssertEqual(announced.map { $0.verdict }, ["deny_mismatch"])
		settle()
		XCTAssertFalse(BeamioConetChatInboxStore.hasRecord(armorHash: hash))
		XCTAssertFalse(BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: nowMs))
	}

	func testADenyMismatchNoteTakesTheOffersOwnTime() throws {
		let key = CallKeySynthetic.singleSubkeyKey()
		chain.exists = true
		chain.armor = key.armor
		chain.keyID = "0000000000000001"
		let offerTime = try XCTUnwrap((offer["createdAt"] as? NSNumber)?.intValue, "the positive offer carries its createdAt")
		awaitVerdict { _ = routeOffer(offer) }
		XCTAssertEqual(announced.map { $0.verdict }, ["deny_mismatch"])
		guard case .loaded(let doc) = BeamioCallKeyStore.load(eoa: local) else {
			return XCTFail("the note is not in the account's caller key file")
		}
		XCTAssertEqual(doc.pendingNotes.map { $0.createdAt }, [offerTime])
	}

	func testAPassingFirstContactOfferIsHandedOverAndTheVerdictIsAnnounced() {
		recordNames(CallKeySynthetic.singleSubkeyKey())
		var hash = ""
		awaitVerdict { hash = routeOffer(offer) }
		XCTAssertEqual(announced.first?.verdict, "pass_first_contact")
		XCTAssertEqual(announced.first?.from, caller)
		awaitInboxRecord(armorHash: hash)
		XCTAssertTrue(BeamioConetChatInboxStore.hasRecord(armorHash: hash))
		XCTAssertFalse(
			announced.contains(where: { $0.verdict == BeamioVoiceV4.relayKeyCheckFailed }),
			"a fixture offer with infrastructure relays must pass the relay-key check"
		)
	}

	// MARK: - the push entry and the verified frame

	private let pinned = "openpgp:" + String(repeating: "ab", count: 20)

	private func pinTheCaller() {
		let contact = BeamioCallKeyStore.Contact(fp: pinned, encFp: "0", recordKeyId: "0", chainId: 224422, pinnedAt: 1, via: "first_contact", prev: nil)
		let doc = BeamioCallKeyStore.Document(eoa: local, updatedAt: 1, contacts: [:], pendingNotes: [])
		_ = BeamioCallKeyStore.save(BeamioCallKeyStore.withPinned(doc, peer: caller, contact: contact))
		_ = BeamioInboxOwner.write(local)
		BeamioNativeAccountPointer.setRunAccountForTests(local)   // the synced account of this device
	}

	/// Holds every chain request until the returned closure is called.
	private func holdTheChain() -> () -> Void {
		let condition = NSCondition()
		var closed = true
		let inner = AddressPGPChain.transport
		AddressPGPChain.transport = { url, body in
			condition.lock()
			while closed { condition.wait() }
			condition.unlock()
			return inner(url, body)
		}
		return { condition.lock(); closed = false; condition.broadcast(); condition.unlock() }
	}

	private func runLoop(until done: () -> Bool) {
		let deadline = Date().addingTimeInterval(15)
		while !done(), Date() < deadline {
			RunLoop.current.run(until: Date().addingTimeInterval(0.02))
		}
	}

	private func push() {
		BeamioConetChatModule.beginIncomingCallKeyJudgement(callId: callId, sessionId: sessionId, callerEoa: caller)
	}

	func testPushFirstThenTheVerifiedFrameAnnouncesOnePass() {
		pinTheCaller()
		chain.readable = false
		let open = holdTheChain()
		push()
		let hash = routeOffer(offer)
		open()
		awaitInboxRecord(armorHash: hash)
		XCTAssertEqual(announced.map { $0.verdict }, ["pass_same"])
		XCTAssertTrue(BeamioConetChatInboxStore.hasRecord(armorHash: hash))
	}

	func testTheVerifiedFrameFirstThenPushAnnouncesOnePass() {
		pinTheCaller()
		chain.readable = false
		let open = holdTheChain()
		let hash = routeOffer(offer)
		push()
		open()
		awaitInboxRecord(armorHash: hash)
		RunLoop.current.run(until: Date().addingTimeInterval(0.2))
		XCTAssertEqual(announced.map { $0.verdict }, ["pass_same"])
	}

	/// The push round already ended unconfirmed: the verified frame judges its own pin from what that round saw, with no chain read.
	func testTheVerifiedFrameAfterThePushRoundEndedPassesWithNoRead() {
		pinTheCaller()
		chain.readable = false
		awaitVerdict { push() }
		XCTAssertEqual(announced.map { $0.verdict }, ["unconfirmed"])
		let counter = ReadCounter()
		AddressPGPChain.transport = counter.install(over: AddressPGPChain.transport)
		let hash = routeOffer(offer)
		awaitInboxRecord(armorHash: hash)
		XCTAssertEqual(announced.map { $0.verdict }, ["unconfirmed", "pass_same"])
		XCTAssertEqual(counter.count, 0)
	}

	/// The offline pass needs the signer to be the offer's caller and the offer to be for this account: otherwise nothing is judged.
	func testAnotherSignerOrAnotherAccountIsNotJudged() {
		pinTheCaller()
		chain.readable = false
		let counter = ReadCounter()
		AddressPGPChain.transport = counter.install(over: AddressPGPChain.transport)
		let other = "0x3333333333333333333333333333333333333333"
		_ = routeOffer(offer, signer: other)
		_ = routeOffer(offer, account: other)
		settle()
		XCTAssertEqual(counter.count, 0)
		XCTAssertEqual(announced.map { $0.verdict }, [])
		XCTAssertNil(BeamioCallerKeyJudge.keptVerdict(localEoa: local, callerEoa: caller, callId: callId, sessionId: sessionId))
	}

	// MARK: - accept entry

	func testTheAcceptEntryRefusesACallWithoutAPassingVerdict() {
		let made = VoiceV4R7RelayFixture.verifier(nodeWatch).buildVerifiedAccept(
			offer: offer, ev: [:], eV: [:], callee: local, generation: generation,
			currentGeneration: { self.generation }, createdAt: 1_796_256_000_000, nowMs: nowMs
		)
		guard case .failure(let error) = made else {
			return XCTFail("an accept was built without a passing caller key verdict")
		}
		XCTAssertEqual(error, .invalidOffer)
	}

	func testTheAcceptEntryLetsAPassingVerdictThroughToTheBuilder() {
		recordNames(CallKeySynthetic.singleSubkeyKey())
		let judged = BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: callId, sessionId: sessionId, offerExpiresAt: nil, offerCreatedAt: Date(), now: Date())
		XCTAssertEqual(judged, .passFirstContact)
		let made = VoiceV4R7RelayFixture.verifier(nodeWatch).buildVerifiedAccept(
			offer: offer, ev: [:], eV: [:], callee: local, generation: generation,
			currentGeneration: { self.generation }, createdAt: 1_796_256_000_000, nowMs: nowMs
		)
		guard case .failure(let error) = made else {
			return XCTFail("the builder should stop at the empty channels")
		}
		// The gate let the call through: the builder itself refuses the empty channels, a different error from the gate's.
		XCTAssertEqual(error, .invalidChannels)
	}

	/// A kept verdict answers only the caller it was judged for: an offer with the same ids from another caller is refused by the accept gate.
	func testAKeptVerdictAdmitsOnlyTheCallerItWasJudgedFor() {
		recordNames(CallKeySynthetic.singleSubkeyKey())
		let created = Date()
		XCTAssertEqual(
			BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: callId, sessionId: sessionId, offerCreatedAt: created, now: created),
			.passFirstContact
		)
		XCTAssertEqual(offer["from"] as? String, caller, "the positive offer is from the judged caller")
		XCTAssertTrue(BeamioCallerKeyJudge.admitsAccept(localEoa: local, offer: offer, now: created), "the judged caller is admitted")
		var other = offer
		other["from"] = "0x2222222222222222222222222222222222222222"
		XCTAssertFalse(BeamioCallerKeyJudge.admitsAccept(localEoa: local, offer: other, now: created), "the same ids from another caller are refused")
	}

	/// Without the offer's createdAt the window starts at the judgement time: the verdict is kept for one replay window from `now`, then not.
	func testAVerdictWithoutTheOffersCreatedAtIsKeptFromTheJudgementTime() {
		recordNames(CallKeySynthetic.singleSubkeyKey())
		let now = Date()
		XCTAssertEqual(BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: callId, sessionId: sessionId, now: now), .passFirstContact)
		let end = now.addingTimeInterval(BeamioCallerKeyJudge.replayWindow)
		XCTAssertNotNil(BeamioCallerKeyJudge.keptVerdict(localEoa: local, callerEoa: caller, callId: callId, sessionId: sessionId, now: end.addingTimeInterval(-1)))
		XCTAssertNil(BeamioCallerKeyJudge.keptVerdict(localEoa: local, callerEoa: caller, callId: callId, sessionId: sessionId, now: end.addingTimeInterval(1)))
	}

	// MARK: - observer not yet registered: the waiting queue

	/// Sets the observer to this test case's recorder, as `setUp` does.
	private func registerRecorder() {
		BeamioConetChatModule.callKeyVerdictObserver = { [unowned self] callId, sessionId, from, verdict in
			self.announced.append(Announced(callId: callId, sessionId: sessionId, from: from, verdict: verdict))
			self.onAnnounced?()
		}
	}

	/// Spins the run loop until `count` verdicts wait for an observer, or the time is up.
	private func waitForWaiting(_ count: Int) {
		let deadline = Date().addingTimeInterval(10)
		while BeamioCallKeyVerdictQueue.waitingCount < count, Date() < deadline {
			RunLoop.current.run(until: Date().addingTimeInterval(0.02))
		}
		XCTAssertEqual(BeamioCallKeyVerdictQueue.waitingCount, count)
	}

	func testAVerdictPastTheRingWindowIsNotDelivered() {
		BeamioConetChatModule.callKeyVerdictObserver = nil
		var clock = Date(timeIntervalSince1970: 1_800_000_000)
		BeamioCallKeyVerdictQueue.now = { clock }
		defer { BeamioCallKeyVerdictQueue.now = { Date() } }
		BeamioCallKeyVerdictQueue.announce(callId: "c-old", sessionId: sessionId, from: caller, verdict: "deny_mismatch", to: nil)
		clock = clock.addingTimeInterval(61)
		BeamioCallKeyVerdictQueue.announce(callId: "c-new", sessionId: sessionId, from: caller, verdict: "deny_mismatch", to: nil)
		registerRecorder()
		XCTAssertEqual(announced.map { $0.callId }, ["c-new"], "the verdict 61 seconds old is past the 60-second ring window and is dropped")
	}

	func testOnlyTheNewestVerdictPerCallIdIsDelivered() {
		BeamioConetChatModule.callKeyVerdictObserver = nil
		BeamioCallKeyVerdictQueue.announce(callId: "c1", sessionId: sessionId, from: caller, verdict: "deny_mismatch", to: nil)
		BeamioCallKeyVerdictQueue.announce(callId: "c2", sessionId: sessionId, from: caller, verdict: "pass_first_contact", to: nil)
		BeamioCallKeyVerdictQueue.announce(callId: "c1", sessionId: sessionId, from: caller, verdict: "unconfirmed", to: nil)
		registerRecorder()
		XCTAssertEqual(announced.map { $0.callId + "=" + $0.verdict }, ["c2=pass_first_contact", "c1=unconfirmed"])
	}

	func testASecondRegistrationDoesNotRedeliver() {
		BeamioConetChatModule.callKeyVerdictObserver = nil
		BeamioCallKeyVerdictQueue.announce(callId: "c1", sessionId: sessionId, from: caller, verdict: "deny_mismatch", to: nil)
		registerRecorder()
		XCTAssertEqual(announced.count, 1)
		BeamioConetChatModule.callKeyVerdictObserver = nil
		registerRecorder()
		XCTAssertEqual(announced.count, 1, "a registration again delivers nothing that was delivered")
	}

	func testADenyBeforeRegistrationStillRefusesAccept() {
		BeamioConetChatModule.callKeyVerdictObserver = nil
		let key = CallKeySynthetic.singleSubkeyKey()
		chain.exists = true
		chain.armor = key.armor
		chain.keyID = "0000000000000001"
		_ = routeOffer(offer)
		waitForWaiting(1)
		let made = VoiceV4R7RelayFixture.verifier(nodeWatch).buildVerifiedAccept(
			offer: offer, ev: [:], eV: [:], callee: local, generation: generation,
			currentGeneration: { self.generation }, createdAt: 1_796_256_000_000, nowMs: nowMs
		)
		guard case .failure(let error) = made else {
			return XCTFail("an accept was built after a deny that waits for an observer")
		}
		XCTAssertEqual(error, .invalidOffer)
		XCTAssertEqual(announced.count, 0)
	}

	// MARK: - cold start: the offer is not seen yet

	private func pendingNotes() -> [BeamioCallKeyStore.PendingNote] {
		guard case .loaded(let doc) = BeamioCallKeyStore.load(eoa: local) else { return [] }
		return doc.pendingNotes
	}

	/// The cold-start entry with a deny: the verdict is announced, and the offer is not in hand.
	private func coldStartDeny() {
		_ = BeamioInboxOwner.write(local)
		BeamioNativeAccountPointer.setRunAccountForTests(local)   // the synced account of this device
		let key = CallKeySynthetic.singleSubkeyKey()
		chain.exists = true
		chain.armor = key.armor
		chain.keyID = "0000000000000001"
		awaitVerdict {
			BeamioConetChatModule.beginIncomingCallKeyJudgement(callId: callId, sessionId: sessionId, callerEoa: caller)
		}
	}

	func testAColdStartDenyWithoutTheOfferWaitsWithNoInventedTime() {
		coldStartDeny()
		XCTAssertEqual(announced.map { $0.verdict }, ["deny_mismatch"])
		let notes = pendingNotes()
		XCTAssertEqual(notes.count, 1)
		XCTAssertNil(notes.first?.createdAt, "no time is invented for a note whose offer has not been seen")
	}

	func testTheOfferSeenLaterWritesItsNoteAtTheOffersTime() throws {
		coldStartDeny()
		let offerTime = try XCTUnwrap((offer["createdAt"] as? NSNumber)?.intValue, "the positive offer carries its createdAt")
		_ = routeOffer(offer)
		runLoop(until: { self.pendingNotes().first?.createdAt == offerTime })
		XCTAssertEqual(announced.map { $0.verdict }, ["deny_mismatch"], "the shell hears the first deny once, the later frame only times the note")
		let notes = pendingNotes()
		XCTAssertEqual(notes.count, 1)
		XCTAssertEqual(notes.first?.createdAt, offerTime)
	}

	func testAHintWithoutItsOfferIsNeverDroppedByTheClockAndNeverWritten() {
		coldStartDeny()
		var written = 0
		let history = BeamioCallKeyNotes.Target(ready: { true }, append: { _, done in
			written += 1
			done(true)
		})
		BeamioCallKeyNotes.flush(localEoa: local, target: history)
		XCTAssertEqual(pendingNotes().count, 1, "no clock passes a hint whose offer has not been seen")
		XCTAssertEqual(written, 0, "a hint whose offer never came is never written")
	}

	// MARK: - shell entry

	func testTheShellEntryReportsTheVerdictOfTheInboxAccount() {
		_ = BeamioInboxOwner.write(local)
		BeamioNativeAccountPointer.setRunAccountForTests(local)   // the synced account of this device
		let key = CallKeySynthetic.singleSubkeyKey()
		chain.exists = true
		chain.armor = key.armor
		chain.keyID = "0000000000000001"
		awaitVerdict {
			BeamioConetChatModule.beginIncomingCallKeyJudgement(callId: callId, sessionId: sessionId, callerEoa: caller)
		}
		XCTAssertEqual(announced.map { $0.verdict }, ["deny_mismatch"])
		XCTAssertEqual(announced.first?.from, caller)
		XCTAssertEqual(announced.first?.callId, callId)
	}

	func testTheShellEntryWithoutAnAccountIsUnconfirmed() {
		awaitVerdict {
			BeamioConetChatModule.beginIncomingCallKeyJudgement(callId: callId, sessionId: sessionId, callerEoa: caller)
		}
		XCTAssertEqual(announced.map { $0.verdict }, ["unconfirmed"])
	}

	// MARK: - clear of the identity

	/// The identity clear drops the process-level verdict: a passing verdict kept for the account does not survive the clear, so the accept gate refuses.
	func testAClearedAccountKeepsNoPassingVerdict() {
		_ = BeamioInboxOwner.write(local)
		BeamioNativeAccountPointer.setRunAccountForTests(local)   // the synced account of this device
		recordNames(CallKeySynthetic.singleSubkeyKey())
		XCTAssertEqual(
			BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: callId, sessionId: sessionId, offerExpiresAt: nil, offerCreatedAt: Date(), now: Date()),
			.passFirstContact
		)
		XCTAssertTrue(BeamioCallerKeyJudge.admitsAccept(localEoa: local, offer: offer), "before the clear the passing verdict is kept")
		let cleared = expectation(description: "inbound state cleared")
		BeamioConetChatModule.clearInboundState { wiped in
			XCTAssertTrue(wiped)
			cleared.fulfill()
		}
		wait(for: [cleared], timeout: 10)
		XCTAssertNil(BeamioCallerKeyJudge.keptVerdict(localEoa: local, callerEoa: caller, callId: callId, sessionId: sessionId))
		XCTAssertFalse(BeamioCallerKeyJudge.admitsAccept(localEoa: local, offer: offer), "after the clear the accept gate refuses")
	}
}

/// Counts the chain reads of a test, wrapping the transport. Reads run on background queues, so the count is locked. Test only.
private final class ReadCounter {
	private let lock = NSLock()
	private var reads = 0

	var count: Int {
		lock.lock()
		defer { lock.unlock() }
		return reads
	}

	func install(over inner: @escaping (URL, Data) -> Result<Data, Error>) -> (URL, Data) -> Result<Data, Error> {
		return { [self] url, body in
			lock.lock()
			reads += 1
			lock.unlock()
			return inner(url, body)
		}
	}
}
