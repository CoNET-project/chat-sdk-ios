import CryptoKit
import XCTest
@testable import ConetChatSDK

/// The per-call channel keys (v109 section 119): prepare, forget, tempSig, decryptInner. The temporary PGP parts need X-19 and run in the iOS test
/// run (BEAMIO_REQUIRE_X19=1); on macOS they are skipped by name.
final class VoiceEphemeralPrepareTests: XCTestCase {
	private let sidA = String(repeating: "1a", count: 16)
	private let sidB = String(repeating: "2b", count: 16)

	override func setUp() {
		super.setUp()
		BeamioVoiceEphemeral.clearAll()
		BeamioVoiceEphemeral.testClock = 1_000
		BeamioVoiceEphemeral.testFailKeyGeneration = false
		BeamioVoiceEphemeral.testBeforePrepareCommit = nil
	}

	override func tearDown() {
		BeamioVoiceEphemeral.testClock = nil
		BeamioVoiceEphemeral.testFailKeyGeneration = false
		BeamioVoiceEphemeral.testBeforePrepareCommit = nil
		BeamioVoiceEphemeral.clearAll()
		_ = BeamioWipeProbe.stop()
		super.tearDown()
	}

	private func channel(_ sid: String, role: String = "caller", needPgp: Bool = false) throws -> BeamioVoiceEphemeral.Channel {
		try BeamioVoiceEphemeral.prepare(role: role, sid: sid, needPgp: needPgp).get()
	}

	func testForgetCancelsAnInFlightPrepareWithoutRevivingItsKey() {
		let entered = DispatchSemaphore(value: 0)
		let release = DispatchSemaphore(value: 0)
		BeamioVoiceEphemeral.testBeforePrepareCommit = {
			entered.signal()
			_ = release.wait(timeout: .now() + 5)
		}
		let completed = expectation(description: "prepare completed")
		let sid = sidA
		var result: Result<BeamioVoiceEphemeral.Channel, BeamioVoiceEphemeral.EphemeralError>?
		DispatchQueue.global().async {
			result = BeamioVoiceEphemeral.prepare(role: "caller", sid: sid, needPgp: false)
			completed.fulfill()
		}
		XCTAssertEqual(entered.wait(timeout: .now() + 5), .success)
		BeamioVoiceEphemeral.forget(sid: sidA)
		release.signal()
		wait(for: [completed], timeout: 5)
		XCTAssertEqual(result, .failure(.badRequest))
		XCTAssertEqual(BeamioVoiceEphemeral.heldCountForTests, 0)
		XCTAssertEqual(BeamioVoiceEphemeral.tempSig(sid: sidA, text: "x"), .failure(.unknownSid))
	}

	func testPrepareTimeoutCancelsOnlyItsOwnGeneration() throws {
		let entered = DispatchSemaphore(value: 0)
		let release = DispatchSemaphore(value: 0)
		BeamioVoiceEphemeral.testBeforePrepareCommit = {
			entered.signal()
			_ = release.wait(timeout: .now() + 5)
		}
		let timedOut = expectation(description: "bounded prepare")
		let sid = sidA
		BeamioVoiceEphemeral.prepareAsync(role: "caller", sid: sid, needPgp: false, timeout: 0.05) { result in
			XCTAssertEqual(result, .failure(.timeout))
			timedOut.fulfill()
		}
		XCTAssertEqual(entered.wait(timeout: .now() + 5), .success)
		wait(for: [timedOut], timeout: 5)
		XCTAssertEqual(BeamioVoiceEphemeral.heldCountForTests, 0)
		release.signal()
	}

	func testPrepareWithoutPgpReturnsPublicFieldsOnly() throws {
		let c = try channel(sidA)
		XCTAssertEqual(c.sid, sidA)
		XCTAssertTrue(BeamioVoiceEphemeral.isWk(c.wk), "wk: canonical base64 of 32 bytes")
		XCTAssertTrue(BeamioVoiceEphemeral.isWk(c.key), "key: canonical base64 of 32 bytes")
		XCTAssertNotEqual(c.key, c.wk)
		XCTAssertTrue(c.temp.hasPrefix("0x") && c.temp.count == 42 && c.temp == c.temp.lowercased())
		XCTAssertEqual(c.tempPgpFpr, "", "no user-side PGP: an empty fingerprint")
		XCTAssertNil(c.tempPgpArmor)
		// the temporary wallet signs, and the signature recovers to the address the call published
		let text = "voice_listen text of the shell"
		let sig = try BeamioVoiceEphemeral.tempSig(sid: sidA, text: text).get()
		XCTAssertEqual(BeamioNativeEthSigner.recoverEip191AddressForTests(message: text, signature: sig), c.temp)
	}

	func testTwoPreparesDoNotShareAnyKey() throws {
		let a = try channel(sidA, role: "caller"), b = try channel(sidB, role: "callee")
		XCTAssertNotEqual(a.key, b.key)
		XCTAssertNotEqual(a.wk, b.wk)
		XCTAssertNotEqual(a.temp, b.temp)
		XCTAssertEqual(BeamioVoiceEphemeral.heldCountForTests, 2)
	}

	func testBadInputsAndASidThatAlreadyHoldsAKey() throws {
		for (role, sid) in [("caller", "short"), ("both", sidA), ("", sidA), ("caller", sidA.uppercased())] {
			XCTAssertEqual(BeamioVoiceEphemeral.prepare(role: role, sid: sid, needPgp: false), .failure(.badRequest), "\(role) \(sid)")
		}
		XCTAssertEqual(BeamioVoiceEphemeral.heldCountForTests, 0)
		_ = try channel(sidA)
		XCTAssertEqual(BeamioVoiceEphemeral.prepare(role: "caller", sid: sidA, needPgp: false), .failure(.badRequest), "a held key is not replaced silently")
		XCTAssertEqual(BeamioVoiceEphemeral.heldCountForTests, 1)
	}

	func testForgetIsIdempotentAndWipesTheKey() throws {
		_ = try channel(sidA)
		BeamioWipeProbe.start()
		BeamioVoiceEphemeral.forget(sid: sidA)
		let seen = BeamioWipeProbe.stop().filter { $0.count == 32 && $0.address == nil }
		XCTAssertEqual(seen.count, 1)
		XCTAssertTrue(seen.allSatisfy { $0.hadNonZero && $0.allZero })
		XCTAssertEqual(BeamioVoiceEphemeral.heldCountForTests, 0)
		BeamioVoiceEphemeral.forget(sid: sidA) // again: no effect
		BeamioVoiceEphemeral.forget(sid: sidB) // never prepared
		BeamioVoiceEphemeral.forget(sid: "not-a-sid")
		XCTAssertEqual(BeamioVoiceEphemeral.tempSig(sid: sidA, text: "x"), .failure(.unknownSid), "after forget the signature is gone")
		XCTAssertEqual(BeamioVoiceEphemeral.decryptInner(sid: sidA, armor: "-----BEGIN PGP MESSAGE-----"), .failure(.unknownSid))
	}

	func testAnExpiredChannelIsWipedAndGone() throws {
		_ = try channel(sidA)
		BeamioVoiceEphemeral.testClock = 1_000 + BeamioVoiceEphemeral.maxTTLSeconds + 1
		XCTAssertEqual(BeamioVoiceEphemeral.tempSig(sid: sidA, text: "x"), .failure(.unknownSid))
		XCTAssertEqual(BeamioVoiceEphemeral.heldCountForTests, 0)
	}

	func testKeygenFailureIsReportedAndStoresNothing() {
		BeamioVoiceEphemeral.testFailKeyGeneration = true
		XCTAssertEqual(BeamioVoiceEphemeral.prepare(role: "caller", sid: sidA, needPgp: false), .failure(.keygenFailed))
		XCTAssertEqual(BeamioVoiceEphemeral.heldCountForTests, 0)
	}

	func testTempSigAndDecryptInnerRefuseBadInput() throws {
		_ = try channel(sidA)
		XCTAssertEqual(BeamioVoiceEphemeral.tempSig(sid: "short", text: "x"), .failure(.badRequest))
		XCTAssertEqual(BeamioVoiceEphemeral.tempSig(sid: sidA, text: ""), .failure(.badRequest))
		XCTAssertEqual(BeamioVoiceEphemeral.decryptInner(sid: sidA, armor: "not armor"), .failure(.unknownSid))
		// a channel made without a temporary PGP holds no PGP key
		XCTAssertEqual(BeamioVoiceEphemeral.decryptInner(sid: sidA, armor: "-----BEGIN PGP MESSAGE-----\nx\n-----END PGP MESSAGE-----"), .failure(.unknownSid))
	}

	func testNeedPgpWithoutX19IsKeygenFailedAndNeverFallsBack() throws {
		BeamioPGPNative.linkedOverrideForTests = false
		defer { BeamioPGPNative.linkedOverrideForTests = nil }
		XCTAssertEqual(BeamioVoiceEphemeral.prepare(role: "caller", sid: sidA, needPgp: true), .failure(.keygenFailed))
		XCTAssertEqual(BeamioVoiceEphemeral.heldCountForTests, 0, "nothing is kept, no page key, no long-term key")
	}

	func testPgpChannelEndToEnd() throws {
		try XCTSkipUnless(BeamioPGPNative.linked, "X-19 framework not linked in this build")
		let c = try channel(sidA, role: "callee", needPgp: true)
		XCTAssertEqual(c.tempPgpFpr.count, 40)
		XCTAssertEqual(c.tempPgpFpr, c.tempPgpFpr.lowercased())
		XCTAssertTrue(try XCTUnwrap(c.tempPgpArmor).contains("BEGIN PGP PUBLIC KEY BLOCK"))
		XCTAssertFalse(String(describing: c).contains("PRIVATE"), "no private armor in the public fields")
		XCTAssertEqual(BeamioPGPBackup.keyIdentity(armor: try XCTUnwrap(c.tempPgpArmor))?.fingerprint.lowercased(), c.tempPgpFpr)
		// a message sealed to the public key opens with decryptInner, and another sid's key does not open it
		let message = try XCTUnwrap(BeamioPGPNative.encryptArmoredForTests(publicArmor: try XCTUnwrap(c.tempPgpArmor), plaintext: Data("inner layer".utf8)))
		XCTAssertEqual(try BeamioVoiceEphemeral.decryptInner(sid: sidA, armor: message).get(), "inner layer")
		let other = try channel(sidB, role: "caller", needPgp: true)
		XCTAssertNotEqual(other.tempPgpFpr, c.tempPgpFpr, "a new key for every call")
		XCTAssertEqual(BeamioVoiceEphemeral.decryptInner(sid: sidB, armor: message), .failure(.decryptFailed))
		// forget wipes the private armor too
		BeamioWipeProbe.start()
		BeamioVoiceEphemeral.forget(sid: sidA)
		let pgpWipes = BeamioWipeProbe.stop().filter { $0.address == nil && $0.count > 100 }
		XCTAssertEqual(pgpWipes.count, 1, "the private armor was overwritten")
		XCTAssertTrue(pgpWipes.allSatisfy { $0.hadNonZero && $0.allZero })
		XCTAssertEqual(BeamioVoiceEphemeral.decryptInner(sid: sidA, armor: message), .failure(.unknownSid))
	}
}

/// `BeamioVoiceEphemeral.fingerprint(armor:)`: the OpenPGP v4 fingerprint, 40 lower-case hex, the primary key. The positive sample is a synthetic public
/// key that X-19 generated for this test (the private half was thrown away), with the fingerprint X-19 reported for it.
final class PGPFingerprintTests: XCTestCase {
}
