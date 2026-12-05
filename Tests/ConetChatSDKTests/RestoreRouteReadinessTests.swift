import Foundation
import XCTest
@testable import ConetChatSDK

#if BEAMIO_TEST_HOOKS
final class RestoreRouteReadinessTests: XCTestCase {
	private let account = "0x1111111111111111111111111111111111111111"
	private let route = OwnRouteCheckTests.route458
	private let routeID = "B6FF020087998A06"
	private let userID = "F7FD9A642E5B8E42"
	private let userFingerprint = String(repeating: "A", count: 40)
	private let other = "0x2222222222222222222222222222222222222222"
	private var savedStore: BeamioChatWalletKeyStoring!
	private var store: PGPRestoreCommandTests.MemoryKeyStore!
	private var beforeRouteReply: (() -> Void)?
	private var savedTransport: ((URL, Data) -> Result<Data, Error>)!
	private var calls: [String] = []
	private var knownUser = true
	private var encryptionID: String?
	private var rpcRouteArmor: String?
	private var rpcRouteID: String?
	private var rpcChain = "0x36ca6"
	private var rpcUnavailable = false
	private var routeRetries: [(delay: TimeInterval, run: @Sendable () -> Void)] = []
	private var restore: BeamioPGPRestoreCommands.Evaluation {
		.init(state: "ok", failureClass: nil, code: nil, offerEntry: false, uiKey: nil,
		      armor: "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsynthetic record marker",
		      chainPublicArmor: OwnRouteCheckTests.routeOther,
		      chainSubkeyKeyID: "F7FD9A642E5B8E42", restoredSubkeyKeyID: "F7FD9A642E5B8E42")
	}

	override func setUp() {
		super.setUp()
		BeamioChatPgpKeychain.memory = .init()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		store = PGPRestoreCommandTests.MemoryKeyStore()
		BeamioNativeWallet.keyStore = store
		BeamioPwaWalletSync.restartForTests()
		setWallet(account)
		savedTransport = AddressPGPChain.transport
		AddressPGPChain.transport = { [unowned self] endpoint, body in self.reply(endpoint, body) }
		BeamioMailboxRouteReadiness.testKeyIdentity = { [unowned self] armor in
			if BeamioMailboxRouteReadiness.sameArmor(armor, self.route) {
				return (String(repeating: "B", count: 40), self.routeID)
			}
			if self.knownUser, BeamioMailboxRouteReadiness.sameArmor(armor, OwnRouteCheckTests.routeOther) {
				return (self.userFingerprint, self.userID)
			}
			return nil
		}
		BeamioMailboxRouteReadiness.testEncryptionRecipient = { [unowned self] _ in self.encryptionID ?? self.routeID }
		BeamioConetChatModule.testMailboxRouteRetryScheduler = { [unowned self] delay, retry in
			self.routeRetries.append((delay, retry))
		}
		BeamioConetChatModule.testMailboxRouteReconcileScheduler = { work in work() }
	}

	override func tearDown() {
		AddressPGPChain.transport = savedTransport
		BeamioConetChatModule.testMailboxRouteRetryScheduler = nil
		BeamioConetChatModule.testMailboxRouteReconcileScheduler = nil
		BeamioConetChatModule.testMailboxRouteListenerWakeScheduler = nil
		BeamioConetChatModule.testMailboxRouteListenerWake = nil
		routeRetries.removeAll()
		BeamioMailboxRouteReadiness.testKeyIdentity = nil
		BeamioMailboxRouteReadiness.testEncryptionRecipient = nil
		BeamioChatPgpKeychain.testWriteBudget = nil
		BeamioChatPgpKeychain.testUnreadableFields = []
		BeamioChatPgpKeychain.testReadUnavailableAccounts = []
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		BeamioConetChatSignBroker.clearSigner()
		BeamioPwaWalletSync.restartForTests()
		BeamioNativeWallet.keyStore = savedStore
		NativeAccountPointerIsolation.end()
		BeamioChatPgpKeychain.memory = nil
		super.tearDown()
	}

	private func setWallet(_ eoa: String) {
		XCTAssertTrue(store.write(eoa: eoa, key: Data(repeating: 0x44, count: 32)))
		BeamioConetChatModule.setNativeGateForTests(account: eoa, sessionReady: true)
		BeamioConetChatSignBroker.setSignerEoa(eoa)
		BeamioNativeKeySnapshot.sessionStartIfNeeded()
	}

	private func reply(_ endpoint: URL, _ body: Data) -> Result<Data, Error> {
		let request = try! JSONSerialization.jsonObject(with: body) as! [String: Any]
		let method = request["method"] as! String
		calls.append(method)
		XCTAssertEqual(endpoint, AddressPGPChain.shellEndpoint ?? AddressPGPChain.defaultShellEndpoint)
		var result = ""
		switch method {
		case "eth_chainId": result = rpcChain
		case "eth_blockNumber": result = "0x100"
		case "eth_call":
			beforeRouteReply?()
			if rpcUnavailable { return .failure(AddressPGPChain.ReadError.transport("test")) }
			let params = request["params"] as! [Any]
			let call = params[0] as! [String: String]
			XCTAssertEqual(call["to"], BeamioOwnRouteCheck.addressPgp)
			XCTAssertEqual(call["data"], BeamioOwnRouteCheck.searchKeyCallData(eoa: account))
			XCTAssertEqual(params[1] as? String, "0x100")
			result = abi([userID, OwnRouteCheckTests.routeOther, rpcRouteID ?? routeID, rpcRouteArmor ?? route])
		default: XCTFail("unexpected RPC")
		}
		return .success(try! JSONSerialization.data(
			withJSONObject: ["jsonrpc": "2.0", "id": request["id"] as! String, "result": result]
		))
	}

	private func abi(_ fields: [String]) -> String {
		func word(_ n: Int) -> [UInt8] { AddressPGPChain.addressWord("0x" + String(format: "%040x", n)) }
		var head: [UInt8] = []
		var tail: [UInt8] = []
		for field in fields {
			let bytes = Array(field.utf8)
			head += word(160 + tail.count)
			tail += word(bytes.count)
			tail += bytes
			tail += Array(repeating: 0, count: (32 - bytes.count % 32) % 32)
		}
		return AddressPGPChain.hex(head + word(fields[2].isEmpty ? 0 : 1) + tail)
	}

	func testSuccessfulRestoreReturnsBeforeRouteWarmupRuns() {
		var scheduled: (() -> Void)?
		BeamioConetChatModule.testMailboxRouteReconcileScheduler = { scheduled = $0 }

		XCTAssertEqual(BeamioConetChatModule.testFinishPGPRestore(eoa: account, evaluation: restore), "ok")
		XCTAssertNotNil(scheduled, "route warm-up is queued after the local restore result")
		XCTAssertFalse(calls.contains("eth_call"), "restore completion does not wait for route RPC")

		scheduled?()
		XCTAssertTrue(calls.contains("eth_call"), "the captured current owner performs route reconciliation asynchronously")
	}

	func testAlreadyExistsTerminalIsDeliveredBeforeRouteWarmupFinishes() throws {
		XCTAssertEqual(BeamioPGPRestoreCommands.writeLocal(eoa: account, evaluation: restore).code, "ok")
		BeamioConetChatModule.testRestoreEvaluation = restore
		defer { BeamioConetChatModule.testRestoreEvaluation = nil }
		var scheduled: (() -> Void)?
		BeamioConetChatModule.testMailboxRouteReconcileScheduler = { scheduled = $0 }
		let accepted = expectation(description: "restore accepted ACK")
		let terminal = expectation(description: "already_exists terminal")
		BeamioConetChatModule.handleCommand(
			["type": "pgpRestore", "reqId": "parallel-route", "accountKey": account + ":default"],
			emit: { envelope in
				guard let event = envelope["event"] as? [String: Any], event["reqId"] as? String == "parallel-route" else { return }
				XCTFail("restore response must use the request reply sink")
			},
			restoreReply: { envelope in
				guard let event = envelope["event"] as? [String: Any], event["reqId"] as? String == "parallel-route" else { return }
				if (event["result"] as? [String: Any])?["accepted"] as? Bool == true { accepted.fulfill() }
				if event["type"] as? String == "pgpRestoreResult" {
					XCTAssertEqual(event["code"] as? String, "already_exists")
					terminal.fulfill()
				}
			}
		)
		wait(for: [accepted, terminal], timeout: 5)
		XCTAssertNotNil(scheduled, "route warm-up was queued")
		XCTAssertFalse(calls.contains("eth_call"), "terminal delivery did not wait for the route RPC")

		scheduled?()
		XCTAssertTrue(calls.contains("eth_call"), "route warm-up continues after terminal delivery")
	}

	private func proof() throws -> BeamioMailboxRouteReadiness.VerifiedRoute {
		try XCTUnwrap(BeamioMailboxRouteReadiness.read(eoa: account).get())
	}

	func testIndependentExplicitReentryAfterTransientFailuresWritesOnlyTheMissingRoute() throws {
		XCTAssertEqual(BeamioPGPRestoreCommands.writeLocal(eoa: account, evaluation: restore).code, "ok")
		rpcUnavailable = true
		let complete = try XCTUnwrap(BeamioConetChatModule.testMailboxRouteCompletion(eoa: account))
		XCTAssertEqual(complete(), .sourceUnavailable)
		XCTAssertEqual(BeamioChatPgpKeychain.publicRecord(eoa: account)?.routePublicKeyArmor, "")
		rpcUnavailable = false
		BeamioChatPgpKeychain.testWriteBudget = 0
		XCTAssertEqual(complete(), .storageUnavailable)
		XCTAssertEqual(BeamioChatPgpKeychain.publicRecord(eoa: account)?.routePublicKeyArmor, "")
		BeamioChatPgpKeychain.testWriteBudget = 1
		XCTAssertEqual(complete(), .saved)
		XCTAssertEqual(BeamioChatPgpKeychain.testWriteBudget, 0)
		XCTAssertEqual(complete(), .unchanged)
		XCTAssertEqual(BeamioChatPgpKeychain.testWriteBudget, 0)
		XCTAssertEqual(BeamioChatPgpKeychain.publicRecord(eoa: account)?.pgpKeyId, userID)
		XCTAssertEqual(BeamioChatPgpKeychain.publicRecord(eoa: account)?.routePublicKeyArmor, route)
	}

	func testIndependentUnconfirmedWriteDoesNotPublishReady() throws {
		XCTAssertEqual(BeamioPGPRestoreCommands.writeLocal(eoa: account, evaluation: restore).code, "ok")
		BeamioChatPgpKeychain.testReadCorruptContains = ["mailboxRoutePublicArmor"]
		defer { BeamioChatPgpKeychain.testReadCorruptContains = [] }
		let complete = try XCTUnwrap(BeamioConetChatModule.testMailboxRouteCompletion(eoa: account))
		XCTAssertEqual(complete(), .storageUnavailable)
		let reply = expectation(description: "identityPublic result")
		BeamioConetChatModule.handleCommand(["type": "identityPublic", "reqId": "audit-public"], emit: { envelope in
			guard let event = envelope["event"] as? [String: Any], event["reqId"] as? String == "audit-public" else { return }
			let result = event["result"] as? [String: Any]
			XCTAssertEqual(result?["pgpReady"] as? Bool, false)
			XCTAssertNil(result?["ownRouteArmoredPublicKey"])
			reply.fulfill()
		})
		wait(for: [reply], timeout: 5)
	}

	func testIndependentRestoreResultCannotGoToAReplacementWalletEmitter() throws {
		BeamioConetChatModule.testRestoreEvaluation = restore
		defer { BeamioConetChatModule.testRestoreEvaluation = nil }
		let oldAccepted = expectation(description: "old wallet received its accepted ACK")
		let newEmitter = expectation(description: "new wallet received its own identityPublic")
		let wrongEmitter = expectation(description: "new wallet received old wallet restore result")
		wrongEmitter.isInverted = true
		let retiredEmitter = expectation(description: "retired old wallet received a result")
		retiredEmitter.isInverted = true
		beforeRouteReply = {
			DispatchQueue.main.sync {
				XCTAssertTrue(BeamioChatPgpKeychain.publicRecord(eoa: self.account)?.pgpKeyId == self.userID)
				XCTAssertTrue(BeamioChatPgpKeychain.publicRecord(eoa: self.account)?.routePublicKeyArmor == "")
				self.setWallet(self.other)
				BeamioConetChatModule.handleCommand(["type": "identityPublic", "reqId": "audit-other"], emit: { envelope in
					guard let event = envelope["event"] as? [String: Any] else { return }
					if event["reqId"] as? String == "audit-other" {
						XCTAssertEqual((event["result"] as? [String: Any])?["eoa"] as? String, self.other)
						newEmitter.fulfill()
					}
					if event["reqId"] as? String == "audit-restore", event["type"] as? String == "pgpRestoreResult" {
						XCTAssertEqual(event["code"] as? String, "ok")
						wrongEmitter.fulfill()
					}
				})
			}
		}
		BeamioConetChatModule.handleCommand(["type": "pgpRestore", "reqId": "audit-restore", "accountKey": account + ":default"], emit: { envelope in
			guard let event = envelope["event"] as? [String: Any], event["reqId"] as? String == "audit-restore" else { return }
			if event["type"] as? String == "pgpRestoreResult" { retiredEmitter.fulfill() }
			if (event["result"] as? [String: Any])?["accepted"] as? Bool == true { oldAccepted.fulfill() }
		})
		wait(for: [oldAccepted, newEmitter, wrongEmitter, retiredEmitter], timeout: 2)
		XCTAssertTrue(BeamioChatPgpKeychain.publicRecord(eoa: account)?.routePublicKeyArmor == "")
		XCTAssertNil(BeamioChatPgpKeychain.publicRecord(eoa: other))
	}

	func testBoundedRouteRetryHealsRPCTimeoutThenUnreadableReadbackWithOneRouteWrite() throws {
		rpcUnavailable = true
		XCTAssertEqual(BeamioConetChatModule.testFinishPGPRestore(eoa: account, evaluation: restore), "ok")
		XCTAssertEqual(routeRetries.map(\.delay), [0.25])
		XCTAssertEqual(BeamioChatPgpKeychain.publicRecord(eoa: account)?.routePublicKeyArmor, "")
		let previous = BeamioChatPgpKeychain.scopedSnapshot(eoa: account)
		let first = routeRetries.removeFirst()
		rpcUnavailable = false
		BeamioChatPgpKeychain.testReadCorruptContains = ["mailboxRoutePublicArmor"]
		defer { BeamioChatPgpKeychain.testReadCorruptContains = [] }
		BeamioChatPgpKeychain.testWriteBudget = 1
		first.run()
		XCTAssertEqual(routeRetries.map(\.delay), [0.75])
		XCTAssertEqual(BeamioChatPgpKeychain.testWriteBudget, 0)
		XCTAssertEqual(BeamioChatPgpKeychain.publicRecord(eoa: account)?.routePublicKeyArmor, "")
		BeamioChatPgpKeychain.testReadCorruptContains = []
		routeRetries.removeFirst().run()
		XCTAssertTrue(routeRetries.isEmpty)
		XCTAssertEqual(BeamioChatPgpKeychain.testWriteBudget, 0)
		XCTAssertEqual(BeamioChatPgpKeychain.publicRecord(eoa: account)?.routePublicKeyArmor, route)
		XCTAssertEqual(calls.filter { $0 == "eth_call" }.count, 3)
		let after = BeamioChatPgpKeychain.scopedSnapshot(eoa: account)
		XCTAssertEqual(after.filter { !$0.key.hasSuffix("VerifiedV1") }, previous)
	}

	func testRetryStopsAtTwoAndAnOldGenerationCannotRunItsPendingRead() {
		BeamioPwaWalletSync.recordAccepted(10)
		rpcUnavailable = true
		XCTAssertEqual(BeamioConetChatModule.testFinishPGPRestore(eoa: account, evaluation: restore), "ok")
		let oldRetry = routeRetries.removeFirst()
		BeamioPwaWalletSync.recordAccepted(11)
		XCTAssertEqual(BeamioConetChatModule.testFinishPGPRestore(eoa: account, evaluation: restore), "already_exists")
		oldRetry.run()
		XCTAssertEqual(calls.filter { $0 == "eth_call" }.count, 2)
		XCTAssertEqual(routeRetries.map(\.delay), [0.25])
		let first = routeRetries.removeFirst()
		first.run()
		first.run()
		XCTAssertEqual(routeRetries.map(\.delay), [0.75])
		routeRetries.removeFirst().run()
		XCTAssertTrue(routeRetries.isEmpty)
		XCTAssertEqual(calls.filter { $0 == "eth_call" }.count, 4)
		XCTAssertEqual(BeamioChatPgpKeychain.publicRecord(eoa: account)?.routePublicKeyArmor, "")
	}

	func testSupplementRejectsAnotherWellFormedArmorAndCannotDowngradeToLegacy() throws {
		XCTAssertEqual(BeamioConetChatModule.testFinishPGPRestore(eoa: account, evaluation: restore), "ok")
		let memory = try XCTUnwrap(BeamioChatPgpKeychain.memory)
		let accountItem = account + ":default|mailboxRoutePublicArmorVerifiedV1"
		let stored = try XCTUnwrap(memory.values[accountItem])
		let storedJSON = try JSONSerialization.jsonObject(with: Data(stored.utf8))
		var mismatched = try XCTUnwrap(storedJSON as? [String: Any])
		mismatched["routeArmor"] = OwnRouteCheckTests.routeOther
		memory.values[accountItem] = String(decoding: try JSONSerialization.data(withJSONObject: mismatched), as: UTF8.self)
		XCTAssertEqual(BeamioChatPgpKeychain.publicRecord(eoa: account)?.routePublicKeyArmor, "")
		memory.values[accountItem] = OwnRouteCheckTests.routeOther
		XCTAssertEqual(BeamioChatPgpKeychain.publicRecord(eoa: account)?.routePublicKeyArmor, "")
		memory.values[accountItem] = stored
		XCTAssertEqual(BeamioChatPgpKeychain.publicRecord(eoa: account)?.routePublicKeyArmor, route)
		XCTAssertEqual(BeamioChatPgpKeychain.loadRoutePublicArmor(eoa: account), route)
	}

	func testOriginalRestoreReplySurvivesAnotherCommandAndSharedEventsKeepTheirOwnSink() {
		BeamioConetChatModule.testRestoreEvaluation = restore
		defer { BeamioConetChatModule.testRestoreEvaluation = nil }
		let accepted = expectation(description: "original request accepted")
		let terminal = expectation(description: "original request gets its terminal result")
		let shared = expectation(description: "unsolicited event remains on current shared sink")
		beforeRouteReply = {
			DispatchQueue.main.sync {
				BeamioConetChatModule.handleCommand(["type": "identityPublic", "reqId": "current"], emit: { envelope in
					guard let event = envelope["event"] as? [String: Any] else { return }
					XCTAssertNotEqual(event["reqId"] as? String, "original")
					if event["type"] as? String == "inboundGeneration" { shared.fulfill() }
				})
				BeamioConetChatModule.announceInboundGeneration()
			}
		}
		BeamioConetChatModule.handleCommand(
			["type": "pgpRestore", "reqId": "original", "accountKey": account + ":default"],
			emit: { envelope in
				let event = envelope["event"] as? [String: Any]
				if event?["reqId"] as? String == "original" { XCTFail("restore replies must use the request sink") }
			},
			restoreReply: { envelope in
				guard let event = envelope["event"] as? [String: Any], event["reqId"] as? String == "original"
				else { return XCTFail("unexpected event on restore sink") }
				if event["type"] as? String == "ack" {
					XCTAssertEqual((event["result"] as? [String: Any])?["accepted"] as? Bool, true)
					accepted.fulfill()
				} else {
					XCTAssertEqual(event["type"] as? String, "pgpRestoreResult")
					XCTAssertEqual(event["code"] as? String, "ok")
					terminal.fulfill()
				}
			}
		)
		wait(for: [accepted, shared, terminal], timeout: 2, enforceOrder: true)
	}

	func testRestoreRefusalUsesTheRequestSinkBeforeDispatch() {
		let requestReply = expectation(description: "credential refusal goes to originating document")
		BeamioConetChatModule.handleCommand(
			["type": "pgpRestore", "reqId": "refused", "accountKey": account + ":default", "privateKeyArmor": "fixture"],
			emit: { envelope in
				let event = envelope["event"] as? [String: Any]
				if event?["reqId"] as? String == "refused" { XCTFail("refusal must not go to shared event sink") }
			},
			restoreReply: { envelope in
				let event = envelope["event"] as? [String: Any]
				XCTAssertEqual(event?["reqId"] as? String, "refused")
				XCTAssertEqual(event?["error"] as? String, "key_over_bridge_refused")
				requestReply.fulfill()
			}
		)
		wait(for: [requestReply], timeout: 2)
	}

	func testRestoreEvaluateReturnsItsAckAndAnUnknownChainOnTheRequestSink() {
		let requestReply = expectation(description: "evaluation reply stays on origin")
		BeamioConetChatModule.testRestoreEvaluation = restore
		defer { BeamioConetChatModule.testRestoreEvaluation = nil }
		BeamioConetChatModule.handleCommand(
			["type": "pgpRestoreEvaluate", "reqId": "evaluate", "accountKey": account + ":default"],
			emit: { envelope in
				let event = envelope["event"] as? [String: Any]
				if event?["reqId"] as? String == "evaluate" { XCTFail("evaluation must not go to shared event sink") }
			},
			restoreReply: { envelope in
				let event = envelope["event"] as? [String: Any]
				let result = event?["result"] as? [String: Any]
				XCTAssertEqual(event?["reqId"] as? String, "evaluate")
				XCTAssertEqual(event?["type"] as? String, "ack")
				XCTAssertEqual(event?["ok"] as? Bool, true)
				XCTAssertEqual(result?["chain"] as? String, "unknown")
				requestReply.fulfill()
			}
		)
		wait(for: [requestReply], timeout: 2)
		XCTAssertNil(BeamioChatPgpKeychain.publicRecord(eoa: account))
	}

	func testNonG2AttachKeepsTheRouteAndMailboxAlreadyOwnedByTheNativeListen() {
		let session = BeamioConetChatModule.Session()
		session.eoa = account
		session.ownRouteArmoredPublicKey = route
		session.mailboxIp = "192.0.2.11"
		let page: [String: Any] = ["eoa": account, "ownRouteArmoredPublicKey": OwnRouteCheckTests.routeOther, "mailboxIp": "192.0.2.22"]
		XCTAssertFalse(session.ready)
		BeamioConetChatModule.applyInitIdentity(page, to: session, attached: true)
		XCTAssertEqual(session.ownRouteArmoredPublicKey, route)
		XCTAssertEqual(session.mailboxIp, "192.0.2.11")
		BeamioConetChatModule.applyInitIdentity(page, to: session, attached: false)
		XCTAssertEqual(session.ownRouteArmoredPublicKey, OwnRouteCheckTests.routeOther)
		XCTAssertEqual(session.mailboxIp, "192.0.2.22")
	}

	func testRestoredPGPKeychainIOFailureAutomaticallyRetriesWithinTheSameOwner() throws {
		let kAccount = BeamioChatPgpKeychain.kAccount(eoa: account)
		let walletWrites = store.writes
		let listenerGeneration = BeamioConetChatModule.testMailboxListenerGeneration()
		var before: [String: String] = [:]
		beforeRouteReply = {
			before = BeamioChatPgpKeychain.scopedSnapshot(eoa: self.account)
			XCTAssertEqual(BeamioChatPgpKeychain.publicRecord(eoa: self.account)?.pgpKeyId, self.userID)
			BeamioChatPgpKeychain.testReadUnavailableAccounts = [kAccount]
		}
		XCTAssertEqual(BeamioConetChatModule.testFinishPGPRestore(eoa: account, evaluation: restore), "ok")
		XCTAssertNil(BeamioChatPgpKeychain.publicRecord(eoa: account))
		XCTAssertEqual(calls.filter { $0 == "eth_call" }.count, 1)
		let retry = try XCTUnwrap(routeRetries.first)
		XCTAssertEqual(routeRetries.map(\.delay), [0.25])
		routeRetries.removeAll()
		beforeRouteReply = nil
		BeamioChatPgpKeychain.testReadUnavailableAccounts = []
		BeamioChatPgpKeychain.testWriteBudget = 1
		let wallet = store.keys
		retry.run()
		XCTAssertTrue(routeRetries.isEmpty)
		XCTAssertEqual(BeamioChatPgpKeychain.testWriteBudget, 0)
		XCTAssertEqual(BeamioChatPgpKeychain.publicRecord(eoa: account)?.routePublicKeyArmor, route)
		XCTAssertEqual(calls.filter { $0 == "eth_call" }.count, 2)
		XCTAssertEqual(BeamioChatPgpKeychain.scopedSnapshot(eoa: account).filter { !$0.key.hasSuffix("VerifiedV1") }, before)
		XCTAssertEqual(store.keys, wallet)
		XCTAssertEqual(store.writes, walletWrites)
		XCTAssertEqual(BeamioConetChatModule.testMailboxListenerGeneration(), listenerGeneration)
	}

	func testPGPPreflightSeparatesKeychainIOFailureFromARecordThatIsAbsent() throws {
		let attempt = try XCTUnwrap(BeamioConetChatModule.testMailboxRouteCompletion(eoa: account))
		XCTAssertEqual(attempt(), .recordNotReady)
		XCTAssertEqual(BeamioPGPRestoreCommands.writeLocal(eoa: account, evaluation: restore).code, "ok")
		let kAccount = BeamioChatPgpKeychain.kAccount(eoa: account)
		let scopedOwner = account + ":default|recipientEoa"
		for item in [kAccount, scopedOwner] {
			BeamioChatPgpKeychain.testReadUnavailableAccounts = [item]
			XCTAssertEqual(attempt(), .storageUnavailable)
		}
		XCTAssertTrue(calls.isEmpty)
	}

	func testQueuedEarlyRefusalsDropAfterAReplacementWalletBeforeReply() {
		let current = expectation(description: "current account gets its refusal")
		var requests: [String] = []
		let sink: BeamioConetChatModule.WebEmit = { envelope in
			guard let event = envelope["event"] as? [String: Any], let reqId = event["reqId"] as? String else { return }
			requests.append(reqId)
			if reqId == "current" {
				XCTAssertEqual(event["error"] as? String, "account_mismatch")
				current.fulfill()
			}
		}
		BeamioConetChatModule.handleCommand(
			["type": "pgpRestore", "reqId": "stale-credential", "accountKey": account + ":default", "privateKeyArmor": "fixture"],
			emit: { _ in }, restoreReply: sink
		)
		BeamioConetChatModule.handleCommand(
			["type": "pgpRestoreEvaluate", "reqId": "stale-mismatch", "accountKey": other + ":default"],
			emit: { _ in }, restoreReply: sink
		)
		setWallet(other)
		BeamioConetChatModule.handleCommand(
			["type": "pgpRestore", "reqId": "current", "accountKey": account + ":default"],
			emit: { _ in }, restoreReply: sink
		)
		wait(for: [current], timeout: 2)
		XCTAssertEqual(requests, ["current"])
		XCTAssertTrue(calls.isEmpty)
	}

	func testQueuedEarlyRefusalCannotCrossASequenceChangeForTheSameWallet() {
		BeamioPwaWalletSync.recordAccepted(41)
		let current = expectation(description: "same account at the new sequence gets its own reply")
		var requests: [String] = []
		let sink: BeamioConetChatModule.WebEmit = { envelope in
			guard let event = envelope["event"] as? [String: Any], let reqId = event["reqId"] as? String else { return }
			requests.append(reqId)
			if reqId == "current" {
				XCTAssertEqual(event["error"] as? String, "account_mismatch")
				current.fulfill()
			}
		}
		BeamioConetChatModule.handleCommand(
			["type": "pgpRestore", "reqId": "old", "accountKey": other + ":default"],
			emit: { _ in }, restoreReply: sink
		)
		BeamioPwaWalletSync.recordAccepted(42)
		BeamioConetChatModule.handleCommand(
			["type": "pgpRestore", "reqId": "current", "accountKey": other + ":default"],
			emit: { _ in }, restoreReply: sink
		)
		wait(for: [current], timeout: 2)
		XCTAssertEqual(requests, ["current"])
		XCTAssertTrue(calls.isEmpty)
	}

	func testRouteSeenBeforeRestoreBecomesPublicAfterTheScopedRecordCommits() throws {
		XCTAssertEqual(try XCTUnwrap(BeamioConetChatModule.testMailboxRouteCompletion(eoa: account))(), .recordNotReady)
		XCTAssertEqual(BeamioConetChatModule.testFinishPGPRestore(eoa: account, evaluation: restore), "ok")
		let record = BeamioChatPgpKeychain.publicRecord(eoa: account)
		XCTAssertTrue(record?.pgpKeyId == userID)
		XCTAssertTrue(record?.routePublicKeyArmor == route)
	}

	func testRouteSeenAfterRestoreStillBecomesPublicWhenTheRunningRouteAlreadyMatches() throws {
		XCTAssertEqual(BeamioPGPRestoreCommands.writeLocal(eoa: account, evaluation: restore).code, "ok")
		let session = try XCTUnwrap(BeamioConetChatModule.testCurrentSession())
		XCTAssertTrue(session.ownRouteArmoredPublicKey.isEmpty, "the init session keeps the pre-warm route snapshot")
		var wakeCount = 0
		BeamioConetChatModule.testMailboxRouteListenerWakeScheduler = { $0() }
		BeamioConetChatModule.testMailboxRouteListenerWake = { wakeCount += 1 }
		XCTAssertEqual(BeamioOwnRouteCheck.verdict(listenArmor: route, chain: .ok(routeKeyId: routeID, routeArmor: route)), .match)
		XCTAssertEqual(try XCTUnwrap(BeamioConetChatModule.testMailboxRouteCompletion(eoa: account))(), .saved)
		XCTAssertTrue(BeamioChatPgpKeychain.publicRecord(eoa: account)?.routePublicKeyArmor == route)
		XCTAssertEqual(session.ownRouteArmoredPublicKey, route, "the verified route is published to the existing session")
		XCTAssertEqual(session.pgpPublicKeyArmored, BeamioChatPgpKeychain.publicRecord(eoa: account)?.publicKeyArmor ?? "")
		XCTAssertEqual(wakeCount, 1, "a stale listener is scheduled to retry with the refreshed route")
	}

	func testAlreadyExistingUserPGPCompletesTheMissingRouteAndRepeatedReadDoesNotWrite() throws {
		XCTAssertEqual(BeamioPGPRestoreCommands.writeLocal(eoa: account, evaluation: restore).code, "ok")
		XCTAssertEqual(BeamioPGPRestoreCommands.writeLocal(eoa: account, evaluation: restore).code, "already_exists")
		XCTAssertEqual(BeamioChatPgpKeychain.completePublicRoute(try proof()), .saved)
		BeamioChatPgpKeychain.testWriteBudget = 0
		XCTAssertEqual(BeamioChatPgpKeychain.completePublicRoute(try proof()), .unchanged)
		XCTAssertEqual(BeamioChatPgpKeychain.testWriteBudget, 0)
	}

	func testAStoredDifferentRouteCannotBeOverwritten() throws {
		XCTAssertEqual(BeamioPGPRestoreCommands.writeLocal(eoa: account, evaluation: restore).code, "ok")
		let other = OwnRouteCheckTests.routeOther
		XCTAssertTrue(BeamioChatPgpKeychain.upsert(eoa: account, fromWeb: ["routePublicKeyArmor": other]))
		XCTAssertEqual(BeamioChatPgpKeychain.completePublicRoute(try proof()), .conflict)
		XCTAssertTrue(BeamioChatPgpKeychain.publicRecord(eoa: account)?.routePublicKeyArmor == other)
	}

	func testWalletRouteAndPGPTrustFailuresStayUnknown() {
		knownUser = false
		XCTAssertThrowsError(try BeamioMailboxRouteReadiness.read(eoa: account).get())
		knownUser = true
		encryptionID = userID
		XCTAssertThrowsError(try BeamioMailboxRouteReadiness.read(eoa: account).get())
		encryptionID = nil
		rpcRouteArmor = "invalid route"
		XCTAssertThrowsError(try BeamioMailboxRouteReadiness.read(eoa: account).get())
		rpcRouteArmor = ""
		rpcRouteID = ""
		XCTAssertNil(try BeamioMailboxRouteReadiness.read(eoa: account).get())
		rpcUnavailable = true
		XCTAssertThrowsError(try BeamioMailboxRouteReadiness.read(eoa: account).get())
		rpcChain = "0x1"
		calls = []
		XCTAssertThrowsError(try BeamioMailboxRouteReadiness.read(eoa: account).get())
		XCTAssertEqual(calls, ["eth_chainId"])
	}

	func testRouteStorageFailuresLeaveRestoredPGPPresentAndRouteAbsent() throws {
		XCTAssertEqual(BeamioPGPRestoreCommands.writeLocal(eoa: account, evaluation: restore).code, "ok")
		BeamioChatPgpKeychain.testUnreadableFields = ["mailboxRoutePublicArmor"]
		XCTAssertEqual(BeamioChatPgpKeychain.completePublicRoute(try proof()), .storageUnavailable)
		BeamioChatPgpKeychain.testUnreadableFields = []
		BeamioChatPgpKeychain.testWriteBudget = 0
		XCTAssertEqual(BeamioChatPgpKeychain.completePublicRoute(try proof()), .storageUnavailable)
		XCTAssertTrue(BeamioChatPgpKeychain.publicRecord(eoa: account)?.pgpKeyId == userID)
		XCTAssertTrue(BeamioChatPgpKeychain.publicRecord(eoa: account)?.routePublicKeyArmor == "")
	}
	func testAtoBtoAWhileTheRouteReadIsInFlightCannotTouchEitherAccount() throws {
		XCTAssertEqual(BeamioPGPRestoreCommands.writeLocal(eoa: account, evaluation: restore).code, "ok")
		let pending = try XCTUnwrap(BeamioConetChatModule.testMailboxRouteCompletion(eoa: account))
		beforeRouteReply = {
			self.setWallet(self.other)
			self.setWallet(self.account)
		}
		XCTAssertEqual(pending(), .stale)
		XCTAssertTrue(try XCTUnwrap(BeamioConetChatModule.testCurrentSession()).ownRouteArmoredPublicKey.isEmpty,
		              "a replaced session cannot consume the older route proof")
		XCTAssertTrue(BeamioChatPgpKeychain.publicRecord(eoa: account)?.routePublicKeyArmor == "")
		XCTAssertNil(BeamioChatPgpKeychain.publicRecord(eoa: other))
		beforeRouteReply = nil
		XCTAssertEqual(try XCTUnwrap(BeamioConetChatModule.testMailboxRouteCompletion(eoa: account))(), .saved)
	}

	func testTheSameWalletWithADifferentAcceptedSeqCannotConsumeAnOlderRead() throws {
		BeamioPwaWalletSync.recordAccepted(100)
		XCTAssertEqual(BeamioPGPRestoreCommands.writeLocal(eoa: account, evaluation: restore).code, "ok")
		let pending = try XCTUnwrap(BeamioConetChatModule.testMailboxRouteCompletion(eoa: account))
		beforeRouteReply = { BeamioPwaWalletSync.recordAccepted(101) }
		XCTAssertEqual(pending(), .stale)
		XCTAssertTrue(BeamioChatPgpKeychain.publicRecord(eoa: account)?.routePublicKeyArmor == "")
		beforeRouteReply = nil
		XCTAssertEqual(try XCTUnwrap(BeamioConetChatModule.testMailboxRouteCompletion(eoa: account))(), .saved)
	}

	func testColdStartOverTheSameRecordLeavesTheVerifiedRouteUnchanged() throws {
		XCTAssertEqual(BeamioConetChatModule.testFinishPGPRestore(eoa: account, evaluation: restore), "ok")
		XCTAssertTrue(BeamioChatPgpKeychain.publicRecord(eoa: account)?.routePublicKeyArmor == route)
		BeamioPwaWalletSync.restartForTests()
		setWallet(account)
		BeamioChatPgpKeychain.testWriteBudget = 0
		XCTAssertEqual(try XCTUnwrap(BeamioConetChatModule.testMailboxRouteCompletion(eoa: account))(), .unchanged)
		XCTAssertEqual(BeamioChatPgpKeychain.testWriteBudget, 0)
	}

	func testForeignRecordOwnerDefersEvenWhenTheKeyMatchesTheChain() throws {
		XCTAssertEqual(BeamioPGPRestoreCommands.writeLocal(eoa: account, evaluation: restore).code, "ok")
		let ownerField = BeamioChatPgpKeychain.accountKey(eoa: account) + "|recipientEoa"
		BeamioChatPgpKeychain.memory?.values[ownerField] = other
		XCTAssertEqual(BeamioChatPgpKeychain.completePublicRoute(try proof()), .recordNotReady)
		XCTAssertTrue(BeamioChatPgpKeychain.publicRecord(eoa: account)?.routePublicKeyArmor == "")
		XCTAssertNil(BeamioChatPgpKeychain.publicRecord(eoa: other))
	}

	func testWalletLockGenerationChangesAfterTheRequestPreflight() throws {
		XCTAssertEqual(BeamioPGPRestoreCommands.writeLocal(eoa: account, evaluation: restore).code, "ok")
		let pending = try XCTUnwrap(BeamioConetChatModule.testMailboxRouteCompletion(eoa: account))
		beforeRouteReply = { BeamioPasscodeSession.shared.lockAll(reason: .logout) }
		XCTAssertEqual(pending(), .stale)
		XCTAssertTrue(BeamioChatPgpKeychain.publicRecord(eoa: account)?.routePublicKeyArmor == "")
	}

	func testFirstIdentityRestoreResultIsNeutralAndDoesNotClaimAKey() {
		BeamioConetChatModule.testRestoreEvaluation = .init(
			state: "first_identity", failureClass: nil, code: nil, offerEntry: true, uiKey: nil,
			armor: nil, chainPublicArmor: nil, chainSubkeyKeyID: nil, restoredSubkeyKeyID: nil
		)
		defer { BeamioConetChatModule.testRestoreEvaluation = nil }
		let terminal = expectation(description: "neutral restore result")
		BeamioConetChatModule.handleCommand(
			["type": "pgpRestore", "reqId": "first-identity-neutral", "accountKey": account + ":default"],
			emit: { _ in },
			restoreReply: { envelope in
				guard let event = envelope["event"] as? [String: Any], event["type"] as? String == "pgpRestoreResult" else { return }
				XCTAssertEqual(event["code"] as? String, "not_ready")
				XCTAssertEqual(event["state"] as? String, "undetermined")
				XCTAssertNil(event["first_identity"])
				terminal.fulfill()
			}
		)
		wait(for: [terminal], timeout: 5)
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: account), "neutral restore never creates or claims a key")
	}

	/// A prepared key kept without a run (route-only ruling, r4) is not a conflict with a run: P-G gives no basis for `busy` here, so the restore is
	/// `not_ready` as without a pending key. This pins the second `busy` trigger that d051f73 removed (PM-DECISION-ios-route-source-20261204, section 4).
	/// The pending key is kept untouched.
	func testAPendingKeyWithoutARunIsNotReadyNotBusy() {
		let pending = BeamioChatPgpKeychain.PendingIdentity(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA,
			idempotencyKey: "kept-without-run", seen: "synthetic", mode: "first")
		XCTAssertTrue(BeamioChatPgpKeychain.savePending(eoa: account, pending))
		XCTAssertFalse(BeamioFirstIdentityScheduler.isRunning(eoa: account))
		BeamioConetChatModule.testRestoreEvaluation = .init(
			state: "first_identity", failureClass: nil, code: nil, offerEntry: true, uiKey: nil,
			armor: nil, chainPublicArmor: nil, chainSubkeyKeyID: nil, restoredSubkeyKeyID: nil
		)
		defer { BeamioConetChatModule.testRestoreEvaluation = nil }
		let terminal = expectation(description: "restore answer without a run")
		BeamioConetChatModule.handleCommand(
			["type": "pgpRestore", "reqId": "pending-without-run", "accountKey": account + ":default"],
			emit: { _ in },
			restoreReply: { envelope in
				guard let event = envelope["event"] as? [String: Any], event["type"] as? String == "pgpRestoreResult" else { return }
				XCTAssertEqual(event["code"] as? String, "not_ready")
				XCTAssertEqual(event["state"] as? String, "undetermined")
				terminal.fulfill()
			}
		)
		wait(for: [terminal], timeout: 5)
		XCTAssertEqual(BeamioChatPgpKeychain.loadPending(eoa: account), pending, "the kept pending key is not changed by the restore answer")
	}

}
#endif
