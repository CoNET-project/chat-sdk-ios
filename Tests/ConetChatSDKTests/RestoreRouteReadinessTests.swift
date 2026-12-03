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
	}

	override func tearDown() {
		AddressPGPChain.transport = savedTransport
		BeamioMailboxRouteReadiness.testKeyIdentity = nil
		BeamioMailboxRouteReadiness.testEncryptionRecipient = nil
		BeamioChatPgpKeychain.testWriteBudget = nil
		BeamioChatPgpKeychain.testUnreadableFields = []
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

	private func proof() throws -> BeamioMailboxRouteReadiness.VerifiedRoute {
		try XCTUnwrap(BeamioMailboxRouteReadiness.read(eoa: account).get())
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
		XCTAssertEqual(BeamioOwnRouteCheck.verdict(listenArmor: route, chain: .ok(routeKeyId: routeID, routeArmor: route)), .match)
		XCTAssertEqual(try XCTUnwrap(BeamioConetChatModule.testMailboxRouteCompletion(eoa: account))(), .saved)
		XCTAssertTrue(BeamioChatPgpKeychain.publicRecord(eoa: account)?.routePublicKeyArmor == route)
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

}
#endif
