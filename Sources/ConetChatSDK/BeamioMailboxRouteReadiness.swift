import Foundation

/// A route may serve the current transport before the restored user's PGP record can store it.
/// Only an account-bound, validated native chain read can complete the persisted public record.
enum BeamioMailboxRouteReadiness {
	enum Outcome: String {
		case saved, unchanged, conflict, recordNotReady, sourceUnavailable, noRegisteredRoute, storageUnavailable, stale
	}

	struct VerifiedRoute {
		let eoa: String
		let userFingerprint: String
		let userSubkeyID: String
		let routeKeyID: String
		let routeArmor: String
		init(eoa: String, userFingerprint: String, userSubkeyID: String, routeKeyID: String, routeArmor: String) {
			self.eoa = eoa
			self.userFingerprint = userFingerprint
			self.userSubkeyID = userSubkeyID
			self.routeKeyID = routeKeyID
			self.routeArmor = routeArmor
		}
	}

	#if BEAMIO_TEST_HOOKS
	static var testKeyIdentity: ((String) -> (fingerprint: String, subkeyKeyID: String)?)?
	static var testEncryptionRecipient: ((String) -> String?)?
	#endif

	static func keyIdentity(_ armor: String) -> (fingerprint: String, subkeyKeyID: String)? {
		#if BEAMIO_TEST_HOOKS
		if let testKeyIdentity { return testKeyIdentity(armor) }
		#endif
		return BeamioPGPBackup.keyIdentity(armor: armor)
	}

	private static func encryptionRecipient(_ armor: String) -> String? {
		#if BEAMIO_TEST_HOOKS
		if let testEncryptionRecipient { return testEncryptionRecipient(armor) }
		#endif
		// The native backend selects the usable encryption key. Inspect its sole recipient,
		// since taking the first packet ID would also accept signing-only or unusable subkeys.
		guard let ciphertext = BeamioPGPNative.encryptArmored(publicArmor: armor, plaintext: Data([0])),
		      let recipients = BeamioPGPInbound.scan(armor: ciphertext)?.recipientKeyIDs,
		      recipients.count == 1 else { return nil }
		return recipients[0]
	}

	static func read(eoa: String) -> Result<VerifiedRoute?, Error> {
#if BEAMIO_QA
		return BeamioMailboxRouteQAScope.bindRead { readUnlogged(eoa: eoa) }
#else
		return readUnlogged(eoa: eoa)
#endif
	}

	/// The body of `read`, unchanged. Under BEAMIO_QA the stages record their codes through `BeamioMailboxRouteQAScope`.
	static func readUnlogged(eoa: String) -> Result<VerifiedRoute?, Error> {
		guard eoa == eoa.lowercased(), let call = BeamioOwnRouteCheck.searchKeyCallData(eoa: eoa)
		else {
#if BEAMIO_QA
			BeamioMailboxRouteQAScope.record(.callBuild)
#endif
			return .failure(AddressPGPChain.ReadError.malformed)
		}
		// Do not reuse AddressPGPChain.configuration: its contract comes from page init.
		let config = AddressPGPChain.Configuration(
			contract: BeamioOwnRouteCheck.addressPgp, chainId: 224422,
			rpcURL: AddressPGPChain.shellEndpoint ?? AddressPGPChain.defaultShellEndpoint
		)
		guard config.isUsable else {
#if BEAMIO_QA
			BeamioMailboxRouteQAScope.record(.configUnusable)
#endif
			return .failure(AddressPGPChain.ReadError.unconfigured)
		}
		return AddressPGPChain.validatedBlock(using: config).flatMap { block in
			AddressPGPChain.rpc("eth_call", [["to": config.contract, "data": call], block], using: config).flatMap { value in
				guard let text = value as? String, let bytes = AddressPGPChain.rpcBytes(fromHex: text)
				else {
#if BEAMIO_QA
					BeamioMailboxRouteQAScope.record(.callResultMalformed)
#endif
					return .failure(AddressPGPChain.ReadError.malformed)
				}
				return decode(bytes, eoa: eoa)
			}
		}
	}

	private static func decode(_ bytes: [UInt8], eoa: String) -> Result<VerifiedRoute?, Error> {
		let malformed = AddressPGPChain.ReadError.malformed
		guard bytes.count >= 160, let online = AddressPGPChain.word(bytes, at: 128), online == 0 || online == 1
		else {
#if BEAMIO_QA
			BeamioMailboxRouteQAScope.record(.decodeHeader)
#endif
			return .failure(malformed)
		}
		var offset = 160
		var fields: [String] = []
		for headOffset in [0, 32, 64, 96] {
			guard AddressPGPChain.word(bytes, at: headOffset) == offset,
			      let (field, end) = AddressPGPChain.decodedString(bytes, headOffset: headOffset, minimumOffset: 160)
			else {
#if BEAMIO_QA
				BeamioMailboxRouteQAScope.record(.decodeField)
#endif
				return .failure(malformed)
			}
			fields.append(field)
			offset = end
		}
		guard offset == bytes.count else {
#if BEAMIO_QA
			BeamioMailboxRouteQAScope.record(.decodeTail)
#endif
			return .failure(malformed)
		}
		let noRoute = fields[2].isEmpty && fields[3].isEmpty && online == 0
		if noRoute && fields[0].isEmpty && fields[1].isEmpty { return .success(nil) }
		guard let userID = keyID(fields[0]), let userArmor = publicArmor(fields[1]),
		      let user = keyIdentity(userArmor), keyID(user.subkeyKeyID) == userID,
		      let userFingerprint = fingerprint(user.fingerprint) else {
#if BEAMIO_QA
			BeamioMailboxRouteQAScope.record(.decodeUser)
#endif
			return .failure(malformed)
		}
		if noRoute { return .success(nil) }
		guard let routeID = keyID(fields[2]), let routeArmor = publicArmor(fields[3], allowMissingPadding: true),
		      let route = keyIdentity(routeArmor), let primary = fingerprint(route.fingerprint),
		      routeID != String(primary.suffix(16)), routeID != String(primary.prefix(16)),
		      keyID(route.subkeyKeyID) == routeID,
		      encryptionRecipient(routeArmor) == routeID else {
#if BEAMIO_QA
			BeamioMailboxRouteQAScope.record(.decodeRoute)
#endif
			return .failure(malformed)
		}
		return .success(VerifiedRoute(eoa: eoa, userFingerprint: userFingerprint, userSubkeyID: userID, routeKeyID: routeID, routeArmor: routeArmor))
	}

	static func fingerprint(_ value: String) -> String? {
		let upper = value.uppercased()
		guard upper.count == 40 || upper.count == 64, upper.allSatisfy({ $0.isASCII && $0.isHexDigit }) else { return nil }
		return upper
	}

	static func keyID(_ value: String) -> String? {
		let upper = value.uppercased()
		guard upper.count == 16, upper.allSatisfy({ $0.isASCII && $0.isHexDigit }), upper != "0000000000000000" else { return nil }
		return upper
	}

	/// `allowMissingPadding` is set for the route armor only: the chain may hold its standard base64 without the trailing `=` padding.
	/// The user armor keeps the strict decoding it had before.
	private static func publicArmor(_ value: String, allowMissingPadding: Bool = false) -> String? {
		let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
		let text: String?
		if trimmed.hasPrefix("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
			text = trimmed
		} else {
			let compact = trimmed.components(separatedBy: .whitespacesAndNewlines).joined()
			let data = allowMissingPadding ? paddedBase64(compact) : Data(base64Encoded: compact)
			text = data.flatMap { String(data: $0, encoding: .utf8) }?.trimmingCharacters(in: .whitespacesAndNewlines)
		}
		return text.flatMap(armoredPublicBlock)
	}

	/// Standard base64 with the tail padding restored when it is missing (length mod 4 of 2 or 3). Any `=` that is present must be exactly the
	/// canonical tail: a `=` in the middle, a wrong count, or length mod 4 of 1 gives nil. Input that is already complete is decoded unchanged.
	private static func paddedBase64(_ compact: String) -> Data? {
		let pads = compact.reversed().prefix(while: { $0 == "=" }).count
		let body = String(compact.dropLast(pads))
		guard !body.contains("="), body.count % 4 != 1 else { return nil }
		let expected = body.count % 4 == 0 ? 0 : 4 - body.count % 4
		guard pads == 0 || pads == expected else { return nil }
		return Data(base64Encoded: body + String(repeating: "=", count: expected))
	}

	static func armoredPublicBlock(_ raw: String) -> String? {
		let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
		guard text.hasPrefix("-----BEGIN PGP PUBLIC KEY BLOCK-----"),
		      text.hasSuffix("-----END PGP PUBLIC KEY BLOCK-----"), !text.contains("PRIVATE KEY BLOCK") else { return nil }
		return text
	}

	static func canonicalArmor(_ armor: String) -> String {
		armor.components(separatedBy: .whitespacesAndNewlines).joined()
	}

	static func sameArmor(_ first: String, _ second: String) -> Bool {
		canonicalArmor(first) == canonicalArmor(second)
	}
}
