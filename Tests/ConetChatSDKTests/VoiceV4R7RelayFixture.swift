import Foundation
import XCTest
@testable import ConetChatSDK

/// Constructor-injected test watcher for r7 relay checks. No shared product state is changed.
enum VoiceV4R7RelayFixture {
    typealias Node = BeamioChatPgpKeychain.SiNode

    /// Rows whose expect is "accept" in the vector: the four relay keys and the two mailbox route keys.
    static func infrastructureNodes() throws -> [Node] {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "infra-node-table", withExtension: "json",
                                                  subdirectory: "voice-v4/vectors/wire"))
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let rows = try XCTUnwrap(object["rows"] as? [[String: Any]])
        return try rows.map { entry in
            let row = try XCTUnwrap(entry["row"] as? [String: Any])
            let pgp = try XCTUnwrap(row["PGP"] as? String)
            let armor = try XCTUnwrap(String(data: try XCTUnwrap(Data(base64Encoded: pgp)), encoding: .utf8))
            return Node(ip: try XCTUnwrap(row["ip_addr"] as? String),
                        domain: try XCTUnwrap(row["PGPKey"] as? String),
                        region: row["region"] as? String ?? "",
                        armoredPublicKey: armor)
        }
    }

    static func install(_ nodes: [Node]) -> BeamioGuardianNodeWatch {
        BeamioGuardianNodeWatch(dependencies: .init(
            clock: { Date() },
            defaults: BeamioMemoryDefaults(),
            pageSize: 100,
            retryPause: { _ in },
            rpcTransport: { _, _, _ in .failed },
            tableLoad: { nodes },
            tableStore: { _, _ in true },
            onRosterArrived: {},
            onNodesChanged: { _ in }
        ))
    }

    static func verifier(_ watcher: BeamioGuardianNodeWatch, sign: ((String) -> String?)? = nil,
                         admitsAccept: @escaping (String, [String: Any]) -> Bool = { localEoa, offer in
                             BeamioCallerKeyJudge.admitsAccept(localEoa: localEoa, offer: offer)
                         }) -> BeamioVoiceV4Verifier {
        BeamioVoiceV4Verifier(watcher: watcher, sign: { message, expectedEoa in
            if let sign { return sign(message) }
            return try? BeamioConetChatSignBroker.requestEip191Sync(message: message, expectedEoa: expectedEoa).get()
        }, admitsAccept: admitsAccept)
    }
}
