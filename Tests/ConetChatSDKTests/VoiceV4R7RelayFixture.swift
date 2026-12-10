import Foundation
import XCTest
@testable import ConetChatSDK

/// Shared stub for the r7 relay checks: the infrastructure node table is the vector rows of wire/infra-node-table.json,
/// loaded through the table seam, and the chain transport answers nothing, so an on-demand refresh cannot reach a network.
/// Callers install it in setUp and call `uninstall` in tearDown.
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

    static func install(_ nodes: [Node]) {
        BeamioGuardianNodeWatch.shared.resetState()
        BeamioGuardianNodeWatch.tableLoad = { nodes }
        BeamioGuardianNodeWatch.tableStore = { _, _ in true }
        BeamioGuardianNodeWatch.rpcTransport = { _, _, _ in .failed }
        BeamioGuardianNodeWatch.onRosterArrived = {}
        BeamioGuardianNodeWatch.onNodesChanged = { _ in }
    }

    static func uninstall() {
        BeamioGuardianNodeWatch.shared.resetState()
        BeamioGuardianNodeWatch.rpcTransport = nil
        BeamioGuardianNodeWatch.tableLoad = { BeamioChatPgpKeychain.loadSiNodes() }
        BeamioGuardianNodeWatch.tableStore = { BeamioChatPgpKeychain.storeChainRoster(nodes: $0, mailboxIp: $1) }
        BeamioGuardianNodeWatch.onRosterArrived = { BeamioConetChatModule.rosterArrived() }
        BeamioGuardianNodeWatch.onNodesChanged = { BeamioEntryPool.shared.nodesChanged(removed: $0) }
    }
}
