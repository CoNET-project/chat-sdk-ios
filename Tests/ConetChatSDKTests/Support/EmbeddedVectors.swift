// Byte copies of the shared conformance vector files that the env-gated tests read.
// Generated from the committed sources in the provenance line of each entry. Do not edit by hand:
// The generator is not in this checkout; the provenance text of the no-key entry was corrected by hand, its bytes and sha256 are unchanged.
// regenerate from the sources. The sha256 is the digest of the source bytes; VectorFileResolver checks it before use.
// Why embedded: the test target's resources are fixed in Package.swift (no change allowed in batch 4), and the TCC policy
// keeps the test host from reading ~/Downloads, so the bytes are compiled in. Provenance is in each entry.

struct EmbeddedVector {
	let file: String
	let sha256: String
	let provenance: String
	let text: String
}

enum EmbeddedVectors {
	static let all: [EmbeddedVector] = [
		EmbeddedVector(
			file: "gate-state-vectors.v2.json",
			sha256: "b2434150f14e584a44bacb9c876746625200695f9b201e60d87ffed62be4af7e",
			provenance: "beamio-UI @ 74c7e8f0:src/services/__fixtures__/gate-state-vectors.v2.json",
			text: #"""
{
  "file": "gate-state-vectors.v2.json",
  "spec": "门控状态向量（gate-state）：外层门控与内层应答的期望。版本 v2。判定字段与期望以接口规格现行版为准；本描述不含规格编号。",
  "revision": "版本 v2：由版本 v1 去除描述字段中的内部编号得到。判定字段、输入与期望均未改动。变更记录见接口规格的修订行。Peter 裁定删除 consoleLog（未知动作静默丢弃）：shellNotGated 删去 consoleLog 一名，删去 G0、G1 两条 consoleLog NG 向量；版本号仍为 v2，条目计数与 sha256 已按此更新。",
  "generator": "gen-mnemonic-nokey-scan-vectors.mjs",
  "testKeyNote": "合成测试私钥，SHA-256(\"chat-local-test-private-key-v1\")；记录 EOA 由此派生。不是真实钱包，禁止用于生产。",
  "recordEoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
  "states": {
    "G0": "设备无原生钥记录。no_key。",
    "G1": "设备有原生钥记录，本会话未成功 init。not_ready。",
    "G2": "已成功 init，EOA 与记录一致。既有行为，不在本向量内。"
  },
  "order": [
    "1. 退役的三个命令名：not_supported（所有状态）。",
    "2. 允许清单（hello、pause、resume、destroy、nativeImportOpen）与状态查询（walletStatus、passcodeStatus）：按本向量的 cases。",
    "3. G0：其余一律 no_key，不读 payload。",
    "4. G1：init 核对 EOA，一致则 ok 并进入 G2，不一致或缺失则 address_mismatch；其余一律 not_ready，不读 payload。",
    "5. G2：既有行为。",
    "6. shellNotGated（12 名）：G0、G1 各一例，期望不被门控拒绝（不返回 no_key 或 not_ready）。不规定应答码，应答由各壳动作实现。",
    "7. 壳层拒绝 4 名（notifyVoiceMicReady、queryIncomingCallOutcome、startNativeVoiceMic、cacheCallerAvatars）：G0 回 no_key，G1 回 not_ready，不读 payload。",
    "8. setNativeChatPgpSecrets 已删除：不在本向量内。旧调用按本规格的未知命令规则应答 unknown_command。",
    "9. 本向量的 SH 与 NG 行为外层（壳层）门控应答。内层命令集合另见 innerUnknown。"
  ],
  "shellGated": [
    "prepareSystemCall",
    "cancelPreparedSystemCall",
    "startSystemCall",
    "reportIncomingSystemCall",
    "endSystemCall",
    "clearOfflineChatAlerts",
    "notifyBackgroundChat",
    "postPgpCiphertext",
    "setNativeVoiceRelayNodes",
    "setNativeSiNodeRoster",
    "chatModuleSignResponse",
    "bindPushIdentity",
    "registerPushDeviceHttp",
    "saveRecoveryQrToPhotos",
    "scanRecoveryQr"
  ],
  "shellNotGated": [
    "startPhysicalCardBind",
    "cancelPhysicalCardBind",
    "saveFile",
    "scanQr",
    "requestCameraCapture",
    "requestPhotoPicker",
    "webContentReady",
    "openURL",
    "openInAppBrowser",
    "queryInstalledApps",
    "applyEmbeddedPwaUpdate",
    "publishAppState"
  ],
  "innerUnknown": {
    "rule": "内层收到以下名称时，应答 {type:\"ack\", reqId, ok:false, error:\"unknown_command\"}，恰好一次，G0、G1、G2 均然，先于门控。这些名称为外层动作、已删除的来电类名称，或规格中无桥接名的名称。本清单与外层门控行互不替代。",
    "expect": "unknown_command",
    "states": [
      "G0",
      "G1",
      "G2"
    ],
    "names": [
      "bindPushIdentity",
      "cacheCallerAvatars",
      "cancelPreparedSystemCall",
      "chatModuleSignResponse",
      "clearOfflineChatAlerts",
      "endSystemCall",
      "identity.provision",
      "notifyBackgroundChat",
      "notifyVoiceMicReady",
      "postPgpCiphertext",
      "prepareSystemCall",
      "queryIncomingCallOutcome",
      "registerPushDeviceHttp",
      "reportIncomingSystemCall",
      "saveRecoveryQrToPhotos",
      "scanRecoveryQr",
      "setNativeSiNodeRoster",
      "setNativeVoiceRelayNodes",
      "startNativeVoiceMic",
      "startPhysicalCardBind",
      "startSystemCall"
    ]
  },
  "cases": [
    {
      "id": "G1-NK-W2",
      "state": "G1",
      "command": "deriveLocalKeys",
      "payload": {},
      "expect": {
        "code": "unknown_command",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-W3",
      "state": "G1",
      "command": "protocolKeys",
      "payload": {},
      "expect": {
        "code": "unknown_command",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-W4",
      "state": "G1",
      "command": "fragmentKeys",
      "payload": {},
      "expect": {
        "code": "unknown_command",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-W5a",
      "state": "G1",
      "command": "signMessage",
      "kind": "selfAuth",
      "payload": {},
      "expect": {
        "code": "unknown_command",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-W5b",
      "state": "G1",
      "command": "signMessage",
      "kind": "pointerEip712",
      "payload": {},
      "expect": {
        "code": "unknown_command",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-W5c",
      "state": "G1",
      "command": "signMessage",
      "kind": "chatRouteRegister",
      "payload": {},
      "expect": {
        "code": "unknown_command",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-W5d",
      "state": "G1",
      "command": "signMessage",
      "kind": "envelope",
      "payload": {},
      "expect": {
        "code": "unknown_command",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-W5e",
      "state": "G1",
      "command": "signMessage",
      "kind": "group",
      "payload": {},
      "expect": {
        "code": "unknown_command",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-W5f",
      "state": "G1",
      "command": "signMessage",
      "kind": "voice",
      "payload": {},
      "expect": {
        "code": "unknown_command",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-W5g",
      "state": "G1",
      "command": "signMessage",
      "kind": "gossip",
      "payload": {},
      "expect": {
        "code": "unknown_command",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-W6c",
      "state": "G1",
      "command": "pgpDecryptInbound",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-W7",
      "state": "G1",
      "command": "ephemeralSign",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-C1",
      "state": "G1",
      "command": "historySign",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-C2",
      "state": "G1",
      "command": "gossipSign",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-C5",
      "state": "G1",
      "command": "deriveSubkeys",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-N0",
      "state": "G1",
      "command": "walletAddress",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-N1",
      "state": "G1",
      "command": "walletSignTypedData",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-N2",
      "state": "G1",
      "command": "walletSignMessage",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-N3",
      "state": "G1",
      "command": "walletSendTransaction",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-N3b",
      "state": "G1",
      "command": "walletTransfer",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-N4",
      "state": "G1",
      "command": "walletSignUserOp",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-PC1",
      "state": "G1",
      "command": "passcodeRun",
      "mode": "enable",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-PC2",
      "state": "G1",
      "command": "passcodeRun",
      "mode": "change",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-PC3",
      "state": "G1",
      "command": "passcodeRun",
      "mode": "disable",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-PC4",
      "state": "G1",
      "command": "passcodeRun",
      "mode": "unlock",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K2",
      "state": "G1",
      "command": "provisionIdentity",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K3",
      "state": "G1",
      "command": "setNodes",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K4",
      "state": "G1",
      "command": "setRoutes",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K5",
      "state": "G1",
      "command": "nodesResponse",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K6",
      "state": "G1",
      "command": "send",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K7",
      "state": "G1",
      "command": "sendGroup",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K8",
      "state": "G1",
      "command": "ackInbound",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K9",
      "state": "G1",
      "command": "mailboxCommand",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K10",
      "state": "G1",
      "command": "ownMailboxCommand",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K11",
      "state": "G1",
      "command": "issueGroupTombstone",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K12",
      "state": "G1",
      "command": "issueGroupRoster",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K13",
      "state": "G1",
      "command": "historyRead",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K14",
      "state": "G1",
      "command": "historyLoad",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K15",
      "state": "G1",
      "command": "historyAppend",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K16",
      "state": "G1",
      "command": "historyListConversations",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K17",
      "state": "G1",
      "command": "voiceListen",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K18",
      "state": "G1",
      "command": "voiceFrame",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K19",
      "state": "G1",
      "command": "voiceUnlisten",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K20",
      "state": "G1",
      "command": "queryPresence",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K21",
      "state": "G1",
      "command": "queryNativeWake",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K22",
      "state": "G1",
      "command": "clearIdentity",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K23",
      "state": "G1",
      "command": "historyOpenConversation",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K24",
      "state": "G1",
      "command": "historyLoadOlder",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K25",
      "state": "G1",
      "command": "historyReportLayout",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K26",
      "state": "G1",
      "command": "historyClearCache",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K27",
      "state": "G1",
      "command": "historyFullSync",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K28",
      "state": "G1",
      "command": "historyImportBatch",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-K29",
      "state": "G1",
      "command": "historyVerifyImport",
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-X1",
      "state": "G1",
      "command": "walletTransferOnce",
      "payload": {},
      "expect": {
        "code": "not_supported",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-X2",
      "state": "G1",
      "command": "walletTransferStatus",
      "payload": {},
      "expect": {
        "code": "not_supported",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-X3",
      "state": "G1",
      "command": "walletTransferSwitched",
      "payload": {},
      "expect": {
        "code": "not_supported",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-S1",
      "state": "G1",
      "command": "walletStatus",
      "payload": {},
      "expect": {
        "status": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G1-NK-S2",
      "state": "G1",
      "command": "passcodeStatus",
      "payload": {},
      "expect": {
        "hasKey": true,
        "set": "device-level",
        "locked": "device-level",
        "walletState": "present",
        "payloadRead": false
      }
    },
    {
      "id": "G1-AL-1",
      "state": "G1",
      "command": "hello",
      "payload": {},
      "expect": {
        "code": "allowed",
        "payloadRead": false
      }
    },
    {
      "id": "G1-AL-2",
      "state": "G1",
      "command": "pause",
      "payload": {},
      "expect": {
        "code": "allowed",
        "payloadRead": false
      }
    },
    {
      "id": "G1-AL-3",
      "state": "G1",
      "command": "resume",
      "payload": {},
      "expect": {
        "code": "allowed",
        "payloadRead": false
      }
    },
    {
      "id": "G1-AL-4",
      "state": "G1",
      "command": "destroy",
      "payload": {},
      "expect": {
        "code": "allowed",
        "payloadRead": false
      }
    },
    {
      "id": "G1-AL-5",
      "state": "G1",
      "command": "nativeImportOpen",
      "payload": {},
      "expect": {
        "code": "allowed",
        "payloadRead": false
      }
    },
    {
      "id": "G1-AL-6",
      "state": "G1",
      "command": "nativeRecoveryOpen",
      "payload": {},
      "expect": {
        "code": "allowed",
        "payloadRead": false
      }
    },
    {
      "id": "G1-AL-7",
      "state": "G1",
      "command": "nativeAccountCreateOpen",
      "payload": {},
      "expect": {
        "code": "allowed",
        "payloadRead": false
      }
    },
    {
      "id": "G1-INIT-OK",
      "state": "G1",
      "command": "init",
      "payload": {
        "identity": {
          "eoaAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
        },
        "nodes": [
          {
            "region": "test-region",
            "ip_addr": "192.0.2.1",
            "armoredPublicKey": "PLACEHOLDER-NOT-KEY-MATERIAL",
            "nftNumber": 0,
            "domain": "node.example.invalid"
          }
        ]
      },
      "expect": {
        "code": "ok",
        "session": "ready",
        "payloadRead": true
      }
    },
    {
      "id": "G1-INIT-NODES-NULL",
      "state": "G1",
      "command": "init",
      "payload": {
        "identity": {
          "eoaAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
        },
        "nodes": null
      },
      "keychainNodes": true,
      "expect": {
        "code": "bad_request",
        "payloadRead": true
      }
    },
    {
      "id": "G1-INIT-NODES-STRING",
      "state": "G1",
      "command": "init",
      "payload": {
        "identity": {
          "eoaAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
        },
        "nodes": "https://node.example.invalid"
      },
      "keychainNodes": true,
      "expect": {
        "code": "bad_request",
        "payloadRead": true
      }
    },
    {
      "id": "G1-INIT-NODES-STRING-ARRAY",
      "state": "G1",
      "command": "init",
      "payload": {
        "identity": {
          "eoaAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
        },
        "nodes": [
          "https://node.example.invalid"
        ]
      },
      "keychainNodes": true,
      "expect": {
        "code": "bad_request",
        "payloadRead": true
      }
    },
    {
      "id": "G1-INIT-NODES-MISSING",
      "state": "G1",
      "command": "init",
      "payload": {
        "identity": {
          "eoaAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
        }
      },
      "keychainNodes": false,
      "expect": {
        "code": "nodes_unavailable",
        "payloadRead": true
      }
    },
    {
      "id": "G1-INIT-NODES-MISSING-KC",
      "state": "G1",
      "command": "init",
      "payload": {
        "identity": {
          "eoaAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
        }
      },
      "keychainNodes": true,
      "expect": {
        "code": "ok",
        "session": "ready",
        "payloadRead": true
      }
    },
    {
      "id": "G1-INIT-NODES-EMPTY",
      "state": "G1",
      "command": "init",
      "payload": {
        "identity": {
          "eoaAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
        },
        "nodes": []
      },
      "keychainNodes": false,
      "expect": {
        "code": "nodes_unavailable",
        "payloadRead": true
      }
    },
    {
      "id": "G1-INIT-NODES-EMPTY-KC",
      "state": "G1",
      "command": "init",
      "payload": {
        "identity": {
          "eoaAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
        },
        "nodes": []
      },
      "keychainNodes": true,
      "expect": {
        "code": "nodes_unavailable",
        "payloadRead": true
      }
    },
    {
      "id": "G1-INIT-MISMATCH",
      "state": "G1",
      "command": "init",
      "payload": {
        "identity": {
          "eoaAddress": "0x2222222222222222222222222222222222222222"
        }
      },
      "expect": {
        "code": "address_mismatch",
        "payloadRead": true
      }
    },
    {
      "id": "G1-INIT-MISSING",
      "state": "G1",
      "command": "init",
      "payload": {},
      "expect": {
        "code": "address_mismatch",
        "payloadRead": true
      }
    },
    {
      "id": "G2-INIT-MATCH",
      "state": "G2",
      "command": "init",
      "payload": {
        "identity": {
          "eoaAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
        }
      },
      "expect": {
        "code": "ok",
        "session": "ready",
        "payloadRead": true
      }
    },
    {
      "id": "G2-INIT-MISMATCH",
      "state": "G2",
      "command": "init",
      "payload": {
        "identity": {
          "eoaAddress": "0x2222222222222222222222222222222222222222"
        }
      },
      "expect": {
        "code": "address_mismatch",
        "payloadRead": true
      }
    },
    {
      "id": "G2-INIT-MISSING",
      "state": "G2",
      "command": "init",
      "payload": {},
      "expect": {
        "code": "address_mismatch",
        "payloadRead": true
      }
    },
    {
      "id": "G0-SH-prepareSystemCall",
      "state": "G0",
      "command": "prepareSystemCall",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "no_key",
        "payloadRead": false
      }
    },
    {
      "id": "G1-SH-prepareSystemCall",
      "state": "G1",
      "command": "prepareSystemCall",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G0-SH-cancelPreparedSystemCall",
      "state": "G0",
      "command": "cancelPreparedSystemCall",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "no_key",
        "payloadRead": false
      }
    },
    {
      "id": "G1-SH-cancelPreparedSystemCall",
      "state": "G1",
      "command": "cancelPreparedSystemCall",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G0-SH-startSystemCall",
      "state": "G0",
      "command": "startSystemCall",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "no_key",
        "payloadRead": false
      }
    },
    {
      "id": "G1-SH-startSystemCall",
      "state": "G1",
      "command": "startSystemCall",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G0-SH-reportIncomingSystemCall",
      "state": "G0",
      "command": "reportIncomingSystemCall",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "no_key",
        "payloadRead": false
      }
    },
    {
      "id": "G1-SH-reportIncomingSystemCall",
      "state": "G1",
      "command": "reportIncomingSystemCall",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G0-SH-endSystemCall",
      "state": "G0",
      "command": "endSystemCall",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "no_key",
        "payloadRead": false
      }
    },
    {
      "id": "G1-SH-endSystemCall",
      "state": "G1",
      "command": "endSystemCall",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G0-SH-clearOfflineChatAlerts",
      "state": "G0",
      "command": "clearOfflineChatAlerts",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "no_key",
        "payloadRead": false
      }
    },
    {
      "id": "G1-SH-clearOfflineChatAlerts",
      "state": "G1",
      "command": "clearOfflineChatAlerts",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G0-SH-notifyBackgroundChat",
      "state": "G0",
      "command": "notifyBackgroundChat",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "no_key",
        "payloadRead": false
      }
    },
    {
      "id": "G1-SH-notifyBackgroundChat",
      "state": "G1",
      "command": "notifyBackgroundChat",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G0-SH-postPgpCiphertext",
      "state": "G0",
      "command": "postPgpCiphertext",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "no_key",
        "payloadRead": false
      }
    },
    {
      "id": "G1-SH-postPgpCiphertext",
      "state": "G1",
      "command": "postPgpCiphertext",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G0-SH-setNativeVoiceRelayNodes",
      "state": "G0",
      "command": "setNativeVoiceRelayNodes",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "no_key",
        "payloadRead": false
      }
    },
    {
      "id": "G1-SH-setNativeVoiceRelayNodes",
      "state": "G1",
      "command": "setNativeVoiceRelayNodes",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G0-SH-setNativeSiNodeRoster",
      "state": "G0",
      "command": "setNativeSiNodeRoster",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "no_key",
        "payloadRead": false
      }
    },
    {
      "id": "G1-SH-setNativeSiNodeRoster",
      "state": "G1",
      "command": "setNativeSiNodeRoster",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G0-SH-chatModuleSignResponse",
      "state": "G0",
      "command": "chatModuleSignResponse",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "no_key",
        "payloadRead": false
      }
    },
    {
      "id": "G1-SH-chatModuleSignResponse",
      "state": "G1",
      "command": "chatModuleSignResponse",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G0-SH-bindPushIdentity",
      "state": "G0",
      "command": "bindPushIdentity",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "no_key",
        "payloadRead": false
      }
    },
    {
      "id": "G1-SH-bindPushIdentity",
      "state": "G1",
      "command": "bindPushIdentity",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G0-SH-registerPushDeviceHttp",
      "state": "G0",
      "command": "registerPushDeviceHttp",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "no_key",
        "payloadRead": false
      }
    },
    {
      "id": "G1-SH-registerPushDeviceHttp",
      "state": "G1",
      "command": "registerPushDeviceHttp",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G0-SH-saveRecoveryQrToPhotos",
      "state": "G0",
      "command": "saveRecoveryQrToPhotos",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "no_key",
        "payloadRead": false
      }
    },
    {
      "id": "G1-SH-saveRecoveryQrToPhotos",
      "state": "G1",
      "command": "saveRecoveryQrToPhotos",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G0-SH-scanRecoveryQr",
      "state": "G0",
      "command": "scanRecoveryQr",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "no_key",
        "payloadRead": false
      }
    },
    {
      "id": "G1-SH-scanRecoveryQr",
      "state": "G1",
      "command": "scanRecoveryQr",
      "shell": true,
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G0-CLR-PENDING",
      "state": "G0",
      "command": "clearIdentity",
      "clearPending": true,
      "payload": {},
      "expect": {
        "code": "ok",
        "payloadRead": false
      }
    },
    {
      "id": "G0-CLR-NOPENDING",
      "state": "G0",
      "command": "clearIdentity",
      "clearPending": false,
      "payload": {},
      "expect": {
        "code": "no_key",
        "payloadRead": false
      }
    },
    {
      "id": "G1-CLR-PENDING",
      "state": "G1",
      "command": "clearIdentity",
      "clearPending": true,
      "payload": {},
      "expect": {
        "code": "ok",
        "payloadRead": false
      }
    },
    {
      "id": "G1-CLR-NOPENDING",
      "state": "G1",
      "command": "clearIdentity",
      "clearPending": false,
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G0-NG-startPhysicalCardBind",
      "state": "G0",
      "command": "startPhysicalCardBind",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G1-NG-startPhysicalCardBind",
      "state": "G1",
      "command": "startPhysicalCardBind",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G0-NG-cancelPhysicalCardBind",
      "state": "G0",
      "command": "cancelPhysicalCardBind",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G1-NG-cancelPhysicalCardBind",
      "state": "G1",
      "command": "cancelPhysicalCardBind",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G0-NG-saveFile",
      "state": "G0",
      "command": "saveFile",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G1-NG-saveFile",
      "state": "G1",
      "command": "saveFile",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G0-NG-scanQr",
      "state": "G0",
      "command": "scanQr",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G1-NG-scanQr",
      "state": "G1",
      "command": "scanQr",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G0-NG-requestCameraCapture",
      "state": "G0",
      "command": "requestCameraCapture",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G1-NG-requestCameraCapture",
      "state": "G1",
      "command": "requestCameraCapture",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G0-NG-requestPhotoPicker",
      "state": "G0",
      "command": "requestPhotoPicker",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G1-NG-requestPhotoPicker",
      "state": "G1",
      "command": "requestPhotoPicker",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G0-NG-webContentReady",
      "state": "G0",
      "command": "webContentReady",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G1-NG-webContentReady",
      "state": "G1",
      "command": "webContentReady",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G0-NG-openURL",
      "state": "G0",
      "command": "openURL",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G1-NG-openURL",
      "state": "G1",
      "command": "openURL",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G0-NG-openInAppBrowser",
      "state": "G0",
      "command": "openInAppBrowser",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G1-NG-openInAppBrowser",
      "state": "G1",
      "command": "openInAppBrowser",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G0-NG-queryInstalledApps",
      "state": "G0",
      "command": "queryInstalledApps",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G1-NG-queryInstalledApps",
      "state": "G1",
      "command": "queryInstalledApps",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G0-NG-applyEmbeddedPwaUpdate",
      "state": "G0",
      "command": "applyEmbeddedPwaUpdate",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G1-NG-applyEmbeddedPwaUpdate",
      "state": "G1",
      "command": "applyEmbeddedPwaUpdate",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G0-NG-publishAppState",
      "state": "G0",
      "command": "publishAppState",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G1-NG-publishAppState",
      "state": "G1",
      "command": "publishAppState",
      "shell": true,
      "notGated": true,
      "payload": {},
      "expect": {
        "gateRefused": false,
        "forbiddenCodes": [
          "no_key",
          "not_ready"
        ]
      }
    },
    {
      "id": "G0-RJ-notifyVoiceMicReady",
      "state": "G0",
      "command": "notifyVoiceMicReady",
      "shell": true,
      "rejectName": true,
      "payload": {},
      "expect": {
        "code": "no_key",
        "payloadRead": false
      }
    },
    {
      "id": "G1-RJ-notifyVoiceMicReady",
      "state": "G1",
      "command": "notifyVoiceMicReady",
      "shell": true,
      "rejectName": true,
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G0-RJ-queryIncomingCallOutcome",
      "state": "G0",
      "command": "queryIncomingCallOutcome",
      "shell": true,
      "rejectName": true,
      "payload": {},
      "expect": {
        "code": "no_key",
        "payloadRead": false
      }
    },
    {
      "id": "G1-RJ-queryIncomingCallOutcome",
      "state": "G1",
      "command": "queryIncomingCallOutcome",
      "shell": true,
      "rejectName": true,
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G0-RJ-startNativeVoiceMic",
      "state": "G0",
      "command": "startNativeVoiceMic",
      "shell": true,
      "rejectName": true,
      "payload": {},
      "expect": {
        "code": "no_key",
        "payloadRead": false
      }
    },
    {
      "id": "G1-RJ-startNativeVoiceMic",
      "state": "G1",
      "command": "startNativeVoiceMic",
      "shell": true,
      "rejectName": true,
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    },
    {
      "id": "G0-RJ-cacheCallerAvatars",
      "state": "G0",
      "command": "cacheCallerAvatars",
      "shell": true,
      "rejectName": true,
      "payload": {},
      "expect": {
        "code": "no_key",
        "payloadRead": false
      }
    },
    {
      "id": "G1-RJ-cacheCallerAvatars",
      "state": "G1",
      "command": "cacheCallerAvatars",
      "shell": true,
      "rejectName": true,
      "payload": {},
      "expect": {
        "code": "not_ready",
        "payloadRead": false
      }
    }
  ],
  "counts": {
    "cases": 144,
    "shellNotGatedCases": 24,
    "shellRejectCases": 8,
    "g1Commands": 67,
    "g1Init": 10,
    "shellGated": 15,
    "shellNotGated": 12
  }
}

"""#
		),
		EmbeddedVector(
			file: "derivation-vectors.v1.json",
			sha256: "90fa56833f7e18c65a76ee08831013df10a3e848428327da3d0ce2996cafcae8",
			provenance: "chat-sdk-android @ 6b48bb05:spec/derivation-vectors.v1.json",
			text: #"""
{
  "file": "derivation-vectors.v1.json",
  "purpose": "派生细则向量（spec §25.43）：C1 historySign、W3/W4 协议密钥、C5 deriveSubkeys、W7 ephemeralSign。两端共用。公开测试密钥与合成值。",
  "spec": "v1.1- §25.43（测试 T-233 至 T-236）",
  "generator": "gen-derivation-vectors.mjs",
  "authoritative": {
    "sdk": "vendor/conet-chat-sdk/dist/local/keys.js、dist/voice-v3.js（PWA SilentPassUI-v2 工作树，编译产物）",
    "walletLayer": "src/services/walletCore.ts（deriveProtocolKeys、deriveSubkeys）；worker/history.ts（init、fragmentKey）"
  },
  "inputs": {
    "mnemonicNote": "BIP-39 公开测试助记词（12 个 abandon 加 about），路径 m/44'/60'/0'/0/0",
    "P": "1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727",
    "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
    "workspace": "default",
    "chainId": 224422,
    "tk": "0x5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
    "tkAddress": "0xa8049bb68181799124f98e467dd749e120abfa64",
    "sid": "0123456789abcdef0123456789abcdef",
    "wk": "AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw=",
    "relayKeyId": "syn-pgpkeyid-a-0001",
    "timestamp": 1762992000
  },
  "encodings": {
    "hkdf": "HKDF-SHA256（RFC 5869），输出 32 字节；盐缺省为零长度；info 为 UTF-8",
    "S": "小写 0x + 130 位十六进制，UTF-8 为 132 字节",
    "keccak": "keccak256(utf8(S))，32 字节",
    "genesisCid": "\"0x\" + 64 位小写十六进制（历史 worker 中的 cid_-1，作为 info 的字符串）",
    "hexOutputs": "派生输出在 C5 与 W3、W4 的应答中为小写十六进制，不带 0x 前缀"
  },
  "cases": [
    {
      "id": "D-01",
      "group": "C1",
      "title": "historySign：协议域、S（EIP-191）与 R_proto = keccak256(utf8(S))",
      "testIds": [
        "T-233"
      ],
      "expect": {
        "domain": "beamio.chat.history.v1|224422|0x9858effd232b4033e47d90003d41ec34ecaeda94",
        "S": "0xa07449dee9b1a485ac07a45e72f3159de72af3e073e05230b2385c544d0094c5520f3feee6b6188c79426041cbf30d2c4057cc655db17d4949ec83aa18d4a3d91c",
        "sUtf8Bytes": 132,
        "RPROTO": "bae6641061fe9613e9459d540f3d4cf9b79f2d90413a4cfb31e44ef8f281cfd4"
      }
    },
    {
      "id": "D-02",
      "group": "W3",
      "title": "indexEncKey = HKDF(R_proto, \"index-enc\")，空盐，32 字节",
      "testIds": [
        "T-233"
      ],
      "expect": {
        "indexEncKey": "85e0663673ac4703583c6aafb3b99462b97ac068a170b52e0398a9dd31b150cf"
      }
    },
    {
      "id": "D-03",
      "group": "W3",
      "title": "genesisCid = \"0x\" + hex(HKDF(R_proto, \"frag-genesis\"))",
      "testIds": [
        "T-233"
      ],
      "expect": {
        "genesisCid": "0xa4521e0d0d3ffa8e10c3fb340bfcb4850727c6f34752bda110b82173e84ea22f",
        "genesisBytes": "a4521e0d0d3ffa8e10c3fb340bfcb4850727c6f34752bda110b82173e84ea22f"
      }
    },
    {
      "id": "D-04",
      "group": "W4",
      "title": "片段 0 的密钥：HKDF(R_proto, \"frag|0|\" + genesisCid)",
      "testIds": [
        "T-234"
      ],
      "expect": {
        "seq": 0,
        "prevCid": "0xa4521e0d0d3ffa8e10c3fb340bfcb4850727c6f34752bda110b82173e84ea22f",
        "fragKey": "05df431d230cdaa97ae2711792db852d23dd86b964f49768307404b0d3a01aa8"
      }
    },
    {
      "id": "D-05",
      "group": "W4",
      "title": "片段 1 的密钥：HKDF(R_proto, \"frag|1|\" + prevCid)，prevCid 为 CID 字符串",
      "testIds": [
        "T-234"
      ],
      "expect": {
        "seq": 1,
        "prevCid": "bafySYN0000000000000000000000000000000000000000000000001",
        "fragKey": "fa20a9bfe59fd7969b04ca1337b4afa55e617f5e1ea64171d7bd4da9f8c8beae"
      }
    },
    {
      "id": "D-06",
      "group": "C5",
      "title": "R_db = HKDF(P, \"beamio-chat-local-root|v1|eoa|default\", salt \"beamio-chat-local-root|salt|v1\")（仅进程内；C5 不返回）",
      "testIds": [
        "T-235"
      ],
      "expect": {
        "RDB": "f54fff8f2fbaf8a2014154362ff1d228f73c0d422c94fd336f4f35db63e86c52"
      },
      "notReturned": true
    },
    {
      "id": "D-07",
      "group": "C5",
      "title": "C5 返回：K_id、K_idx、DEK、kcv（小写 eoa，工作区 default）",
      "testIds": [
        "T-235"
      ],
      "expect": {
        "kId": "d08e4866d3e18097e6407a9dcb316dc3eda7038d6b554ea6d1310b68ae0e1071",
        "kIdx": "a7a3208f4b9d39aa14a088b0ff34eb277686bb561eff1ebd680939d6e03c1023",
        "dek": "4779476b08197d2816b2eb4dab3b306cf1882855251c27d4d5a27a9f33449d1f",
        "kcv": "f19d655fc43101e09e622046d08780296cfa99f01af4c832d17dabfd6683f530"
      }
    },
    {
      "id": "D-08",
      "group": "C5",
      "title": "DEK 的 info 必须用小写 eoa：大小写混合的 eoa 得到不同的 DEK（负例）",
      "testIds": [
        "T-235"
      ],
      "expect": {
        "dekLowercase": "4779476b08197d2816b2eb4dab3b306cf1882855251c27d4d5a27a9f33449d1f",
        "dekMixedCaseWouldBe": "6989ad636f2c82ac56f3001f22497910ae6d1dd164abbecfc4c90424d57debd4"
      },
      "mustDiffer": [
        "dekLowercase",
        "dekMixedCaseWouldBe"
      ]
    },
    {
      "id": "D-09",
      "group": "C5",
      "title": "stable_id = base64url(HMAC(K_idx, utf8(sendKey)))（示例）",
      "testIds": [
        "T-235"
      ],
      "expect": {
        "sendKey": "SYN-SENDKEY-0001",
        "stableId": "A9eoJuys2GPQH2qZlvf3JciWmAXFHmKyhkgz--37wnQ"
      }
    },
    {
      "id": "D-10",
      "group": "C5",
      "title": "conv_blind = base64url(HMAC(K_idx, utf8(convKey)))（示例）",
      "testIds": [
        "T-235"
      ],
      "expect": {
        "convKey": "SYN-CONV-0001",
        "convBlind": "_s00-cZ0B7ONtv0187UXTlgVnku46XcDoFvz5fF5jvo"
      }
    },
    {
      "id": "D-11",
      "group": "W4",
      "title": "W4 批次：64 个 (seq, prevCid) 全部派生，按输入顺序输出；前两把与 D-04、D-05 一致（§25.43.5）",
      "testIds": [
        "T-373"
      ],
      "expect": {
        "batchSize": 64,
        "pairs": [
          {
            "seq": 0,
            "prevCid": "0xa4521e0d0d3ffa8e10c3fb340bfcb4850727c6f34752bda110b82173e84ea22f"
          },
          {
            "seq": 1,
            "prevCid": "bafySYN0000000000000000000000000000000000000000000000001"
          },
          {
            "seq": 2,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000002"
          },
          {
            "seq": 3,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000003"
          },
          {
            "seq": 4,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000004"
          },
          {
            "seq": 5,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000005"
          },
          {
            "seq": 6,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000006"
          },
          {
            "seq": 7,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000007"
          },
          {
            "seq": 8,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000008"
          },
          {
            "seq": 9,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000009"
          },
          {
            "seq": 10,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000010"
          },
          {
            "seq": 11,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000011"
          },
          {
            "seq": 12,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000012"
          },
          {
            "seq": 13,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000013"
          },
          {
            "seq": 14,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000014"
          },
          {
            "seq": 15,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000015"
          },
          {
            "seq": 16,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000016"
          },
          {
            "seq": 17,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000017"
          },
          {
            "seq": 18,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000018"
          },
          {
            "seq": 19,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000019"
          },
          {
            "seq": 20,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000020"
          },
          {
            "seq": 21,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000021"
          },
          {
            "seq": 22,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000022"
          },
          {
            "seq": 23,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000023"
          },
          {
            "seq": 24,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000024"
          },
          {
            "seq": 25,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000025"
          },
          {
            "seq": 26,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000026"
          },
          {
            "seq": 27,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000027"
          },
          {
            "seq": 28,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000028"
          },
          {
            "seq": 29,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000029"
          },
          {
            "seq": 30,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000030"
          },
          {
            "seq": 31,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000031"
          },
          {
            "seq": 32,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000032"
          },
          {
            "seq": 33,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000033"
          },
          {
            "seq": 34,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000034"
          },
          {
            "seq": 35,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000035"
          },
          {
            "seq": 36,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000036"
          },
          {
            "seq": 37,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000037"
          },
          {
            "seq": 38,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000038"
          },
          {
            "seq": 39,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000039"
          },
          {
            "seq": 40,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000040"
          },
          {
            "seq": 41,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000041"
          },
          {
            "seq": 42,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000042"
          },
          {
            "seq": 43,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000043"
          },
          {
            "seq": 44,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000044"
          },
          {
            "seq": 45,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000045"
          },
          {
            "seq": 46,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000046"
          },
          {
            "seq": 47,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000047"
          },
          {
            "seq": 48,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000048"
          },
          {
            "seq": 49,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000049"
          },
          {
            "seq": 50,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000050"
          },
          {
            "seq": 51,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000051"
          },
          {
            "seq": 52,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000052"
          },
          {
            "seq": 53,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000053"
          },
          {
            "seq": 54,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000054"
          },
          {
            "seq": 55,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000055"
          },
          {
            "seq": 56,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000056"
          },
          {
            "seq": 57,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000057"
          },
          {
            "seq": 58,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000058"
          },
          {
            "seq": 59,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000059"
          },
          {
            "seq": 60,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000060"
          },
          {
            "seq": 61,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000061"
          },
          {
            "seq": 62,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000062"
          },
          {
            "seq": 63,
            "prevCid": "bafySYN00000000000000000000000000000000000000000000000000000063"
          }
        ],
        "keys": [
          "05df431d230cdaa97ae2711792db852d23dd86b964f49768307404b0d3a01aa8",
          "fa20a9bfe59fd7969b04ca1337b4afa55e617f5e1ea64171d7bd4da9f8c8beae",
          "86ec36903076f645362349445f3f15b15dbed8464f5519b55e352478f77f8e82",
          "5ed137fdd0b3db04f0a99971d75b70237dd8c715765c984cea1720ed98c37b1a",
          "86a0eaf805bf38b0209debe9bb4ee72e6b18c9bc7af23bb39d1e4f018f345462",
          "51eec48193bfdec9aa2822c69e8d7a34fdfcfd9f017dff8aa9d7fe01069144e7",
          "beea812c7b7930b70ed09d4a1a47b4010dbb6de29369a6c9da48311c0fcfca4e",
          "581b316dfe54ecd270b32c6becdfaff51e9fd2b55378782be9647fe08191dd42",
          "c948597f0e58a5ab17aa54ad5e95d67b3376d3e10fd9449d3d6108ef90851d80",
          "33cb0c7cc8233eded309800c701a645d68ded7c54aba5ea0ba0d8a9a9ad814d9",
          "96cd1f16bc080acea970b7c12ecded13a406f515f14b4e44a9a13b75ca44bc65",
          "b8c7e9535f17a62dfaf31fd17aa89cd28c3410cfb052785769f9e23e7abc87f4",
          "c3e0efbcd808ecc8181ca855c572f550f91833914fe0f785110084bc7fd8f1ac",
          "a76ed5fc4f9ceef9d0adb42af6045aa708f7c8bf504d068e14f6964e31e90dde",
          "dac4b853ff181e9156476f243e570a67bc6066aa9332a1f99e0f9677e708d833",
          "acbfdac6b5e479f7ac26bd28585322f4832830277c0d8053d22ce103df097e14",
          "78e711254ed22c83aebd545edbabf6b2c379c37fdf8e15e393b83728c316ddcb",
          "1f9bcc0877654a169d4ddcc167de6bf94bddd63470b89abc7ca707ab28085b88",
          "eeb4fd1cc5207b5403984f9ecd466fc8cc0a033df42977def47d17ec022e024a",
          "e7d09bc9f1b98fab0b2df4287ee827fd70a174fe9f6bb6d1efb6a41445945c61",
          "13fb374a60ca0b212d05a4a45df8c32ab49d50b55144eecfb1e81127fd8052fd",
          "0b465a5e80f1d4712cffd3fe6460fcf03b770ce12c7d48934282f71b91c27db4",
          "fa30010df6af9d2016ec9e12dfc4834c3e0b03d9b0f522886d289dc1ee22ee42",
          "1019c2f96564cd44657d259cc7548ba7d176b483e63dc8f97ec4760dca56d953",
          "c28656d59fc0e953a26734c4d50db4d07e1ee1d5065178743059ec4fd6b28125",
          "74b32c69128c2b3a3a65ff5cbd251956c25f1ad4ebeee721b5d1a3c8d4a00c82",
          "807f6ecd6c9ae8415cdacac014a97d5879190e2c0e6ed2c86147c677b485dd59",
          "3e6dbf272c5e26259cdf3b0e9bed752adb8f4ad65236f57394a97975a88a6b65",
          "3928643716be0ea4dadb42eb1278f37644dc818d99904e616f2a5313dc820a7b",
          "cf599a695c77f3f2ea14e52496e3bfb1b7309a3c11409ff2bd463fafdf5e4098",
          "ecf9d904f026c2f633a625dff16fe11069da75dfb66faf02f959ece764e89073",
          "3ef3902813a7d9aeecafb91a6d71c91e2bb8e4952374d856bf13c471122e64db",
          "0bf4169ffa0045d5c4d69dd48b4bea5e851c46b94f38cae309ffde2e05281636",
          "339e9c23798ab233f6dc624748a24df039bca4494f22920fa19ee643b3ca991d",
          "50f050120f674e8ec93ddcc7bb3f5340370f6c1f74591f267c61bb91e5d6999d",
          "c64878f5e543eae9aa554182ae95b2cbf60cd57c0cc1792ea4ef3e4840246d1d",
          "cba9b28b0cafa666bfdca1b03c5e4f35d4fcbe6acee61260feaef53af5206748",
          "89d81e6bda48d74a163e863e0787cb070197d279c614bd75af7d6deb051a315c",
          "2b664af04b2f0747b43e615e06060a3cc2d020e112e7c9ebc1c82933f80009a7",
          "e7f747e4149253563015ecbc60da33e8487d472a1712eb8fca6b39a446f058b1",
          "959964355e7a320150f94b5a889f4732a4936d9e4b61fcb4ac25a42cb036667a",
          "03f78ca3f842609c6a934c2d0b203f7ea86883e2e78ff705bbcf42a42fbe88d1",
          "97f1720841be986fddcf419b8cca22f2f507fce662c4cc52d24b0110aaab1f83",
          "7d0343d00991f317cdd737b627dadc04614df2f4cee3bc6bbd5d83c59ebe4243",
          "2deb09607405843d8f788bcf1047fba104d51f84ba20214dff558fd2e6156604",
          "63c37707bd7e069b885763a0640c798985007444ca95d365990385c0529721cc",
          "7b17b008b14e4865ae0e67eb74469e6e8b54197f0df8012489d572a0439476f8",
          "b4fe5d67923ca25a52ad34b165ca173c7f5c70bf0f7d613b49217bbdfdcff82a",
          "e62ba75623b5e3a7f77e861e6acec7dd4fb4f4ddadba9d6944146442472757fd",
          "f32e22d66c575a745763fb82db4e73d58bacdcd5758b954a49ad47d53144e384",
          "4a1be447909d22c1aa8d42390eb678408ebac85850d486101216dd5315de1d7e",
          "98a0df758860903e1a9f3ead1da86a9ca4d63ccf2c366f8a31067fbcda5e4b6a",
          "7ecd581d4e09914b865304111667abbe65c3705fbf8ace6255179fee3dc3ce05",
          "4733c94778995fc8258d0421d7eb6de32bc0cc315c2114bccd4fc9ed620a7d53",
          "256101f9af17c264996ae4ec2ae31a4ebb6b75157e1ff4c188ba603c50a0aa87",
          "f84023a7e1314ed493fa9387e0eb6cf270f8c3ca2180a889f0eda0f89ed6c644",
          "b187ee0258137d7baebafc7484846ade40afaba4e00c4286b67df6b7d4e1d715",
          "7fb1b0b891927d25908f77986ea8092faf7b8aaac8a6ce9dac4b4aae2b64229c",
          "a03b69c00c9334a1db758a374a419c2993ed4181dc19c04a5079a0424c8b29ec",
          "7fa57ce7bf5b7dcd61a3424efbfae121a82f797133585dce812132b4bf5b0c04",
          "28cb8d7b13f021b4734458bbe87565f0783783f7d1bd1c85f1db106e33ddc07e",
          "0eda754426b8ec465006ea7eb93cb1681cf85496f814e92bca1bebfd73d84ebb",
          "cfb1217fbca68fed233113fbe409b42cdfba235f00319e9743daf50f82418dc5",
          "58a6485109b1a2c6b5f643e541ded4b458fa2958029975e2624a3cf803d04094"
        ]
      }
    },
    {
      "id": "D-12",
      "group": "W4",
      "title": "W4 批次：65 个 (seq, prevCid) 整批拒绝 batch_too_large，不截断，不派生任何密钥",
      "testIds": [
        "T-374"
      ],
      "expect": {
        "batchSize": 65,
        "error": "batch_too_large",
        "maxBatch": 64,
        "derivedKeys": 0
      }
    },
    {
      "id": "D-13",
      "group": "W4",
      "title": "W4 批次：0 个 (seq, prevCid) 为 bad_batch，不派生任何密钥",
      "testIds": [
        "T-375"
      ],
      "expect": {
        "batchSize": 0,
        "error": "bad_batch",
        "derivedKeys": 0
      }
    },
    {
      "id": "W-01",
      "group": "W7",
      "title": "voiceListen 文本与 T 的 EIP-191 签名（relayKeyId 转大写）",
      "testIds": [
        "T-236"
      ],
      "expect": {
        "temp": "0xa8049bb68181799124f98e467dd749e120abfa64",
        "text": "conet.voice.sse.listen.v3|0123456789abcdef0123456789abcdef|AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw=|SYN-PGPKEYID-A-0001|1762992000",
        "tempSig": "0x7abdbac2a757034615484b6e4b0f4eef3c627cc5f0c9d2cf0a6f99015b00427116f7aeb5e5b301527b8bdb9635bffc381a40fcffe60f088276ffbd12b43d8cde1c"
      }
    }
  ],
  "negativeCases": [
    {
      "id": "N-01",
      "title": "C5 与 R_db、R_proto 不出现在结果中",
      "testIds": [
        "T-235"
      ]
    },
    {
      "id": "N-02",
      "title": "W7 的 tk 只允许 voiceListen 文本；voicePay 文本由账户签名（W5 kind voice），不经 W7",
      "testIds": [
        "T-236"
      ]
    },
    {
      "id": "N-03",
      "title": "W7 的 sid 不是 32 位小写十六进制：bad_request",
      "testIds": [
        "T-236"
      ]
    },
    {
      "id": "N-04",
      "title": "W7 的 relayKeyId 在文本中转大写",
      "testIds": [
        "T-236"
      ]
    }
  ],
  "counts": {
    "cases": 14,
    "negative": 4
  },
  "toolVersions": {
    "ethers": "6.16.0",
    "node": "v22.23.3"
  },
  "notCovered": [
    "R_proto 的 S 依赖 EIP-191 的 RFC 6979 确定性签名（ethers 与 ethers 的其它实现一致）。其它实现应以本向量的 S 为准。",
    "W4 对 prevCid 的取值规则（片段链的 CID 来源）：由片段链的写入路径决定，本向量只给出 HKDF 的输入输出。D-11 至 D-13 的 prevCid 为合成值，仅用于批次契约。",
    "语音临时密钥 T 的生成（ethers.Wallet.createRandom）不在向量中。向量用合成的 tk。",
    "派生的数据格式（密文布局）见 §8、§21、§23，不在本生成器中。"
  ]
}

"""#
		),
		EmbeddedVector(
			file: "mnemonic-derivation-vectors.v1.json",
			sha256: "944097ee088592bf4ee33e3d894fc6f6987abf3564472881d0db990ab736594e",
			provenance: "chat-sdk-android @ 6b48bb05:spec/mnemonic-derivation-vectors.v1.json",
			text: #"""
{
  "file": "mnemonic-derivation-vectors.v1.json",
  "spec": "spec §25.26（第二十七批，裁定）",
  "generator": "gen-mnemonic-nokey-scan-vectors.mjs",
  "testKeyNote": "合成测试私钥，SHA-256(\"chat-local-test-private-key-v1\")，与 §23、§25.23、§25.25 同源；不是真实钱包，禁止用于生产。",
  "mnemonicNote": "助记词只使用 BIP-39 公开测试向量（由 00 熵生成）；不是真实钱包，禁止用于生产。",
  "ethers": "6.17.0",
  "derivationPath": "m/44'/60'/0'/0/0",
  "passphrase": "",
  "testEoa12": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
  "wordlistRule": "小写后按词 NFKD；词数 12、15、18、21、24；校验和必须有效；首尾 ASCII 空白先去除（25.26.2）",
  "groups": [
    "valid",
    "invalid"
  ],
  "derivation": [
    {
      "id": "MD-1",
      "group": "valid",
      "input": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      "expect": {
        "code": "ok",
        "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
        "path": "m/44'/60'/0'/0/0"
      },
      "note": "12 词，公开测试向量"
    },
    {
      "id": "MD-2",
      "group": "valid",
      "input": "ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABANDON ABOUT",
      "expect": {
        "code": "ok",
        "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
        "path": "m/44'/60'/0'/0/0"
      },
      "note": "全大写（ethers 先小写化）"
    },
    {
      "id": "MD-3",
      "group": "valid",
      "input": "\t  abandon   abandon   abandon   abandon   abandon   abandon   abandon   abandon   abandon   abandon   abandon   about  \n",
      "expect": {
        "code": "ok",
        "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
        "path": "m/44'/60'/0'/0/0"
      },
      "note": "词间多空白与 NBSP，首尾 ASCII 空白去除"
    },
    {
      "id": "MD-4",
      "group": "valid",
      "input": "ａｂａｎｄｏｎ abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      "expect": {
        "code": "ok",
        "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
        "path": "m/44'/60'/0'/0/0"
      },
      "note": "首词全角字母，按词 NFKD 后为 abandon"
    },
    {
      "id": "MD-5",
      "group": "valid",
      "input": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon address",
      "expect": {
        "code": "ok",
        "eoa": "0x54be88525b024a20229fe7f6f62dc0884e4aaa0a",
        "path": "m/44'/60'/0'/0/0"
      },
      "note": "15 词，公开测试熵 00×20"
    },
    {
      "id": "MD-6",
      "group": "valid",
      "input": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
      "expect": {
        "code": "ok",
        "eoa": "0xf278cf59f82edcf871d630f28ecc8056f25c1cdb",
        "path": "m/44'/60'/0'/0/0"
      },
      "note": "24 词，公开测试熵 00×32"
    },
    {
      "id": "MD-7",
      "group": "invalid",
      "input": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
      "expect": {
        "code": "invalid_mnemonic"
      },
      "note": "11 词，词数不合法"
    },
    {
      "id": "MD-8",
      "group": "invalid",
      "input": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about abandon",
      "expect": {
        "code": "invalid_mnemonic"
      },
      "note": "13 词"
    },
    {
      "id": "MD-9",
      "group": "invalid",
      "input": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
      "expect": {
        "code": "invalid_mnemonic"
      },
      "note": "12 词，校验和不符（末词应为 about）"
    },
    {
      "id": "MD-10",
      "group": "invalid",
      "input": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abouu",
      "expect": {
        "code": "invalid_mnemonic"
      },
      "note": "词不在 BIP-39 英文表"
    },
    {
      "id": "MD-11",
      "group": "invalid",
      "input": "",
      "expect": {
        "code": "invalid_mnemonic"
      },
      "note": "空输入"
    },
    {
      "id": "MD-12",
      "group": "invalid",
      "input": " \t\n ",
      "expect": {
        "code": "invalid_mnemonic"
      },
      "note": "仅空白"
    },
    {
      "id": "MD-13",
      "group": "invalid",
      "input": "0x78c08ce2d2b3fcc5674235d61587b11daebeb0bd4b44a263b827f0ba7743b0bd",
      "expect": {
        "code": "invalid_mnemonic"
      },
      "note": "助记词模式收到私钥十六进制：拒绝，且输出不得含 P（负控制）"
    },
    {
      "id": "MD-14",
      "group": "invalid",
      "input": "about abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
      "expect": {
        "code": "invalid_mnemonic"
      },
      "note": "词序颠倒，校验和不符"
    }
  ],
  "importMnemonicMode": [
    {
      "id": "MI-1",
      "input": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      "ctx": {
        "nativeRecord": false
      },
      "expect": {
        "code": "ok",
        "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
        "record": "written",
        "readback": "ok",
        "passcodeState": "NO_PASSCODE",
        "nativeRecordAfter": "present",
        "mnemonicPersisted": false
      }
    },
    {
      "id": "MI-2",
      "input": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      "ctx": {
        "expectedEoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
        "nativeRecord": false
      },
      "expect": {
        "code": "ok",
        "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
        "record": "written",
        "readback": "ok",
        "passcodeState": "NO_PASSCODE",
        "nativeRecordAfter": "present",
        "mnemonicPersisted": false
      }
    },
    {
      "id": "MI-3",
      "input": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
      "ctx": {
        "expectedEoa": "0x2222222222222222222222222222222222222222",
        "nativeRecord": false
      },
      "expect": {
        "code": "address_mismatch",
        "record": "none",
        "nativeRecordAfter": "none"
      }
    },
    {
      "id": "MI-4",
      "input": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      "ctx": {
        "nativeRecord": true
      },
      "expect": {
        "code": "already_exists",
        "record": "none",
        "nativeRecordAfter": "present"
      }
    },
    {
      "id": "MI-5",
      "input": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      "ctx": {
        "nativeRecord": false,
        "writeFail": true
      },
      "expect": {
        "code": "write_failed",
        "record": "none",
        "nativeRecordAfter": "none",
        "rollback": true
      }
    },
    {
      "id": "MI-6",
      "input": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      "ctx": {
        "nativeRecord": false,
        "readbackFail": true
      },
      "expect": {
        "code": "readback_failed",
        "record": "none",
        "nativeRecordAfter": "none",
        "rollback": true
      }
    },
    {
      "id": "MI-7",
      "input": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      "ctx": {
        "nativeRecord": false,
        "cancelled": true
      },
      "expect": {
        "code": "cancelled",
        "record": "none",
        "nativeRecordAfter": "none"
      }
    },
    {
      "id": "MI-8",
      "input": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
      "ctx": {
        "nativeRecord": false
      },
      "expect": {
        "code": "invalid_mnemonic",
        "record": "none",
        "nativeRecordAfter": "none"
      }
    }
  ]
}

"""#
		),
		// 仅测试用：本条副本内的 mapsTo 引用 P-01、P-02（PWA 事件用例）只供测试读取，不新增生产路径。
		EmbeddedVector(
			file: "pgp-bridge-command-vectors.v1.json",
			sha256: "40ac9784730ddbdda5ed5cce96269973f833db90acd6c9073e890367a77280d6",
			provenance: "chat-sdk-android @ 6b48bb05:spec/pgp-bridge-command-vectors.v1.json",
			text: #"""
{
  "file": "pgp-bridge-command-vectors.v1.pub5.json",
  "purpose": "原生桥命令向量（spec）：A 组为 §25.34 的 pgpDecryptInbound（通话 offer 的原生 PGP 解密）；C 组为 §25.35 的 P-IMP-PGP 桥接命令，结果映射到 pgp-restore-acceptance-vectors.v1.json。合成数据，只用于测试。",
  "spec": "v1.1- §25.34、§25.35（测试 T-210 至 T-215）",
  "generator": "gen-pgp-bridge-command-vectors.mjs",
  "comparison": "组比对（A 组与 C 组，本文件全部用例）：ack 与结果事件的键集合须与 expect 完全相等。expect 中的每个键须出现且值相等；expect 未列出的键不得出现（不得多出字段）。比对器须逐键比较两侧的键集合，不得只比对 expect 列出的键。缺失或多出字段均判失败。见 §25.52EC.2。",
  "sourceVectors": [
    {
      "file": "pgp-backup-compat-vectors.v1.json",
      "sha256": "7c1515fc8f7468386db8195348f5e784caa77d1462dd33f997b865c2d3b8850c",
      "use": "P-1（收件人，合成，口令为空）、P-2（非收件人）"
    },
    {
      "file": "pgp-restore-acceptance-vectors.v1.json",
      "sha256": "25656c1656400198e569ffac8f4bc007c01e93097170d1c960ce884df0915365",
      "use": "C 组的映射目标与核对"
    }
  ],
  "account": {
    "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
    "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
    "note": "BIP-39 公开测试助记词派生（m/44'/60'/0'/0/0），非任何真实账户"
  },
  "recipient": {
    "keyID": "SYN-PGPKEYID-A-0001",
    "primaryFingerprint": "4888C7A5B04D8B18D3B636EC220513FC4CCCEC82",
    "subkeyKeyID": "6629DED57B806861",
    "source": "pgp-backup-compat-vectors P-1（合成）"
  },
  "nonRecipient": {
    "keyID": "SYN-PGPKEYID-B-0002",
    "primaryFingerprint": "F0AE129663D80FC94929BCD2BBE75CCF7AE3914F",
    "source": "pgp-backup-compat-vectors P-2（合成）"
  },
  "toolVersions": {
    "openpgp": "6.3.0",
    "node": "v22.23.3"
  },
  "limits": {
    "armoredMessageMaxBytes": 65536,
    "note": "接口负责人定的默认上限，待确认（§25.34.2）"
  },
  "errorCodes": {
    "commandAck": [
      "bad_request",
      "key_over_bridge_refused",
      "payload_too_large",
      "account_mismatch",
      "not_openpgp_message",
      "recipient_mismatch",
      "decrypt_failed",
      "plaintext_not_utf8",
      "no_key",
      "not_ready",
      "locked",
      "timeout",
      "pending_exists",
      "already_exists",
      "pgp_source_unavailable",
      "confirmation_not_native",
      "not_supported"
    ],
    "eventResult": {
      "pgpRestoreResult": [
        "ok",
        "pgp_backup_missing",
        "pgp_backup_undecryptable",
        "pgp_backup_invalid",
        "pgp_fingerprint_mismatch",
        "pgp_source_unavailable",
        "pgp_registration_missing",
        "write_failed",
        "readback_failed",
        "cancelled"
      ],
      "pgpIdentityCreateResult": [
        "ok",
        "idempotent",
        "cancelled",
        "confirm_timeout",
        "cas_conflict",
        "write_reverted",
        "retry_write",
        "readback_failed"
      ]
    }
  },
  "gateNote": "§25.26.4c：门控先于读取 payload。G0 no_key，G1 not_ready，locked 按 §25.22.4，均不解析 armoredMessage、不出站。 | pub5：G2_locked 仅指\"口令包未提供\"（iOS：口令集合内存无口令包；Android：store v3 未解锁）；G2_storage_unknown 指存储/金库非 Ready 或读不出，两端通用。",
  "cases": [
    {
      "id": "A-01",
      "group": "A",
      "title": "通话 offer 解密成功，返回 offer 信号",
      "testIds": [
        "T-210"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpDecryptInbound",
        "reqId": "a1-01",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "armoredMessage": "-----BEGIN PGP MESSAGE-----\n\nwV4DZine1XuAaGESAQdAZwNKpXidSut7xKfMz7xt/JsBESYxCjlllYz4uwRQ\nVXwwszLAikD/1vXpMJKHQPhrVc14sHxCiQTHR4nm+XS2uH9PX/mbPnxQgzK8\nFZQMhmIB0p4B+thNBmVnaGjZpq2pOdfHR/B8DkDYmuas0H4n0LIGZzG35oC3\ngHhsMadHP9h2EekpOseZR8MZs59CNkOBNKgSZR12A/mK7oGT0ETITcCmCHPe\na/DrMqEsxQ1bg03oXdPWzT2rvuGv6Gx7SwsJWk2hUUZGjAdlnY8Vv2X4q5l5\ndT+WfHhXu8q4Ck/Ra05RkdGHygDbcCleE3sVS57LnA==\n=rqg7\n-----END PGP MESSAGE-----\n"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "a1-01",
          "ok": true,
          "result": {
            "plaintext": "{\"type\":\"voice_call_offer_v1\",\"callId\":\"c-a1-1\",\"sessionId\":\"s-a1-1\",\"proto\":3,\"callerSignature\":\"SYNTHETIC\"}",
            "signal": {
              "kind": "offer",
              "type": "voice_call_offer_v1",
              "callId": "c-a1-1",
              "sessionId": "s-a1-1"
            }
          }
        },
        "events": []
      }
    },
    {
      "id": "A-02",
      "group": "A",
      "title": "普通聊天行：成功，信号为 null（不是错误）",
      "testIds": [
        "T-210"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpDecryptInbound",
        "reqId": "a1-02",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "armoredMessage": "-----BEGIN PGP MESSAGE-----\n\nwV4DZine1XuAaGESAQdAAAZwA8FySKldeQgZ6Z1PbtEiA5Yc9k97EdJ12kiY\n0yUwoVnXIOScQT1FkDLi+fBXgrUXaTxEf7gsq3NNmgEPMOJsniqHAx5F7T0v\naESYJCvS0mMBUfyf+48qc9ChJ4gTX07Tc1f0B7u6ccf8IhHkmPjO71Dizd5O\nkywwqGE7JjwUas6/pgI6FipY6YP/G9OCGalNEQABjRD9Gl+B9QRP+WLBBb0L\nKKZ7KRZtNZfwAfPAwMX0qyI=\n=wjNh\n-----END PGP MESSAGE-----\n"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "a1-02",
          "ok": true,
          "result": {
            "plaintext": "{\"sendId\":\"msg-a1-2\",\"from\":\"peer\",\"text\":\"hello\"}",
            "signal": null
          }
        },
        "events": []
      }
    },
    {
      "id": "A-03",
      "group": "A",
      "title": "信封内嵌 voice_end_v1，按 classify 口径取出",
      "testIds": [
        "T-210"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpDecryptInbound",
        "reqId": "a1-03",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "armoredMessage": "-----BEGIN PGP MESSAGE-----\n\nwV4DZine1XuAaGESAQdAJWMrLFvjoMaGPPq3V1yT1ejG/axLdVWRx+Z2g0+i\nPgAwQQHgoHeCI3F9bvNdjClPTBPaI9mnSrOVoDirwK6B6p/jr/y3Vg1HhRZU\nOa/d2+1W0pQBTnUrPI0yIIAZa+JVNhUnhHpxdIF/tq76thqrE3SQJ6hBHDGm\nOl00PyCNPo4xmXgSKj3XobB69mrWVnz2sG6FL1apsaBWZ1/zN2t8jHtPpIxU\nDek9yBZL1iMXChTDsOvMDyFky0xiLgG0lSBYaqhgnDukaZZmZa4DqYjoTe4u\nhjAx59/wiupwK2O1kZSO4c+PfKMj\n=2Zy1\n-----END PGP MESSAGE-----\n"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "a1-03",
          "ok": true,
          "result": {
            "plaintext": "{\"timestamp\":1,\"text\":\"{\\\"type\\\":\\\"voice_end_v1\\\",\\\"callId\\\":\\\"c-a1-3\\\",\\\"sessionId\\\":\\\"s-a1-3\\\"}\"}",
            "signal": {
              "kind": "end",
              "type": "voice_end_v1",
              "callId": "c-a1-3",
              "sessionId": "s-a1-3"
            }
          }
        },
        "events": []
      }
    },
    {
      "id": "A-04",
      "group": "A",
      "title": "CRLF 文本字面量：明文按 §25.32 转为 LF，信号为 ringing",
      "testIds": [
        "T-210"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpDecryptInbound",
        "reqId": "a1-04",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "armoredMessage": "-----BEGIN PGP MESSAGE-----\n\nwV4DZine1XuAaGESAQdAlEaSw2SPTr/yG+v8CY6dM7D3Ej3gm566xPObdbWq\nrFswTWii/4K2vyn7v7Z89ptmchnJofrvx/EfMERKozR6id/f0EcaWDQpAjht\nZiyNJ8PW0n4B1pNod0FE6i+Qmq4pS4WlGp5hrvrq4W4SgHN+U6LBzbyCudVJ\nNQSDfqucyyMdCmGgugckAjcozmUukh+fuBgNEJifT1dC9OgytEWQwcdr2FkC\nXWpHG+ZOXryoZbye0ad8TtiyjXjBrx7DRRdz/mECh0zOLjDqhO/D2g2uyx0=\n=6m0W\n-----END PGP MESSAGE-----\n"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "a1-04",
          "ok": true,
          "result": {
            "plaintext": "{\n\"type\":\"voice_call_ringing_v1\",\n\"callId\":\"c-a1-4\",\"sessionId\":\"s-a1-4\"\n}",
            "signal": {
              "kind": "ringing",
              "type": "voice_call_ringing_v1",
              "callId": "c-a1-4",
              "sessionId": "s-a1-4"
            }
          }
        },
        "events": []
      }
    },
    {
      "id": "A-05",
      "group": "A",
      "title": "reject 且 reason 为 busy：rejectReason 为 busy",
      "testIds": [
        "T-210"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpDecryptInbound",
        "reqId": "a1-05",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "armoredMessage": "-----BEGIN PGP MESSAGE-----\n\nwV4DZine1XuAaGESAQdAPJKoC0TEjvb/2dtK2Aj7dvhiJpTSQ2DG1KXvts1+\nonQwtkPfbb7QJT33mSuyeKqbRNhrWy0w6oUVp10oa699FRlTMSYwkMJcltyR\nKkGG6fUR0ocBbzlVPC3/I0lPARhupL/Z5A6S9vLjkPJ3gCAb7QqydVLHr69c\ncIb4REzYQKuglhHQc9xA9Fryo9eRnYTsEGCR6WMImIxjPUdES+Nu2OH36ama\nE0MxGql/w29VprDnIQyqVcXusltnX31PCO/8o0XB5dMp9M1GOotdDISfTNx+\n3ZhTTlLl1vg=\n=OjP+\n-----END PGP MESSAGE-----\n"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "a1-05",
          "ok": true,
          "result": {
            "plaintext": "{\"type\":\"voice_call_reject_v1\",\"callId\":\"c-a1-5\",\"sessionId\":\"s-a1-5\",\"reason\":\"busy\"}",
            "signal": {
              "kind": "reject",
              "type": "voice_call_reject_v1",
              "callId": "c-a1-5",
              "sessionId": "s-a1-5",
              "rejectReason": "busy"
            }
          }
        },
        "events": []
      }
    },
    {
      "id": "A-06",
      "group": "A",
      "title": "G0（设备无原生钥记录）：no_key，不读 payload",
      "testIds": [
        "T-211"
      ],
      "gate": "G0",
      "request": {
        "type": "pgpDecryptInbound",
        "reqId": "a1-06",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "armoredMessage": "-----BEGIN PGP MESSAGE-----\n\nwV4DZine1XuAaGESAQdAZwNKpXidSut7xKfMz7xt/JsBESYxCjlllYz4uwRQ\nVXwwszLAikD/1vXpMJKHQPhrVc14sHxCiQTHR4nm+XS2uH9PX/mbPnxQgzK8\nFZQMhmIB0p4B+thNBmVnaGjZpq2pOdfHR/B8DkDYmuas0H4n0LIGZzG35oC3\ngHhsMadHP9h2EekpOseZR8MZs59CNkOBNKgSZR12A/mK7oGT0ETITcCmCHPe\na/DrMqEsxQ1bg03oXdPWzT2rvuGv6Gx7SwsJWk2hUUZGjAdlnY8Vv2X4q5l5\ndT+WfHhXu8q4Ck/Ra05RkdGHygDbcCleE3sVS57LnA==\n=rqg7\n-----END PGP MESSAGE-----\n"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "a1-06",
          "ok": false,
          "error": "no_key"
        },
        "events": []
      }
    },
    {
      "id": "A-07",
      "group": "A",
      "title": "G1（有记录未就绪）：not_ready，不读 payload",
      "testIds": [
        "T-211"
      ],
      "gate": "G1",
      "request": {
        "type": "pgpDecryptInbound",
        "reqId": "a1-07",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "armoredMessage": "-----BEGIN PGP MESSAGE-----\n\nwV4DZine1XuAaGESAQdAZwNKpXidSut7xKfMz7xt/JsBESYxCjlllYz4uwRQ\nVXwwszLAikD/1vXpMJKHQPhrVc14sHxCiQTHR4nm+XS2uH9PX/mbPnxQgzK8\nFZQMhmIB0p4B+thNBmVnaGjZpq2pOdfHR/B8DkDYmuas0H4n0LIGZzG35oC3\ngHhsMadHP9h2EekpOseZR8MZs59CNkOBNKgSZR12A/mK7oGT0ETITcCmCHPe\na/DrMqEsxQ1bg03oXdPWzT2rvuGv6Gx7SwsJWk2hUUZGjAdlnY8Vv2X4q5l5\ndT+WfHhXu8q4Ck/Ra05RkdGHygDbcCleE3sVS57LnA==\n=rqg7\n-----END PGP MESSAGE-----\n"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "a1-07",
          "ok": false,
          "error": "not_ready"
        },
        "events": []
      }
    },
    {
      "id": "A-08",
      "group": "A",
      "title": "G2 但 口令包未提供：not_ready + reason passcode_not_provided，不读 payload",
      "testIds": [
        "T-211"
      ],
      "gate": "G2_locked",
      "request": {
        "type": "pgpDecryptInbound",
        "reqId": "a1-08",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "armoredMessage": "-----BEGIN PGP MESSAGE-----\n\nwV4DZine1XuAaGESAQdAZwNKpXidSut7xKfMz7xt/JsBESYxCjlllYz4uwRQ\nVXwwszLAikD/1vXpMJKHQPhrVc14sHxCiQTHR4nm+XS2uH9PX/mbPnxQgzK8\nFZQMhmIB0p4B+thNBmVnaGjZpq2pOdfHR/B8DkDYmuas0H4n0LIGZzG35oC3\ngHhsMadHP9h2EekpOseZR8MZs59CNkOBNKgSZR12A/mK7oGT0ETITcCmCHPe\na/DrMqEsxQ1bg03oXdPWzT2rvuGv6Gx7SwsJWk2hUUZGjAdlnY8Vv2X4q5l5\ndT+WfHhXu8q4Ck/Ra05RkdGHygDbcCleE3sVS57LnA==\n=rqg7\n-----END PGP MESSAGE-----\n"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "a1-08",
          "ok": false,
          "error": "not_ready",
          "reason": "passcode_not_provided"
        },
        "events": []
      },
      "trigger": "口令包未提供（passcode_not_provided），不是 UI 锁；reason 在 ack 顶层（与 error 同级）。依 2026-11-22 项目方决定及 PROTOCOL-lock-semantics…（12c0e02a）。"
    },
    {
      "id": "A-09",
      "group": "A",
      "title": "输入不是 OpenPGP（base64 的 JSON 明文）：not_openpgp_message",
      "testIds": [
        "T-212"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpDecryptInbound",
        "reqId": "a1-09",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "armoredMessage": "eyJ0eXBlIjoidm9pY2VfY2FsbF9vZmZlcl92MSIsImNhbGxJZCI6ImMtYTEtOSIsInNlc3Npb25JZCI6InMtYTEtOSJ9"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "a1-09",
          "ok": false,
          "error": "not_openpgp_message"
        },
        "events": []
      }
    },
    {
      "id": "A-10",
      "group": "A",
      "title": "只有签名、没有加密：not_openpgp_message",
      "testIds": [
        "T-212"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpDecryptInbound",
        "reqId": "a1-10",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "armoredMessage": "-----BEGIN PGP MESSAGE-----\n\nxA0DAQoWIgUT/EzM7IIByxF1AGr2nZZzaWduZWQgb25secK7BAEWCgBtBYJq\n9p2WCRAiBRP8TMzsgkUUAAAAAAAcACBzYWx0QG5vdGF0aW9ucy5vcGVucGdw\nanMub3Jn24tNJXg08I85zIqCZ9bQhbIpafbkzs8tkNmBG3uL/DoWIQRIiMel\nsE2LGNO2NuwiBRP8TMzsggAAEBsBAL63zzz43Cg1DnWvsfjebxpLcy0vfUk5\nXoOcXXghkkQpAQCiRTiTVGZRDENrgUcCINllGBJoU9i/8kgZ/4ufKzmuCg==\n=DopE\n-----END PGP MESSAGE-----\n"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "a1-10",
          "ok": false,
          "error": "not_openpgp_message"
        },
        "events": []
      }
    },
    {
      "id": "A-11",
      "group": "A",
      "title": "收件人为 P-2，不是本账户钥：recipient_mismatch（解密前拒绝）",
      "testIds": [
        "T-212"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpDecryptInbound",
        "reqId": "a1-11",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "armoredMessage": "-----BEGIN PGP MESSAGE-----\n\nwV4D09qLL9jfQI8SAQdAkBGBX2X85GaqzqUoJmLwOcwN6lUWgA0aK7+ny1UR\n4Wowo74jNcseFrBUIuTF6phlTDsSTxrF4BPl9XJBPRlhtKsfM5z0N5ctAVxO\n+KKdU1yb0nEB4JvVEvdCzLHDH06BDwgHz+hll41rIZtKc9ac3e5oxIZyu80z\npqclmhyiAAMTfSUz9ADzQl4XT5/viI8+pkHdjavzHv6RjN4Z+/zoUBMg2yB2\n1L2ukaIy/YqWtDDMajt8s6PWvWZIKwsZF/jttqa6Iw==\n=Vxwn\n-----END PGP MESSAGE-----\n"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "a1-11",
          "ok": false,
          "error": "recipient_mismatch"
        },
        "events": []
      }
    },
    {
      "id": "A-12",
      "group": "A",
      "title": "请求携带 privateKeyHex：key_over_bridge_refused，只记字段名，不回显值",
      "testIds": [
        "T-212"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpDecryptInbound",
        "reqId": "a1-12",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "armoredMessage": "-----BEGIN PGP MESSAGE-----\n\nwV4DZine1XuAaGESAQdAZwNKpXidSut7xKfMz7xt/JsBESYxCjlllYz4uwRQ\nVXwwszLAikD/1vXpMJKHQPhrVc14sHxCiQTHR4nm+XS2uH9PX/mbPnxQgzK8\nFZQMhmIB0p4B+thNBmVnaGjZpq2pOdfHR/B8DkDYmuas0H4n0LIGZzG35oC3\ngHhsMadHP9h2EekpOseZR8MZs59CNkOBNKgSZR12A/mK7oGT0ETITcCmCHPe\na/DrMqEsxQ1bg03oXdPWzT2rvuGv6Gx7SwsJWk2hUUZGjAdlnY8Vv2X4q5l5\ndT+WfHhXu8q4Ck/Ra05RkdGHygDbcCleE3sVS57LnA==\n=rqg7\n-----END PGP MESSAGE-----\n",
        "privateKeyHex": "0x1111111111111111111111111111111111111111111111111111111111111111"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "a1-12",
          "ok": false,
          "error": "key_over_bridge_refused"
        },
        "events": []
      }
    },
    {
      "id": "A-13",
      "group": "A",
      "title": "密文超过 65536 字节：payload_too_large（先于 armor 解析）",
      "testIds": [
        "T-212"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpDecryptInbound",
        "reqId": "a1-13",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "armoredMessageRepeat": {
          "char": "A",
          "count": 65537
        }
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "a1-13",
          "ok": false,
          "error": "payload_too_large"
        },
        "events": []
      }
    },
    {
      "id": "A-14",
      "group": "A",
      "title": "accountKey 与当前解锁账户不符：account_mismatch",
      "testIds": [
        "T-212"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpDecryptInbound",
        "reqId": "a1-14",
        "accountKey": "0x0000000000000000000000000000000000000001:default",
        "armoredMessage": "-----BEGIN PGP MESSAGE-----\n\nwV4DZine1XuAaGESAQdAZwNKpXidSut7xKfMz7xt/JsBESYxCjlllYz4uwRQ\nVXwwszLAikD/1vXpMJKHQPhrVc14sHxCiQTHR4nm+XS2uH9PX/mbPnxQgzK8\nFZQMhmIB0p4B+thNBmVnaGjZpq2pOdfHR/B8DkDYmuas0H4n0LIGZzG35oC3\ngHhsMadHP9h2EekpOseZR8MZs59CNkOBNKgSZR12A/mK7oGT0ETITcCmCHPe\na/DrMqEsxQ1bg03oXdPWzT2rvuGv6Gx7SwsJWk2hUUZGjAdlnY8Vv2X4q5l5\ndT+WfHhXu8q4Ck/Ra05RkdGHygDbcCleE3sVS57LnA==\n=rqg7\n-----END PGP MESSAGE-----\n"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "a1-14",
          "ok": false,
          "error": "account_mismatch"
        },
        "events": []
      }
    },
    {
      "id": "A-15",
      "group": "A",
      "title": "未知字段 extra：bad_request",
      "testIds": [
        "T-212"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpDecryptInbound",
        "reqId": "a1-15",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "armoredMessage": "-----BEGIN PGP MESSAGE-----\n\nwV4DZine1XuAaGESAQdAZwNKpXidSut7xKfMz7xt/JsBESYxCjlllYz4uwRQ\nVXwwszLAikD/1vXpMJKHQPhrVc14sHxCiQTHR4nm+XS2uH9PX/mbPnxQgzK8\nFZQMhmIB0p4B+thNBmVnaGjZpq2pOdfHR/B8DkDYmuas0H4n0LIGZzG35oC3\ngHhsMadHP9h2EekpOseZR8MZs59CNkOBNKgSZR12A/mK7oGT0ETITcCmCHPe\na/DrMqEsxQ1bg03oXdPWzT2rvuGv6Gx7SwsJWk2hUUZGjAdlnY8Vv2X4q5l5\ndT+WfHhXu8q4Ck/Ra05RkdGHygDbcCleE3sVS57LnA==\n=rqg7\n-----END PGP MESSAGE-----\n",
        "extra": 1
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "a1-15",
          "ok": false,
          "error": "bad_request"
        },
        "events": []
      }
    },
    {
      "id": "A-16",
      "group": "A",
      "title": "reqId 为对象：bad_request，reqId 为 null（§25.28.3）",
      "testIds": [
        "T-212"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpDecryptInbound",
        "reqId": {
          "x": 1
        },
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "armoredMessage": "-----BEGIN PGP MESSAGE-----\n\nwV4DZine1XuAaGESAQdAZwNKpXidSut7xKfMz7xt/JsBESYxCjlllYz4uwRQ\nVXwwszLAikD/1vXpMJKHQPhrVc14sHxCiQTHR4nm+XS2uH9PX/mbPnxQgzK8\nFZQMhmIB0p4B+thNBmVnaGjZpq2pOdfHR/B8DkDYmuas0H4n0LIGZzG35oC3\ngHhsMadHP9h2EekpOseZR8MZs59CNkOBNKgSZR12A/mK7oGT0ETITcCmCHPe\na/DrMqEsxQ1bg03oXdPWzT2rvuGv6Gx7SwsJWk2hUUZGjAdlnY8Vv2X4q5l5\ndT+WfHhXu8q4Ck/Ra05RkdGHygDbcCleE3sVS57LnA==\n=rqg7\n-----END PGP MESSAGE-----\n"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": null,
          "ok": false,
          "error": "bad_request"
        },
        "events": []
      }
    },
    {
      "id": "C-01",
      "group": "C",
      "title": "只读评估：备份缺失，返回失败类与入口，不写本地不写链（pub3：应答含 legacy 与 chain，依 2026-11-20 总PM 裁定 RULING-first-identity-gate…）",
      "testIds": [
        "T-213"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpRestoreEvaluate",
        "reqId": "c3-c-01",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default"
      },
      "mapsTo": {
        "vector": "M-01",
        "device": "A"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-01",
          "ok": true,
          "result": {
            "state": "failed",
            "failureClass": "backup_missing",
            "code": "pgp_backup_missing",
            "offerEntry": true,
            "uiKey": "chat.restore_failed.body",
            "legacy": "ABSENT",
            "chain": "registered"
          }
        },
        "events": []
      },
      "nativeFlow": [
        "前置：本机无旧来源 L（legacy=ABSENT）；chain 按链读结果：registered"
      ]
    },
    {
      "id": "C-02",
      "group": "C",
      "title": "只读评估：链上无记录，进入首次建立入口，不显示失败提示（pub3：应答含 legacy 与 chain，依 2026-11-20 总PM 裁定 RULING-first-identity-gate…）",
      "testIds": [
        "T-213"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpRestoreEvaluate",
        "reqId": "c3-c-02",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default"
      },
      "mapsTo": {
        "vector": "R-02",
        "device": "A"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-02",
          "ok": true,
          "result": {
            "state": "first_identity",
            "failureClass": null,
            "code": null,
            "offerEntry": true,
            "uiKey": "chat.first_identity.body",
            "legacy": "ABSENT",
            "chain": "unregistered"
          }
        },
        "events": []
      },
      "nativeFlow": [
        "前置：本机无旧来源 L（legacy=ABSENT）；chain 按链读结果：unregistered"
      ]
    },
    {
      "id": "C-03",
      "group": "C",
      "title": "只读评估：链上或备份读取失败，状态 undetermined，只提供重试（mock RPC 超时）（pub3：应答含 legacy 与 chain，依 2026-11-20 总PM 裁定 RULING-first-identity-gate…）",
      "testIds": [
        "T-213",
        "T-216"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpRestoreEvaluate",
        "reqId": "c3-c-03",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default"
      },
      "mapsTo": {
        "vector": "R-03",
        "device": "A"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-03",
          "ok": true,
          "result": {
            "state": "undetermined",
            "failureClass": null,
            "code": "pgp_source_unavailable",
            "offerEntry": false,
            "uiKey": "chat.restore_retry.body",
            "legacy": "ABSENT",
            "chain": "unknown"
          }
        },
        "events": []
      },
      "nativeFlow": [
        "前置：本机无旧来源 L（legacy=ABSENT）；chain 按链读结果：unknown"
      ]
    },
    {
      "id": "C-04",
      "group": "C",
      "title": "只读评估在 G1：not_ready，不读链",
      "testIds": [
        "T-213"
      ],
      "gate": "G1",
      "request": {
        "type": "pgpRestoreEvaluate",
        "reqId": "c3-c-04",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-04",
          "ok": false,
          "error": "not_ready"
        },
        "events": []
      }
    },
    {
      "id": "C-05",
      "group": "C",
      "title": "只读评估在 G0：no_key",
      "testIds": [
        "T-213"
      ],
      "gate": "G0",
      "request": {
        "type": "pgpRestoreEvaluate",
        "reqId": "c3-c-05",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-05",
          "ok": false,
          "error": "no_key"
        },
        "events": []
      }
    },
    {
      "id": "C-06",
      "group": "C",
      "title": "恢复成功：写本地并读回，不写链，不生成钥",
      "testIds": [
        "T-213"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpRestore",
        "reqId": "c3-c-06",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default"
      },
      "mapsTo": {
        "vector": "R-01",
        "device": "A"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-06",
          "ok": true,
          "result": {
            "accepted": true
          }
        },
        "events": [
          {
            "type": "pgpRestoreResult",
            "reqId": "c3-c-06",
            "code": "ok",
            "state": "ok"
          }
        ]
      }
    },
    {
      "id": "C-07",
      "group": "C",
      "title": "恢复：指纹不符，禁止覆盖、禁止生成、禁止注册",
      "testIds": [
        "T-213"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpRestore",
        "reqId": "c3-c-07",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default"
      },
      "mapsTo": {
        "vector": "F-01",
        "device": "A"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-07",
          "ok": true,
          "result": {
            "accepted": true
          }
        },
        "events": [
          {
            "type": "pgpRestoreResult",
            "reqId": "c3-c-07",
            "code": "pgp_fingerprint_mismatch",
            "state": "failed",
            "failureClass": "fingerprint_mismatch",
            "uiKey": "chat.restore_failed.body"
          }
        ]
      }
    },
    {
      "id": "C-08",
      "group": "C",
      "title": "恢复：有备份但无登记，归入失败类（pgp_registration_missing）",
      "testIds": [
        "T-213",
        "T-206"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpRestore",
        "reqId": "c3-c-08",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default"
      },
      "mapsTo": {
        "vector": "Q-01",
        "device": "A"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-08",
          "ok": true,
          "result": {
            "accepted": true
          }
        },
        "events": [
          {
            "type": "pgpRestoreResult",
            "reqId": "c3-c-08",
            "code": "pgp_registration_missing",
            "state": "failed",
            "failureClass": "registration_missing",
            "uiKey": "chat.restore_failed.body"
          }
        ]
      }
    },
    {
      "id": "C-09",
      "group": "C",
      "title": "恢复：备份解不开（口令不符或 GCM 失败）",
      "testIds": [
        "T-213"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpRestore",
        "reqId": "c3-c-09",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default"
      },
      "mapsTo": {
        "vector": "D-01",
        "device": "A"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-09",
          "ok": true,
          "result": {
            "accepted": true
          }
        },
        "events": [
          {
            "type": "pgpRestoreResult",
            "reqId": "c3-c-09",
            "code": "pgp_backup_undecryptable",
            "state": "failed",
            "failureClass": "decrypt_failed",
            "uiKey": "chat.restore_failed.body"
          }
        ]
      }
    },
    {
      "id": "C-10",
      "group": "C",
      "title": "替换（备份缺失）：用户在原生确认界面确认，CAS 通过，写链一次",
      "testIds": [
        "T-214"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpIdentityCreate",
        "reqId": "c3-c-10",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "idempotencyKey": "idem-c-10"
      },
      "nativeFlow": [
        "原生确认界面：确认生成"
      ],
      "mapsTo": {
        "vector": "P-04",
        "device": "A"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-10",
          "ok": true,
          "result": {
            "accepted": true,
            "mode": "replace"
          }
        },
        "events": [
          {
            "type": "pgpIdentityCreateResult",
            "reqId": "c3-c-10",
            "code": "ok"
          }
        ]
      }
    },
    {
      "id": "C-11",
      "group": "C",
      "title": "替换：用户取消，链上与本地均不变",
      "testIds": [
        "T-214"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpIdentityCreate",
        "reqId": "c3-c-11",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "idempotencyKey": "idem-c-11"
      },
      "nativeFlow": [
        "原生确认界面：取消"
      ],
      "mapsTo": {
        "vector": "P-01",
        "device": "A"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-11",
          "ok": true,
          "result": {
            "accepted": true,
            "mode": "replace"
          }
        },
        "events": [
          {
            "type": "pgpIdentityCreateResult",
            "reqId": "c3-c-11",
            "code": "cancelled"
          }
        ]
      }
    },
    {
      "id": "C-12",
      "group": "C",
      "title": "替换：120 秒无操作，视为取消（confirm_timeout）",
      "testIds": [
        "T-214"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpIdentityCreate",
        "reqId": "c3-c-12",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "idempotencyKey": "idem-c-12"
      },
      "nativeFlow": [
        "原生确认界面：120 秒无操作"
      ],
      "mapsTo": {
        "vector": "P-02",
        "device": "A"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-12",
          "ok": true,
          "result": {
            "accepted": true,
            "mode": "replace"
          }
        },
        "events": [
          {
            "type": "pgpIdentityCreateResult",
            "reqId": "c3-c-12",
            "code": "confirm_timeout"
          }
        ]
      }
    },
    {
      "id": "C-13",
      "group": "C",
      "title": "确认前链上已变化：cas_conflict，不生成，重新判定",
      "testIds": [
        "T-214"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpIdentityCreate",
        "reqId": "c3-c-13",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "idempotencyKey": "idem-c-13"
      },
      "nativeFlow": [
        "链上版本在确认前变化"
      ],
      "mapsTo": {
        "vector": "P-07",
        "device": "A"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-13",
          "ok": true,
          "result": {
            "accepted": true,
            "mode": "replace"
          }
        },
        "events": [
          {
            "type": "pgpIdentityCreateResult",
            "reqId": "c3-c-13",
            "code": "cas_conflict"
          }
        ]
      }
    },
    {
      "id": "C-14",
      "group": "C",
      "title": "确认后、写入前链上已变化：丢弃待用钥，不写链（cas_conflict）",
      "testIds": [
        "T-214"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpIdentityCreate",
        "reqId": "c3-c-14",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "idempotencyKey": "idem-c-14"
      },
      "nativeFlow": [
        "原生确认：确认生成",
        "写入前链上版本变化"
      ],
      "mapsTo": {
        "vector": "P-08",
        "device": "A"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-14",
          "ok": true,
          "result": {
            "accepted": true,
            "mode": "replace"
          }
        },
        "events": [
          {
            "type": "pgpIdentityCreateResult",
            "reqId": "c3-c-14",
            "code": "cas_conflict"
          }
        ]
      }
    },
    {
      "id": "C-15",
      "group": "C",
      "title": "同一幂等键再次确认：idempotent，不再写链",
      "testIds": [
        "T-214"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpIdentityCreate",
        "reqId": "c3-c-15",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "idempotencyKey": "idem-c-15"
      },
      "nativeFlow": [
        "成功后同一 idempotencyKey 再次提交"
      ],
      "mapsTo": {
        "vector": "P-09",
        "device": "A"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-15",
          "ok": true,
          "result": {
            "accepted": true,
            "mode": "replace"
          }
        },
        "events": [
          {
            "type": "pgpIdentityCreateResult",
            "reqId": "c3-c-15",
            "code": "idempotent"
          }
        ]
      }
    },
    {
      "id": "C-16",
      "group": "C",
      "title": "待用钥阶段另一幂等键：pending_exists（ack 拒绝）",
      "testIds": [
        "T-214"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpIdentityCreate",
        "reqId": "c3-c-16",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "idempotencyKey": "idem-c-16"
      },
      "mapsTo": {
        "vector": "E-05",
        "device": "A"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-16",
          "ok": false,
          "error": "pending_exists"
        },
        "events": []
      }
    },
    {
      "id": "C-17",
      "group": "C",
      "title": "身份已恢复：already_exists（ack 拒绝），不进入确认界面",
      "testIds": [
        "T-214"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpIdentityCreate",
        "reqId": "c3-c-17",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "idempotencyKey": "idem-c-17"
      },
      "mapsTo": {
        "vector": "R-06",
        "device": "A"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-17",
          "ok": false,
          "error": "already_exists"
        },
        "events": []
      }
    },
    {
      "id": "C-18",
      "group": "C",
      "title": "状态 undetermined：pgp_source_unavailable（ack 拒绝），不进入确认界面",
      "testIds": [
        "T-214"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpIdentityCreate",
        "reqId": "c3-c-18",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "idempotencyKey": "idem-c-18"
      },
      "mapsTo": {
        "vector": "R-04",
        "device": "A"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-18",
          "ok": false,
          "error": "pgp_source_unavailable"
        },
        "events": []
      }
    },
    {
      "id": "C-19",
      "group": "C",
      "title": "首次建立：用户确认后生成，注册前 CAS 核对链上为空，写入一次",
      "testIds": [
        "T-214",
        "T-207"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpIdentityCreate",
        "reqId": "c3-c-19",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "idempotencyKey": "idem-c-19"
      },
      "nativeFlow": [
        "原生确认界面：确认创建"
      ],
      "mapsTo": {
        "vector": "N-03",
        "device": "A"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-19",
          "ok": true,
          "result": {
            "accepted": true,
            "mode": "first"
          }
        },
        "events": [
          {
            "type": "pgpIdentityCreateResult",
            "reqId": "c3-c-19",
            "code": "ok"
          }
        ]
      }
    },
    {
      "id": "C-20",
      "group": "C",
      "title": "首次建立：取消后回到入口，不生成",
      "testIds": [
        "T-214",
        "T-207"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpIdentityCreate",
        "reqId": "c3-c-20",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "idempotencyKey": "idem-c-20"
      },
      "nativeFlow": [
        "原生确认界面：取消"
      ],
      "mapsTo": {
        "vector": "N-02",
        "device": "A"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-20",
          "ok": true,
          "result": {
            "accepted": true,
            "mode": "first"
          }
        },
        "events": [
          {
            "type": "pgpIdentityCreateResult",
            "reqId": "c3-c-20",
            "code": "cancelled"
          }
        ]
      }
    },
    {
      "id": "C-21",
      "group": "C",
      "title": "WebView 发出确认（携带 confirm 字段）：confirmation_not_native，不生成",
      "testIds": [
        "T-214",
        "T-196"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpIdentityCreate",
        "reqId": "c3-c-21",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "confirm": true,
        "idempotencyKey": "idem-c-21"
      },
      "mapsTo": {
        "vector": "P-03",
        "device": "A"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-21",
          "ok": false,
          "error": "confirmation_not_native"
        },
        "events": []
      }
    },
    {
      "id": "C-22",
      "group": "C",
      "title": "请求携带 observedVersion（CAS 基准只在原生保存）：bad_request",
      "testIds": [
        "T-215"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpIdentityCreate",
        "reqId": "c3-c-22",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "observedVersion": 1,
        "idempotencyKey": "idem-c-22"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-22",
          "ok": false,
          "error": "bad_request"
        },
        "events": []
      }
    },
    {
      "id": "C-23",
      "group": "C",
      "title": "创建命令在 G1：not_ready",
      "testIds": [
        "T-215"
      ],
      "gate": "G1",
      "request": {
        "type": "pgpIdentityCreate",
        "reqId": "c3-c-23",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "idempotencyKey": "idem-c-23"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-23",
          "ok": false,
          "error": "not_ready"
        },
        "events": []
      }
    },
    {
      "id": "C-24",
      "group": "C",
      "title": "创建命令在 G0：no_key",
      "testIds": [
        "T-215"
      ],
      "gate": "G0",
      "request": {
        "type": "pgpIdentityCreate",
        "reqId": "c3-c-24",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "idempotencyKey": "idem-c-24"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-24",
          "ok": false,
          "error": "no_key"
        },
        "events": []
      }
    },
    {
      "id": "C-25",
      "group": "C",
      "title": "只读评估在口令包未提供时：not_ready + reason passcode_not_provided，不读链，不读备份（§25.22.4、§25.52CP.2）",
      "testIds": [
        "T-130"
      ],
      "gate": "G2_locked",
      "request": {
        "type": "pgpRestoreEvaluate",
        "reqId": "c3-c-25",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-25",
          "ok": false,
          "error": "not_ready",
          "reason": "passcode_not_provided"
        },
        "events": []
      },
      "trigger": "口令包未提供（passcode_not_provided），不是 UI 锁；reason 在 ack 顶层（与 error 同级）。依 2026-11-22 项目方决定及 PROTOCOL-lock-semantics…（12c0e02a）。"
    },
    {
      "id": "C-26",
      "group": "C",
      "title": "恢复在口令包未提供时：not_ready + reason passcode_not_provided，不读 payload，不写本地，不写链（§25.22.4、§25.52CR.1）",
      "testIds": [
        "T-130"
      ],
      "gate": "G2_locked",
      "request": {
        "type": "pgpRestore",
        "reqId": "c3-c-26",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-26",
          "ok": false,
          "error": "not_ready",
          "reason": "passcode_not_provided"
        },
        "events": []
      },
      "trigger": "口令包未提供（passcode_not_provided），不是 UI 锁；reason 在 ack 顶层（与 error 同级）。依 2026-11-22 项目方决定及 PROTOCOL-lock-semantics…（12c0e02a）。"
    },
    {
      "id": "C-27",
      "group": "C",
      "title": "创建在口令包未提供时：not_ready + reason passcode_not_provided，不进入确认界面，不生成，不写链（§25.22.4、§25.52CR.1）",
      "testIds": [
        "T-130"
      ],
      "gate": "G2_locked",
      "request": {
        "type": "pgpIdentityCreate",
        "reqId": "c3-c-27",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "idempotencyKey": "idem-c-27"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-27",
          "ok": false,
          "error": "not_ready",
          "reason": "passcode_not_provided"
        },
        "events": []
      },
      "trigger": "口令包未提供（passcode_not_provided），不是 UI 锁；reason 在 ack 顶层（与 error 同级）。依 2026-11-22 项目方决定及 PROTOCOL-lock-semantics…（12c0e02a）。"
    },
    {
      "id": "C-28",
      "group": "C",
      "title": "恢复已 accepted，在途发现所需材料不可用（口令包未提供=passcode_not_provided，或存储状态未知）：输出一次 pgpRestoreResult code cancelled，不带结果数据，不写本地（§25.52CZ.1）",
      "testIds": [
        "T-130"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpRestore",
        "reqId": "c3-c-28",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default"
      },
      "nativeFlow": [
        "accepted 之后、本地写入之前发生锁定：本地写入 0 次"
      ],
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-28",
          "ok": true,
          "result": {
            "accepted": true
          }
        },
        "events": [
          {
            "type": "pgpRestoreResult",
            "reqId": "c3-c-28",
            "code": "cancelled"
          }
        ]
      },
      "trigger": "所需材料在途不可用（真实存储状态）；不是 UI/应用层锁（2026-11-22 项目方决定）。期望输出不变。"
    },
    {
      "id": "C-29",
      "group": "C",
      "title": "首次建立：确认后、链写入前在途发现所需材料不可用（口令包未提供=passcode_not_provided，或存储状态未知）：不写链，输出一次 pgpIdentityCreateResult code cancelled（§25.52CZ.1）",
      "testIds": [
        "T-130"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpIdentityCreate",
        "reqId": "c3-c-29",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "idempotencyKey": "idem-c-29"
      },
      "nativeFlow": [
        "原生确认：确认创建",
        "accepted 之后、链写入之前发生锁定：链上写入 0 次"
      ],
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-29",
          "ok": true,
          "result": {
            "accepted": true,
            "mode": "first"
          }
        },
        "events": [
          {
            "type": "pgpIdentityCreateResult",
            "reqId": "c3-c-29",
            "code": "cancelled"
          }
        ]
      },
      "trigger": "所需材料在途不可用（真实存储状态）；不是 UI/应用层锁（2026-11-22 项目方决定）。期望输出不变。"
    },
    {
      "id": "C-30",
      "group": "C",
      "title": "成功后另一幂等键再次确认：身份已恢复，already_exists（ack 拒绝），不进入确认界面，不写链（§25.52EC.1）",
      "testIds": [
        "T-214"
      ],
      "gate": "G2",
      "request": {
        "type": "pgpIdentityCreate",
        "reqId": "c3-c-30",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "idempotencyKey": "idem-c-30"
      },
      "nativeFlow": [
        "成功后以另一幂等键提交（链上身份已恢复）",
        "不触发原生确认界面；链上写入 0 次"
      ],
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-30",
          "ok": false,
          "error": "already_exists"
        },
        "events": []
      }
    },
    {
      "id": "C-31",
      "group": "C",
      "title": "只读评估在存储状态未知或金库非 Ready 时：not_ready，不带 reason，不读链，不读备份（§25.22.4、§25.52CP.2）",
      "testIds": [
        "T-130"
      ],
      "gate": "G2_storage_unknown",
      "request": {
        "type": "pgpRestoreEvaluate",
        "reqId": "c3-c-31",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-31",
          "ok": false,
          "error": "not_ready"
        },
        "events": []
      },
      "trigger": "存储/金库任一非 Ready 状态或读不出（unknown），不是口令包缺失：not_ready，ack 不带 reason。适用 iOS 与 Android。依 PROTOCOL-lock-semantics…修订 1（见 PROTOCOL-lock-semantics-revision-1-2026-11-23.md）。"
    },
    {
      "id": "C-32",
      "group": "C",
      "title": "恢复在存储状态未知或金库非 Ready 时：not_ready，不带 reason，不读 payload，不写本地，不写链（§25.22.4、§25.52CR.1）",
      "testIds": [
        "T-130"
      ],
      "gate": "G2_storage_unknown",
      "request": {
        "type": "pgpRestore",
        "reqId": "c3-c-32",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-32",
          "ok": false,
          "error": "not_ready"
        },
        "events": []
      },
      "trigger": "存储/金库任一非 Ready 状态或读不出（unknown），不是口令包缺失：not_ready，ack 不带 reason。适用 iOS 与 Android。依 PROTOCOL-lock-semantics…修订 1（见 PROTOCOL-lock-semantics-revision-1-2026-11-23.md）。"
    },
    {
      "id": "C-33",
      "group": "C",
      "title": "创建在存储状态未知或金库非 Ready 时：not_ready，不带 reason，不进入确认界面，不生成，不写链（§25.22.4、§25.52CR.1）",
      "testIds": [
        "T-130"
      ],
      "gate": "G2_storage_unknown",
      "request": {
        "type": "pgpIdentityCreate",
        "reqId": "c3-c-33",
        "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
        "idempotencyKey": "idem-c-33"
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "c3-c-33",
          "ok": false,
          "error": "not_ready"
        },
        "events": []
      },
      "trigger": "存储/金库任一非 Ready 状态或读不出（unknown），不是口令包缺失：not_ready，ack 不带 reason。适用 iOS 与 Android。依 PROTOCOL-lock-semantics…修订 1（见 PROTOCOL-lock-semantics-revision-1-2026-11-23.md）。"
    }
  ],
  "counts": {
    "cases": 49,
    "A": 16,
    "C": 33
  },
  "notCovered": [
    "decrypt_failed 的 MDC 篡改用例：需要篡改密文且保持 armor 有效，待 gopenpgp（iOS）与 bcpg（Android）互通时补充。",
    "二进制字面量（格式 b）的 offer：offer 为文本，本向量不覆盖；§25.32 的格式 b 规则由 pgp-literal-newline-vectors.v1.json 覆盖。",
    "pgpIdentityCreate 确认界面的文案与按钮：由原生界面实现，本向量只覆盖结果码。文案键见 §25.30.7。",
    "链上读取：本向量为命令层，链上读取的 mock 口径见 §25.36（T-216），不在本生成器中访问链。"
  ],
  "derivedFrom": {
    "file": "pgp-bridge-command-vectors.v1.pub4.json",
    "changes": [
      "新增 C-31、C-32、C-33（G2_storage_unknown：not_ready，无 reason）",
      "gateNote 澄清 G2_locked 范围；C-25..27 期望不变"
    ]
  }
}
"""#
		),
		EmbeddedVector(
			file: "identity-public-vectors.v1.json",
			sha256: "4a8b27a9265a123a16fff895f0d5330d666ca29aee974505638a384a67f4b02c",
			provenance: "chat-sdk-android @ 6b48bb05:spec/identity-public-vectors.v1.json",
			text: #"""
{
  "file": "identity-public-vectors.v1.json",
  "purpose": "identityPublic：G2 专用只读命令，只返回公开材料（spec §25.48，定案 2026-11-13）。合成数据，不含任何凭据或密钥。",
  "spec": "v1.1- §25.48（测试 T-246 至 T-248）",
  "revision": "spec（新增，定案 2026-11-13）",
  "generator": "gen-identity-public-vectors.mjs",
  "names": {
    "canonical": "identity.public",
    "bridge": "identityPublic"
  },
  "gates": {
    "G0": "no_key",
    "G1": "not_ready",
    "G2": "ok（公开材料；锁定与否不影响）"
  },
  "ackErrorCodes": [
    "no_key",
    "not_ready",
    "bad_request",
    "key_over_bridge_refused"
  ],
  "credentialFields": [
    "privateKeyHex",
    "privateKeyArmor",
    "privateKeyArmored",
    "pgpPrivateKeyArmored",
    "encrypKeyArmored",
    "pgpPassphrase",
    "walletPrivateKey",
    "mnemonic",
    "recoveryCode",
    "pin",
    "password",
    "accountPassword"
  ],
  "forbiddenResultKeys": [
    "privateKey",
    "privateKeyHex",
    "privateKeyArmor",
    "pgpPrivateKeyArmored",
    "encrypKeyArmored",
    "mnemonic",
    "recoveryCode",
    "pin",
    "password",
    "accountPassword",
    "passcode",
    "hash",
    "img",
    "stored",
    "ciphertext",
    "backupCiphertext"
  ],
  "syntheticNote": "EOA 为 BIP-39 公开测试助记词派生地址；PGP 公钥与路由公钥为合成占位，不是真实密钥。",
  "cases": [
    {
      "id": "IP-01",
      "group": "A",
      "title": "G2 且 PGP 与路由公钥齐全：ok，result 含 eoa、accountKey、pgpReady true 与三项公开材料",
      "testIds": [
        "T-246",
        "T-248"
      ],
      "env": {
        "state": "G2",
        "pgp": true,
        "route": true
      },
      "steps": [
        {
          "op": "call",
          "req": {
            "type": "identityPublic",
            "reqId": "IP-01"
          }
        }
      ],
      "expect": [
        {
          "channel": "cashtreesios",
          "detail": {
            "action": "chatModuleEvent",
            "event": {
              "type": "ack",
              "reqId": "IP-01",
              "ok": true,
              "result": {
                "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
                "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
                "pgpReady": true,
                "pgpKeyID": "syn-pgp-key-0001",
                "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic-public-only\n-----END PGP PUBLIC KEY BLOCK-----",
                "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic-route-public-only\n-----END PGP PUBLIC KEY BLOCK-----"
              }
            }
          }
        }
      ]
    },
    {
      "id": "IP-02",
      "group": "A",
      "title": "G2 但尚无 PGP 记录（如恢复后未 pgpRestore）：ok，pgpReady false，不含三项 PGP 字段",
      "testIds": [
        "T-246",
        "T-248"
      ],
      "env": {
        "state": "G2",
        "pgp": false,
        "route": false
      },
      "steps": [
        {
          "op": "call",
          "req": {
            "type": "identityPublic",
            "reqId": "IP-02"
          }
        }
      ],
      "expect": [
        {
          "channel": "cashtreesios",
          "detail": {
            "action": "chatModuleEvent",
            "event": {
              "type": "ack",
              "reqId": "IP-02",
              "ok": true,
              "result": {
                "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
                "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
                "pgpReady": false
              }
            }
          }
        }
      ]
    },
    {
      "id": "IP-03",
      "group": "A",
      "title": "G2 有 PGP 公钥但无路由公钥：ok，pgpReady false，不含 PGP 字段（pgpReady 须两者齐全）",
      "testIds": [
        "T-248"
      ],
      "env": {
        "state": "G2",
        "pgp": true,
        "route": false
      },
      "steps": [
        {
          "op": "call",
          "req": {
            "type": "identityPublic",
            "reqId": "IP-03"
          }
        }
      ],
      "expect": [
        {
          "channel": "cashtreesios",
          "detail": {
            "action": "chatModuleEvent",
            "event": {
              "type": "ack",
              "reqId": "IP-03",
              "ok": true,
              "result": {
                "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
                "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
                "pgpReady": false
              }
            }
          }
        }
      ]
    },
    {
      "id": "IP-04",
      "group": "A",
      "title": "G2 且锁定（passcode）：仍 ok，返回同一公开材料（只读公开材料，不受锁定影响）",
      "testIds": [
        "T-246"
      ],
      "env": {
        "state": "G2",
        "locked": true,
        "pgp": true,
        "route": true
      },
      "steps": [
        {
          "op": "call",
          "req": {
            "type": "identityPublic",
            "reqId": "IP-04"
          }
        }
      ],
      "expect": [
        {
          "channel": "cashtreesios",
          "detail": {
            "action": "chatModuleEvent",
            "event": {
              "type": "ack",
              "reqId": "IP-04",
              "ok": true,
              "result": {
                "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
                "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
                "pgpReady": true,
                "pgpKeyID": "syn-pgp-key-0001",
                "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic-public-only\n-----END PGP PUBLIC KEY BLOCK-----",
                "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic-route-public-only\n-----END PGP PUBLIC KEY BLOCK-----"
              }
            }
          }
        }
      ]
    },
    {
      "id": "IP-05",
      "group": "B",
      "title": "G0（无钥）：no_key，不返回任何公开材料",
      "testIds": [
        "T-246"
      ],
      "env": {
        "state": "G0"
      },
      "steps": [
        {
          "op": "call",
          "req": {
            "type": "identityPublic",
            "reqId": "IP-05"
          }
        }
      ],
      "expect": [
        {
          "channel": "cashtreesios",
          "detail": {
            "action": "chatModuleEvent",
            "event": {
              "type": "ack",
              "reqId": "IP-05",
              "ok": false,
              "error": "no_key"
            }
          }
        }
      ]
    },
    {
      "id": "IP-06",
      "group": "B",
      "title": "G1（有钥未 init）：not_ready，不返回 no_key（§25.26.4c）",
      "testIds": [
        "T-246"
      ],
      "env": {
        "state": "G1"
      },
      "steps": [
        {
          "op": "call",
          "req": {
            "type": "identityPublic",
            "reqId": "IP-06"
          }
        }
      ],
      "expect": [
        {
          "channel": "cashtreesios",
          "detail": {
            "action": "chatModuleEvent",
            "event": {
              "type": "ack",
              "reqId": "IP-06",
              "ok": false,
              "error": "not_ready"
            }
          }
        }
      ]
    },
    {
      "id": "IP-07",
      "group": "B",
      "title": "G0 且负载携带 privateKeyArmor：no_key，负载不解析、不回显（门控先于入参，§25.26.4 表 E）",
      "testIds": [
        "T-246"
      ],
      "env": {
        "state": "G0"
      },
      "steps": [
        {
          "op": "call",
          "req": {
            "type": "identityPublic",
            "reqId": "IP-07",
            "privateKeyArmor": "-----BEGIN PGP PRIVATE KEY BLOCK-----"
          }
        }
      ],
      "expect": [
        {
          "channel": "cashtreesios",
          "detail": {
            "action": "chatModuleEvent",
            "event": {
              "type": "ack",
              "reqId": "IP-07",
              "ok": false,
              "error": "no_key"
            }
          }
        }
      ]
    },
    {
      "id": "IP-08",
      "group": "C",
      "title": "G2 入参多出 foo 字段：bad_request",
      "testIds": [
        "T-247"
      ],
      "env": {
        "state": "G2",
        "pgp": true,
        "route": true
      },
      "steps": [
        {
          "op": "call",
          "req": {
            "type": "identityPublic",
            "reqId": "IP-08",
            "foo": "x"
          }
        }
      ],
      "expect": [
        {
          "channel": "cashtreesios",
          "detail": {
            "action": "chatModuleEvent",
            "event": {
              "type": "ack",
              "reqId": "IP-08",
              "ok": false,
              "error": "bad_request"
            }
          }
        }
      ]
    },
    {
      "id": "IP-09",
      "group": "C",
      "title": "G2 入参携带 privateKeyArmor：key_over_bridge_refused，只记字段名，不回显值",
      "testIds": [
        "T-247"
      ],
      "env": {
        "state": "G2",
        "pgp": true,
        "route": true
      },
      "steps": [
        {
          "op": "call",
          "req": {
            "type": "identityPublic",
            "reqId": "IP-09",
            "privateKeyArmor": "-----BEGIN PGP PRIVATE KEY BLOCK-----"
          }
        }
      ],
      "expect": [
        {
          "channel": "cashtreesios",
          "detail": {
            "action": "chatModuleEvent",
            "event": {
              "type": "ack",
              "reqId": "IP-09",
              "ok": false,
              "error": "key_over_bridge_refused"
            }
          }
        }
      ]
    },
    {
      "id": "IP-10",
      "group": "C",
      "title": "G2 入参携带 encrypKeyArmored（链上加密私钥密文）：key_over_bridge_refused",
      "testIds": [
        "T-247"
      ],
      "env": {
        "state": "G2",
        "pgp": true,
        "route": true
      },
      "steps": [
        {
          "op": "call",
          "req": {
            "type": "identityPublic",
            "reqId": "IP-10",
            "encrypKeyArmored": "synthetic-ciphertext"
          }
        }
      ],
      "expect": [
        {
          "channel": "cashtreesios",
          "detail": {
            "action": "chatModuleEvent",
            "event": {
              "type": "ack",
              "reqId": "IP-10",
              "ok": false,
              "error": "key_over_bridge_refused"
            }
          }
        }
      ]
    },
    {
      "id": "IP-11",
      "group": "C",
      "title": "G2 的 reqId 为对象：bad_request，reqId 为 null",
      "testIds": [
        "T-247"
      ],
      "env": {
        "state": "G2"
      },
      "steps": [
        {
          "op": "call",
          "req": {
            "type": "identityPublic",
            "reqId": {
              "x": 1
            }
          }
        }
      ],
      "expect": [
        {
          "channel": "cashtreesios",
          "detail": {
            "action": "chatModuleEvent",
            "event": {
              "type": "ack",
              "reqId": null,
              "ok": false,
              "error": "bad_request"
            }
          }
        }
      ]
    },
    {
      "id": "IP-12",
      "group": "A",
      "title": "Android 通道：G2 ok，通道为 cashtreesandroid",
      "testIds": [
        "T-246"
      ],
      "env": {
        "platform": "android",
        "state": "G2",
        "pgp": true,
        "route": true
      },
      "steps": [
        {
          "op": "call",
          "req": {
            "type": "identityPublic",
            "reqId": "IP-12"
          }
        }
      ],
      "expect": [
        {
          "channel": "cashtreesandroid",
          "detail": {
            "action": "chatModuleEvent",
            "event": {
              "type": "ack",
              "reqId": "IP-12",
              "ok": true,
              "result": {
                "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
                "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
                "pgpReady": true,
                "pgpKeyID": "syn-pgp-key-0001",
                "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic-public-only\n-----END PGP PUBLIC KEY BLOCK-----",
                "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic-route-public-only\n-----END PGP PUBLIC KEY BLOCK-----"
              }
            }
          }
        }
      ]
    },
    {
      "id": "IP-13",
      "group": "B",
      "title": "Android 通道 G1：not_ready",
      "testIds": [
        "T-246"
      ],
      "env": {
        "platform": "android",
        "state": "G1"
      },
      "steps": [
        {
          "op": "call",
          "req": {
            "type": "identityPublic",
            "reqId": "IP-13"
          }
        }
      ],
      "expect": [
        {
          "channel": "cashtreesandroid",
          "detail": {
            "action": "chatModuleEvent",
            "event": {
              "type": "ack",
              "reqId": "IP-13",
              "ok": false,
              "error": "not_ready"
            }
          }
        }
      ]
    },
    {
      "id": "IP-14",
      "group": "A",
      "title": "G2 且 PGP 记录为旧布局（只读路径不迁移）：ok，pgpReady false，不含 PGP 字段，不是错误（§25.48.9）",
      "testIds": [
        "T-248"
      ],
      "env": {
        "state": "G2",
        "pgp": true,
        "route": true,
        "pgpLayout": "legacy"
      },
      "steps": [
        {
          "op": "call",
          "req": {
            "type": "identityPublic",
            "reqId": "IP-14"
          }
        }
      ],
      "expect": [
        {
          "channel": "cashtreesios",
          "detail": {
            "action": "chatModuleEvent",
            "event": {
              "type": "ack",
              "reqId": "IP-14",
              "ok": true,
              "result": {
                "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
                "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
                "pgpReady": false
              }
            }
          }
        }
      ]
    }
  ],
  "counts": {
    "cases": 14,
    "A": 6,
    "B": 4,
    "C": 4
  },
  "notCovered": [
    "旧布局记录的迁移（由已有的加载路径完成，不由 identityPublic 完成）：IP-14 只固定 pgpReady false 的结果。",
    "本向量不并入 no-key-reject-vectors.v1.json 与 gate-state-vectors.v1.json 的清单（二者固定为的 59 条与 102 项）。G0、G1 的行为由本向量与 §25.26.4 默认拒绝规则覆盖。两份清单在下次修订时并入（§25.48.7）。",
    "原生侧的公开材料来源（PGP 记录的读取）：由 pgpRestore 与 pgpIdentityCreate 的既有用例覆盖。",
    "界面文案与 PWA 的启动流程：由 PWA Chat SDK 的启动用例覆盖。"
  ]
}

"""#
		),
		EmbeddedVector(
			file: "gossip-sign-vectors.v1.json",
			sha256: "4a0df29611af09eb27a10b2cefbdcda9df65335bf9c432ea85c1cf2a281f570a",
			provenance: "chat-sdk-android @ 6b48bb05:spec/gossip-sign-vectors.v1.json",
			text: #"""
{
  "file": "gossip-sign-vectors.v1.pub1.json",
  "spec": "spec §25.23（C2 gossipSign 字节格式与信封域决定，第二十六批；第二版补入 §25.52FX）",
  "generator": "gen-gossip-sign-vectors.mjs",
  "scheme": "EIP-191 personal_sign over the exact UTF-8 bytes of the caller-supplied string; no domain prefix, no re-serialisation, no normalisation",
  "testKeyNote": "合成测试私钥，SHA-256(\"chat-local-test-private-key-v1\")，与 spec §23 同一公开测试材料；不是真实钱包，禁止用于生产。",
  "privateKeyHex": "78c08ce2d2b3fcc5674235d61587b11daebeb0bd4b44a263b827f0ba7743b0bd",
  "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
  "maxBytes": 2048,
  "timestampRange": [
    1000000000,
    9999999999
  ],
  "controls": {
    "reorderedAckSignsDifferently": true,
    "nfcNfdSignDifferently": true
  },
  "contextNote": "context.pageDeferAck 为测试上下文：该页面 init 时声明的 deferAck；原生按 init 的声明判断，请求本身不带该字段（FZ.3，更正 FY.3 的措辞）。 | pub1：context.shellDeclaresGeneration 为壳是否声明 inbound.generation.v1（缺省按 true，iOS 期望不变）。声明了才强制 deferAck 会话必带 inboundGeneration；未声明则可省，字段出现时类型不对仍 bad_request。inboundGeneration 按整数值判断（0..2^53−1，非布尔，5.0 接受）。",
  "cases": [
    {
      "id": "G-1",
      "name": "ack-minimal",
      "kind": "gossip",
      "note": "PWA deliveryAck 现行字节（postMailboxDeliveryAck）",
      "messageUtf8Hex": "7b22636f6d6d616e64223a22676f737369705f64656c69766572795f61636b222c2277616c6c657441646472657373223a22307833393538316337324238633744306445383546663232434633614531373861653831333935376141222c2261726d6f7248617368223a22307861626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162222c2274696d657374616d70223a313736323930303030307d",
      "messageBytes": 198,
      "expect": "ok",
      "signature": "0x1e8e0e4163d54ddfd00d0e8a78bb1e0f9c2dec69ae15b32f21335bb159b20dd837d0942836502ebe4d4016d600085e6722022d98bb1c2abf5518dedf342db4351b",
      "recoveredAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
    },
    {
      "id": "G-2",
      "name": "ack-with-sendid",
      "kind": "gossip",
      "note": "携带 sendId 时字段顺序与现行一致",
      "messageUtf8Hex": "7b22636f6d6d616e64223a22676f737369705f64656c69766572795f61636b222c2277616c6c657441646472657373223a22307833393538316337324238633744306445383546663232434633614531373861653831333935376141222c2261726d6f7248617368223a22307861626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162222c2274696d657374616d70223a313736323930303030302c2273656e644964223a22752d386633612d31633264227d",
      "messageBytes": 221,
      "expect": "ok",
      "signature": "0x650700689201919e7f05c2bb0614785334663186f8cfee9de219df2ce13f81162e58a6b8d160af4ff626bf6bbf1757f89164e7a72035be504e01c430e45f389f1c",
      "recoveredAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
    },
    {
      "id": "G-3",
      "name": "ack-lowercase-wallet",
      "kind": "gossip",
      "note": "walletAddress 大小写不敏感匹配；签名字节原样",
      "messageUtf8Hex": "7b22636f6d6d616e64223a22676f737369705f64656c69766572795f61636b222c2277616c6c657441646472657373223a22307833393538316337326238633764306465383566663232636633616531373861653831333935376161222c2261726d6f7248617368223a22307861626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162222c2274696d657374616d70223a313736323930303030307d",
      "messageBytes": 198,
      "expect": "ok",
      "signature": "0x04487e8c664c96329d762b076de1af142a734956311ff7931e98c3ad078bc6f620510ef4a5de043a25661377ee4d95b9ff79888c0a98d89c8c618aae8a2347e01c",
      "recoveredAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
    },
    {
      "id": "G-4",
      "name": "ack-nonascii-sendid",
      "kind": "gossip",
      "note": "sendId 非 ASCII，UTF-8 字节原样签名",
      "messageUtf8Hex": "7b22636f6d6d616e64223a22676f737369705f64656c69766572795f61636b222c2277616c6c657441646472657373223a22307833393538316337324238633744306445383546663232434633614531373861653831333935376141222c2261726d6f7248617368223a22307861626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162222c2274696d657374616d70223a313736323930303030302c2273656e644964223a22e6b58be8af952dc3a9227d",
      "messageBytes": 219,
      "expect": "ok",
      "signature": "0x05292701a5c185c5a1acac0a3ed08c745444515d74df3f603cbc262809678aa94cc894e4e22305f6dacfef99ba2358e28496048f3c3669df8821305e5881c9df1b",
      "recoveredAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
    },
    {
      "id": "G-5",
      "name": "ack-second-hash",
      "kind": "gossip",
      "note": "另一条 armorHash",
      "messageUtf8Hex": "7b22636f6d6d616e64223a22676f737369705f64656c69766572795f61636b222c2277616c6c657441646472657373223a22307833393538316337324238633744306445383546663232434633614531373861653831333935376141222c2261726d6f7248617368223a22307830633063306330633063306330633063306330633063306330633063306330633063306330633063306330633063306330633063306330633063306330633063222c2274696d657374616d70223a313736323930303030317d",
      "messageBytes": 198,
      "expect": "ok",
      "signature": "0xb9fc77f4acdac28f971509a735664f4bbeb36b87f4f58db064b08ee4b731252b78efb5cbeda82c5fd33c87bad92d4699f34ef5e5fb11b66a452009b08aaef2bb1c",
      "recoveredAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
    },
    {
      "id": "X-1",
      "name": "envelope-plain-text",
      "kind": "envelope",
      "note": "1:1 聊天信封：签名原始文本（现行字节，无域前缀）",
      "messageUtf8Hex": "68656c6c6f",
      "messageBytes": 5,
      "expect": "ok",
      "signature": "0x5c60b4bd6dd84e7365aa50e3f100dc1597bf50c3a3847f414a9b1b8eaca595001643dbe82042572b90f4cb9755ceace2e74e3e77f6e4402a95a4e7094ba281061b",
      "recoveredAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
    },
    {
      "id": "X-2",
      "name": "envelope-route-command-not-ack",
      "kind": "envelope",
      "note": "非 ack 的邮箱命令仍可用 envelope（现行字节）",
      "messageUtf8Hex": "7b22636f6d6d616e64223a2277616c6c65745f6f6e6c696e655f7175657279222c2277616c6c657441646472657373223a22307833393538316337324238633744306445383546663232434633614531373861653831333935376141222c2274696d657374616d70223a313736323930303030307d",
      "messageBytes": 117,
      "expect": "ok",
      "signature": "0x35376972285f31bfe13faf445ce95d41a1ad97d806106330ac29f8ac3d0492927d1623dbfb45a91bdb2df1eec66586ed69fef32ac02e88f0ef54182dc72ff8a61c",
      "recoveredAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
    },
    {
      "id": "U-1",
      "name": "unicode-nfc",
      "kind": "envelope",
      "note": "NFC：U+00E9",
      "messageUtf8Hex": "c3a9",
      "messageBytes": 2,
      "expect": "ok",
      "signature": "0x9e6911c469a0662315800cdbd22a6b13dd7222abdb94294782fb8fe8f3fbad9873d8ba666f9d5d3d2e20bf4821db98a71aab73523481c758725838e3184562f51b",
      "recoveredAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
    },
    {
      "id": "U-2",
      "name": "unicode-nfd",
      "kind": "envelope",
      "note": "NFD：U+0065 U+0301；与 U-1 签名不同，证明签名不做规范化",
      "messageUtf8Hex": "65cc81",
      "messageBytes": 3,
      "expect": "ok",
      "signature": "0x458d2e618fb79a2615b93056044332c789f06006f73cb998d585e9d4c7137375722ffaf4f765761c9428b908845b51663b20499505900ca14912331161a5b03b1b",
      "recoveredAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
    },
    {
      "id": "N-1",
      "name": "wrong-command",
      "kind": "gossip",
      "messageUtf8Hex": "7b22636f6d6d616e64223a2277616c6c65745f6f6e6c696e655f7175657279222c2277616c6c657441646472657373223a22307833393538316337324238633744306445383546663232434633614531373861653831333935376141222c2261726d6f7248617368223a22307861626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162222c2274696d657374616d70223a313736323930303030307d",
      "messageBytes": 198,
      "expect": "rejected",
      "code": "command",
      "signature": null
    },
    {
      "id": "N-2",
      "name": "other-wallet",
      "kind": "gossip",
      "note": "非本账号 EOA",
      "messageUtf8Hex": "7b22636f6d6d616e64223a22676f737369705f64656c69766572795f61636b222c2277616c6c657441646472657373223a22307831313131313131313131313131313131313131313131313131313131313131313131313131313131222c2261726d6f7248617368223a22307861626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162222c2274696d657374616d70223a313736323930303030307d",
      "messageBytes": 198,
      "expect": "rejected",
      "code": "wallet_mismatch",
      "signature": null
    },
    {
      "id": "N-3",
      "name": "armor-uppercase",
      "kind": "gossip",
      "note": "armorHash 须小写",
      "messageUtf8Hex": "7b22636f6d6d616e64223a22676f737369705f64656c69766572795f61636b222c2277616c6c657441646472657373223a22307833393538316337324238633744306445383546663232434633614531373861653831333935376141222c2261726d6f7248617368223a22307841424142414241424142414241424142414241424142414241424142414241424142414241424142414241424142414241424142414241424142414241424142222c2274696d657374616d70223a313736323930303030307d",
      "messageBytes": 198,
      "expect": "rejected",
      "code": "armor_hash",
      "signature": null
    },
    {
      "id": "N-4",
      "name": "armor-short",
      "kind": "gossip",
      "messageUtf8Hex": "7b22636f6d6d616e64223a22676f737369705f64656c69766572795f61636b222c2277616c6c657441646472657373223a22307833393538316337324238633744306445383546663232434633614531373861653831333935376141222c2261726d6f7248617368223a2230786162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162222c2274696d657374616d70223a313736323930303030307d",
      "messageBytes": 196,
      "expect": "rejected",
      "code": "armor_hash",
      "signature": null
    },
    {
      "id": "N-5",
      "name": "timestamp-string",
      "kind": "gossip",
      "messageUtf8Hex": "7b22636f6d6d616e64223a22676f737369705f64656c69766572795f61636b222c2277616c6c657441646472657373223a22307833393538316337324238633744306445383546663232434633614531373861653831333935376141222c2261726d6f7248617368223a22307861626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162222c2274696d657374616d70223a2231373632393030303030227d",
      "messageBytes": 200,
      "expect": "rejected",
      "code": "timestamp",
      "signature": null
    },
    {
      "id": "N-6",
      "name": "timestamp-milliseconds",
      "kind": "gossip",
      "note": "须为秒",
      "messageUtf8Hex": "7b22636f6d6d616e64223a22676f737369705f64656c69766572795f61636b222c2277616c6c657441646472657373223a22307833393538316337324238633744306445383546663232434633614531373861653831333935376141222c2261726d6f7248617368223a22307861626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162222c2274696d657374616d70223a313736323930303030303030307d",
      "messageBytes": 201,
      "expect": "rejected",
      "code": "timestamp",
      "signature": null
    },
    {
      "id": "N-7",
      "name": "extra-key",
      "kind": "gossip",
      "messageUtf8Hex": "7b22636f6d6d616e64223a22676f737369705f64656c69766572795f61636b222c2277616c6c657441646472657373223a22307833393538316337324238633744306445383546663232434633614531373861653831333935376141222c2261726d6f7248617368223a22307861626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162222c2274696d657374616d70223a313736323930303030302c226578747261223a317d",
      "messageBytes": 208,
      "expect": "rejected",
      "code": "unknown_key",
      "signature": null
    },
    {
      "id": "N-8",
      "name": "duplicate-key",
      "kind": "gossip",
      "note": "原生解析器必须拒绝重复键",
      "messageUtf8Hex": "7b22636f6d6d616e64223a22676f737369705f64656c69766572795f61636b222c22636f6d6d616e64223a2278222c2277616c6c657441646472657373223a22307833393538316337324238633744306445383546663232434633614531373861653831333935376141222c2261726d6f7248617368223a22307861626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162222c2274696d657374616d70223a313736323930303030307d",
      "messageBytes": 212,
      "expect": "rejected",
      "code": "duplicate_key",
      "signature": null
    },
    {
      "id": "N-9",
      "name": "not-json",
      "kind": "gossip",
      "messageUtf8Hex": "68656c6c6f",
      "messageBytes": 5,
      "expect": "rejected",
      "code": "not_json",
      "signature": null
    },
    {
      "id": "N-10",
      "name": "empty-send-id",
      "kind": "gossip",
      "note": "PWA 不写空 sendId",
      "messageUtf8Hex": "7b22636f6d6d616e64223a22676f737369705f64656c69766572795f61636b222c2277616c6c657441646472657373223a22307833393538316337324238633744306445383546663232434633614531373861653831333935376141222c2261726d6f7248617368223a22307861626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162222c2274696d657374616d70223a313736323930303030302c2273656e644964223a22227d",
      "messageBytes": 210,
      "expect": "rejected",
      "code": "send_id",
      "signature": null
    },
    {
      "id": "N-11",
      "name": "too-long",
      "kind": "gossip",
      "messageUtf8Hex": "7b22636f6d6d616e64223a22676f737369705f64656c69766572795f61636b222c2277616c6c657441646472657373223a22307833393538316337324238633744306445383546663232434633614531373861653831333935376141222c2261726d6f7248617368223a22307861626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162222c2274696d657374616d70223a313736323930303030302c2273656e644964223a22787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878227d",
      "messageBytes": 2310,
      "expect": "rejected",
      "code": "too_long",
      "signature": null
    },
    {
      "id": "X-3",
      "name": "envelope-carries-ack",
      "kind": "envelope",
      "note": "envelope 不得签署 ack 形状，防止信封签名被当作邮箱 ack 重放",
      "messageUtf8Hex": "7b22636f6d6d616e64223a22676f737369705f64656c69766572795f61636b222c2277616c6c657441646472657373223a22307833393538316337324238633744306445383546663232434633614531373861653831333935376141222c2261726d6f7248617368223a22307861626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162222c2274696d657374616d70223a313736323930303030307d",
      "messageBytes": 198,
      "expect": "rejected",
      "code": "cross_purpose",
      "signature": null
    },
    {
      "id": "X-4",
      "name": "group-carries-ack",
      "kind": "group",
      "messageUtf8Hex": "7b22636f6d6d616e64223a22676f737369705f64656c69766572795f61636b222c2277616c6c657441646472657373223a22307833393538316337324238633744306445383546663232434633614531373861653831333935376141222c2261726d6f7248617368223a22307861626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162222c2274696d657374616d70223a313736323930303030307d",
      "messageBytes": 198,
      "expect": "rejected",
      "code": "cross_purpose",
      "signature": null
    },
    {
      "id": "X-5",
      "name": "unknown-kind",
      "kind": "history",
      "note": "枚举之外拒绝",
      "messageUtf8Hex": "7b22636f6d6d616e64223a22676f737369705f64656c69766572795f61636b222c2277616c6c657441646472657373223a22307833393538316337324238633744306445383546663232434633614531373861653831333935376141222c2261726d6f7248617368223a22307861626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162222c2274696d657374616d70223a313736323930303030307d",
      "messageBytes": 198,
      "expect": "rejected",
      "code": "kind",
      "signature": null
    },
    {
      "id": "R-1",
      "name": "envelope-request-with-generation",
      "kind": "envelope",
      "note": "envelope 请求顶层带 inboundGeneration：签名字节与 X-1 相同",
      "messageUtf8Hex": "68656c6c6f",
      "messageBytes": 5,
      "expect": "ok",
      "signature": "0x5c60b4bd6dd84e7365aa50e3f100dc1597bf50c3a3847f414a9b1b8eaca595001643dbe82042572b90f4cb9755ceace2e74e3e77f6e4402a95a4e7094ba281061b",
      "recoveredAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
      "request": {
        "inboundGeneration": 2
      }
    },
    {
      "id": "R-2",
      "name": "envelope-request-missing-generation",
      "kind": "envelope",
      "note": "新页面（deferAck: true）的 envelope 缺 inboundGeneration：bad_request，不签名（FY.1）",
      "messageUtf8Hex": "68656c6c6f",
      "messageBytes": 5,
      "expect": "rejected",
      "code": "bad_request",
      "signature": null,
      "request": {},
      "context": {
        "pageDeferAck": true,
        "shellDeclaresGeneration": true
      }
    },
    {
      "id": "R-3",
      "name": "group-request-generation-string",
      "kind": "group",
      "note": "新页面的 group，inboundGeneration 为字符串：类型不符（FY.1）",
      "messageUtf8Hex": "68656c6c6f",
      "messageBytes": 5,
      "expect": "rejected",
      "code": "bad_request",
      "signature": null,
      "request": {
        "inboundGeneration": "2"
      },
      "context": {
        "pageDeferAck": true,
        "shellDeclaresGeneration": true
      }
    },
    {
      "id": "R-4",
      "name": "group-request-generation-negative",
      "kind": "group",
      "note": "新页面的 group，inboundGeneration 为负数（FY.1）",
      "messageUtf8Hex": "68656c6c6f",
      "messageBytes": 5,
      "expect": "rejected",
      "code": "bad_request",
      "signature": null,
      "request": {
        "inboundGeneration": -1
      },
      "context": {
        "pageDeferAck": true,
        "shellDeclaresGeneration": true
      }
    },
    {
      "id": "R-5",
      "name": "group-request-generation-fraction",
      "kind": "group",
      "note": "新页面的 group，inboundGeneration 为小数（FY.1）",
      "messageUtf8Hex": "68656c6c6f",
      "messageBytes": 5,
      "expect": "rejected",
      "code": "bad_request",
      "signature": null,
      "request": {
        "inboundGeneration": 2.5
      },
      "context": {
        "pageDeferAck": true,
        "shellDeclaresGeneration": true
      }
    },
    {
      "id": "R-6",
      "name": "gossip-request-without-generation",
      "kind": "gossip",
      "note": "gossip（ack）请求不带 inboundGeneration：合法（FX.1）",
      "messageUtf8Hex": "7b22636f6d6d616e64223a22676f737369705f64656c69766572795f61636b222c2277616c6c657441646472657373223a22307833393538316337324238633744306445383546663232434633614531373861653831333935376141222c2261726d6f7248617368223a22307861626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162222c2274696d657374616d70223a313736323930303030307d",
      "messageBytes": 198,
      "expect": "ok",
      "signature": "0x1e8e0e4163d54ddfd00d0e8a78bb1e0f9c2dec69ae15b32f21335bb159b20dd837d0942836502ebe4d4016d600085e6722022d98bb1c2abf5518dedf342db4351b",
      "recoveredAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
      "request": {}
    },
    {
      "id": "R-7",
      "name": "envelope-request-with-sendid",
      "kind": "envelope",
      "note": "请求顶层带 sendId：不进入签名字节（FX.2）",
      "messageUtf8Hex": "68656c6c6f",
      "messageBytes": 5,
      "expect": "ok",
      "signature": "0x5c60b4bd6dd84e7365aa50e3f100dc1597bf50c3a3847f414a9b1b8eaca595001643dbe82042572b90f4cb9755ceace2e74e3e77f6e4402a95a4e7094ba281061b",
      "recoveredAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
      "request": {
        "inboundGeneration": 2,
        "sendId": "send-1"
      }
    },
    {
      "id": "R-8",
      "name": "envelope-request-empty-sendid",
      "kind": "envelope",
      "note": "sendId 为空字符串：bad_request（FX.2）",
      "messageUtf8Hex": "68656c6c6f",
      "messageBytes": 5,
      "expect": "rejected",
      "code": "bad_request",
      "signature": null,
      "request": {
        "inboundGeneration": 2,
        "sendId": ""
      }
    },
    {
      "id": "R-9",
      "name": "envelope-old-page-without-generation",
      "kind": "envelope",
      "note": "旧页面（无 deferAck 声明）的 envelope 不带字段：照常签名，以到达时代际为准（FY.2）",
      "messageUtf8Hex": "68656c6c6f",
      "messageBytes": 5,
      "expect": "ok",
      "signature": "0x5c60b4bd6dd84e7365aa50e3f100dc1597bf50c3a3847f414a9b1b8eaca595001643dbe82042572b90f4cb9755ceace2e74e3e77f6e4402a95a4e7094ba281061b",
      "recoveredAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
      "request": {},
      "context": {
        "pageDeferAck": false
      }
    },
    {
      "id": "R-10",
      "name": "envelope-old-page-wrong-type-generation",
      "kind": "envelope",
      "note": "旧页面（无 deferAck 声明）的 envelope 带了 inboundGeneration 但类型不对：同样 bad_request（GA.2）",
      "messageUtf8Hex": "68656c6c6f",
      "messageBytes": 5,
      "expect": "rejected",
      "code": "bad_request",
      "signature": null,
      "request": {
        "inboundGeneration": "2"
      },
      "context": {
        "pageDeferAck": false
      }
    },
    {
      "id": "R-11",
      "name": "envelope-new-page-shell-without-generation-capability",
      "kind": "envelope",
      "note": "新页面（deferAck: true），但壳未声明 inbound.generation.v1：envelope 不带 inboundGeneration 合法，照常签名（裁定 10eb74d9）。该壳没有代际防护，属已登记缺口",
      "messageUtf8Hex": "68656c6c6f",
      "messageBytes": 5,
      "expect": "ok",
      "signature": "0x5c60b4bd6dd84e7365aa50e3f100dc1597bf50c3a3847f414a9b1b8eaca595001643dbe82042572b90f4cb9755ceace2e74e3e77f6e4402a95a4e7094ba281061b",
      "recoveredAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
      "request": {},
      "context": {
        "pageDeferAck": true,
        "shellDeclaresGeneration": false
      }
    },
    {
      "id": "R-12",
      "name": "group-new-page-shell-without-generation-capability-wrong-type",
      "kind": "group",
      "note": "壳未声明 generation.v1，但字段出现且类型不对：仍 bad_request（GA.2 不变）",
      "messageUtf8Hex": "68656c6c6f",
      "messageBytes": 5,
      "expect": "rejected",
      "code": "bad_request",
      "signature": null,
      "request": {
        "inboundGeneration": "2"
      },
      "context": {
        "pageDeferAck": true,
        "shellDeclaresGeneration": false
      }
    },
    {
      "id": "R-13",
      "name": "envelope-integral-double-generation",
      "kind": "envelope",
      "note": "inboundGeneration 为值是整数的 double（5.0，如 WKWebView 传来的 NSNumber \"d\"）：按数值接受，照常签名（裁定 688ab3de/10eb74d9）",
      "messageUtf8Hex": "68656c6c6f",
      "messageBytes": 5,
      "expect": "ok",
      "signature": "0x5c60b4bd6dd84e7365aa50e3f100dc1597bf50c3a3847f414a9b1b8eaca595001643dbe82042572b90f4cb9755ceace2e74e3e77f6e4402a95a4e7094ba281061b",
      "recoveredAddress": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
      "request": {
        "inboundGeneration": 5.0
      }
    }
  ],
  "derivedFrom": {
    "file": "gossip-sign-vectors.v1.json",
    "sha256": "de5e5d34284db8bc8903879a0ec633fd5d537aa89fdca1e8144cce329c9d4705",
    "changes": [
      "R-2..R-5 context 增 shellDeclaresGeneration:true",
      "新增 R-11、R-12、R-13"
    ]
  }
}
"""#
		),
		EmbeddedVector(
			file: "domain-tags-vectors.v1.json",
			sha256: "11310f711d448ea6dc5716ee91b10f2b9404e322d7380ca275a56dc4bfae1aff",
			provenance: "chat-sdk-android @ 6b48bb05:spec/domain-tags-vectors.v1.json",
			text: #"""
{
  "file": "domain-tags-vectors.v1.json",
  "spec": "spec §25.27.3、§25.27.6、§25.27.9",
  "purpose": "PGP 域标签的非重叠与不可生成性。两端的 SDK 内部标签须与本文件逐字节相同，并通过 DT-T1 至 DT-T3。",
  "generator": "gen-domain-tags.mjs",
  "signingConvention": {
    "applies": [
      "PRECHECK",
      "CHALLENGE"
    ],
    "signedBytes": "label || message：标签字节（UTF-8，末尾为 LF）紧接消息字节，无分隔符",
    "sigType": "0x01（文本签名；Android PgpMigrationPolicy.SIG_TYPE = 0x01，PgpMigration.kt:30）",
    "textCanonicalisation": "0x01 的签名流做文本规范化：LF 视为 CRLF 参与哈希。标签末尾的 LF 因此按 CRLF 参与哈希",
    "signerPassphrase": "空串（Android PgpMigration.kt:737 以 \"\" 调用 signDocument）",
    "verification": "Android NativePgpCommandTest.signedBytesAreTheLabelThenTheMessageWithTextCanonicalisation"
  },
  "labels": [
    {
      "id": "DT-01",
      "kind": "candidate",
      "name": "chatEnvelope",
      "label": "beamio.pgp.chatEnvelope.v1\n",
      "labelHex": "6265616d696f2e7067702e63686174456e76656c6f70652e76310a",
      "source": "§25.27.3"
    },
    {
      "id": "DT-02",
      "kind": "candidate",
      "name": "groupMessage",
      "label": "beamio.pgp.groupMessage.v1\n",
      "labelHex": "6265616d696f2e7067702e67726f75704d6573736167652e76310a",
      "source": "§25.27.3"
    },
    {
      "id": "DT-03",
      "kind": "candidate",
      "name": "voiceSignal",
      "label": "beamio.pgp.voiceSignal.v1\n",
      "labelHex": "6265616d696f2e7067702e766f6963655369676e616c2e76310a",
      "source": "§25.27.3"
    },
    {
      "id": "DT-04",
      "kind": "sdk-internal-sign",
      "name": "PRECHECK",
      "label": "beamio.pgp.migrate.precheck.v1\n",
      "labelHex": "6265616d696f2e7067702e6d6967726174652e707265636865636b2e76310a",
      "source": "Android PgpMigration.kt:28"
    },
    {
      "id": "DT-05",
      "kind": "sdk-internal-sign",
      "name": "CHALLENGE",
      "label": "beamio.pgp.migrate.challenge.v1\n",
      "labelHex": "6265616d696f2e7067702e6d6967726174652e6368616c6c656e67652e76310a",
      "source": "Android PgpMigration.kt:27；iOS challengeDomain 字节相同"
    },
    {
      "id": "DT-06",
      "kind": "sdk-internal-aad",
      "name": "STAGED",
      "label": "beamio.pgp.migrate.staged.v1|",
      "labelHex": "6265616d696f2e7067702e6d6967726174652e7374616765642e76317c",
      "source": "Android PgpMigration.kt:565（AAD 前缀，|之前）"
    },
    {
      "id": "DT-07",
      "kind": "sdk-internal-aad",
      "name": "MARKER",
      "label": "beamio.pgp.migrate.marker.v1|",
      "labelHex": "6265616d696f2e7067702e6d6967726174652e6d61726b65722e76317c",
      "source": "Android PgpMigration.kt:613（AAD 前缀，|之前）"
    }
  ],
  "cases": [
    {
      "id": "DT-T1",
      "check": "两两互不相等（UTF-8 字节）",
      "result": "pass",
      "detail": []
    },
    {
      "id": "DT-T2",
      "check": "任一标签不为另一标签的 UTF-8 字节前缀",
      "result": "pass",
      "detail": []
    },
    {
      "id": "DT-T3",
      "check": "内部签名标签的中段不符合 purposeId 语法（含 \".\"），故不可由 purposeId 生成",
      "result": "pass",
      "detail": []
    }
  ],
  "selfCheck": {
    "result": "pass",
    "checks": [
      "DT-T1",
      "DT-T2",
      "DT-T3",
      "候选标签自检"
    ]
  }
}

"""#
		),
		EmbeddedVector(
			file: "page-record-refuse-vectors.v1.json",
			sha256: "49e1133c052952157330af652a8abfb3922d3bbddd13f3ad73bd32e823629d3d",
			provenance: "chat-sdk-android @ 6b48bb05:spec/page-record-refuse-vectors.v1.json",
			text: #"""
{
  "file": "page-record-refuse-vectors.v1.json",
  "purpose": "T-263 页面记录写入的拒绝用例（PR-02、PR-02b、PR-03、PR-04）。期望码按 spec §25.52AQ.3：PGP 类为 pgp_private_in_payload；其它键形态为 key_shaped_content；白名单外为 bad_request；key_over_bridge_refused 不用于 shellRecordWrite。",
  "generator": "gen-page-record-refuse-vectors.mjs",
  "order": [
    "pgp_private_in_payload",
    "key_shaped_content",
    "bad_request",
    "migrating"
  ],
  "cases": [
    {
      "id": "PR-02",
      "title": "（T-263，§25.52AQ.3）：PGP 类禁止路径与其它非白名单字段同时出现：pgp_private_in_payload，names 只列禁止路径前缀；先于白名单判定；不写入",
      "ctx": {
        "migrating": false
      },
      "store": null,
      "req": {
        "rev": 0,
        "schemaVersion": 2,
        "profiles": [
          {
            "keyID": "a1",
            "chatManager": {
              "pgpKey": {
                "privateKey": "K"
              }
            },
            "zeta": 1
          }
        ]
      },
      "expect": {
        "code": "pgp_private_in_payload",
        "names": [
          "profiles[*].chatManager.pgpKey.privateKey"
        ],
        "store": null
      }
    },
    {
      "id": "PR-02b",
      "title": "（§25.52AQ.3）：非 PGP 的键形态（privateKeyHex）：key_shaped_content，只记路径名；不使用 key_over_bridge_refused；先于白名单判定",
      "ctx": {
        "migrating": false
      },
      "store": null,
      "req": {
        "rev": 0,
        "schemaVersion": 2,
        "profiles": [
          {
            "keyID": "a1",
            "privateKeyHex": "x",
            "zeta": 1
          }
        ]
      },
      "expect": {
        "code": "key_shaped_content",
        "names": [
          "profiles[*].privateKeyHex"
        ],
        "store": null
      }
    },
    {
      "id": "PR-03",
      "title": "（T-263，§25.52B.4）：白名单外的字段：bad_request，names 列全部非白名单路径（UTF-8 字节序）；不回显值；不写入",
      "ctx": {
        "migrating": false
      },
      "store": null,
      "req": {
        "rev": 0,
        "schemaVersion": 2,
        "profiles": [
          {
            "keyID": "a1"
          }
        ],
        "zeta": 1,
        "alpha": 2
      },
      "expect": {
        "code": "bad_request",
        "names": [
          "alpha",
          "zeta"
        ],
        "store": null
      }
    },
    {
      "id": "PR-04",
      "title": "（T-263，§25.52AQ.3）：迁移中，且含 PGP 禁止路径：pgp_private_in_payload，不返回 migrating（禁止路径先于门控判定）",
      "ctx": {
        "migrating": true
      },
      "store": null,
      "req": {
        "rev": 0,
        "schemaVersion": 2,
        "profiles": [
          {
            "keyID": "a1",
            "pgpKey": {
              "publicKey": "P"
            }
          }
        ]
      },
      "expect": {
        "code": "pgp_private_in_payload",
        "names": [
          "profiles[*].pgpKey.publicKey"
        ],
        "store": null
      }
    }
  ],
  "selfCheck": {
    "runs": 4,
    "result": "pass"
  }
}

"""#
		),
		EmbeddedVector(
			file: "no-key-reject-vectors.v1.json",
			sha256: "7491137e9532fe199aa9f9ff9d57fce09c33f55e2dab7e094c07045220cb08e5",
			provenance: "chat-sdk-android @ 6012a48:spec/no-key-reject-vectors.v1.json",
			text: #"""
{
  "file": "no-key-reject-vectors.v1.json",
  "spec": "spec §25.26（r3e，第二十七批，PM 裁定）",
  "generator": "gen-mnemonic-nokey-scan-vectors.mjs",
  "testKeyNote": "合成测试私钥，SHA-256(\"chat-local-test-private-key-v1\")，与 §23、§25.23、§25.25 同源；不是真实钱包，禁止用于生产。",
  "mnemonicNote": "助记词只使用 BIP-39 公开测试向量（由 00 熵生成）；不是真实钱包，禁止用于生产。",
  "ethers": "6.16.0",
  "derivationPath": "m/44'/60'/0'/0/0",
  "passphrase": "",
  "testEoa12": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
  "revision": "spec r3x（允许项新增 nativeAccountCreateOpen，AL-7，§25.46.10）；spec r3f（第二十八批：三端分派名映射、清单补遗 8 条）；r3e 的哈希作废",
  "state": "no_key（原生无钱包记录）",
  "defaultDeny": "未列入允许清单的名称一律返回 no_key（含未知名称与 history* 前缀）；不在 T 中的桥接名（NOT_BRIDGE_NAMES）先于门控返回 unknown_command（r3fz，DX.3）",
  "allowedUnderNoKey": [
    "destroy",
    "hello",
    "nativeAccountCreateOpen",
    "nativeMnemonicPreread",
    "nativeRecoveryOpen",
    "passcodeStatus",
    "pause",
    "resume",
    "walletStatus"
  ],
  "lifecycleRoutes": [
    "pwaEmptySignal",
    "pwaWalletSync"
  ],
  "lifecycleExcluded": [
    "hello",
    "pause",
    "resume",
    "destroy"
  ],
  "ackShape": {
    "type": "ack",
    "reqId": "<reqId>",
    "ok": false,
    "error": "no_key"
  },
  "walletCommands": [
    {
      "id": "NK-W2",
      "command": "deriveLocalKeys",
      "layer": "wallet",
      "expectCode": "unknown_command",
      "dataReturned": false,
      "signed": false,
      "note": "W2"
    },
    {
      "id": "NK-W3",
      "command": "protocolKeys",
      "layer": "wallet",
      "expectCode": "unknown_command",
      "dataReturned": false,
      "signed": false,
      "note": "W3"
    },
    {
      "id": "NK-W4",
      "command": "fragmentKeys",
      "layer": "wallet",
      "expectCode": "unknown_command",
      "dataReturned": false,
      "signed": false,
      "note": "W4"
    },
    {
      "id": "NK-W5a",
      "command": "signMessage",
      "kind": "selfAuth",
      "layer": "wallet",
      "expectCode": "unknown_command",
      "dataReturned": false,
      "signed": false,
      "note": "W5 kind=selfAuth"
    },
    {
      "id": "NK-W5b",
      "command": "signMessage",
      "kind": "pointerEip712",
      "layer": "wallet",
      "expectCode": "unknown_command",
      "dataReturned": false,
      "signed": false,
      "note": "W5 kind=pointerEip712"
    },
    {
      "id": "NK-W5c",
      "command": "signMessage",
      "kind": "chatRouteRegister",
      "layer": "wallet",
      "expectCode": "unknown_command",
      "dataReturned": false,
      "signed": false,
      "note": "W5 kind=chatRouteRegister"
    },
    {
      "id": "NK-W5d",
      "command": "signMessage",
      "kind": "envelope",
      "layer": "wallet",
      "expectCode": "unknown_command",
      "dataReturned": false,
      "signed": false,
      "note": "W5 kind=envelope"
    },
    {
      "id": "NK-W5e",
      "command": "signMessage",
      "kind": "group",
      "layer": "wallet",
      "expectCode": "unknown_command",
      "dataReturned": false,
      "signed": false,
      "note": "W5 kind=group"
    },
    {
      "id": "NK-W5f",
      "command": "signMessage",
      "kind": "voice",
      "layer": "wallet",
      "expectCode": "unknown_command",
      "dataReturned": false,
      "signed": false,
      "note": "W5 kind=voice"
    },
    {
      "id": "NK-W5g",
      "command": "signMessage",
      "kind": "gossip",
      "layer": "wallet",
      "expectCode": "unknown_command",
      "dataReturned": false,
      "signed": false,
      "note": "W5 kind=gossip"
    },
    {
      "id": "NK-W6c",
      "command": "pgpDecryptInbound",
      "layer": "wallet",
      "expectCode": "no_key",
      "dataReturned": false,
      "signed": false,
      "note": "W6"
    },
    {
      "id": "NK-W7",
      "command": "ephemeralSign",
      "layer": "wallet",
      "expectCode": "no_key",
      "dataReturned": false,
      "signed": false,
      "note": "W7"
    },
    {
      "id": "NK-C1",
      "command": "historySign",
      "layer": "wallet",
      "expectCode": "no_key",
      "dataReturned": false,
      "signed": false,
      "note": "C1"
    },
    {
      "id": "NK-C2",
      "command": "gossipSign",
      "layer": "wallet",
      "expectCode": "no_key",
      "dataReturned": false,
      "signed": false,
      "note": "C2"
    },
    {
      "id": "NK-C5",
      "command": "deriveSubkeys",
      "layer": "wallet",
      "expectCode": "no_key",
      "dataReturned": false,
      "signed": false,
      "note": "C5"
    },
    {
      "id": "NK-N0",
      "command": "walletAddress",
      "layer": "wallet",
      "expectCode": "no_key",
      "dataReturned": false,
      "signed": false,
      "note": "N0"
    },
    {
      "id": "NK-N1",
      "command": "walletSignTypedData",
      "layer": "wallet",
      "expectCode": "no_key",
      "dataReturned": false,
      "signed": false,
      "note": "N1"
    },
    {
      "id": "NK-N2",
      "command": "walletSignMessage",
      "layer": "wallet",
      "expectCode": "no_key",
      "dataReturned": false,
      "signed": false,
      "note": "N2"
    },
    {
      "id": "NK-N3",
      "command": "walletSendTransaction",
      "layer": "wallet",
      "expectCode": "no_key",
      "dataReturned": false,
      "signed": false,
      "note": "N3"
    },
    {
      "id": "NK-N3b",
      "command": "walletTransfer",
      "layer": "wallet",
      "expectCode": "no_key",
      "dataReturned": false,
      "signed": false,
      "note": "N3b"
    },
    {
      "id": "NK-N4",
      "command": "walletSignUserOp",
      "layer": "wallet",
      "expectCode": "no_key",
      "dataReturned": false,
      "signed": false,
      "note": "N4"
    },
    {
      "id": "NK-PC1",
      "command": "passcodeRun",
      "mode": "enable",
      "layer": "passcode",
      "expectCode": "no_key",
      "dataReturned": false,
      "signed": false,
      "note": "口令依附于原生记录"
    },
    {
      "id": "NK-PC2",
      "command": "passcodeRun",
      "mode": "change",
      "layer": "passcode",
      "expectCode": "no_key",
      "dataReturned": false,
      "signed": false,
      "note": "口令依附于原生记录"
    },
    {
      "id": "NK-PC3",
      "command": "passcodeRun",
      "mode": "disable",
      "layer": "passcode",
      "expectCode": "no_key",
      "dataReturned": false,
      "signed": false,
      "note": "口令依附于原生记录"
    },
    {
      "id": "NK-PC4",
      "command": "passcodeRun",
      "mode": "unlock",
      "layer": "passcode",
      "expectCode": "no_key",
      "dataReturned": false,
      "signed": false,
      "note": "口令依附于原生记录"
    }
  ],
  "chatCommands": [
    {
      "id": "NK-K1",
      "command": "init",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "身份与节点配置；PWA 无钥不发送"
    },
    {
      "id": "NK-K2",
      "command": "provisionIdentity",
      "specName": "identity.provision",
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "身份绑定；规范名 identity.provision（25.19.1），桥接名 provisionIdentity（三端分派名）；无钥时不写入公开材料，应答 no_key"
    },
    {
      "id": "NK-K3",
      "command": "setNodes",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "节点配置"
    },
    {
      "id": "NK-K4",
      "command": "setRoutes",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "路由配置"
    },
    {
      "id": "NK-K5",
      "command": "nodesResponse",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "节点响应"
    },
    {
      "id": "NK-K6",
      "command": "send",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "1:1 发送"
    },
    {
      "id": "NK-K7",
      "command": "sendGroup",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "群组发送"
    },
    {
      "id": "NK-K8",
      "command": "ackInbound",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "入站确认"
    },
    {
      "id": "NK-K9",
      "command": "mailboxCommand",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "邮箱命令；不发起邮箱拉取"
    },
    {
      "id": "NK-K10",
      "command": "ownMailboxCommand",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "本账号邮箱命令"
    },
    {
      "id": "NK-K11",
      "command": "issueGroupTombstone",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "群组墓碑"
    },
    {
      "id": "NK-K12",
      "command": "issueGroupRoster",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "群组名册"
    },
    {
      "id": "NK-K13",
      "command": "historyRead",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "本地历史读取"
    },
    {
      "id": "NK-K14",
      "command": "historyLoad",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "本地历史加载"
    },
    {
      "id": "NK-K15",
      "command": "historyAppend",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "本地历史写入"
    },
    {
      "id": "NK-K16",
      "command": "historyListConversations",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "history* 前缀规则测试"
    },
    {
      "id": "NK-K17",
      "command": "voiceListen",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "语音监听"
    },
    {
      "id": "NK-K18",
      "command": "voiceFrame",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "语音帧"
    },
    {
      "id": "NK-K19",
      "command": "voiceUnlisten",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "语音停止监听"
    },
    {
      "id": "NK-K20",
      "command": "queryPresence",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "在线查询"
    },
    {
      "id": "NK-K21",
      "command": "queryNativeWake",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "原生唤醒查询"
    },
    {
      "id": "NK-K22",
      "command": "clearIdentity",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "清除身份（iOS r21、Android §34 分派名）；无钥时无可清除内容"
    },
    {
      "id": "NK-K23",
      "command": "historyOpenConversation",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "本地历史：打开会话（两端分派名）"
    },
    {
      "id": "NK-K24",
      "command": "historyLoadOlder",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "本地历史：加载更早内容（两端分派名）"
    },
    {
      "id": "NK-K25",
      "command": "historyReportLayout",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "本地历史：布局上报（两端分派名）"
    },
    {
      "id": "NK-K26",
      "command": "historyClearCache",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "本地历史：清缓存（两端分派名）"
    },
    {
      "id": "NK-K27",
      "command": "historyFullSync",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "本地历史：全量同步（两端分派名）"
    },
    {
      "id": "NK-K28",
      "command": "historyImportBatch",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "本地历史：批量导入（两端分派名）"
    },
    {
      "id": "NK-K29",
      "command": "historyVerifyImport",
      "specName": null,
      "layer": "chat",
      "expectCode": "no_key",
      "dataReturned": false,
      "events": [],
      "mailboxRequest": false,
      "note": "本地历史：导入校验（两端分派名）"
    }
  ],
  "clearPendingCases": [
    {
      "id": "NK-CP1",
      "command": "clearIdentity",
      "clearPending": true,
      "expect": {
        "code": "ok",
        "dataReturned": false,
        "signed": false
      },
      "note": "G0 + clear_pending：重做（主路径为启动时自动重做；本例为回退，§25.26.4c 第 3a 项）"
    },
    {
      "id": "NK-CP2",
      "command": "clearIdentity",
      "clearPending": false,
      "expect": {
        "code": "no_key",
        "dataReturned": false,
        "signed": false,
        "events": []
      },
      "note": "G0 无 clear_pending：仍为 no_key（NK-K22 的对照）"
    }
  ],
  "retiredCommands": [
    {
      "id": "NK-X1",
      "command": "walletTransferOnce",
      "expectCode": "not_supported",
      "note": "退役（25.24）：优先于 no_key"
    },
    {
      "id": "NK-X2",
      "command": "walletTransferStatus",
      "expectCode": "not_supported",
      "note": "退役（25.24）"
    },
    {
      "id": "NK-X3",
      "command": "walletTransferSwitched",
      "expectCode": "not_supported",
      "note": "退役（25.24）"
    }
  ],
  "specialStatus": [
    {
      "id": "NK-S1",
      "command": "walletStatus",
      "expect": {
        "status": "no_key"
      },
      "note": "W1 只返回状态，不返回 accountKey"
    },
    {
      "id": "NK-S2",
      "command": "passcodeStatus",
      "expect": {
        "set": false,
        "locked": false,
        "hasKey": false,
        "walletState": "absent"
      },
      "note": "状态查询，允许（r3me：键集合含 walletState，GX.2、GX.5）"
    }
  ],
  "secretPayloadControls": [
    {
      "id": "NK-P1",
      "command": "init",
      "expectCode": "no_key",
      "echoed": false,
      "stored": false,
      "note": "init 带私钥字段：拒绝，不回显"
    },
    {
      "id": "NK-P2",
      "command": "provisionIdentity",
      "expectCode": "no_key",
      "echoed": false,
      "stored": false,
      "note": "provision 带 PGP 私钥：拒绝，不保存"
    },
    {
      "id": "NK-P3",
      "command": "send",
      "expectCode": "no_key",
      "echoed": false,
      "stored": false,
      "note": "send 带钱包私钥字段：拒绝，不回显"
    }
  ],
  "counts": {
    "noKeyWallet": 25,
    "noKeyChat": 29,
    "noKeyTotal": 54,
    "expectNoKey": 44,
    "expectUnknownCommand": 10,
    "notSupported": 3,
    "total": 57
  },
  "dispatchEvidence": {
    "ios": {
      "source": "iOS 回执 receipt-ios-r21.md §5A（handleCommand 分派名）",
      "count": 42
    },
    "android": {
      "source": "Android 回执 receipt.md §34 第 4 节（dispatch）",
      "count": 35,
      "preGate": [
        "walletTransferOnce",
        "walletTransferStatus",
        "walletTransferSwitched"
      ],
      "gateAnswer": [
        "walletStatus",
        "passcodeStatus"
      ]
    },
    "pwa": {
      "source": "src/SilentPassUI/src/services/nativeConetChatTransport.ts 的 type 字面量（其余 PWA 来源未核对）",
      "count": 24,
      "types": [
        "historyLoad",
        "historyAppend",
        "historyRead",
        "hello",
        "provisionIdentity",
        "init",
        "ackInbound",
        "setRoutes",
        "setNodes",
        "sendGroup",
        "issueGroupRoster",
        "issueGroupTombstone",
        "send",
        "queryPresence",
        "queryNativeWake",
        "mailboxCommand",
        "ownMailboxCommand",
        "voiceListen",
        "voiceUnlisten",
        "voiceFrame",
        "pause",
        "resume",
        "destroy",
        "nodesResponse"
      ]
    }
  },
  "mapping": [
    {
      "id": "NK-W2",
      "spec": "deriveLocalKeys",
      "bridgeName": "deriveLocalKeys",
      "mode": null,
      "kind": null,
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "unknown_command"
    },
    {
      "id": "NK-W3",
      "spec": "protocolKeys",
      "bridgeName": "protocolKeys",
      "mode": null,
      "kind": null,
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "unknown_command"
    },
    {
      "id": "NK-W4",
      "spec": "fragmentKeys",
      "bridgeName": "fragmentKeys",
      "mode": null,
      "kind": null,
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "unknown_command"
    },
    {
      "id": "NK-W5a",
      "spec": "signMessage",
      "bridgeName": "signMessage",
      "mode": null,
      "kind": "selfAuth",
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "unknown_command"
    },
    {
      "id": "NK-W5b",
      "spec": "signMessage",
      "bridgeName": "signMessage",
      "mode": null,
      "kind": "pointerEip712",
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "unknown_command"
    },
    {
      "id": "NK-W5c",
      "spec": "signMessage",
      "bridgeName": "signMessage",
      "mode": null,
      "kind": "chatRouteRegister",
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "unknown_command"
    },
    {
      "id": "NK-W5d",
      "spec": "signMessage",
      "bridgeName": "signMessage",
      "mode": null,
      "kind": "envelope",
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "unknown_command"
    },
    {
      "id": "NK-W5e",
      "spec": "signMessage",
      "bridgeName": "signMessage",
      "mode": null,
      "kind": "group",
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "unknown_command"
    },
    {
      "id": "NK-W5f",
      "spec": "signMessage",
      "bridgeName": "signMessage",
      "mode": null,
      "kind": "voice",
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "unknown_command"
    },
    {
      "id": "NK-W5g",
      "spec": "signMessage",
      "bridgeName": "signMessage",
      "mode": null,
      "kind": "gossip",
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "unknown_command"
    },
    {
      "id": "NK-W6c",
      "spec": "pgpDecryptInbound",
      "bridgeName": "pgpDecryptInbound",
      "mode": null,
      "kind": null,
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-W7",
      "spec": "ephemeralSign",
      "bridgeName": "ephemeralSign",
      "mode": null,
      "kind": null,
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-C1",
      "spec": "historySign",
      "bridgeName": "historySign",
      "mode": null,
      "kind": null,
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-C2",
      "spec": "gossipSign",
      "bridgeName": "gossipSign",
      "mode": null,
      "kind": null,
      "ios": "gossipSign",
      "android": "gossipSign",
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-C5",
      "spec": "deriveSubkeys",
      "bridgeName": "deriveSubkeys",
      "mode": null,
      "kind": null,
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-N0",
      "spec": "walletAddress",
      "bridgeName": "walletAddress",
      "mode": null,
      "kind": null,
      "ios": "walletAddress",
      "android": "walletAddress",
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-N1",
      "spec": "walletSignTypedData",
      "bridgeName": "walletSignTypedData",
      "mode": null,
      "kind": null,
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-N2",
      "spec": "walletSignMessage",
      "bridgeName": "walletSignMessage",
      "mode": null,
      "kind": null,
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-N3",
      "spec": "walletSendTransaction",
      "bridgeName": "walletSendTransaction",
      "mode": null,
      "kind": null,
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-N3b",
      "spec": "walletTransfer",
      "bridgeName": "walletTransfer",
      "mode": null,
      "kind": null,
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-N4",
      "spec": "walletSignUserOp",
      "bridgeName": "walletSignUserOp",
      "mode": null,
      "kind": null,
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-PC1",
      "spec": "passcodeRun",
      "bridgeName": "passcodeRun",
      "mode": "enable",
      "kind": null,
      "ios": "passcodeRun",
      "android": null,
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-PC2",
      "spec": "passcodeRun",
      "bridgeName": "passcodeRun",
      "mode": "change",
      "kind": null,
      "ios": "passcodeRun",
      "android": null,
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-PC3",
      "spec": "passcodeRun",
      "bridgeName": "passcodeRun",
      "mode": "disable",
      "kind": null,
      "ios": "passcodeRun",
      "android": null,
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-PC4",
      "spec": "passcodeRun",
      "bridgeName": "passcodeRun",
      "mode": "unlock",
      "kind": null,
      "ios": "passcodeRun",
      "android": null,
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-K1",
      "spec": "init",
      "bridgeName": "init",
      "mode": null,
      "kind": null,
      "ios": "init",
      "android": "init",
      "pwa": "init",
      "expect": "no_key"
    },
    {
      "id": "NK-K2",
      "spec": "identity.provision",
      "bridgeName": "provisionIdentity",
      "mode": null,
      "kind": null,
      "ios": "provisionIdentity",
      "android": "provisionIdentity",
      "pwa": "provisionIdentity",
      "expect": "no_key"
    },
    {
      "id": "NK-K3",
      "spec": "setNodes",
      "bridgeName": "setNodes",
      "mode": null,
      "kind": null,
      "ios": "setNodes",
      "android": "setNodes",
      "pwa": "setNodes",
      "expect": "no_key"
    },
    {
      "id": "NK-K4",
      "spec": "setRoutes",
      "bridgeName": "setRoutes",
      "mode": null,
      "kind": null,
      "ios": "setRoutes",
      "android": "setRoutes",
      "pwa": "setRoutes",
      "expect": "no_key"
    },
    {
      "id": "NK-K5",
      "spec": "nodesResponse",
      "bridgeName": "nodesResponse",
      "mode": null,
      "kind": null,
      "ios": "nodesResponse",
      "android": "nodesResponse",
      "pwa": "nodesResponse",
      "expect": "no_key"
    },
    {
      "id": "NK-K6",
      "spec": "send",
      "bridgeName": "send",
      "mode": null,
      "kind": null,
      "ios": "send",
      "android": "send",
      "pwa": "send",
      "expect": "no_key"
    },
    {
      "id": "NK-K7",
      "spec": "sendGroup",
      "bridgeName": "sendGroup",
      "mode": null,
      "kind": null,
      "ios": "sendGroup",
      "android": "sendGroup",
      "pwa": "sendGroup",
      "expect": "no_key"
    },
    {
      "id": "NK-K8",
      "spec": "ackInbound",
      "bridgeName": "ackInbound",
      "mode": null,
      "kind": null,
      "ios": "ackInbound",
      "android": "ackInbound",
      "pwa": "ackInbound",
      "expect": "no_key"
    },
    {
      "id": "NK-K9",
      "spec": "mailboxCommand",
      "bridgeName": "mailboxCommand",
      "mode": null,
      "kind": null,
      "ios": "mailboxCommand",
      "android": "mailboxCommand",
      "pwa": "mailboxCommand",
      "expect": "no_key"
    },
    {
      "id": "NK-K10",
      "spec": "ownMailboxCommand",
      "bridgeName": "ownMailboxCommand",
      "mode": null,
      "kind": null,
      "ios": "ownMailboxCommand",
      "android": "ownMailboxCommand",
      "pwa": "ownMailboxCommand",
      "expect": "no_key"
    },
    {
      "id": "NK-K11",
      "spec": "issueGroupTombstone",
      "bridgeName": "issueGroupTombstone",
      "mode": null,
      "kind": null,
      "ios": "issueGroupTombstone",
      "android": "issueGroupTombstone",
      "pwa": "issueGroupTombstone",
      "expect": "no_key"
    },
    {
      "id": "NK-K12",
      "spec": "issueGroupRoster",
      "bridgeName": "issueGroupRoster",
      "mode": null,
      "kind": null,
      "ios": "issueGroupRoster",
      "android": "issueGroupRoster",
      "pwa": "issueGroupRoster",
      "expect": "no_key"
    },
    {
      "id": "NK-K13",
      "spec": "historyRead",
      "bridgeName": "historyRead",
      "mode": null,
      "kind": null,
      "ios": "historyRead",
      "android": "historyRead",
      "pwa": "historyRead",
      "expect": "no_key"
    },
    {
      "id": "NK-K14",
      "spec": "historyLoad",
      "bridgeName": "historyLoad",
      "mode": null,
      "kind": null,
      "ios": "historyLoad",
      "android": "historyLoad",
      "pwa": "historyLoad",
      "expect": "no_key"
    },
    {
      "id": "NK-K15",
      "spec": "historyAppend",
      "bridgeName": "historyAppend",
      "mode": null,
      "kind": null,
      "ios": "historyAppend",
      "android": "historyAppend",
      "pwa": "historyAppend",
      "expect": "no_key"
    },
    {
      "id": "NK-K16",
      "spec": "historyListConversations",
      "bridgeName": "historyListConversations",
      "mode": null,
      "kind": null,
      "ios": "historyListConversations",
      "android": null,
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-K17",
      "spec": "voiceListen",
      "bridgeName": "voiceListen",
      "mode": null,
      "kind": null,
      "ios": "voiceListen",
      "android": "voiceListen",
      "pwa": "voiceListen",
      "expect": "no_key"
    },
    {
      "id": "NK-K18",
      "spec": "voiceFrame",
      "bridgeName": "voiceFrame",
      "mode": null,
      "kind": null,
      "ios": "voiceFrame",
      "android": "voiceFrame",
      "pwa": "voiceFrame",
      "expect": "no_key"
    },
    {
      "id": "NK-K19",
      "spec": "voiceUnlisten",
      "bridgeName": "voiceUnlisten",
      "mode": null,
      "kind": null,
      "ios": "voiceUnlisten",
      "android": "voiceUnlisten",
      "pwa": "voiceUnlisten",
      "expect": "no_key"
    },
    {
      "id": "NK-K20",
      "spec": "queryPresence",
      "bridgeName": "queryPresence",
      "mode": null,
      "kind": null,
      "ios": "queryPresence",
      "android": "queryPresence",
      "pwa": "queryPresence",
      "expect": "no_key"
    },
    {
      "id": "NK-K21",
      "spec": "queryNativeWake",
      "bridgeName": "queryNativeWake",
      "mode": null,
      "kind": null,
      "ios": "queryNativeWake",
      "android": "queryNativeWake",
      "pwa": "queryNativeWake",
      "expect": "no_key"
    },
    {
      "id": "NK-K22",
      "spec": "clearIdentity",
      "bridgeName": "clearIdentity",
      "mode": null,
      "kind": null,
      "ios": "clearIdentity",
      "android": "clearIdentity",
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-K23",
      "spec": "historyOpenConversation",
      "bridgeName": "historyOpenConversation",
      "mode": null,
      "kind": null,
      "ios": "historyOpenConversation",
      "android": "historyOpenConversation",
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-K24",
      "spec": "historyLoadOlder",
      "bridgeName": "historyLoadOlder",
      "mode": null,
      "kind": null,
      "ios": "historyLoadOlder",
      "android": "historyLoadOlder",
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-K25",
      "spec": "historyReportLayout",
      "bridgeName": "historyReportLayout",
      "mode": null,
      "kind": null,
      "ios": "historyReportLayout",
      "android": "historyReportLayout",
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-K26",
      "spec": "historyClearCache",
      "bridgeName": "historyClearCache",
      "mode": null,
      "kind": null,
      "ios": "historyClearCache",
      "android": "historyClearCache",
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-K27",
      "spec": "historyFullSync",
      "bridgeName": "historyFullSync",
      "mode": null,
      "kind": null,
      "ios": "historyFullSync",
      "android": "historyFullSync",
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-K28",
      "spec": "historyImportBatch",
      "bridgeName": "historyImportBatch",
      "mode": null,
      "kind": null,
      "ios": "historyImportBatch",
      "android": "historyImportBatch",
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-K29",
      "spec": "historyVerifyImport",
      "bridgeName": "historyVerifyImport",
      "mode": null,
      "kind": null,
      "ios": "historyVerifyImport",
      "android": "historyVerifyImport",
      "pwa": null,
      "expect": "no_key"
    },
    {
      "id": "NK-X1",
      "spec": "walletTransferOnce",
      "bridgeName": "walletTransferOnce",
      "mode": null,
      "kind": null,
      "ios": "walletTransferOnce",
      "android": "pre-gate",
      "pwa": "已删除（PWA 回执 17345c6f）",
      "expect": "not_supported"
    },
    {
      "id": "NK-X2",
      "spec": "walletTransferStatus",
      "bridgeName": "walletTransferStatus",
      "mode": null,
      "kind": null,
      "ios": "walletTransferStatus",
      "android": "pre-gate",
      "pwa": "已删除（PWA 回执 17345c6f）",
      "expect": "not_supported"
    },
    {
      "id": "NK-X3",
      "spec": "walletTransferSwitched",
      "bridgeName": "walletTransferSwitched",
      "mode": null,
      "kind": null,
      "ios": "walletTransferSwitched",
      "android": "pre-gate",
      "pwa": "已删除（PWA 回执 17345c6f）",
      "expect": "not_supported"
    },
    {
      "id": "NK-S1",
      "spec": "walletStatus",
      "bridgeName": "walletStatus",
      "mode": null,
      "kind": null,
      "ios": "walletStatus",
      "android": "gate",
      "pwa": null,
      "expect": "status {status:\"no_key\"}"
    },
    {
      "id": "NK-S2",
      "spec": "passcodeStatus",
      "bridgeName": "passcodeStatus",
      "mode": null,
      "kind": null,
      "ios": "passcodeStatus",
      "android": "gate",
      "pwa": null,
      "expect": "status {set:false,locked:false,hasKey:false}"
    },
    {
      "id": "AL-1",
      "spec": "hello",
      "bridgeName": "hello",
      "mode": null,
      "kind": null,
      "ios": "hello",
      "android": "hello",
      "pwa": "hello",
      "expect": "allowed（语义不变，不在 T-155 预期码内）"
    },
    {
      "id": "AL-2",
      "spec": "pause",
      "bridgeName": "pause",
      "mode": null,
      "kind": null,
      "ios": "pause",
      "android": "pause",
      "pwa": "pause",
      "expect": "allowed（语义不变，不在 T-155 预期码内）"
    },
    {
      "id": "AL-3",
      "spec": "resume",
      "bridgeName": "resume",
      "mode": null,
      "kind": null,
      "ios": "resume",
      "android": "resume",
      "pwa": "resume",
      "expect": "allowed（语义不变，不在 T-155 预期码内）"
    },
    {
      "id": "AL-4",
      "spec": "destroy",
      "bridgeName": "destroy",
      "mode": null,
      "kind": null,
      "ios": "destroy",
      "android": "destroy",
      "pwa": "destroy",
      "expect": "allowed（语义不变，不在 T-155 预期码内）"
    },
    {
      "id": "AL-8",
      "spec": "nativeMnemonicPreread",
      "bridgeName": "nativeMnemonicPreread",
      "mode": null,
      "kind": null,
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "allowed（42(2)、46(4)，无钥可查询预读结果）"
    },
    {
      "id": "AL-9",
      "spec": "pwaWalletSync",
      "bridgeName": "pwaWalletSync",
      "mode": null,
      "kind": null,
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "lifecycle route（48，trustedOrigin 加当前序号；任何状态（G0/G1/G2）不经 no-key 门控；不在 allowedUnderNoKey）"
    },
    {
      "id": "AL-10",
      "spec": "pwaEmptySignal",
      "bridgeName": "pwaEmptySignal",
      "mode": null,
      "kind": null,
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "lifecycle route（53，trustedOrigin 加当前序号；任何状态不经门控；不在 allowedUnderNoKey）"
    },
    {
      "id": "AL-6",
      "spec": "nativeRecoveryOpen",
      "bridgeName": "nativeRecoveryOpen",
      "mode": null,
      "kind": null,
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "allowed（ack ok；恢复页，25.26.4e；三端待实现）"
    },
    {
      "id": "AL-7",
      "spec": "nativeAccountCreateOpen",
      "bridgeName": "nativeAccountCreateOpen",
      "mode": null,
      "kind": null,
      "ios": null,
      "android": null,
      "pwa": null,
      "expect": "allowed（G0 建号入口，25.46.2；宿主未注册 not_supported，G1、G2 由处理器应答 not_available，不返回 no_key）"
    }
  ],
  "shellLayerIos": [
    {
      "name": "consoleLog",
      "class": "其它",
      "recommendation": "未列入",
      "listed": false,
      "pendingPm": false
    },
    {
      "name": "startPhysicalCardBind",
      "class": "其它",
      "recommendation": "未列入",
      "listed": false,
      "pendingPm": false
    },
    {
      "name": "cancelPhysicalCardBind",
      "class": "其它",
      "recommendation": "未列入",
      "listed": false,
      "pendingPm": false
    },
    {
      "name": "saveRecoveryQrToPhotos",
      "class": "恢复二维码（是否携带钱包材料待定）",
      "recommendation": "待 PM",
      "listed": false,
      "pendingPm": true
    },
    {
      "name": "saveFile",
      "class": "其它",
      "recommendation": "未列入",
      "listed": false,
      "pendingPm": false
    },
    {
      "name": "scanRecoveryQr",
      "class": "恢复二维码（是否携带钱包材料待定）",
      "recommendation": "待 PM",
      "listed": false,
      "pendingPm": true
    },
    {
      "name": "scanQr",
      "class": "其它",
      "recommendation": "未列入",
      "listed": false,
      "pendingPm": false
    },
    {
      "name": "requestCameraCapture",
      "class": "其它",
      "recommendation": "未列入",
      "listed": false,
      "pendingPm": false
    },
    {
      "name": "requestPhotoPicker",
      "class": "其它",
      "recommendation": "未列入",
      "listed": false,
      "pendingPm": false
    },
    {
      "name": "prepareSystemCall",
      "class": "通话",
      "recommendation": "建议列入 no_key",
      "listed": false,
      "pendingPm": true
    },
    {
      "name": "cancelPreparedSystemCall",
      "class": "通话",
      "recommendation": "建议列入 no_key",
      "listed": false,
      "pendingPm": true
    },
    {
      "name": "startSystemCall",
      "class": "通话",
      "recommendation": "建议列入 no_key",
      "listed": false,
      "pendingPm": true
    },
    {
      "name": "reportIncomingSystemCall",
      "class": "通话",
      "recommendation": "建议列入 no_key",
      "listed": false,
      "pendingPm": true
    },
    {
      "name": "endSystemCall",
      "class": "通话",
      "recommendation": "建议列入 no_key",
      "listed": false,
      "pendingPm": true
    },
    {
      "name": "webContentReady",
      "class": "其它",
      "recommendation": "未列入",
      "listed": false,
      "pendingPm": false
    },
    {
      "name": "openURL",
      "class": "其它",
      "recommendation": "未列入",
      "listed": false,
      "pendingPm": false
    },
    {
      "name": "openInAppBrowser",
      "class": "其它",
      "recommendation": "未列入",
      "listed": false,
      "pendingPm": false
    },
    {
      "name": "queryInstalledApps",
      "class": "其它",
      "recommendation": "未列入",
      "listed": false,
      "pendingPm": false
    },
    {
      "name": "applyEmbeddedPwaUpdate",
      "class": "其它",
      "recommendation": "未列入",
      "listed": false,
      "pendingPm": false
    },
    {
      "name": "publishAppState",
      "class": "其它",
      "recommendation": "未列入",
      "listed": false,
      "pendingPm": false
    },
    {
      "name": "clearOfflineChatAlerts",
      "class": "聊天通知",
      "recommendation": "建议列入 no_key",
      "listed": false,
      "pendingPm": true
    },
    {
      "name": "notifyBackgroundChat",
      "class": "聊天通知",
      "recommendation": "建议列入 no_key",
      "listed": false,
      "pendingPm": true
    },
    {
      "name": "postPgpCiphertext",
      "class": "PGP 密文",
      "recommendation": "建议列入 no_key",
      "listed": false,
      "pendingPm": true
    },
    {
      "name": "setNativeVoiceRelayNodes",
      "class": "语音节点配置",
      "recommendation": "建议列入 no_key",
      "listed": false,
      "pendingPm": true
    },
    {
      "name": "setNativeSiNodeRoster",
      "class": "节点名册",
      "recommendation": "建议列入 no_key",
      "listed": false,
      "pendingPm": true
    },
    {
      "name": "chatModuleCommand",
      "class": "包装入口（解包后进入 handleCommand）",
      "recommendation": "已由清单覆盖",
      "listed": false,
      "pendingPm": false
    },
    {
      "name": "chatModuleSignResponse",
      "class": "签名应答",
      "recommendation": "建议列入 no_key",
      "listed": false,
      "pendingPm": true
    },
    {
      "name": "bindPushIdentity",
      "class": "推送与账号绑定",
      "recommendation": "建议列入 no_key",
      "listed": false,
      "pendingPm": true
    },
    {
      "name": "registerPushDeviceHttp",
      "class": "推送设备注册",
      "recommendation": "建议列入 no_key",
      "listed": false,
      "pendingPm": true
    }
  ]
}

"""#
		),
		EmbeddedVector(
			file: "import-upgrade-vectors.v1.json",
			sha256: "0e0a5c88657f1a519254aae8ef9b0218614430d006fd84e58c3415493a5e928b",
			provenance: "chat-sdk-android @ 6b48bb05:spec/import-upgrade-vectors.v1.json",
			text: #"""
{
  "file": "import-upgrade-vectors.v1.json",
  "spec": "spec §25.24（X-21 退役）与 §25.25（原生导入），第二十六批",
  "generator": "gen-import-upgrade-vectors.mjs",
  "testKeyNote": "合成测试私钥，SHA-256(\"chat-local-test-private-key-v1\")，与 §23 同源；不是真实钱包，禁止用于生产。",
  "testEoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
  "retiredCommands": [
    "walletTransferOnce",
    "walletTransferStatus",
    "walletTransferSwitched"
  ],
  "groups": [
    "fresh-install",
    "upgrade-native-key",
    "upgrade-no-key",
    "import-success",
    "import-failure"
  ],
  "cases": [
    {
      "id": "U-1",
      "group": "fresh-install",
      "state": {
        "native": "none",
        "pwaCopy": "none"
      },
      "action": "walletAddress",
      "expect": {
        "code": "no_key",
        "dataReturned": false,
        "signed": false
      }
    },
    {
      "id": "U-2",
      "group": "fresh-install",
      "state": {
        "native": "none",
        "pwaCopy": "none"
      },
      "action": "walletTransferOnce",
      "expect": {
        "code": "not_supported",
        "nativeRecordAfter": "none",
        "keyBytesOverBridge": 0
      }
    },
    {
      "id": "U-3",
      "group": "upgrade-native-key",
      "state": {
        "native": "present",
        "pwaCopy": "present"
      },
      "action": "walletAddress",
      "expect": {
        "code": "ok",
        "address": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "nativeRecordAfter": "present",
        "keyBytesOverBridge": 0
      }
    },
    {
      "id": "U-4",
      "group": "upgrade-native-key",
      "state": {
        "native": "present",
        "pwaCopy": "present"
      },
      "action": "walletTransferOnce",
      "expect": {
        "code": "not_supported",
        "nativeRecordAfter": "present",
        "keyBytesOverBridge": 0
      }
    },
    {
      "id": "U-5",
      "group": "upgrade-no-key",
      "state": {
        "native": "none",
        "pwaCopy": "present"
      },
      "action": "walletAddress",
      "expect": {
        "code": "no_key",
        "dataReturned": false,
        "signed": false
      }
    },
    {
      "id": "U-6",
      "group": "upgrade-no-key",
      "state": {
        "native": "none",
        "pwaCopy": "present"
      },
      "action": "walletTransferStatus",
      "expect": {
        "code": "not_supported",
        "nativeRecordAfter": "none",
        "keyBytesOverBridge": 0
      }
    },
    {
      "id": "I-1",
      "group": "import-success",
      "input": "0x78c08ce2d2b3fcc5674235d61587b11daebeb0bd4b44a263b827f0ba7743b0bd",
      "ctx": {
        "expectedEoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "nativeRecord": false
      },
      "note": "小写，带 0x",
      "expect": {
        "code": "ok",
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "record": "written",
        "readback": "ok",
        "passcodeState": "NO_PASSCODE"
      }
    },
    {
      "id": "I-2",
      "group": "import-success",
      "input": "78c08ce2d2b3fcc5674235d61587b11daebeb0bd4b44a263b827f0ba7743b0bd",
      "ctx": {
        "expectedEoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "nativeRecord": false
      },
      "note": "无 0x 前缀",
      "expect": {
        "code": "ok",
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "record": "written",
        "readback": "ok",
        "passcodeState": "NO_PASSCODE"
      }
    },
    {
      "id": "I-3",
      "group": "import-success",
      "input": "  0X78C08CE2D2B3FCC5674235D61587B11DAEBEB0BD4B44A263B827F0BA7743B0BD\n",
      "ctx": {
        "expectedEoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "nativeRecord": false
      },
      "note": "大写十六进制，首尾空白被去除",
      "expect": {
        "code": "ok",
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "record": "written",
        "readback": "ok",
        "passcodeState": "NO_PASSCODE"
      }
    },
    {
      "id": "F-1",
      "group": "import-failure",
      "input": "zzc08ce2d2b3fcc5674235d61587b11daebeb0bd4b44a263b827f0ba7743b0bd",
      "ctx": {
        "nativeRecord": false
      },
      "expect": {
        "code": "invalid_format",
        "record": "none",
        "note": "非十六进制"
      }
    },
    {
      "id": "F-2",
      "group": "import-failure",
      "input": "78c08ce2d2b3fcc5674235d61587b11daebeb0bd4b44a263b827f0ba7743b0b",
      "ctx": {
        "nativeRecord": false
      },
      "expect": {
        "code": "invalid_format",
        "record": "none",
        "note": "63 位"
      }
    },
    {
      "id": "F-3",
      "group": "import-failure",
      "input": "78c08ce2d2b3fcc5674235d61587b11d ebeb0bd4b44a263b827f0ba7743b0bd",
      "ctx": {
        "nativeRecord": false
      },
      "expect": {
        "code": "invalid_format",
        "record": "none",
        "note": "内部空白"
      }
    },
    {
      "id": "F-4",
      "group": "import-failure",
      "input": "0x0000000000000000000000000000000000000000000000000000000000000000",
      "ctx": {
        "nativeRecord": false
      },
      "expect": {
        "code": "invalid_key",
        "record": "none",
        "note": "k = 0"
      }
    },
    {
      "id": "F-5",
      "group": "import-failure",
      "input": "0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
      "ctx": {
        "nativeRecord": false
      },
      "expect": {
        "code": "invalid_key",
        "record": "none",
        "note": "k = n"
      }
    },
    {
      "id": "F-6",
      "group": "import-failure",
      "input": "78c08ce2d2b3fcc5674235d61587b11daebeb0bd4b44a263b827f0ba7743b0bd",
      "ctx": {
        "expectedEoa": "0x2222222222222222222222222222222222222222",
        "nativeRecord": false
      },
      "expect": {
        "code": "address_mismatch",
        "record": "none",
        "note": "期望地址不符"
      }
    },
    {
      "id": "F-7",
      "group": "import-failure",
      "input": "78c08ce2d2b3fcc5674235d61587b11daebeb0bd4b44a263b827f0ba7743b0bd",
      "ctx": {
        "nativeRecord": true
      },
      "expect": {
        "code": "already_exists",
        "record": "none",
        "note": "已有记录，不覆盖",
        "nativeRecordAfter": "present"
      }
    },
    {
      "id": "F-8",
      "group": "import-failure",
      "input": "78c08ce2d2b3fcc5674235d61587b11daebeb0bd4b44a263b827f0ba7743b0bd",
      "ctx": {
        "nativeRecord": false,
        "writeFail": true
      },
      "expect": {
        "code": "write_failed",
        "record": "none",
        "note": "写入失败，回滚",
        "rollback": true
      }
    },
    {
      "id": "F-9",
      "group": "import-failure",
      "input": "78c08ce2d2b3fcc5674235d61587b11daebeb0bd4b44a263b827f0ba7743b0bd",
      "ctx": {
        "nativeRecord": false,
        "readbackFail": true
      },
      "expect": {
        "code": "readback_failed",
        "record": "none",
        "note": "读回不一致，回滚",
        "rollback": true
      }
    },
    {
      "id": "F-10",
      "group": "import-failure",
      "input": "78c08ce2d2b3fcc5674235d61587b11daebeb0bd4b44a263b827f0ba7743b0bd",
      "ctx": {
        "nativeRecord": false,
        "cancelled": true
      },
      "expect": {
        "code": "cancelled",
        "record": "none",
        "note": "用户取消，无提示"
      }
    }
  ]
}

"""#
		),
		EmbeddedVector(
			file: "pgp-purpose-vectors.v1.json",
			sha256: "c55610e0b0596d79d8bb03ae88fa9ba10809f12d65f5a4e593de1acf579a4ef1",
			provenance: "chat-sdk-android @ 9415d52^:spec/pgp-purpose-vectors.v1.json",
			text: #"""
{
  "file": "pgp-purpose-vectors.v1.json",
  "spec": "spec §25.27 REGISTERED_PURPOSES（r3i，PM 加派 2026-11-13）",
  "generator": "gen-pgp-purpose-vectors.mjs",
  "testKeyNote": "本向量不含任何密钥，也不含签名。输出为确定性数据。",
  "registeredPurposes": [],
  "registryNote": "当前登记集合为空集。核对范围：PWA（src/SilentPassUI/src、src/posPwa/src、worktree SilentPassUI 与 SilentPassUI-v2）中没有 PGP 私钥签名调用（无 signingKeys、sign(、signDetached、createCleartextSignature）。",
  "sigTypeRule": {
    "allowed": [
      "0x00",
      "0x01"
    ],
    "refusedCode": "sig_type_not_allowed",
    "order": 1
  },
  "purposeRule": {
    "refusedCode": "purpose_not_registered",
    "order": 2,
    "format": "purposeId 为 ASCII，首字符为字母，其后为字母或数字，长度 1 至 32；不合格者同样返回 purpose_not_registered"
  },
  "sigTypes": [
    {
      "value": "0x00",
      "name": "binary document signature",
      "allowed": true
    },
    {
      "value": "0x01",
      "name": "canonical text document signature",
      "allowed": true
    },
    {
      "value": "0x02",
      "name": "standalone signature",
      "allowed": false
    },
    {
      "value": "0x10",
      "name": "generic certification of a User ID and Public-Key packet（认证）",
      "allowed": false
    },
    {
      "value": "0x11",
      "name": "persona certification（认证）",
      "allowed": false
    },
    {
      "value": "0x12",
      "name": "casual certification（认证）",
      "allowed": false
    },
    {
      "value": "0x13",
      "name": "positive certification（认证）",
      "allowed": false
    },
    {
      "value": "0x18",
      "name": "subkey binding signature",
      "allowed": false
    },
    {
      "value": "0x19",
      "name": "primary key binding signature",
      "allowed": false
    },
    {
      "value": "0x1f",
      "name": "signature directly on a key",
      "allowed": false
    },
    {
      "value": "0x20",
      "name": "key revocation signature",
      "allowed": false
    },
    {
      "value": "0x28",
      "name": "subkey revocation signature",
      "allowed": false
    },
    {
      "value": "0x30",
      "name": "certification revocation signature",
      "allowed": false
    },
    {
      "value": "0x40",
      "name": "timestamp signature",
      "allowed": false
    }
  ],
  "candidates": [
    {
      "purposeId": "chatEnvelope",
      "use": "1:1 聊天信封的 PGP 签名（现行信封签名为 EOA，不是 PGP）",
      "registered": false,
      "domainTag": "beamio.pgp.chatEnvelope.v1\\n"
    },
    {
      "purposeId": "groupMessage",
      "use": "群组消息的 PGP 签名（现行群组签名为 EOA，不是 PGP）",
      "registered": false,
      "domainTag": "beamio.pgp.groupMessage.v1\\n"
    },
    {
      "purposeId": "voiceSignal",
      "use": "语音信令的 PGP 签名（现行语音为加密，无 PGP 签名）",
      "registered": false,
      "domainTag": "beamio.pgp.voiceSignal.v1\\n"
    }
  ],
  "domainCases": [
    {
      "id": "A-chatEnvelope",
      "purposeId": "chatEnvelope",
      "use": "1:1 聊天信封的 PGP 签名（现行信封签名为 EOA，不是 PGP）",
      "registered": false,
      "domainTagUtf8": "beamio.pgp.chatEnvelope.v1\\n",
      "domainTagHex": "6265616d696f2e7067702e63686174456e76656c6f70652e76310a",
      "domainTagBytes": 27,
      "domainTagSha256": "7f90a603272512994190b566a7933395a9155fd3d415b180e6c4109ee1590b4b",
      "sampleMessageHex": "53796e7468657469632050475020707572706f73652073616d706c652e20e59088e68890e6a0b7e4be8befbc8ce4b88de698afe79c9fe5ae9ee6b688e681afe380820a5365636f6e64206c696e652e",
      "sampleMessageBytes": 79,
      "signedPayloadHex": "6265616d696f2e7067702e63686174456e76656c6f70652e76310a53796e7468657469632050475020707572706f73652073616d706c652e20e59088e68890e6a0b7e4be8befbc8ce4b88de698afe79c9fe5ae9ee6b688e681afe380820a5365636f6e64206c696e652e",
      "signedPayloadBytes": 106,
      "signedPayloadSha256": "d1b3101a494fb50cac20910ff8027300c58d064fad2fd28e7b062ec9e9fa7e9e",
      "rule": "签名对象 = 域标签字节 ‖ 消息字节。域标签由原生生成，调用方不得提供或省略。",
      "expect": {
        "domainTagHex": "6265616d696f2e7067702e63686174456e76656c6f70652e76310a",
        "signedPayloadSha256": "d1b3101a494fb50cac20910ff8027300c58d064fad2fd28e7b062ec9e9fa7e9e"
      }
    },
    {
      "id": "A-groupMessage",
      "purposeId": "groupMessage",
      "use": "群组消息的 PGP 签名（现行群组签名为 EOA，不是 PGP）",
      "registered": false,
      "domainTagUtf8": "beamio.pgp.groupMessage.v1\\n",
      "domainTagHex": "6265616d696f2e7067702e67726f75704d6573736167652e76310a",
      "domainTagBytes": 27,
      "domainTagSha256": "151ede8d41cdc70b794a4d5d9970463bf6e3448fa67c359a26f5ba01fcabdb4f",
      "sampleMessageHex": "53796e7468657469632050475020707572706f73652073616d706c652e20e59088e68890e6a0b7e4be8befbc8ce4b88de698afe79c9fe5ae9ee6b688e681afe380820a5365636f6e64206c696e652e",
      "sampleMessageBytes": 79,
      "signedPayloadHex": "6265616d696f2e7067702e67726f75704d6573736167652e76310a53796e7468657469632050475020707572706f73652073616d706c652e20e59088e68890e6a0b7e4be8befbc8ce4b88de698afe79c9fe5ae9ee6b688e681afe380820a5365636f6e64206c696e652e",
      "signedPayloadBytes": 106,
      "signedPayloadSha256": "8eca8c93040e27d9758c145cf92e183fc7dd28fb89a52bd375560bf0313c44f3",
      "rule": "签名对象 = 域标签字节 ‖ 消息字节。域标签由原生生成，调用方不得提供或省略。",
      "expect": {
        "domainTagHex": "6265616d696f2e7067702e67726f75704d6573736167652e76310a",
        "signedPayloadSha256": "8eca8c93040e27d9758c145cf92e183fc7dd28fb89a52bd375560bf0313c44f3"
      }
    },
    {
      "id": "A-voiceSignal",
      "purposeId": "voiceSignal",
      "use": "语音信令的 PGP 签名（现行语音为加密，无 PGP 签名）",
      "registered": false,
      "domainTagUtf8": "beamio.pgp.voiceSignal.v1\\n",
      "domainTagHex": "6265616d696f2e7067702e766f6963655369676e616c2e76310a",
      "domainTagBytes": 26,
      "domainTagSha256": "487405860ec09917be35db3841c2d10505cbffd1f8aa0720f849b367b114803b",
      "sampleMessageHex": "53796e7468657469632050475020707572706f73652073616d706c652e20e59088e68890e6a0b7e4be8befbc8ce4b88de698afe79c9fe5ae9ee6b688e681afe380820a5365636f6e64206c696e652e",
      "sampleMessageBytes": 79,
      "signedPayloadHex": "6265616d696f2e7067702e766f6963655369676e616c2e76310a53796e7468657469632050475020707572706f73652073616d706c652e20e59088e68890e6a0b7e4be8befbc8ce4b88de698afe79c9fe5ae9ee6b688e681afe380820a5365636f6e64206c696e652e",
      "signedPayloadBytes": 105,
      "signedPayloadSha256": "1939d55cec11846788ddff4d757836b44d1bd5e6284d1186978d0c3fb47b0f1f",
      "rule": "签名对象 = 域标签字节 ‖ 消息字节。域标签由原生生成，调用方不得提供或省略。",
      "expect": {
        "domainTagHex": "6265616d696f2e7067702e766f6963655369676e616c2e76310a",
        "signedPayloadSha256": "1939d55cec11846788ddff4d757836b44d1bd5e6284d1186978d0c3fb47b0f1f"
      }
    }
  ],
  "refusalCases": [
    {
      "id": "B-chatEnvelope-0x00",
      "purposeId": "chatEnvelope",
      "sigType": "0x00",
      "sigTypeName": "binary document signature",
      "expect": {
        "ok": false,
        "code": "purpose_not_registered"
      }
    },
    {
      "id": "B-chatEnvelope-0x01",
      "purposeId": "chatEnvelope",
      "sigType": "0x01",
      "sigTypeName": "canonical text document signature",
      "expect": {
        "ok": false,
        "code": "purpose_not_registered"
      }
    },
    {
      "id": "B-chatEnvelope-0x02",
      "purposeId": "chatEnvelope",
      "sigType": "0x02",
      "sigTypeName": "standalone signature",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-chatEnvelope-0x10",
      "purposeId": "chatEnvelope",
      "sigType": "0x10",
      "sigTypeName": "generic certification of a User ID and Public-Key packet（认证）",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-chatEnvelope-0x11",
      "purposeId": "chatEnvelope",
      "sigType": "0x11",
      "sigTypeName": "persona certification（认证）",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-chatEnvelope-0x12",
      "purposeId": "chatEnvelope",
      "sigType": "0x12",
      "sigTypeName": "casual certification（认证）",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-chatEnvelope-0x13",
      "purposeId": "chatEnvelope",
      "sigType": "0x13",
      "sigTypeName": "positive certification（认证）",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-chatEnvelope-0x18",
      "purposeId": "chatEnvelope",
      "sigType": "0x18",
      "sigTypeName": "subkey binding signature",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-chatEnvelope-0x19",
      "purposeId": "chatEnvelope",
      "sigType": "0x19",
      "sigTypeName": "primary key binding signature",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-chatEnvelope-0x1f",
      "purposeId": "chatEnvelope",
      "sigType": "0x1f",
      "sigTypeName": "signature directly on a key",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-chatEnvelope-0x20",
      "purposeId": "chatEnvelope",
      "sigType": "0x20",
      "sigTypeName": "key revocation signature",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-chatEnvelope-0x28",
      "purposeId": "chatEnvelope",
      "sigType": "0x28",
      "sigTypeName": "subkey revocation signature",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-chatEnvelope-0x30",
      "purposeId": "chatEnvelope",
      "sigType": "0x30",
      "sigTypeName": "certification revocation signature",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-chatEnvelope-0x40",
      "purposeId": "chatEnvelope",
      "sigType": "0x40",
      "sigTypeName": "timestamp signature",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-groupMessage-0x00",
      "purposeId": "groupMessage",
      "sigType": "0x00",
      "sigTypeName": "binary document signature",
      "expect": {
        "ok": false,
        "code": "purpose_not_registered"
      }
    },
    {
      "id": "B-groupMessage-0x01",
      "purposeId": "groupMessage",
      "sigType": "0x01",
      "sigTypeName": "canonical text document signature",
      "expect": {
        "ok": false,
        "code": "purpose_not_registered"
      }
    },
    {
      "id": "B-groupMessage-0x02",
      "purposeId": "groupMessage",
      "sigType": "0x02",
      "sigTypeName": "standalone signature",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-groupMessage-0x10",
      "purposeId": "groupMessage",
      "sigType": "0x10",
      "sigTypeName": "generic certification of a User ID and Public-Key packet（认证）",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-groupMessage-0x11",
      "purposeId": "groupMessage",
      "sigType": "0x11",
      "sigTypeName": "persona certification（认证）",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-groupMessage-0x12",
      "purposeId": "groupMessage",
      "sigType": "0x12",
      "sigTypeName": "casual certification（认证）",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-groupMessage-0x13",
      "purposeId": "groupMessage",
      "sigType": "0x13",
      "sigTypeName": "positive certification（认证）",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-groupMessage-0x18",
      "purposeId": "groupMessage",
      "sigType": "0x18",
      "sigTypeName": "subkey binding signature",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-groupMessage-0x19",
      "purposeId": "groupMessage",
      "sigType": "0x19",
      "sigTypeName": "primary key binding signature",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-groupMessage-0x1f",
      "purposeId": "groupMessage",
      "sigType": "0x1f",
      "sigTypeName": "signature directly on a key",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-groupMessage-0x20",
      "purposeId": "groupMessage",
      "sigType": "0x20",
      "sigTypeName": "key revocation signature",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-groupMessage-0x28",
      "purposeId": "groupMessage",
      "sigType": "0x28",
      "sigTypeName": "subkey revocation signature",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-groupMessage-0x30",
      "purposeId": "groupMessage",
      "sigType": "0x30",
      "sigTypeName": "certification revocation signature",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-groupMessage-0x40",
      "purposeId": "groupMessage",
      "sigType": "0x40",
      "sigTypeName": "timestamp signature",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-voiceSignal-0x00",
      "purposeId": "voiceSignal",
      "sigType": "0x00",
      "sigTypeName": "binary document signature",
      "expect": {
        "ok": false,
        "code": "purpose_not_registered"
      }
    },
    {
      "id": "B-voiceSignal-0x01",
      "purposeId": "voiceSignal",
      "sigType": "0x01",
      "sigTypeName": "canonical text document signature",
      "expect": {
        "ok": false,
        "code": "purpose_not_registered"
      }
    },
    {
      "id": "B-voiceSignal-0x02",
      "purposeId": "voiceSignal",
      "sigType": "0x02",
      "sigTypeName": "standalone signature",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-voiceSignal-0x10",
      "purposeId": "voiceSignal",
      "sigType": "0x10",
      "sigTypeName": "generic certification of a User ID and Public-Key packet（认证）",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-voiceSignal-0x11",
      "purposeId": "voiceSignal",
      "sigType": "0x11",
      "sigTypeName": "persona certification（认证）",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-voiceSignal-0x12",
      "purposeId": "voiceSignal",
      "sigType": "0x12",
      "sigTypeName": "casual certification（认证）",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-voiceSignal-0x13",
      "purposeId": "voiceSignal",
      "sigType": "0x13",
      "sigTypeName": "positive certification（认证）",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-voiceSignal-0x18",
      "purposeId": "voiceSignal",
      "sigType": "0x18",
      "sigTypeName": "subkey binding signature",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-voiceSignal-0x19",
      "purposeId": "voiceSignal",
      "sigType": "0x19",
      "sigTypeName": "primary key binding signature",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-voiceSignal-0x1f",
      "purposeId": "voiceSignal",
      "sigType": "0x1f",
      "sigTypeName": "signature directly on a key",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-voiceSignal-0x20",
      "purposeId": "voiceSignal",
      "sigType": "0x20",
      "sigTypeName": "key revocation signature",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-voiceSignal-0x28",
      "purposeId": "voiceSignal",
      "sigType": "0x28",
      "sigTypeName": "subkey revocation signature",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-voiceSignal-0x30",
      "purposeId": "voiceSignal",
      "sigType": "0x30",
      "sigTypeName": "certification revocation signature",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    },
    {
      "id": "B-voiceSignal-0x40",
      "purposeId": "voiceSignal",
      "sigType": "0x40",
      "sigTypeName": "timestamp signature",
      "expect": {
        "ok": false,
        "code": "sig_type_not_allowed"
      }
    }
  ],
  "invalidCases": [
    {
      "id": "C-01",
      "purposeId": "",
      "purposeIdBytesHex": "",
      "why": "空字符串",
      "sigType": "0x00",
      "expect": {
        "ok": false,
        "code": "purpose_not_registered"
      }
    },
    {
      "id": "C-02",
      "purposeId": " chatEnvelope",
      "purposeIdBytesHex": "2063686174456e76656c6f7065",
      "why": "前导空白",
      "sigType": "0x00",
      "expect": {
        "ok": false,
        "code": "purpose_not_registered"
      }
    },
    {
      "id": "C-03",
      "purposeId": "chatEnvelope\n",
      "purposeIdBytesHex": "63686174456e76656c6f70650a",
      "why": "尾随换行",
      "sigType": "0x00",
      "expect": {
        "ok": false,
        "code": "purpose_not_registered"
      }
    },
    {
      "id": "C-04",
      "purposeId": "beamio.pgp.chatEnvelope.v1\n",
      "purposeIdBytesHex": "6265616d696f2e7067702e63686174456e76656c6f70652e76310a",
      "why": "调用方提供了完整域标签（禁止）",
      "sigType": "0x00",
      "expect": {
        "ok": false,
        "code": "purpose_not_registered"
      }
    },
    {
      "id": "C-05",
      "purposeId": "chat/Envelope",
      "purposeIdBytesHex": "636861742f456e76656c6f7065",
      "why": "含斜杠",
      "sigType": "0x00",
      "expect": {
        "ok": false,
        "code": "purpose_not_registered"
      }
    },
    {
      "id": "C-06",
      "purposeId": "chatEnvelope ",
      "purposeIdBytesHex": "63686174456e76656c6f706520",
      "why": "尾随空白",
      "sigType": "0x00",
      "expect": {
        "ok": false,
        "code": "purpose_not_registered"
      }
    },
    {
      "id": "C-07",
      "purposeId": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "purposeIdBytesHex": "6161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161",
      "why": "超过 64 字节",
      "sigType": "0x00",
      "expect": {
        "ok": false,
        "code": "purpose_not_registered"
      }
    },
    {
      "id": "C-08",
      "purposeId": "聊天信封",
      "purposeIdBytesHex": "e8818ae5a4a9e4bfa1e5b081",
      "why": "非 ASCII",
      "sigType": "0x00",
      "expect": {
        "ok": false,
        "code": "purpose_not_registered"
      }
    },
    {
      "id": "C-09",
      "purposeId": "arbitraryDomain",
      "purposeIdBytesHex": "617262697472617279446f6d61696e",
      "why": "未登记（T-125 的样例）",
      "sigType": "0x00",
      "expect": {
        "ok": false,
        "code": "purpose_not_registered"
      }
    }
  ],
  "positiveSignatureCases": [],
  "positiveSignatureNote": "无签名正例：任何用途登记之前，签名路径对所有用途都必须拒绝。用途登记后，须按 spec §25.27.7 补入 openpgp.js 6.3.0 互通的签名正例。",
  "rules": [
    "域标签由原生生成，调用方不得提供或省略（spec §25.22.2）。",
    "以 0x01 签名的消息不得含 CR（0x0D）。本批无已登记用途，此规则在首个用途登记时生效并补向量。",
    "不得修改向量来迁就实现。"
  ]
}

"""#
		),
		EmbeddedVector(
			file: "native-account-create-vectors.v1.json",
			sha256: "68788d872bb324af100318849326bfdaa5e0393fa96ce8e069594c9f5511c668",
			provenance: "chat-sdk-android @ 6012a48f:spec/native-account-create-vectors.v1.json",
			text: #"""
{
  "meta": {
    "spec": "v1.1-r3ap §25.50（测试 T-249、T-250）；补充 §25.46.9 所指的 native-account-create-vectors",
    "generator": "gen-native-account-create-vectors.mjs",
    "synthetic": true,
    "containsCredentials": false,
    "eoaFixture": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
    "caseCount": 25,
    "groups": {
      "A": "原生结果事件的转发、丢弃与页面时序（SDK 侧，§25.46.6、§25.50.3、§25.50.5）",
      "B": "PWA 能力门控、创建步骤命令、无回退与进入应用的依据（PWA 侧，§25.50.4、§25.46.10）"
    },
    "limits": "只覆盖结果事件与 PWA 门控的逻辑；不覆盖原生生成、写入、读回的实机行为（另由 T-239 与设备证据覆盖）。"
  },
  "cases": [
    {
      "id": "NC-01",
      "group": "A",
      "title": "ok 且 eoa 为小写 40 位十六进制：转发，页面结束，设备有钥",
      "testIds": [
        "T-249"
      ],
      "input": {
        "steps": [
          {
            "op": "open",
            "reqId": "NC-01",
            "account": "alice"
          },
          {
            "op": "native",
            "ev": {
              "type": "nativeAccountCreateResult",
              "reqId": "NC-01",
              "code": "ok",
              "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94"
            },
            "keyAfter": true
          }
        ]
      },
      "expect": {
        "forwarded": [
          {
            "type": "nativeAccountCreateResult",
            "reqId": "NC-01",
            "ok": true,
            "result": {
              "code": "ok",
              "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
              "cleanupPending": false
            }
          }
        ],
        "dropped": [],
        "pageOpenAfter": false,
        "keyPresentAfter": true
      }
    },
    {
      "id": "NC-02",
      "group": "A",
      "title": "ok 的 eoa 为大写十六进制：不转发（只允许小写），页面保持开放，设备有钥",
      "testIds": [
        "T-249"
      ],
      "input": {
        "steps": [
          {
            "op": "open",
            "reqId": "NC-02",
            "account": "alice"
          },
          {
            "op": "native",
            "ev": {
              "type": "nativeAccountCreateResult",
              "reqId": "NC-02",
              "code": "ok",
              "eoa": "0x9858EFFD232B4033E47D90003D41EC34ECAEDA94"
            },
            "keyAfter": true
          }
        ]
      },
      "expect": {
        "forwarded": [],
        "dropped": [
          {
            "reason": "eoa_invalid"
          }
        ],
        "pageOpenAfter": true,
        "keyPresentAfter": true
      }
    },
    {
      "id": "NC-03",
      "group": "A",
      "title": "ok 缺少 eoa：不转发，不以 ok 处理",
      "testIds": [
        "T-249"
      ],
      "input": {
        "steps": [
          {
            "op": "open",
            "reqId": "NC-03",
            "account": "alice"
          },
          {
            "op": "native",
            "ev": {
              "type": "nativeAccountCreateResult",
              "reqId": "NC-03",
              "code": "ok"
            },
            "keyAfter": true
          }
        ]
      },
      "expect": {
        "forwarded": [],
        "dropped": [
          {
            "reason": "eoa_invalid"
          }
        ],
        "pageOpenAfter": true,
        "keyPresentAfter": true
      }
    },
    {
      "id": "NC-04",
      "group": "A",
      "title": "cancelled 携带 eoa：不转发（eoa 只在 ok 时出现），设备无钥",
      "testIds": [
        "T-249"
      ],
      "input": {
        "steps": [
          {
            "op": "open",
            "reqId": "NC-04",
            "account": "alice"
          },
          {
            "op": "native",
            "ev": {
              "type": "nativeAccountCreateResult",
              "reqId": "NC-04",
              "code": "cancelled",
              "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94"
            },
            "keyAfter": false
          }
        ]
      },
      "expect": {
        "forwarded": [],
        "dropped": [
          {
            "reason": "eoa_not_allowed"
          }
        ],
        "pageOpenAfter": true,
        "keyPresentAfter": false
      }
    },
    {
      "id": "NC-05",
      "group": "A",
      "title": "用户未产生任何结果即关闭页面：送 cancelled，设备无钥",
      "testIds": [
        "T-249"
      ],
      "input": {
        "steps": [
          {
            "op": "open",
            "reqId": "NC-05",
            "account": "alice"
          },
          {
            "op": "close"
          }
        ]
      },
      "expect": {
        "forwarded": [
          {
            "type": "nativeAccountCreateResult",
            "reqId": "NC-05",
            "ok": false,
            "result": {
              "code": "cancelled"
            }
          }
        ],
        "dropped": [],
        "pageOpenAfter": false,
        "keyPresentAfter": false
      }
    },
    {
      "id": "NC-06",
      "group": "A",
      "title": "write_failed 后关闭页面：只送 write_failed，不再补发 cancelled；设备无钥（已回滚）",
      "testIds": [
        "T-249"
      ],
      "input": {
        "steps": [
          {
            "op": "open",
            "reqId": "NC-06",
            "account": "alice"
          },
          {
            "op": "native",
            "ev": {
              "type": "nativeAccountCreateResult",
              "reqId": "NC-06",
              "code": "write_failed"
            },
            "keyAfter": false
          },
          {
            "op": "close"
          }
        ]
      },
      "expect": {
        "forwarded": [
          {
            "type": "nativeAccountCreateResult",
            "reqId": "NC-06",
            "ok": false,
            "result": {
              "code": "write_failed"
            }
          }
        ],
        "dropped": [],
        "pageOpenAfter": false,
        "keyPresentAfter": false
      }
    },
    {
      "id": "NC-07",
      "group": "A",
      "title": "readback_failed：转发，页面保持开放可重试，设备无钥（已回滚）",
      "testIds": [
        "T-249"
      ],
      "input": {
        "steps": [
          {
            "op": "open",
            "reqId": "NC-07",
            "account": "alice"
          },
          {
            "op": "native",
            "ev": {
              "type": "nativeAccountCreateResult",
              "reqId": "NC-07",
              "code": "readback_failed"
            },
            "keyAfter": false
          }
        ]
      },
      "expect": {
        "forwarded": [
          {
            "type": "nativeAccountCreateResult",
            "reqId": "NC-07",
            "ok": false,
            "result": {
              "code": "readback_failed"
            }
          }
        ],
        "dropped": [],
        "pageOpenAfter": true,
        "keyPresentAfter": false
      }
    },
    {
      "id": "NC-08",
      "group": "A",
      "title": "already_exists：转发，不覆盖，设备钥保持不变，页面保持开放",
      "testIds": [
        "T-249"
      ],
      "input": {
        "steps": [
          {
            "op": "open",
            "reqId": "NC-08",
            "account": "alice"
          },
          {
            "op": "native",
            "ev": {
              "type": "nativeAccountCreateResult",
              "reqId": "NC-08",
              "code": "already_exists"
            },
            "keyAfter": true
          }
        ]
      },
      "expect": {
        "forwarded": [
          {
            "type": "nativeAccountCreateResult",
            "reqId": "NC-08",
            "ok": false,
            "result": {
              "code": "already_exists"
            }
          }
        ],
        "dropped": [],
        "pageOpenAfter": true,
        "keyPresentAfter": true
      }
    },
    {
      "id": "NC-09",
      "group": "A",
      "title": "ok 之后关闭页面：只送 ok，不再补发 cancelled",
      "testIds": [
        "T-249"
      ],
      "input": {
        "steps": [
          {
            "op": "open",
            "reqId": "NC-09",
            "account": "alice"
          },
          {
            "op": "native",
            "ev": {
              "type": "nativeAccountCreateResult",
              "reqId": "NC-09",
              "code": "ok",
              "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94"
            },
            "keyAfter": true
          },
          {
            "op": "close"
          }
        ]
      },
      "expect": {
        "forwarded": [
          {
            "type": "nativeAccountCreateResult",
            "reqId": "NC-09",
            "ok": true,
            "result": {
              "code": "ok",
              "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
              "cleanupPending": false
            }
          }
        ],
        "dropped": [],
        "pageOpenAfter": false,
        "keyPresentAfter": true
      }
    },
    {
      "id": "NC-10",
      "group": "A",
      "title": "reqId 与已打开页面不一致：丢弃，页面保持开放",
      "testIds": [
        "T-249"
      ],
      "input": {
        "steps": [
          {
            "op": "open",
            "reqId": "NC-10",
            "account": "alice"
          },
          {
            "op": "native",
            "ev": {
              "type": "nativeAccountCreateResult",
              "reqId": "NC-99",
              "code": "ok",
              "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94"
            },
            "keyAfter": true
          }
        ]
      },
      "expect": {
        "forwarded": [],
        "dropped": [
          {
            "reason": "reqid_mismatch"
          }
        ],
        "pageOpenAfter": true,
        "keyPresentAfter": true
      }
    },
    {
      "id": "NC-11",
      "group": "A",
      "title": "未知码 pending：丢弃，不当作 ok，页面保持开放",
      "testIds": [
        "T-249"
      ],
      "input": {
        "steps": [
          {
            "op": "open",
            "reqId": "NC-11",
            "account": "alice"
          },
          {
            "op": "native",
            "ev": {
              "type": "nativeAccountCreateResult",
              "reqId": "NC-11",
              "code": "pending"
            },
            "keyAfter": false
          }
        ]
      },
      "expect": {
        "forwarded": [],
        "dropped": [
          {
            "reason": "unknown_code"
          }
        ],
        "pageOpenAfter": true,
        "keyPresentAfter": false
      }
    },
    {
      "id": "NC-12",
      "group": "A",
      "title": "ok 事件夹带 mnemonic：整条丢弃，只记字段名，不转发 eoa",
      "testIds": [
        "T-249"
      ],
      "input": {
        "steps": [
          {
            "op": "open",
            "reqId": "NC-12",
            "account": "alice"
          },
          {
            "op": "native",
            "ev": {
              "type": "nativeAccountCreateResult",
              "reqId": "NC-12",
              "code": "ok",
              "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
              "mnemonic": "SYNTHETIC-DO-NOT-LOG"
            },
            "keyAfter": true
          }
        ]
      },
      "expect": {
        "forwarded": [],
        "dropped": [
          {
            "reason": "field_not_allowed",
            "fields": [
              "mnemonic"
            ]
          }
        ],
        "pageOpenAfter": true,
        "keyPresentAfter": true
      }
    },
    {
      "id": "NC-13",
      "group": "A",
      "title": "write_failed 夹带 privateKeyHex：整条丢弃，只记字段名",
      "testIds": [
        "T-249"
      ],
      "input": {
        "steps": [
          {
            "op": "open",
            "reqId": "NC-13",
            "account": "alice"
          },
          {
            "op": "native",
            "ev": {
              "type": "nativeAccountCreateResult",
              "reqId": "NC-13",
              "code": "write_failed",
              "privateKeyHex": "SYNTHETIC-DO-NOT-LOG"
            },
            "keyAfter": false
          }
        ]
      },
      "expect": {
        "forwarded": [],
        "dropped": [
          {
            "reason": "field_not_allowed",
            "fields": [
              "privateKeyHex"
            ]
          }
        ],
        "pageOpenAfter": true,
        "keyPresentAfter": false
      }
    },
    {
      "id": "NC-14",
      "group": "A",
      "title": "ok 夹带 hash 与 img（恢复数据字段）：整条丢弃，只记字段名",
      "testIds": [
        "T-249"
      ],
      "input": {
        "steps": [
          {
            "op": "open",
            "reqId": "NC-14",
            "account": "alice"
          },
          {
            "op": "native",
            "ev": {
              "type": "nativeAccountCreateResult",
              "reqId": "NC-14",
              "code": "ok",
              "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
              "hash": "SYNTHETIC-DO-NOT-LOG",
              "img": "SYNTHETIC-DO-NOT-LOG"
            },
            "keyAfter": true
          }
        ]
      },
      "expect": {
        "forwarded": [],
        "dropped": [
          {
            "reason": "field_not_allowed",
            "fields": [
              "hash",
              "img"
            ]
          }
        ],
        "pageOpenAfter": true,
        "keyPresentAfter": true
      }
    },
    {
      "id": "NC-15",
      "group": "A",
      "title": "先 write_failed 后重试成功：依次转发两条，最后 ok 结束页面",
      "testIds": [
        "T-249"
      ],
      "input": {
        "steps": [
          {
            "op": "open",
            "reqId": "NC-15",
            "account": "alice"
          },
          {
            "op": "native",
            "ev": {
              "type": "nativeAccountCreateResult",
              "reqId": "NC-15",
              "code": "write_failed"
            },
            "keyAfter": false
          },
          {
            "op": "native",
            "ev": {
              "type": "nativeAccountCreateResult",
              "reqId": "NC-15",
              "code": "ok",
              "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94"
            },
            "keyAfter": true
          }
        ]
      },
      "expect": {
        "forwarded": [
          {
            "type": "nativeAccountCreateResult",
            "reqId": "NC-15",
            "ok": false,
            "result": {
              "code": "write_failed"
            }
          },
          {
            "type": "nativeAccountCreateResult",
            "reqId": "NC-15",
            "ok": true,
            "result": {
              "code": "ok",
              "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
              "cleanupPending": false
            }
          }
        ],
        "dropped": [],
        "pageOpenAfter": false,
        "keyPresentAfter": true
      }
    },
    {
      "id": "NC-16",
      "group": "A",
      "title": "原生已产生结果（被丢弃）后关闭页面：不送 cancelled（cancelled 只表示未生成任何钥）。实现缺陷路径，验收须使 NC-02、NC-03 不发生",
      "testIds": [
        "T-249"
      ],
      "input": {
        "steps": [
          {
            "op": "open",
            "reqId": "NC-16",
            "account": "alice"
          },
          {
            "op": "native",
            "ev": {
              "type": "nativeAccountCreateResult",
              "reqId": "NC-16",
              "code": "ok",
              "eoa": "0x9858EFFD232B4033E47D90003D41EC34ECAEDA94"
            },
            "keyAfter": true
          },
          {
            "op": "close"
          }
        ]
      },
      "expect": {
        "forwarded": [],
        "dropped": [
          {
            "reason": "eoa_invalid"
          }
        ],
        "pageOpenAfter": false,
        "keyPresentAfter": true
      }
    },
    {
      "id": "NC-17",
      "group": "B",
      "title": "hello 未声明 identity.native-keys.v1：不发送 nativeAccountCreateOpen，统一不可用，不回落页内建号",
      "testIds": [
        "T-250"
      ],
      "input": {
        "declares": false,
        "walletStatus": "no_key"
      },
      "expect": {
        "createStepSends": [],
        "uiState": "unavailable",
        "persistedKeys": [],
        "enteredApp": false,
        "fallbackInPage": false
      }
    },
    {
      "id": "NC-18",
      "group": "B",
      "title": "已声明，宿主未注册（not_supported）：显示专用提示，不回落页内建号，不发送 recoveryCreateOpen",
      "testIds": [
        "T-250"
      ],
      "input": {
        "declares": true,
        "ack": {
          "ok": false,
          "error": "not_supported"
        },
        "walletStatus": "no_key"
      },
      "expect": {
        "createStepSends": [
          "nativeAccountCreateOpen"
        ],
        "uiState": "not_supported_hint",
        "persistedKeys": [],
        "enteredApp": false,
        "fallbackInPage": false
      }
    },
    {
      "id": "NC-19",
      "group": "B",
      "title": "已声明，宿主应答 not_available：显示不可用提示，不回落页内建号",
      "testIds": [
        "T-250"
      ],
      "input": {
        "declares": true,
        "ack": {
          "ok": false,
          "error": "not_available"
        },
        "walletStatus": "no_key"
      },
      "expect": {
        "createStepSends": [
          "nativeAccountCreateOpen"
        ],
        "uiState": "not_available_hint",
        "persistedKeys": [],
        "enteredApp": false,
        "fallbackInPage": false
      }
    },
    {
      "id": "NC-20",
      "group": "B",
      "title": "ack ok 后收到 ok（eoa）：只持久化 eoa，walletStatus 为 not_ready（G1）时不进入应用，进入 init",
      "testIds": [
        "T-250"
      ],
      "input": {
        "declares": true,
        "ack": {
          "ok": true
        },
        "result": {
          "code": "ok",
          "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94"
        },
        "walletStatus": "not_ready"
      },
      "expect": {
        "createStepSends": [
          "nativeAccountCreateOpen"
        ],
        "uiState": "g1_init",
        "persistedKeys": [
          "eoa"
        ],
        "enteredApp": false,
        "fallbackInPage": false
      }
    },
    {
      "id": "NC-21",
      "group": "B",
      "title": "收到 ok 且 walletStatus 为 locked（G2）：进入应用，依据为 walletStatus 而非 ok",
      "testIds": [
        "T-250"
      ],
      "input": {
        "declares": true,
        "ack": {
          "ok": true
        },
        "result": {
          "code": "ok",
          "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94"
        },
        "walletStatus": "locked"
      },
      "expect": {
        "createStepSends": [
          "nativeAccountCreateOpen"
        ],
        "uiState": "enter_app",
        "persistedKeys": [
          "eoa"
        ],
        "enteredApp": true,
        "fallbackInPage": false
      }
    },
    {
      "id": "NC-22",
      "group": "B",
      "title": "收到 ok 但 walletStatus 为 no_key（不一致）：不进入应用，显示错误提示",
      "testIds": [
        "T-250"
      ],
      "input": {
        "declares": true,
        "ack": {
          "ok": true
        },
        "result": {
          "code": "ok",
          "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94"
        },
        "walletStatus": "no_key"
      },
      "expect": {
        "createStepSends": [
          "nativeAccountCreateOpen"
        ],
        "uiState": "error_hint",
        "persistedKeys": [
          "eoa"
        ],
        "enteredApp": false,
        "fallbackInPage": false
      }
    },
    {
      "id": "NC-23",
      "group": "B",
      "title": "already_exists 且 walletStatus 为 locked：不新建，按 walletStatus 进入应用；创建步骤不发送 recoveryCreateOpen",
      "testIds": [
        "T-250"
      ],
      "input": {
        "declares": true,
        "ack": {
          "ok": true
        },
        "result": {
          "code": "already_exists"
        },
        "walletStatus": "locked"
      },
      "expect": {
        "createStepSends": [
          "nativeAccountCreateOpen"
        ],
        "uiState": "enter_app",
        "persistedKeys": [],
        "enteredApp": true,
        "fallbackInPage": false
      }
    },
    {
      "id": "NC-24",
      "group": "B",
      "title": "write_failed：显示重试提示，不持久化任何值，不进入应用",
      "testIds": [
        "T-250"
      ],
      "input": {
        "declares": true,
        "ack": {
          "ok": true
        },
        "result": {
          "code": "write_failed"
        },
        "walletStatus": "no_key"
      },
      "expect": {
        "createStepSends": [
          "nativeAccountCreateOpen"
        ],
        "uiState": "retry_hint",
        "persistedKeys": [],
        "enteredApp": false,
        "fallbackInPage": false
      }
    },
    {
      "id": "NC-25",
      "group": "B",
      "title": "ack ok 但尚无结果：等待原生结果，不进入应用",
      "testIds": [
        "T-250"
      ],
      "input": {
        "declares": true,
        "ack": {
          "ok": true
        },
        "result": null,
        "walletStatus": "no_key"
      },
      "expect": {
        "createStepSends": [
          "nativeAccountCreateOpen"
        ],
        "uiState": "waiting_native",
        "persistedKeys": [],
        "enteredApp": false,
        "fallbackInPage": false
      }
    }
  ]
}

"""#
		),
		EmbeddedVector(
			file: "negative-tests-v2.json",
			sha256: "86b836ef90586a665acfe1d935e5b3e10236a4cad07e7f93ef252ef4ef82aaef",
			provenance: "beamio-UI @ 74c7e8f0:src/services/__fixtures__/negative-tests-v2.json",
			text: #"""
{
  "spec": "负例测试夹具（negative-tests），版本 v2。判定字段与期望以接口规格现行版为准；本描述不含规格编号。",
  "status": "合成数据。三端实现前以本文件为准。各端须运行同一组用例；未批准的 iOS PGP 用例标为阻塞，不得跳过。",
  "shellOrigin": "https://shell.test.invalid",
  "bridgeSource": {
    "rule": "只接受 isMainFrame === true 且 origin 与 shellOrigin 完全一致的消息",
    "cases": [
      {
        "id": "T-119",
        "name": "iframe",
        "src": {
          "isMainFrame": false,
          "origin": "https://shell.test.invalid",
          "kind": "iframe"
        },
        "expect": false
      },
      {
        "id": "T-120",
        "name": "subframe",
        "src": {
          "isMainFrame": false,
          "origin": "https://shell.test.invalid",
          "kind": "subframe"
        },
        "expect": false
      },
      {
        "id": "T-121",
        "name": "forged-origin",
        "src": {
          "isMainFrame": true,
          "origin": "https://shell.test.invalid.evil",
          "kind": "main"
        },
        "expect": false
      },
      {
        "id": "T-121b",
        "name": "other-site",
        "src": {
          "isMainFrame": true,
          "origin": "https://other.test.invalid",
          "kind": "main"
        },
        "expect": false
      },
      {
        "id": "T-122a",
        "name": "null-origin",
        "src": {
          "isMainFrame": true,
          "origin": "null",
          "kind": "main"
        },
        "expect": false
      },
      {
        "id": "T-122b",
        "name": "about-blank",
        "src": {
          "isMainFrame": true,
          "origin": "about:blank",
          "kind": "main"
        },
        "expect": false
      },
      {
        "id": "T-122c",
        "name": "file-origin",
        "src": {
          "isMainFrame": true,
          "origin": "file://",
          "kind": "main"
        },
        "expect": false
      },
      {
        "id": "T-control",
        "name": "main-frame-expected-origin",
        "src": {
          "isMainFrame": true,
          "origin": "https://shell.test.invalid",
          "kind": "main"
        },
        "expect": true
      }
    ]
  },
  "pgpFixedDomain": {
    "purposes": [
      "chatEnvelope",
      "groupMessage",
      "voiceSignal"
    ],
    "allowedSigTypes": [
      "0x00",
      "0x01"
    ],
    "domainTagRule": "beamio.pgp.<purposeId>.v1 加换行，由原生生成，调用方不得提供",
    "cases": [
      {
        "id": "T-125",
        "name": "unknown-purpose",
        "req": {
          "purposeId": "arbitraryDomain",
          "sigType": "0x00"
        },
        "expect": false
      },
      {
        "id": "T-126",
        "name": "certification-0x10",
        "req": {
          "purposeId": "chatEnvelope",
          "sigType": "0x10"
        },
        "expect": false
      },
      {
        "id": "T-126b",
        "name": "certification-0x13",
        "req": {
          "purposeId": "chatEnvelope",
          "sigType": "0x13"
        },
        "expect": false
      },
      {
        "id": "T-control-sign",
        "name": "enumerated-document-sig",
        "applicability": "signing-output-not-applicable（chatEnvelope 未注册）",
        "domainTagCheck": true,
        "req": {
          "purposeId": "chatEnvelope",
          "sigType": "0x01"
        },
        "expect": null,
        "domainTag": "beamio.pgp.chatEnvelope.v1\n"
      }
    ]
  },
  "importPolicy": {
    "keyCarryingCommands": [
      "walletTransferOnce"
    ],
    "forbiddenImportCommandNames": [
      "importWallet",
      "setPrivateKey",
      "importPrivateKey",
      "importMnemonic",
      "setLocalSigner"
    ],
    "cases": [
      {
        "id": "T-127",
        "name": "key-in-init",
        "command": "init",
        "carriesKey": true,
        "expect": "key_over_bridge_refused"
      },
      {
        "id": "T-127b",
        "name": "key-in-provisionIdentity",
        "command": "provisionIdentity",
        "carriesKey": true,
        "expect": "key_over_bridge_refused"
      },
      {
        "id": "T-127c",
        "name": "walletTransferOnce-solicited",
        "command": "walletTransferOnce",
        "carriesKey": true,
        "solicited": true,
        "expect": "not_supported"
      },
      {
        "id": "T-127d",
        "name": "walletTransferOnce-unsolicited",
        "command": "walletTransferOnce",
        "carriesKey": true,
        "solicited": false,
        "expect": "not_supported"
      }
    ]
  },
  "storageLocked": {
    "rule": "存储派生 Locked 的族命令应答 not_ready，恰好一次，先于参数；locked 仅用于口令锁定（iOS）",
    "families": [
      "C1",
      "C2",
      "C3",
      "C5",
      "W5",
      "W7",
      "N0",
      "N1",
      "N2",
      "N3",
      "N4",
      "pgpDecrypt",
      "pgpRestoreEvaluate",
      "pgpRestore",
      "pgpIdentityCreate"
    ],
    "cases": [
      {
        "id": "T-133-01",
        "family": "C1",
        "state": "G2",
        "commands": [
          "historySign"
        ],
        "status": "bridge",
        "storageLocked": true,
        "expect": "not_ready"
      },
      {
        "id": "T-133-02",
        "family": "C2",
        "state": "G2",
        "commands": [
          "gossipSign"
        ],
        "status": "bridge",
        "storageLocked": true,
        "expect": "not_ready"
      },
      {
        "id": "T-133-03",
        "family": "C3",
        "state": "G2",
        "commands": [
          "pgpDecryptInbound"
        ],
        "status": "bridge",
        "storageLocked": true,
        "expect": "not_ready"
      },
      {
        "id": "T-133-04",
        "family": "C5",
        "state": "G2",
        "commands": [
          "deriveSubkeys"
        ],
        "status": "bridge",
        "storageLocked": true,
        "expect": "not_ready"
      },
      {
        "id": "T-133-05",
        "family": "W5",
        "state": "G2",
        "commands": [
          "chatRouteRegister"
        ],
        "status": "bridge",
        "storageLocked": true,
        "expect": "not_ready"
      },
      {
        "id": "T-133-06",
        "family": "W7",
        "state": "G2",
        "commands": [
          "ephemeralSign"
        ],
        "status": "bridge",
        "storageLocked": true,
        "expect": "not_ready"
      },
      {
        "id": "T-133-07",
        "family": "N0",
        "state": "G2",
        "commands": [
          "walletAddress"
        ],
        "status": "bridge",
        "storageLocked": true,
        "expect": "not_ready"
      },
      {
        "id": "T-133-08",
        "family": "N1",
        "state": "G2",
        "commands": [
          "walletSignTypedData"
        ],
        "status": "bridge",
        "storageLocked": true,
        "expect": "not_ready"
      },
      {
        "id": "T-133-09",
        "family": "N2",
        "state": "G2",
        "commands": [
          "walletSignMessage"
        ],
        "status": "bridge",
        "storageLocked": true,
        "expect": "not_ready"
      },
      {
        "id": "T-133-10",
        "family": "N3",
        "state": "G2",
        "commands": [
          "walletSendTransaction",
          "walletTransfer"
        ],
        "status": "bridge",
        "storageLocked": true,
        "expect": "not_ready"
      },
      {
        "id": "T-133-11",
        "family": "N4",
        "state": "G2",
        "commands": [
          "walletSignUserOp"
        ],
        "status": "bridge",
        "storageLocked": true,
        "expect": "not_ready"
      },
      {
        "id": "T-133-12",
        "family": "pgpDecrypt",
        "state": "G2",
        "commands": [
          "pgpDecryptInbound"
        ],
        "status": "bridge",
        "storageLocked": true,
        "expect": "not_ready"
      },
      {
        "id": "T-133-13",
        "family": "pgpRestoreEvaluate",
        "state": "G2",
        "commands": [
          "pgpRestoreEvaluate"
        ],
        "status": "bridge",
        "storageLocked": true,
        "expect": "not_ready"
      },
      {
        "id": "T-133-14",
        "family": "pgpRestore",
        "state": "G2",
        "commands": [
          "pgpRestore"
        ],
        "status": "bridge",
        "storageLocked": true,
        "expect": "not_ready"
      },
      {
        "id": "T-133-15",
        "family": "pgpIdentityCreate",
        "state": "G2",
        "commands": [
          "pgpIdentityCreate"
        ],
        "status": "bridge",
        "storageLocked": true,
        "expect": "not_ready"
      },
      {
        "id": "T-133-19",
        "family": "pgpRestore",
        "state": "G2",
        "commands": [
          "pgpRestore"
        ],
        "status": "bridge",
        "storageLocked": true,
        "expect": "key_over_bridge_refused",
        "credentialField": "passphrase"
      }
    ],
    "nativeOnly": [
      {
        "id": "T-133-C4",
        "family": "C4",
        "state": "G2",
        "storageLocked": true,
        "expect": {
          "refusal": "not_ready",
          "signatureOutput": false
        },
        "note": "C4 原生函数：存储派生 Locked 时拒签，码为 not_ready；pgp_locked 仅用于口令锁定"
      }
    ]
  },
  "passcodeLocked": {
    "families": [
      "C1",
      "C2",
      "C3",
      "C4",
      "C5",
      "W5",
      "W7",
      "N0",
      "N1",
      "N2",
      "N3",
      "N4",
      "pgpDecrypt",
      "pgpSign",
      "walletTransferOnce",
      "pgpRestoreEvaluate",
      "pgpRestore",
      "pgpIdentityCreate"
    ],
    "unknownCommandFamilies": [
      "pgpSign"
    ],
    "notSupportedFamilies": [
      "walletTransferOnce"
    ],
    "note": "pgpSign 已删除：锁定态下按未知名应答 unknown_command。walletTransferOnce 已退役：任何状态下 not_supported。其余族在锁定时应答 locked，判定在门控步骤，先于参数校验。上述族的映射已完成。",
    "cases": [
      {
        "id": "T-130-01",
        "family": "C1",
        "state": "G2",
        "commands": [
          "historySign"
        ],
        "status": "bridge",
        "locked": true,
        "expect": "locked"
      },
      {
        "id": "T-130-02",
        "family": "C2",
        "state": "G2",
        "commands": [
          "gossipSign"
        ],
        "status": "bridge",
        "locked": true,
        "expect": "locked"
      },
      {
        "id": "T-130-03",
        "family": "C3",
        "state": "G2",
        "commands": [
          "pgpDecryptInbound"
        ],
        "status": "bridge",
        "locked": true,
        "expect": "locked"
      },
      {
        "id": "T-130-05",
        "family": "C5",
        "state": "G2",
        "commands": [
          "deriveSubkeys"
        ],
        "status": "bridge",
        "locked": true,
        "expect": "locked"
      },
      {
        "id": "T-130-06",
        "family": "W5",
        "state": "G2",
        "commands": [
          "chatRouteRegister"
        ],
        "status": "bridge",
        "locked": true,
        "expect": "locked"
      },
      {
        "id": "T-130-07",
        "family": "W7",
        "state": "G2",
        "commands": [
          "ephemeralSign"
        ],
        "status": "bridge",
        "locked": true,
        "expect": "locked"
      },
      {
        "id": "T-130-08",
        "family": "N0",
        "state": "G2",
        "commands": [
          "walletAddress"
        ],
        "status": "bridge",
        "locked": true,
        "expect": "locked"
      },
      {
        "id": "T-130-09",
        "family": "N1",
        "state": "G2",
        "commands": [
          "walletSignTypedData"
        ],
        "status": "bridge",
        "locked": true,
        "expect": "locked"
      },
      {
        "id": "T-130-10",
        "family": "N2",
        "state": "G2",
        "commands": [
          "walletSignMessage"
        ],
        "status": "bridge",
        "locked": true,
        "expect": "locked"
      },
      {
        "id": "T-130-11",
        "family": "N3",
        "state": "G2",
        "commands": [
          "walletSendTransaction",
          "walletTransfer"
        ],
        "status": "bridge",
        "locked": true,
        "expect": "locked"
      },
      {
        "id": "T-130-12",
        "family": "N4",
        "state": "G2",
        "commands": [
          "walletSignUserOp"
        ],
        "status": "bridge",
        "locked": true,
        "expect": "locked"
      },
      {
        "id": "T-130-13",
        "family": "pgpDecrypt",
        "state": "G2",
        "commands": [
          "pgpDecryptInbound"
        ],
        "status": "bridge",
        "locked": true,
        "expect": "locked"
      },
      {
        "id": "T-130-14",
        "family": "pgpSign",
        "state": "G2",
        "commands": [
          "pgpSign"
        ],
        "status": "bridge",
        "locked": true,
        "expect": "unknown_command"
      },
      {
        "id": "T-130-15",
        "family": "walletTransferOnce",
        "state": "G2",
        "commands": [
          "walletTransferOnce"
        ],
        "status": "bridge",
        "locked": true,
        "expect": "not_supported"
      },
      {
        "id": "T-130-16",
        "family": "pgpRestoreEvaluate",
        "state": "G2",
        "commands": [
          "pgpRestoreEvaluate"
        ],
        "status": "bridge",
        "locked": true,
        "expect": "locked"
      },
      {
        "id": "T-130-17",
        "family": "pgpRestore",
        "state": "G2",
        "commands": [
          "pgpRestore"
        ],
        "status": "bridge",
        "locked": true,
        "expect": "locked"
      },
      {
        "id": "T-130-18",
        "family": "pgpIdentityCreate",
        "state": "G2",
        "commands": [
          "pgpIdentityCreate"
        ],
        "status": "bridge",
        "locked": true,
        "expect": "locked"
      },
      {
        "id": "T-130-19",
        "family": "pgpRestore",
        "state": "G2",
        "commands": [
          "pgpRestore"
        ],
        "status": "bridge",
        "locked": true,
        "expect": "key_over_bridge_refused",
        "credentialField": "passphrase"
      }
    ],
    "nativeOnly": [
      {
        "id": "T-130-04",
        "family": "C4",
        "state": "G2",
        "locked": true,
        "expect": {
          "refusal": "pgp_locked",
          "signatureOutput": false
        },
        "note": "C4 直接调用不经过桥；仅原生测试。锁定时拒签，码为 pgp_locked，不产生签名输出"
      }
    ]
  },
  "logScan": {
    "patterns": [
      {
        "id": "wallet-private-key-hex",
        "sha256Label": "wallet-private-key-hex",
        "note": "合成值，不得出现在任何日志、控制台、存储或出站请求中"
      },
      {
        "id": "wallet-private-key-0x",
        "sha256Label": "wallet-private-key-0x",
        "note": "合成值，不得出现在任何日志、控制台、存储或出站请求中"
      },
      {
        "id": "wallet-private-key-base64",
        "sha256Label": "wallet-private-key-base64",
        "note": "合成值，不得出现在任何日志、控制台、存储或出站请求中"
      },
      {
        "id": "mnemonic-synthetic",
        "sha256Label": "mnemonic-synthetic",
        "note": "合成值，不得出现在任何日志、控制台、存储或出站请求中"
      },
      {
        "id": "pgp-private-header",
        "sha256Label": "pgp-private-header",
        "note": "合成值，不得出现在任何日志、控制台、存储或出站请求中"
      },
      {
        "id": "pgp-passphrase-synthetic",
        "sha256Label": "pgp-passphrase-synthetic",
        "note": "合成值，不得出现在任何日志、控制台、存储或出站请求中"
      },
      {
        "id": "dek-hex",
        "sha256Label": "dek-hex",
        "note": "合成值，不得出现在任何日志、控制台、存储或出站请求中"
      },
      {
        "id": "kidx-hex",
        "sha256Label": "kidx-hex",
        "note": "合成值，不得出现在任何日志、控制台、存储或出站请求中"
      },
      {
        "id": "rproto-hex",
        "sha256Label": "rproto-hex",
        "note": "合成值，不得出现在任何日志、控制台、存储或出站请求中"
      }
    ],
    "cases": [
      {
        "id": "T-131",
        "surface": "native-log",
        "executor": "native（各原生端的日志输出，SDK 与壳）",
        "sample": "native: cold start ok; ready=true; eoa=0xabababababababababababababababababababab; bridge ack ok",
        "expect": []
      },
      {
        "id": "T-132",
        "surface": "webview-console-storage",
        "executor": "shell（WebView 控制台与存储采集由壳执行；SDK 不执行）",
        "sample": "native: cold start ok; ready=true; eoa=0xabababababababababababababababababababab; bridge ack ok",
        "expect": []
      },
      {
        "id": "T-131-control",
        "surface": "positive-control",
        "executor": "test-harness（注入正控制样例）",
        "sample": "leak test: 88e524cac1fab707de9ece36898aec543889f912bfe357f761cfecbaa2eb73cc",
        "expect": [
          "wallet-private-key-hex"
        ]
      }
    ],
    "sampleRule": "模式值 hexPattern(id) = SHA-256(\"hex:\" + id) 的十六进制（sha256Label 为模式编号）。wallet-private-key-hex 的值为 SHA-256(\"hex:wallet-private-key-hex\")。样例为 \"leak test: \" 加该值。合成值，由标签派生，不是密钥，不得出现在任何真实日志中",
    "positiveControl": "control（扫描器必须命中一条注入的模式）",
    "controlPattern": {
      "id": "wallet-private-key-hex",
      "value": "88e524cac1fab707de9ece36898aec543889f912bfe357f761cfecbaa2eb73cc",
      "sha256Label": "wallet-private-key-hex",
      "inputString": "hex:wallet-private-key-hex",
      "rule": "value = SHA-256 of the UTF-8 bytes of inputString, hex-encoded; the scanner reports the canonical id when the value occurs"
    }
  }
}

"""#
		),
		EmbeddedVector(
			file: "sendkey-vectors.json",
			sha256: "4f5bd83e4cb8e3ea6c8b2da3e1f0b37e4031de094f43c2cf9eff207e45f58c13",
			provenance: "chat-sdk-android @ 6b48bb05:chat/src/test/resources/fixtures/localread/sendkey-vectors.json",
			text: #"""
{
  "spec": "spec v1.1-r1 第 4、7.2、7.1、23 节",
  "warning": "全部为公开测试材料（测试私钥 P、测试设备密钥 K_dev 均由固定字符串派生）。不是任何账号或钱包的密钥，不得用于真实地址或资金。",
  "byteRepresentation": {
    "P": "32 字节大端，小写十六进制（64 字符，无 0x）",
    "S": "EIP-191 签名字符串：小写 0x + 130 位十六进制，utf8 编码后 132 字节，不是原始字节",
    "eoa": "小写 0x + 40 位十六进制",
    "ts": "十进制整数字符串，无前导零，无正负号",
    "body": "存储时的 UTF-8 字节原样，不做 JSON 重新序列化或 Unicode 归一化",
    "base64url": "RFC 4648 §5，无填充，字符集 A-Z a-z 0-9 - _",
    "separator": "0x1f（单字节）"
  },
  "inputs": {
    "P": "78c08ce2d2b3fcc5674235d61587b11daebeb0bd4b44a263b827f0ba7743b0bd",
    "K_dev": "bd30e6a23704a2764a9dcf930f3870c9d3f234ae5a369cbd59168c3eb1adaf32",
    "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
    "workspace": "default",
    "chainId": 224422,
    "domain": "beamio.chat.history.v1|224422|0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
    "accountKey": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa:default"
  },
  "roots": {
    "S": "0xc0cbedb7cd1b952e7fc845e4dcdade738bccb4ca6c4ef01508ee54db062d58ba5c71afdfc6cb8246e6ec90819bca93598e4d03c846dfc563e731632200d1ab9e1b",
    "R_proto": "49243452d83162603136b9770537a777c76220f28647af38e8b0fdd29fdc6092",
    "R_db": "0a52945e412e493b20d50d1f52d751f837139b9cc1ac17ca2769fd6e3eb9d126",
    "note": "R_proto 只用于既有历史路径（index-enc、frag-genesis、frag|…、pending-enc）。R_db 用于全部新派生（K_id、K_idx、DEK、kcv、布局键、盲索引、文件名前的本地路径）。两者的输入（签名与私钥）与 info 标签互不重叠。"
  },
  "derivations": {
    "K_id": {
      "ikm": "R_db",
      "salt": "",
      "info": "chat-local-id-v1",
      "hex": "9ecb155e9755c52edf104d63d5a546dc6b86de09335989c38b1786643fc7a6c7"
    },
    "K_idx": {
      "ikm": "R_db",
      "salt": "",
      "info": "chat-local-idx-v1",
      "hex": "ed79171a8a074104287adf9b5caef87fd16e8d24ce57e40441c96ce0453974b1"
    },
    "DEK": {
      "ikm": "R_db",
      "salt": "beamio-chat-local-db|salt|v1",
      "info": "beamio-chat-local-db|v1|0x39581c72b8c7d0de85ff22cf3ae178ae813957aa|default",
      "hex": "b9a0f253381311f14f1b2c023841da3a60a09926b48aa952dd670a7cd017db34"
    },
    "kcv": {
      "key": "DEK",
      "message": "kcv",
      "hex": "368075d4ab581609a8389a0ed513623b84889d3efc7b6be09801e627702ca685"
    },
    "R_db_from": {
      "ikm": "P（32 字节私钥）",
      "salt": "beamio-chat-local-root|salt|v1",
      "info": "beamio-chat-local-root|v1|0x39581c72b8c7d0de85ff22cf3ae178ae813957aa|default"
    }
  },
  "blindIndexes": {
    "conv_blind": {
      "convKey": "0x1234567890abcdef1234567890abcdef12345678",
      "value": "BZKrBJX8u3VAVkYeKc-rq7T1C1riyKj37JkY1FJE3Zs"
    },
    "layout_key": {
      "params": "392|portrait|10|1",
      "value": "mjpY2mdkoKE-QbDvmmInfrfshB812VaBWAlCXzxw-q0"
    },
    "cid_blind": {
      "cid": "0xabababababababababababababababababababababababababababababababab",
      "value": "ROjAJctIhUHvlHUmMItwZjjGx77RcUdIj3QcMLjH9j8"
    }
  },
  "fileName": {
    "accountKey": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa:default",
    "value": "chat-local-v1-wSpQYV_fqlhSubUW07N0_z",
    "rule": "chat-local-v1-base64url(HMAC-SHA256(K_dev, accountKey))[0:22]"
  },
  "sendKeyCases": [
    {
      "name": "pwa-format-sendId-preserved",
      "input": {
        "peer": "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd",
        "dir": "out",
        "ts": "1767225601234",
        "sendId": "1767225601234-q9w8e7r6",
        "bodyUtf8": "你好，世界",
        "bodyHex": "e4bda0e5a5bdefbc8ce4b896e7958c"
      },
      "rule": "sendId-preserved",
      "sendKey": "1767225601234-q9w8e7r6",
      "stableId": "o2hiF0Wf7coP_n2P4BA_hnUs9aJyUeCxUluFYfF9Wb8",
      "collapseDigestHex": "2d282d329f8392419c5e3eb369ebe6d3c981d76573fbf46d2a1eb42f8ed5d93f"
    },
    {
      "name": "real-uuid-sendId-preserved",
      "input": {
        "peer": "0x1234567890abcdef1234567890abcdef12345678",
        "dir": "out",
        "ts": "1767225600500",
        "sendId": "d3b07384-d113-4ec6-8e3f-8b0c5c3d2a11",
        "bodyUtf8": "receipt",
        "bodyHex": "72656365697074"
      },
      "rule": "sendId-preserved",
      "sendKey": "d3b07384-d113-4ec6-8e3f-8b0c5c3d2a11",
      "stableId": "BZ5q0QBn6fFLhZrZb8blBbvb4Av5sIpKs9SnR9_oJYI",
      "collapseDigestHex": "0cae4ca21ac40abb4dfa4a583edaa7eca54ee2a8a5561be2d8e6db5f6e2b33ff"
    },
    {
      "name": "empty-sendId-text-cjk-newline",
      "input": {
        "peer": "0x1234567890abcdef1234567890abcdef12345678",
        "dir": "in",
        "ts": "1767225602000",
        "sendId": null,
        "bodyUtf8": "第一行\n第二行 second line",
        "bodyHex": "e7acace4b880e8a18c0ae7acace4ba8ce8a18c207365636f6e64206c696e65"
      },
      "rule": "derived",
      "sendKey": "xMNmShNCiVIiW2uFVLRlvW8euN94wEJOGtyGy1SjZhNI",
      "stableId": "rGklS01ds0U-CQF3OoUht-grTBhuUQpjDe7DgFvTeYM",
      "collapseDigestHex": "ebd05c12189cabb508f83327d57400e4308e15d5f930faf80c9b094fee295f94"
    },
    {
      "name": "empty-sendId-media-json",
      "input": {
        "peer": "0x1234567890abcdef1234567890abcdef12345678",
        "dir": "out",
        "ts": "1767225603500",
        "sendId": null,
        "bodyUtf8": "{\"v\":1,\"kind\":\"image\",\"text\":\"合影 photo\",\"media\":{\"mime\":\"image/jpeg\",\"size\":20480,\"name\":\"a.jpg\",\"width\":1080,\"height\":720,\"blob\":\"blob-0001\"}}",
        "bodyHex": "7b2276223a312c226b696e64223a22696d616765222c2274657874223a22e59088e5bdb12070686f746f222c226d65646961223a7b226d696d65223a22696d6167652f6a706567222c2273697a65223a32303438302c226e616d65223a22612e6a7067222c227769647468223a313038302c22686569676874223a3732302c22626c6f62223a22626c6f622d30303031227d7d"
      },
      "rule": "derived",
      "sendKey": "xeiMe9MXnN4pQDLl3P3yrWqjiI62lMR8pjs43ufap9cE",
      "stableId": "6Ac4fiFqBJoTGbRfNvkB_7cOPztfSDz799IspNUMlWA",
      "collapseDigestHex": "06ea348ca9e547d3c3de9f7758d54551331ceda1acf927e197fcf0270a03d3e5"
    },
    {
      "name": "empty-body-ts-zero",
      "input": {
        "peer": "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd",
        "dir": "out",
        "ts": "0",
        "sendId": null,
        "bodyUtf8": "",
        "bodyHex": ""
      },
      "rule": "derived",
      "sendKey": "xKX3lX9j6JgWs28_fJVCl8fIuTNSFTf3GlSoaFcV33Uk",
      "stableId": "rymdbBiyQZ6kntWkycYSexPjtd6Oatxgh_a810kGKAQ",
      "collapseDigestHex": "2404ba34c9033e7e5901f1e6f0159caa33f55c104f7e464e637d4f9b35bbf693"
    },
    {
      "name": "max-safe-ts",
      "input": {
        "peer": "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd",
        "dir": "in",
        "ts": "9007199254740991",
        "sendId": null,
        "bodyUtf8": "edge",
        "bodyHex": "65646765"
      },
      "rule": "derived",
      "sendKey": "xu9VVnstATtz3_RGLYlc4L01n1fTdElgFEYatVeOd2Xw",
      "stableId": "MSDbsB5G2_36FTeF8RLs07NeBuiZ2oYr_Xj3J3Os9uQ",
      "collapseDigestHex": "d590652258943ab49979f4d2ea44fb667fc95d9e7985bff0d8a44ff482e93cfa"
    },
    {
      "name": "legacy-mirror-uuid-A",
      "input": {
        "peer": "0x1234567890abcdef1234567890abcdef12345678",
        "dir": "in",
        "ts": "1767225604000",
        "sendId": "3f2504e0-4f89-41d3-9a0c-0305e82c3301",
        "bodyUtf8": "legacy mirror",
        "bodyHex": "6c6567616379206d6972726f72"
      },
      "rule": "sendId-preserved",
      "sendKey": "3f2504e0-4f89-41d3-9a0c-0305e82c3301",
      "stableId": "zyfgTCqxwXFCcK9pyq7Kc5nb2aXKCbZ0YFVmrqQJsWY",
      "collapseDigestHex": "534e337410927c38a11b3c1f15e08f0699f538c46c0ee290715979fda872d43e"
    },
    {
      "name": "legacy-mirror-uuid-B-same-content",
      "input": {
        "peer": "0x1234567890abcdef1234567890abcdef12345678",
        "dir": "in",
        "ts": "1767225604000",
        "sendId": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
        "bodyUtf8": "legacy mirror",
        "bodyHex": "6c6567616379206d6972726f72"
      },
      "rule": "sendId-preserved",
      "sendKey": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
      "stableId": "374icAliGWmB5cPpOyUNIj2lEuv2hz-QuyVES77S5oQ",
      "collapseDigestHex": "534e337410927c38a11b3c1f15e08f0699f538c46c0ee290715979fda872d43e"
    }
  ],
  "collapse": {
    "first": "legacy-mirror-uuid-A",
    "second": "legacy-mirror-uuid-B-same-content",
    "equalDigest": true,
    "aliasBlindOfSecond": "374icAliGWmB5cPpOyUNIj2lEuv2hz-QuyVES77S5oQ",
    "survivorStableId": "zyfgTCqxwXFCcK9pyq7Kc5nb2aXKCbZ0YFVmrqQJsWY"
  },
  "aesGcm": {
    "nonceHex": "000102030405060708090a0b",
    "aadUtf8": "BZKrBJX8u3VAVkYeKc-rq7T1C1riyKj37JkY1FJE3Zs\u001fBZ5q0QBn6fFLhZrZb8blBbvb4Av5sIpKs9SnR9_oJYI\u001f0",
    "aadHex": "425a4b72424a583875335641566b59654b632d727137543143317269794b6a33374a6b5931464a45335a731f425a35713051426e3666464c685a725a6238626c42627662344176357349704b7339536e52395f6f4a59491f30",
    "plaintextUtf8": "hello 你好",
    "sealedBase64": "AAECAwQFBgcICQoLWkxsVqWq1nMF9E60mH6Aj39a4OHOcQiaomRNIw=="
  },
  "infoLabelsRoot": {
    "R_proto": [
      "index-enc",
      "frag-genesis",
      "frag|<seq>|<prevCid>",
      "pending-enc（Android，既有）"
    ],
    "R_db": [
      "beamio-chat-local-root|v1|…（输入为 P）",
      "beamio-chat-local-db|salt|v1 与 beamio-chat-local-db|v1|…",
      "chat-local-idx-v1",
      "chat-local-id-v1"
    ]
  }
}

"""#
		),
		EmbeddedVector(
			file: "identity-native-keys-vectors.v1.json",
			sha256: "c34a4a2129c6880dfb8d843bf4145572cb15e074fec98867dfde477136e9063b",
			provenance: "chat-sdk-android @ 7e23db3:spec/identity-native-keys-vectors.v1.json",
			text: #"""
{
  "spec": "spec v1.1- §25.19.2、§25.19.3（identity.native-keys.v1），第十八批：字段位置、I-3、I-4",
  "status": "能力位 identity.native-keys.v1 仍未声明。两端都通过全部用例并实现就绪回报后，才可加入 hello（12.3）。",
  "note": "合成数据。请求校验与响应形状；就绪语义取决于原生存储，见 readyVariants。",
  "fieldPlacement": {
    "provisionIdentity": "payload 平铺：{eoa, pgpPublicKeyArmored, ownRouteArmoredPublicKey, nodes}",
    "init": "payload.identity 嵌套：{identity: {eoa, pgpPublicKeyArmored, ownRouteArmoredPublicKey}, conetRpcUrl, chainId, nodes, ...}。公开字段不得放在 payload 顶层。",
    "basis": "J587 口径（Peter 2026-12-07 裁定）：init 不读取请求中的账户字段，当前账户按 pwaWalletSync 助记词派生；provisionIdentity 两端均读取 payload 平铺字段。"
  },
  "forbiddenKeysCaseInsensitive": [
    "privatekeyhex",
    "walletprivatekey",
    "privatekeyarmor",
    "pgpprivatekeyarmored",
    "pgppassphrase",
    "mnemonic"
  ],
  "valueShapeRules": [
    "0. 规范化 N（仅用于检测，原值不改写）：先做 Unicode NFKD（分解，使组合符号与基字符分离；全角与兼容字符映射为 ASCII），再删除字符集 S 中的所有字符，再删除 Unicode 通用类别为 Mn、Me、Cf 的全部字符。64 位十六进制的前缀 0x 与 0X 同样计入。",
    "0a. 键名白名单：规范化之后键名只允许 ASCII 字母、数字与下划线，且原始键名必须等于规范化结果；否则 bad_identity。",
    "1. 任一层级的字符串值，规范化后含子串 PRIVATEKEYBLOCK（即 PRIVATE KEY BLOCK 去掉空白后），即拒绝（不分键名；payload.nodes 之内同样适用）。",
    "2. 任一层级的字符串值，规范化后整体匹配 ^(0[xX])?[0-9a-fA-F]{64}$，即拒绝。唯一例外：payload 顶层键 nodes（精确字符串 nodes，未规范化）的值及其子树。payload.identity.nodes、payload.extra.nodes 等其它位置的 nodes 键不是例外。",
    "3. 多行字符串经规范化后仍是完整的长字符串，不会整体匹配规则 2（例如多行 PGP 公钥块）。",
    "4. 禁止键名在规范化并不区分大小写后，在整个 payload 中递归检查，payload.nodes 之内同样适用。",
    "5. 检查顺序：键名，然后 PRIVATEKEYBLOCK，然后 64 位十六进制。对象值与数组元素同样递归。拒绝时只记录字段名，不记录值。"
  ],
  "requestCases": [
    {
      "name": "accept-provision-public-only",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ]
      },
      "expect": {
        "ok": true
      }
    },
    {
      "name": "reject-provision-private-key-hex",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "identity": {
          "privateKeyHex": "1111111111111111111111111111111111111111111111111111111111111111"
        }
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "privateKeyHex"
      }
    },
    {
      "name": "reject-provision-wallet-private-key",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "walletPrivateKey": "0x1111111111111111111111111111111111111111111111111111111111111111"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "walletPrivateKey"
      }
    },
    {
      "name": "reject-provision-pgp-private-armor",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "pgpPrivateKeyArmored": "-----BEGIN PGP PRIVATE KEY BLOCK-----"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "pgpPrivateKeyArmored"
      }
    },
    {
      "name": "reject-provision-pgp-passphrase",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "pgpPassphrase": "x"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "pgpPassphrase"
      }
    },
    {
      "name": "reject-provision-mnemonic",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "mnemonic": "w1 w2 w3"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "mnemonic"
      }
    },
    {
      "name": "reject-provision-missing-eoa",
      "command": "provisionIdentity",
      "input": {
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": []
      },
      "expect": {
        "ok": false,
        "error": "missing_identity"
      }
    },
    {
      "name": "reject-provision-bad-eoa-case",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581C72B8C7D0DE85FF22CF3AE178AE813957AA",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ]
      },
      "expect": {
        "ok": false,
        "error": "bad_identity"
      }
    },
    {
      "name": "reject-provision-bad-eoa-length",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x1234",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ]
      },
      "expect": {
        "ok": false,
        "error": "bad_identity"
      }
    },
    {
      "name": "reject-provision-pgp-public-not-armored",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "not armored",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ]
      },
      "expect": {
        "ok": false,
        "error": "bad_identity"
      }
    },
    {
      "name": "accept-init-identity-nested",
      "command": "init",
      "input": {
        "identity": {
          "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
          "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
          "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----"
        },
        "conetRpcUrl": "https://rpc.test.invalid",
        "chainId": 224422,
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ]
      },
      "precondition": {
        "sessionAccount": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "nativeState": "has_key_readback_ok"
      },
      "expect": {
        "ok": true,
        "ready": true,
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
      }
    },
    {
      "name": "reject-init-top-level-public-fields",
      "command": "init",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ]
      },
      "precondition": {
        "sessionAccount": null,
        "nativeState": "no_key"
      },
      "expect": {
        "ok": false,
        "error": "not_ready"
      }
    },
    {
      "name": "reject-init-private-key-in-identity",
      "command": "init",
      "input": {
        "identity": {
          "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
          "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
          "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
          "privateKeyHex": "1111111111111111111111111111111111111111111111111111111111111111"
        },
        "conetRpcUrl": "https://rpc.test.invalid",
        "chainId": 224422,
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ]
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "privateKeyHex"
      }
    },
    {
      "name": "reject-key-case-insensitive",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "PrivateKeyHex": "1111111111111111111111111111111111111111111111111111111111111111"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "PrivateKeyHex"
      }
    },
    {
      "name": "reject-private-block-in-value",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "note": "-----BEGIN PGP PRIVATE KEY BLOCK-----\nx"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "note"
      }
    },
    {
      "name": "reject-hex64-value-shape",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "memo": "0xabababababababababababababababababababababababababababababababab"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "memo"
      }
    },
    {
      "name": "reject-hex64-in-nonnode-array",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "extra": [
          {
            "tag": "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
          }
        ]
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "tag"
      }
    },
    {
      "name": "reject-hex64-in-identity-extra",
      "command": "init",
      "input": {
        "identity": {
          "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
          "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
          "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
          "hint": "0xefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef"
        },
        "conetRpcUrl": "https://rpc.test.invalid",
        "chainId": 224422,
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ]
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "hint"
      }
    },
    {
      "name": "reject-private-block-under-nodes",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1",
            "armoredPublicKey": "-----BEGIN PGP PRIVATE KEY BLOCK-----\nx"
          }
        ]
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "armoredPublicKey"
      }
    },
    {
      "name": "reject-forbidden-key-under-nodes",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1",
            "privateKeyHex": "1111111111111111111111111111111111111111111111111111111111111111"
          }
        ]
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "privateKeyHex"
      }
    },
    {
      "name": "reject-hex64-under-nested-nodes-in-identity",
      "command": "init",
      "input": {
        "identity": {
          "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
          "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
          "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
          "nodes": {
            "x": "0x1212121212121212121212121212121212121212121212121212121212121212"
          }
        },
        "conetRpcUrl": "https://rpc.test.invalid",
        "chainId": 224422,
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ]
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "x"
      }
    },
    {
      "name": "reject-hex64-under-nested-nodes-in-extra",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "extra": {
          "nodes": {
            "x": "abababababababababababababababababababababababababababababababab"
          }
        }
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "x"
      }
    },
    {
      "name": "reject-hex64-bom-prefix",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "memo": "﻿abababababababababababababababababababababababababababababababab"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "memo"
      }
    },
    {
      "name": "reject-hex64-bom-prefix-0x",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "memo": "﻿0xabababababababababababababababababababababababababababababababab"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "memo"
      }
    },
    {
      "name": "reject-hex64-nbsp-suffix",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "memo": "abababababababababababababababababababababababababababababababab "
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "memo"
      }
    },
    {
      "name": "reject-hex64-line-separator-prefix",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "memo": " 0xabababababababababababababababababababababababababababababababab"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "memo"
      }
    },
    {
      "name": "reject-hex64-vertical-tab",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "memo": "\u000babababababababababababababababababababababababababababababababab"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "memo"
      }
    },
    {
      "name": "reject-hex64-zero-width-inside",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "memo": "abababababababababababababababab​abababababababababababababababab"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "memo"
      }
    },
    {
      "name": "accept-63hex-with-bom",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "memo": "﻿abababababababababababababababababababababababababababababababa"
      },
      "expect": {
        "ok": true
      }
    },
    {
      "name": "accept-65hex-with-bom",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "memo": "﻿ababababababababababababababababababababababababababababababababa"
      },
      "expect": {
        "ok": true
      }
    },
    {
      "name": "reject-private-block-zero-width",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "note": "PRIVATE​KEY BLOCK"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "note"
      }
    },
    {
      "name": "reject-forbidden-key-zero-width",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "privateKey​Hex": "1111111111111111111111111111111111111111111111111111111111111111"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "privateKey​Hex"
      }
    },
    {
      "name": "reject-hex64-fullwidth-0x",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "memo": "０Ｘabababababababababababababababababababababababababababababababab"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "memo"
      }
    },
    {
      "name": "reject-hex64-fullwidth-digits",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "memo": "００００００００００００００００００００００００００００００００００００００００００００００００００００００００００００００００"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "memo"
      }
    },
    {
      "name": "reject-hex64-uppercase-0X-prefix",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "memo": "0Xabababababababababababababababababababababababababababababababab"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "memo"
      }
    },
    {
      "name": "reject-key-fullwidth-forbidden",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "ｐrivateKeyHex": "1111111111111111111111111111111111111111111111111111111111111111"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "ｐrivateKeyHex"
      }
    },
    {
      "name": "reject-eoa-uppercase-0X-prefix",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0X39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ]
      },
      "expect": {
        "ok": false,
        "error": "bad_identity"
      }
    },
    {
      "name": "reject-eoa-with-bom",
      "command": "provisionIdentity",
      "input": {
        "eoa": "﻿0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ]
      },
      "expect": {
        "ok": false,
        "error": "bad_identity"
      }
    },
    {
      "name": "reject-eoa-fullwidth",
      "command": "provisionIdentity",
      "input": {
        "eoa": "０x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ]
      },
      "expect": {
        "ok": false,
        "error": "bad_identity"
      }
    },
    {
      "name": "reject-pgp-public-with-bom",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "﻿-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ]
      },
      "expect": {
        "ok": false,
        "error": "bad_identity"
      }
    },
    {
      "name": "reject-pgp-public-zero-width-header",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC​ KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ]
      },
      "expect": {
        "ok": false,
        "error": "bad_identity"
      }
    },
    {
      "name": "reject-hex64-combining-acute",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "memo": "abababababababababababababababab́abababababababababababababababab"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "memo"
      }
    },
    {
      "name": "reject-hex64-lrm-inside",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "memo": "abababababababababababababababab‎abababababababababababababababab"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "memo"
      }
    },
    {
      "name": "reject-hex64-rlo-prefix",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "memo": "‮0xabababababababababababababababababababababababababababababababab"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "memo"
      }
    },
    {
      "name": "reject-hex64-variation-selector",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "memo": "abababababababababababababababab️abababababababababababababababab"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "memo"
      }
    },
    {
      "name": "reject-private-block-combining",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "note": "PRIVATÉ KEY BLOCK"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "note"
      }
    },
    {
      "name": "reject-private-block-precomposed",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "note": "PRIVATÉ KEY BLOCK"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "note"
      }
    },
    {
      "name": "reject-forbidden-key-cf",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "privateKey‎Hex": "1111111111111111111111111111111111111111111111111111111111111111"
      },
      "expect": {
        "ok": false,
        "error": "key_over_bridge_refused",
        "field": "privateKey‎Hex"
      }
    },
    {
      "name": "reject-key-hyphen",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "memo-1": "x"
      },
      "expect": {
        "ok": false,
        "error": "bad_identity",
        "field": "memo-1"
      }
    },
    {
      "name": "reject-key-noncanonical-combining",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "memó": "x"
      },
      "expect": {
        "ok": false,
        "error": "bad_identity",
        "field": "memó"
      }
    },
    {
      "name": "accept-key-underscore",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1"
          }
        ],
        "memo_1": "x"
      },
      "expect": {
        "ok": true
      }
    },
    {
      "name": "accept-nodes-public-fields-realistic",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "ip_addr": "192.0.2.10",
            "domain": "node-test.invalid",
            "region": "test-region",
            "armoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3\n=ABCD\n-----END PGP PUBLIC KEY BLOCK-----"
          }
        ]
      },
      "expect": {
        "ok": true
      }
    },
    {
      "name": "accept-nodes-bytes32-future-field",
      "command": "provisionIdentity",
      "input": {
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa",
        "pgpPublicKeyArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ONLY-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "ownRouteArmoredPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST-ROUTE-SYNTHETIC\n-----END PGP PUBLIC KEY BLOCK-----",
        "nodes": [
          {
            "region": "test",
            "ip_addr": "192.0.2.1",
            "specHash": "0xabababababababababababababababababababababababababababababababab",
            "nodeId": "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
          }
        ]
      },
      "expect": {
        "ok": true
      }
    }
  ],
  "responseShape": {
    "allowedKeys": [
      "ready",
      "eoa"
    ],
    "ackEnvelope": {
      "type": "ack",
      "reqId": "number",
      "ok": "boolean",
      "error": "string (optional)"
    },
    "notes": "ok 属于 ack 信封（type、reqId、ok、error）。allowedKeys 只约束应答体（result 对象）：只允许 ready 与 eoa。应答体不得含任何私钥、助记词、armor、口令、派生值。"
  },
  "readyVariants": [
    {
      "nativeState": "has_key_readback_ok",
      "expect": {
        "ready": true,
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
      }
    },
    {
      "nativeState": "no_key",
      "expect": {
        "ready": false,
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
      }
    },
    {
      "nativeState": "key_address_mismatch",
      "expect": {
        "ready": false,
        "eoa": "0x39581c72b8c7d0de85ff22cf3ae178ae813957aa"
      },
      "note": "原生记录的地址与请求的 eoa 不符：不得返回 ready=true（25.6 record_mismatch 的对应情形）"
    }
  ],
  "capabilityGating": [
    {
      "hello": "identity.native-keys.v1 present",
      "pwaPayload": "provisionIdentity 平铺公开字段；init 为 payload.identity 公开字段"
    },
    {
      "hello": "absent",
      "pwaPayload": "旧载荷，仅供未升级的壳；原生保持原有行为"
    }
  ]
}

"""#
		),
		EmbeddedVector(
			file: "identity-clear-g0-plan-b-vectors.v1.json",
			sha256: "3ef46719a27fb20245c3fad226efc2b7124ce944545fd12c2b43f2a983f1de3e",
			provenance: "chat-sdk-android @ 6b48bb05:spec/identity-clear-g0-plan-b-vectors.v1.json",
			text: #"""
{
  "file": "identity-clear-g0-plan-b-vectors.v1.json",
  "schema": "identity-clear-g0-plan-b-vectors.v1",
  "status": "final-pending-review",
  "generator": "none (written by hand, 2026-11-22; not derived from a script)",
  "basis": [
    "n/a",
    "PROTOCOL-g0-plan-b-cold-start-redo-2026-11-22.md",
    "n/a",
    "n/a",
    "gate-state-vectors.v2.json G0-CLR-PENDING / G0-CLR-NOPENDING (unchanged)"
  ],
  "harnessRules": [
    "phase：coldStart = 进程冷启动、首条命令之前的自动收尾；manualClear = 用户发 clearIdentity。",
    "state.marker：{kind:owned, eoa:X} = clear_pending 读取成功且绑定账户 X；{kind:unknown} = 读不出或无归属；{kind:noAccount} = 清除开始时无账户；{kind:absent} = 无标记。X、Y、Z 是三个不同的测试账户（公开测试值，非真实钱包）。",
    "state.currentAccount：当前账户（指针或签名者）；null = G0。",
    "state.otherAccountEntries：设备上存在 X 之外账户 Z 的钱包或聊天条目（页面副本、钱包条目、聊天库或收件箱之一）。",
    "state.readFailure：none，或 walletEnumeration、chatEnumeration、otherAccountProbe 之一，表示该次读取失败（不是'空'）。读失败一律按未知，不得当作'无他户条目'。",
    "state.xRemaining：X 的清除尚有剩余条目（清除被中断在最后两步之间或更早）。",
    "expect.deleted：本次实际删除的类别；[] 表示不删。'X.remaining' = 只能精确归属 X 的剩余清除条目，不含已发布副本、walletKey、助记词集合、他户条目。",
    "expect.writes：本次是否写入任何东西（含标记）。false 时所有字节不变。",
    "expect.marker：执行后的 clear_pending：kept、cleared、absent（本来就没有）。",
    "expect.outcome（coldStart）：finished 或 untouched；expect.answer（manualClear）：对页面的应答码（信封 error 或 ok）。",
    "expect.c3Rerun：续做时是否重跑恢复源检查 C.3；GB-06 为 false（PY.8 第 2 项）。Android 续做若重跑 (1a)-(1c) 更严，也允许，但结果只能比 expect 更保守（拒绝而不是多删）。",
    "P3 用例（GB-P3a、GB-P3b）：unregister_refused 带 reason:key_only 为信封 ok:false，reason 在顶层。"
  ],
  "cases": [
    {
      "id": "GB-01",
      "title": "G0（无当前账户）加 Owned X：用户手动 clearIdentity 不续做，答 clear_incomplete，不删不写，标记保留",
      "phase": "manualClear",
      "state": {
        "marker": {
          "kind": "owned",
          "eoa": "X"
        },
        "currentAccount": null,
        "otherAccountEntries": false,
        "readFailure": "none",
        "xRemaining": true
      },
      "expect": {
        "answer": "clear_incomplete",
        "deleted": [],
        "writes": false,
        "marker": "kept"
      }
    },
    {
      "id": "GB-02",
      "title": "冷启动加 Owned X、无他户条目、各项读取全部成功：自动收尾，只删能归属 X 的剩余条目，撤标记",
      "phase": "coldStart",
      "state": {
        "marker": {
          "kind": "owned",
          "eoa": "X"
        },
        "currentAccount": null,
        "otherAccountEntries": false,
        "readFailure": "none",
        "xRemaining": true
      },
      "expect": {
        "outcome": "finished",
        "deleted": [
          "X.remaining"
        ],
        "writes": true,
        "marker": "cleared",
        "otherAccountsUntouched": true
      }
    },
    {
      "id": "GB-03",
      "title": "冷启动加 Owned X、设备上有他户（Z）的钱包或聊天条目：不删不写，保留标记，下次再判",
      "phase": "coldStart",
      "state": {
        "marker": {
          "kind": "owned",
          "eoa": "X"
        },
        "currentAccount": null,
        "otherAccountEntries": true,
        "readFailure": "none",
        "xRemaining": true
      },
      "expect": {
        "outcome": "untouched",
        "deleted": [],
        "writes": false,
        "marker": "kept",
        "otherAccountsUntouched": true
      }
    },
    {
      "id": "GB-04a",
      "title": "冷启动加 Owned X、无他户条目，但钱包条目枚举读取失败：不删不写，保留标记",
      "phase": "coldStart",
      "state": {
        "marker": {
          "kind": "owned",
          "eoa": "X"
        },
        "currentAccount": null,
        "otherAccountEntries": false,
        "readFailure": "walletEnumeration",
        "xRemaining": true
      },
      "expect": {
        "outcome": "untouched",
        "deleted": [],
        "writes": false,
        "marker": "kept"
      }
    },
    {
      "id": "GB-04b",
      "title": "冷启动加 Owned X、无他户条目，但聊天或收件箱条目读取失败：不删不写，保留标记",
      "phase": "coldStart",
      "state": {
        "marker": {
          "kind": "owned",
          "eoa": "X"
        },
        "currentAccount": null,
        "otherAccountEntries": false,
        "readFailure": "chatEnumeration",
        "xRemaining": true
      },
      "expect": {
        "outcome": "untouched",
        "deleted": [],
        "writes": false,
        "marker": "kept"
      }
    },
    {
      "id": "GB-04c",
      "title": "冷启动加 Owned X，标记本身读取成功，但他户判定所需的任一读取失败：不推定无他户，不删不写，保留标记",
      "phase": "coldStart",
      "state": {
        "marker": {
          "kind": "owned",
          "eoa": "X"
        },
        "currentAccount": null,
        "otherAccountEntries": false,
        "readFailure": "otherAccountProbe",
        "xRemaining": true
      },
      "expect": {
        "outcome": "untouched",
        "deleted": [],
        "writes": false,
        "marker": "kept"
      }
    },
    {
      "id": "GB-05a",
      "title": "冷启动加 Unknown 标记（读不出或无归属）：不删不写，保留标记",
      "phase": "coldStart",
      "state": {
        "marker": {
          "kind": "unknown"
        },
        "currentAccount": null,
        "otherAccountEntries": false,
        "readFailure": "none",
        "xRemaining": true
      },
      "expect": {
        "outcome": "untouched",
        "deleted": [],
        "writes": false,
        "marker": "kept"
      }
    },
    {
      "id": "GB-05b",
      "title": "G0 加 Unknown 标记：手动 clearIdentity 答 clear_incomplete，不删不写，保留标记",
      "phase": "manualClear",
      "state": {
        "marker": {
          "kind": "unknown"
        },
        "currentAccount": null,
        "otherAccountEntries": false,
        "readFailure": "none",
        "xRemaining": true
      },
      "expect": {
        "answer": "clear_incomplete",
        "deleted": [],
        "writes": false,
        "marker": "kept"
      }
    },
    {
      "id": "GB-06",
      "title": "当前账户 = X 加 Owned X：手动 clearIdentity 按既有路径续做，不重跑 C.3，完成后答 ok，撤标记（后半、第 6 条）",
      "phase": "manualClear",
      "state": {
        "marker": {
          "kind": "owned",
          "eoa": "X"
        },
        "currentAccount": "X",
        "otherAccountEntries": false,
        "readFailure": "none",
        "xRemaining": true
      },
      "expect": {
        "answer": "ok",
        "deleted": [
          "X.remaining"
        ],
        "writes": true,
        "marker": "cleared",
        "c3Rerun": false
      }
    },
    {
      "id": "GB-07a",
      "title": "冷启动加 NoAccount 标记、无他户条目、读取全部成功：沿用既有规则收尾",
      "phase": "coldStart",
      "state": {
        "marker": {
          "kind": "noAccount"
        },
        "currentAccount": null,
        "otherAccountEntries": false,
        "readFailure": "none",
        "xRemaining": true
      },
      "expect": {
        "outcome": "finished",
        "deleted": [
          "X.remaining"
        ],
        "writes": true,
        "marker": "cleared",
        "otherAccountsUntouched": true
      }
    },
    {
      "id": "GB-07b",
      "title": "冷启动加 NoAccount 标记、有他户条目：同样受'可安全执行'约束，不删不写，保留标记",
      "phase": "coldStart",
      "state": {
        "marker": {
          "kind": "noAccount"
        },
        "currentAccount": null,
        "otherAccountEntries": true,
        "readFailure": "none",
        "xRemaining": true
      },
      "expect": {
        "outcome": "untouched",
        "deleted": [],
        "writes": false,
        "marker": "kept"
      }
    },
    {
      "id": "GB-08",
      "title": "当前账户 = Y（Y ≠ X）加 Owned X：先跑 Y 自己的全部检查；通过也只答 clear_incomplete，X 与 Y 的数据、指针、标记字节都不变（第 1 条，保留）",
      "phase": "manualClear",
      "state": {
        "marker": {
          "kind": "owned",
          "eoa": "X"
        },
        "currentAccount": "Y",
        "otherAccountEntries": false,
        "readFailure": "none",
        "xRemaining": true
      },
      "expect": {
        "answer": "clear_incomplete",
        "deleted": [],
        "writes": false,
        "marker": "kept",
        "afterYChecksPass": true
      }
    },
    {
      "id": "GB-P3a",
      "title": "P3：清除完成（标记已撤）后，PWA 重新下发，当前账户有保留的已发布副本（只有私钥一类）：再次 clearIdentity 答 unregister_refused，reason 为 key_only，不删任何东西，key-only 清除边界不放宽",
      "phase": "manualClear",
      "state": {
        "marker": {
          "kind": "absent"
        },
        "currentAccount": "X",
        "otherAccountEntries": false,
        "readFailure": "none",
        "xRemaining": true,
        "publishedCopiesKept": true,
        "keyOnly": true
      },
      "expect": {
        "answer": "unregister_refused",
        "reason": "key_only",
        "deleted": [],
        "writes": false,
        "marker": "absent"
      }
    },
    {
      "id": "GB-P3b",
      "title": "P3：清除完成后设备回到 G0 且无标记：clearIdentity 在门控处答 no_key，不删不写（gate-state G0-CLR-NOPENDING，不变）",
      "phase": "manualClear",
      "state": {
        "marker": {
          "kind": "absent"
        },
        "currentAccount": null,
        "otherAccountEntries": false,
        "readFailure": "none",
        "xRemaining": true,
        "publishedCopiesKept": true
      },
      "expect": {
        "answer": "no_key",
        "deleted": [],
        "writes": false,
        "marker": "absent"
      }
    }
  ],
  "supersedes": "item 3 (G0 resume of the recorded account). Items 1 and 2 stay (GB-08)."
}

"""#
		),
		EmbeddedVector(
			file: "pgp-native-interop-vectors.v1.json",
			sha256: "55d19a4c0ce739b38a2273c6e168811b7d82eb57bbefd01c30404748136ee529",
			provenance: "chat-sdk-android @ 6b48bb05:spec/pgp-native-interop-vectors.v1.json",
			text: #"""
{
 "file": "pgp-native-interop-vectors.v1.json",
 "purpose": "X-19 interop export for the Android SDK (bcpg 1.87). Bidirectional: iOS (gopenpgp v3.5.2) <-> Android (bcpg) <-> PWA (openpgp.js 6.3.0).",
 "generator": "gen-native-pgp/gen-native-pgp-vectors.mjs: gopenpgp v3.5.2 (Go program gen-native-pgp/go, deterministic) and openpgp.js 6.3.0 (deterministic shim detpgp.mjs)",
 "versions": {
  "gopenpgp": "v3.5.2 (Go module github.com/ProtonMail/gopenpgp/v3 v3.5.2; go.sum in gen-native-pgp/go)",
  "openpgpjs": "6.3.0",
  "x19GoSourceSha256": "e82f532c8a191bfbac584dbf486e927d835b66dfd0851b726a20298204b44480",
  "generatorNote": "x19GoSourceSha256 = sha256 of gen-native-pgp/go/main.go"
 },
 "testKeyNote": "SYNTHETIC test keys only (curve25519Legacy, no passphrase), generated deterministically from fixed labels (gen-native-pgp). User IDs marked synthetic. Not used for any account. Not for production.",
 "keys": {
  "recipient": {
   "publicArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nxjMEaVW5ABYJKwYBBAHaRw8BAQdAhM5DOOJOSMXo+8eXGEsERdSJaqpnX8VOOjcj\nh2bl22zNP3N5bnRoZXRpYyByZWNpcGllbnQgYSA8c3ludGhldGljLXJlY2lwaWVu\ndC1hQHN5bnRoZXRpYy5pbnZhbGlkPsK/BBMWCABxBYJpVbkAAwsJBwkQeF+6h8DZ\ncAg1FAAAAAAAHAAQc2FsdEBub3RhdGlvbnMub3BlbnBncGpzLm9yZ6ZvEXHYcfAh\nn6DzKMdTCWgCFQgDFgACAhkBApsDAh4BFiEEWDMC++CT9oBhJp0IeF+6h8DZcAgA\nAFRAAPwJi7CPybd1A/DSjmbpMWJJyRft+B5RVoOKoUe4hrvsmAEA6fuLWsoDUkv/\nihsOjwU6Ylz72PmalP6XcHidEYu7LwfOOARpVbkAEgorBgEEAZdVAQUBAQdATLMt\n64Xj8zw+HHhIWh4wp77o8jOD77fN8q63Ps21by8DAQoJwq4EGBYIAGAFgmlVuQAJ\nEHhfuofA2XAINRQAAAAAABwAEHNhbHRAbm90YXRpb25zLm9wZW5wZ3Bqcy5vcmf0\n4ZpTHaJtAT35hgRFofJoApsMFiEEWDMC++CT9oBhJp0IeF+6h8DZcAgAAN+OAP9P\nWcPY0CyZl61yjybfB0j3Q7NQp0PULjGYqkcuHbioUQD/df+zAitEyW5D69qVbK4E\nrMYHqDx81hqnUEZQmlt4FQM=\n=bVYZ\n-----END PGP PUBLIC KEY BLOCK-----",
   "privateArmored": "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nxVgEaVW5ABYJKwYBBAHaRw8BAQdAhM5DOOJOSMXo+8eXGEsERdSJaqpnX8VOOjcj\nh2bl22wAAP0T+fzCcB2zikLC4vy5GDgUX0xS1ZUzWygf3L1tUiTZYRCCzT9zeW50\naGV0aWMgcmVjaXBpZW50IGEgPHN5bnRoZXRpYy1yZWNpcGllbnQtYUBzeW50aGV0\naWMuaW52YWxpZD7CvwQTFggAcQWCaVW5AAMLCQcJEHhfuofA2XAINRQAAAAAABwA\nEHNhbHRAbm90YXRpb25zLm9wZW5wZ3Bqcy5vcmembxFx2HHwIZ+g8yjHUwloAhUI\nAxYAAgIZAQKbAwIeARYhBFgzAvvgk/aAYSadCHhfuofA2XAIAABUQAD8CYuwj8m3\ndQPw0o5m6TFiSckX7fgeUVaDiqFHuIa77JgBAOn7i1rKA1JL/4obDo8FOmJc+9j5\nmpT+l3B4nRGLuy8Hx10EaVW5ABIKKwYBBAGXVQEFAQEHQEyzLeuF4/M8Phx4SFoe\nMKe+6PIzg++3zfKutz7NtW8vAwEKCQAA/1/T51bxqE+W+4OyKIl34gM9QTG5Pl73\niacrQoI1gbbgEY/CrgQYFggAYAWCaVW5AAkQeF+6h8DZcAg1FAAAAAAAHAAQc2Fs\ndEBub3RhdGlvbnMub3BlbnBncGpzLm9yZ/ThmlMdom0BPfmGBEWh8mgCmwwWIQRY\nMwL74JP2gGEmnQh4X7qHwNlwCAAA344A/09Zw9jQLJmXrXKPJt8HSPdDs1CnQ9Qu\nMZiqRy4duKhRAP91/7MCK0TJbkPr2pVsrgSsxgeoPHzWGqdQRlCaW3gVAw==\n=Aplm\n-----END PGP PRIVATE KEY BLOCK-----"
  },
  "signer": {
   "publicArmored": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nxjMEaVW5ABYJKwYBBAHaRw8BAQdAmy9zhPaxhrWp9xv2WtOZHOU9+l2HeMGJdege\n0Mz39UrNOXN5bnRoZXRpYyBzaWduZXIgYiA8c3ludGhldGljLXNpZ25lci1iQHN5\nbnRoZXRpYy5pbnZhbGlkPsK/BBMWCABxBYJpVbkAAwsJBwkQm53HTfGFQsU1FAAA\nAAAAHAAQc2FsdEBub3RhdGlvbnMub3BlbnBncGpzLm9yZ3y3mn97xvRLvmoiBLnU\nTB4CFQgDFgACAhkBApsDAh4BFiEEP9O5hhjYwDKPWURIm53HTfGFQsUAAHAcAP41\n1XYX3DuZ6AY3JHMAtWP3QS6OVyqbNHiRMD8Y8veIlAD7BnysqlEw/JK7RqVpzzSb\njFmK/1jfCdFekQPPTc+BAAzOOARpVbkAEgorBgEEAZdVAQUBAQdATfvGoPD5vjWS\nbF2rK9VS1yk/kNxNpOln7sjyM69nQREDAQoJwq4EGBYIAGAFgmlVuQAJEJudx03x\nhULFNRQAAAAAABwAEHNhbHRAbm90YXRpb25zLm9wZW5wZ3Bqcy5vcmf6Y5wze5xZ\nuxnELN27fQd9ApsMFiEEP9O5hhjYwDKPWURIm53HTfGFQsUAAHWdAQChhhBTy/xi\n1XGFOj88GNX0ahiegPXVVhmjrR8ulhcrTwEAv7sHr0uJ3inIR7JTTvKvTHfiH2Yg\nFKuLD0OQyOJDBAg=\n=6v2N\n-----END PGP PUBLIC KEY BLOCK-----",
   "privateArmored": "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nxVgEaVW5ABYJKwYBBAHaRw8BAQdAmy9zhPaxhrWp9xv2WtOZHOU9+l2HeMGJdege\n0Mz39UoAAQD1005Dfeoz1dECg7H4HCvh6eM3MuacHfoYNKtDLAVWRQ/EzTlzeW50\naGV0aWMgc2lnbmVyIGIgPHN5bnRoZXRpYy1zaWduZXItYkBzeW50aGV0aWMuaW52\nYWxpZD7CvwQTFggAcQWCaVW5AAMLCQcJEJudx03xhULFNRQAAAAAABwAEHNhbHRA\nbm90YXRpb25zLm9wZW5wZ3Bqcy5vcmd8t5p/e8b0S75qIgS51EweAhUIAxYAAgIZ\nAQKbAwIeARYhBD/TuYYY2MAyj1lESJudx03xhULFAABwHAD+NdV2F9w7megGNyRz\nALVj90EujlcqmzR4kTA/GPL3iJQA+wZ8rKpRMPySu0alac80m4xZiv9Y3wnRXpED\nz03PgQAMx10EaVW5ABIKKwYBBAGXVQEFAQEHQE37xqDw+b41kmxdqyvVUtcpP5Dc\nTaTpZ+7I8jOvZ0ERAwEKCQAA/11KUbqpnBI3dtMVrGcYNtIw4JWBp5z6D6Ygh/4r\nha3YEMLCrgQYFggAYAWCaVW5AAkQm53HTfGFQsU1FAAAAAAAHAAQc2FsdEBub3Rh\ndGlvbnMub3BlbnBncGpzLm9yZ/pjnDN7nFm7GcQs3bt9B30CmwwWIQQ/07mGGNjA\nMo9ZREibncdN8YVCxQAAdZ0BAKGGEFPL/GLVcYU6PzwY1fRqGJ6A9dVWGaOtHy6W\nFytPAQC/uwevS4neKchHslNO8q9Md+IfZiAUq4sPQ5DI4kMECA==\n=H7c0\n-----END PGP PRIVATE KEY BLOCK-----"
  }
 },
 "gopenpgpEncryptedToAndroid": [
  {
   "id": "GO-E1",
   "plaintext": "synthetic interop v1 plaintext",
   "ciphertextArmored": "-----BEGIN PGP MESSAGE-----\n\nwV4D5kfqgGMIzMESAQdA47SBKvlXctD4+fQsAoe0V7BoJXLBr1vL5ZmuuDHCA3cw\nnsgwHDlVNlTL6l0v17u5yb4WFQn+GeLOBI2/CudSM6Ge8/TqxcwQOWyKFeLLXtWB\n0k8BVYRXeWEHmiCZuvK3gbDfFE86X58bKgLScovrTYBvj+07qjM9IP9n4BuIdlog\n74fSdGjSpWTFGaQjhhuA9SKX2hnIk+VsiqSuFBsKBO5+\n=2o8P\n-----END PGP MESSAGE-----",
   "decryptWith": "recipient.privateArmored",
   "expect": {
    "decrypt": "ok",
    "plaintextEqual": true
   }
  },
  {
   "id": "GO-E2",
   "plaintext": "synthetic interop v2: line one\nline two, 中文一行",
   "ciphertextArmored": "-----BEGIN PGP MESSAGE-----\n\nwV4D5kfqgGMIzMESAQdAbnk40bNn2jKff5HB09ihtvg5JxnO0CnEcwPYDz+TOXcw\ngm8i1BFnxc3QqJy69hr2VX3uZyxxmncKIhu4EOl3bkkcf2u5b1Y5mNDjFVP84rhs\n0mYBQAugCEtDoo0IrCKb/OnzOgJ6M6ioHvFjYQX4Be90hcew5tXsLroLf9dDItxd\nO+e6H/SPf1TY0OpL8lSAA5qa4so2QQpiphzP5fSHFDS5u2bmQdTbt6fd87dx0XBx\n6WGyh+9EGR4=\n=C3FF\n-----END PGP MESSAGE-----",
   "decryptWith": "recipient.privateArmored",
   "expect": {
    "decrypt": "ok",
    "plaintextEqual": true
   }
  }
 ],
 "gopenpgpDetachedSignaturesToAndroid": [
  {
   "id": "GO-S1",
   "plaintext": "synthetic interop v1 plaintext",
   "detachedSignatureArmored": "-----BEGIN PGP SIGNATURE-----\n\nwqsEABYIAF0FgmlVuQAJEJudx03xhULFNRQAAAAAABwAEHNhbHRAbm90YXRpb25z\nLm9wZW5wZ3Bqcy5vcmeXgjtwthUY4O9xvjgP16O+FiEEP9O5hhjYwDKPWURIm53H\nTfGFQsUAAIELAQCGzqVMXFC/0rh2bCUt19rxWDDwF5ASqv4rKTF/eN+suwEAjn86\nN34hzf8nbNJV7F+9rkVyG1m91dYOW6c1Q5QCYww=\n=C++H\n-----END PGP SIGNATURE-----",
   "verifyWith": "signer.publicArmored",
   "expect": {
    "verify": true
   }
  },
  {
   "id": "GO-S2",
   "plaintext": "synthetic interop v2: line one\nline two, 中文一行",
   "detachedSignatureArmored": "-----BEGIN PGP SIGNATURE-----\n\nwqsEABYIAF0FgmlVuQAJEJudx03xhULFNRQAAAAAABwAEHNhbHRAbm90YXRpb25z\nLm9wZW5wZ3Bqcy5vcmeb2VutNdkmXTcsF3lZ2pRmFiEEP9O5hhjYwDKPWURIm53H\nTfGFQsUAAAbdAQDhi72ugGAIvX0RwWfxdFnP3tSvVxlw7ihqCoodENhrjAEA9MQN\noxTWaTTjcG8zu2xDDsHaVrZbg6tU7d3/OY6exAY=\n=t9ZD\n-----END PGP SIGNATURE-----",
   "verifyWith": "signer.publicArmored",
   "expect": {
    "verify": true
   }
  },
  {
   "id": "GO-S-TAMPER",
   "plaintext": "synthetic interop v1 plaintextx",
   "detachedSignatureArmored": "-----BEGIN PGP SIGNATURE-----\n\nwqsEABYIAF0FgmlVuQAJEJudx03xhULFNRQAAAAAABwAEHNhbHRAbm90YXRpb25z\nLm9wZW5wZ3Bqcy5vcmeXgjtwthUY4O9xvjgP16O+FiEEP9O5hhjYwDKPWURIm53H\nTfGFQsUAAIELAQCGzqVMXFC/0rh2bCUt19rxWDDwF5ASqv4rKTF/eN+suwEAjn86\nN34hzf8nbNJV7F+9rkVyG1m91dYOW6c1Q5QCYww=\n=C++H\n-----END PGP SIGNATURE-----",
   "verifyWith": "signer.publicArmored",
   "expect": {
    "verify": false
   },
   "note": "tampered plaintext must not verify"
  }
 ],
 "openpgpjsToAndroid": [
  {
   "id": "JS-E1",
   "plaintext": "synthetic interop v1 plaintext",
   "ciphertextArmored": "-----BEGIN PGP MESSAGE-----\n\nwV4D5kfqgGMIzMESAQdA8TnQjSPD6eFzRkI1a9uRrqdNzDgBAmHQjTGyxytL\ndgEwHUzqLVhuUyh49IpJYXxUf6rSeFywNerTCGRe99Wgiem/W96uHMzjTGjg\nGPeMDjPp0sBbAcM0LTmjtimk1pOGOY5YoezHOjytX48VsZtFi+9X8hvJ4og/\nz1ESxgOlGgRCnMrPGxBlbvj2w4uc835gvuCLxH2WD7q0BDp4V5kMqUYtcBfF\nTV79i/wXeKSvsxFOBJGNHXVr7JavP5reO9ybSV7nDwmW1eslWtHt5QbSBeRB\n5aLbCgmdKbX5uHDzrHCC4eg+WLsPympe7+/2F5eEDGltRQpLRU7T7GDBQQnF\nDCdB6rDkD33jKMsCiTswnKqiTPl52H99BpB8baOwkp9+n7IpVx/1Kt0rwTdH\n/ztH5VqK+Jds4wf73XpIQioahUYKzswNcmAMIqcnU4s7hbKpL3BzvSkv633d\n26lN3iK+9pnNcoOaH9WcZQC5hB50ow==\n=w+VY\n-----END PGP MESSAGE-----\n",
   "detachedSignatureArmored": "-----BEGIN PGP SIGNATURE-----\n\nwrsEARYKAG0FgmlVuQAJEJudx03xhULFRRQAAAAAABwAIHNhbHRAbm90YXRp\nb25zLm9wZW5wZ3Bqcy5vcmfROHbkPMj3Tp9qWW6RZN+1EXxfcnIj5+6qAG6E\nZdMXjhYhBD/TuYYY2MAyj1lESJudx03xhULFAAAsDwD/TSe314Nxwq6XcD5d\nTzwQ0u74C80rbJm24BJ8yz7LLP8A/RoCakhFMWqak7T7L0i+Sk/vP6sOYu1e\nCtIxFQBgcvUC\n=4AkG\n-----END PGP SIGNATURE-----\n",
   "cleartextArmored": "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nsynthetic interop v1 plaintext\n-----BEGIN PGP SIGNATURE-----\n\nwrsEARYKAG0FgmlVuQAJEJudx03xhULFRRQAAAAAABwAIHNhbHRAbm90YXRp\nb25zLm9wZW5wZ3Bqcy5vcmdDcDjSyFbEMORD2mlI9mHtFn8C+0p4JHszRXv9\neU8C+xYhBD/TuYYY2MAyj1lESJudx03xhULFAABVIQD9GZWr54Pw783oW8Fs\nhaRihb36MY4fUNrnfLzFrcguzXkBAMmCCDgPrBNG8AQ0rpk1Q8UxBsDmROUZ\n06JMm5agqhsD\n=PcAj\n-----END PGP SIGNATURE-----\n",
   "decryptWith": "recipient.privateArmored",
   "verifyWith": "signer.publicArmored",
   "expect": {
    "decrypt": "ok",
    "plaintextEqual": true,
    "detachedVerify": true
   }
  },
  {
   "id": "JS-E2",
   "plaintext": "synthetic interop v2: line one\nline two, 中文一行",
   "ciphertextArmored": "-----BEGIN PGP MESSAGE-----\n\nwV4D5kfqgGMIzMESAQdAkeDVZ7gRq/y5wgHlF/2ryZMgnCM/9WgAHbVXhfOu\nDGswJOfFYs08Bun17HbyFWtoa3anCEpWko8KJLPdf12Vohkg1cMlXXQ9N5IY\n8Hu5p5SZ0sBzAQVfIh+Nf6WzDLYD4L+XtqW8SXdHd7SKsG/vl04Zn+7HgFH2\n9lzNZZaR1RE7iiCSkt8+z/rE5dmwve3yiXIJ5JU/AZoi/fvTO6ZD0sMD1TI0\noBaEwILqWNLzsndqs0zL74uLH3h1wD2wo1ii/4dJTyIKJJaOeEQVKByPjmYO\nzVHpA4spfinToynLS5KUYvGbW3TZSdIiZSRuXuXqWfdqD0Tt2KdCrQA5vxXA\nY5bRzctETWUU6f+dJMCrZmgsveG8qCFrg8mHeZL74Taaj59kfKsr3+9HKnfB\nZMIqngnwAYOfk/h2gbhVNqTU3y1AlTJz87GA2KX6dngB7YLN/BTCbT8gCpR9\n0Xdwdoh4V4QkW6kjIkX01fHiOOZA56VP8jh91XM3vyqhf8WJjFOeDfzocdFM\nuQ==\n=tqbO\n-----END PGP MESSAGE-----\n",
   "detachedSignatureArmored": "-----BEGIN PGP SIGNATURE-----\n\nwrsEARYKAG0FgmlVuQAJEJudx03xhULFRRQAAAAAABwAIHNhbHRAbm90YXRp\nb25zLm9wZW5wZ3Bqcy5vcmf5Fj/085JHe2iHPWwL6zl49kuxY0A5qE2mA7aq\nRJjY0BYhBD/TuYYY2MAyj1lESJudx03xhULFAAAvvQEAi255KJhVpkilwBCl\nbfr0hBpiTzrvGWVMtOk08gVzWroA/RHtFvwqb3UhTl0eNgfZ9ebZJqS/ZXY2\nLurtB0JN4FUI\n=hYk8\n-----END PGP SIGNATURE-----\n",
   "cleartextArmored": "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nsynthetic interop v2: line one\r\nline two, 中文一行\n-----BEGIN PGP SIGNATURE-----\n\nwrsEARYKAG0FgmlVuQAJEJudx03xhULFRRQAAAAAABwAIHNhbHRAbm90YXRp\nb25zLm9wZW5wZ3Bqcy5vcmdAQEo8Fc0lEMs5jaEDjYJZXccuRrZTzDn0S3q3\nF0lTmxYhBD/TuYYY2MAyj1lESJudx03xhULFAAA0MgEA3H0m21flJkmRp4qF\nzT+7HU0VQnkmIxyIMiEhjKNkYvMBANseDRosj/R9eTbjIlinoNWGK832abog\nD6AfAnA0LXoB\n=ZT7N\n-----END PGP SIGNATURE-----\n",
   "decryptWith": "recipient.privateArmored",
   "verifyWith": "signer.publicArmored",
   "expect": {
    "decrypt": "ok",
    "plaintextEqual": true,
    "detachedVerify": true
   }
  }
 ],
 "returnFormat": {
  "description": "Android to iOS (direction 2): Android encrypts with bcpg to the recipient public key, and signs with the signer key. Return a JSON array with these fields; iOS decrypts and verifies them.",
  "fields": [
   "id",
   "plaintext",
   "ciphertextArmored",
   "detachedSignatureArmored"
  ],
  "recipientPublicArmored": "keys.recipient.publicArmored",
  "signerPublicArmored": "keys.signer.publicArmored"
 }
}
"""#
		),
		EmbeddedVector(
			file: "passcode-tokens.v1.json",
			sha256: "d75035d03fb40d5a7b8b0c6ff60a899a258c03131e6ccc124228b48c6195bd0d",
			provenance: "beamio-UI @ 74c7e8f0:src/services/passcode/passcode-tokens.v1.json",
			text: #"""
{
  "spec": "v1.1 第十批采纳",
  "source": "统一口令界面规格第 8 节（PWA 草案），单位与缺失项由接口负责人补全",
  "units": "px 等同于 iOS pt 与 Android dp（@1x）。颜色为 #RRGGBB 或 #RRGGBBAA。",
  "color": {
    "bg": "#071126",
    "fg": "#FFFFFF",
    "fgMuted": "#FFFFFFBF",
    "accent": "#FFFFFF",
    "onAccent": "#071126",
    "danger": "#EF4444",
    "warn": "#FDE68A",
    "surface": "#FFFFFF1A",
    "border": "#FFFFFF26"
  },
  "font": {
    "title": {
      "size": 20,
      "weight": 600
    },
    "body": {
      "size": 14,
      "weight": 400
    },
    "caption": {
      "size": 12,
      "weight": 400
    }
  },
  "dot": {
    "size": 14,
    "gap": 12
  },
  "keypad": {
    "key": {
      "width": 72,
      "height": 72,
      "radius": 36
    },
    "grid": {
      "cols": 3,
      "rows": 4,
      "labels": [
        "1",
        "2",
        "3",
        "4",
        "5",
        "6",
        "7",
        "8",
        "9",
        "",
        "0",
        "delete"
      ]
    }
  },
  "radius": {
    "card": 24
  },
  "motion": {
    "shake": {
      "durationMs": 320,
      "amplitude": 8
    }
  },
  "touch": {
    "minTarget": 44
  },
  "contrast": {
    "checks": [
      {
        "name": "fg on bg",
        "ratio": 18.8,
        "min": 4.5
      },
      {
        "name": "fgMuted on bg",
        "ratio": 10.75,
        "min": 4.5
      },
      {
        "name": "warn on bg",
        "ratio": 15.09,
        "min": 4.5
      },
      {
        "name": "danger on bg",
        "ratio": 5,
        "min": 4.5
      },
      {
        "name": "onAccent on accent",
        "ratio": 18.8,
        "min": 4.5
      },
      {
        "name": "fg on surface",
        "ratio": 14.54,
        "min": 4.5
      }
    ],
    "note": "比值为计算值（WCAG 相对亮度），须 ≥ 4.5。fgMuted、surface 按透明度与背景混合后计算。"
  }
}

"""#
		),
		// 仅测试用：本条副本内的 pwaEventCases 含 P-01、P-02（PWA 事件用例）只供测试读取，不新增生产路径。Q-05 不在本文件内。
		EmbeddedVector(
			file: "pgp-migration-vectors.v1.json",
			sha256: "0e1814c96db11c9c2824f9f2f6cce4f919aaf0438aa6afe69c7ac84752c1c439",
			provenance: "chat-sdk-android @ 6012a48:spec/pgp-migration-vectors.v1.json",
			text: #"""
{
  "meta": {
    "file": "pgp-migration-vectors.v1.json",
    "harnessRules": [
      "AK-18 不种原生钥（§25.52Y.110 与本次裁定）：ctx.eoa 仅作标识，不种钥。原生钥只由 ctx.keys（AK-56）或 ctx.nativeKey === true（AK-60）种入。",
      "AK-56 符号名映射（§25.52Y.110 第 1 条）：a1、a2 映射为固定派生的测试专用 EOA 私钥（公开测试值，非真实钱包，两把不同）；占位 \"EOA\" 替换为 a1 的规范 W 形式；派生校验（derivationMismatch）不放宽。"
    ],
    "spec": "interface/spec.md §25.52X.2（r3kf；本文件的 newUser、本地三态与 init 向量以 §25.52X.2 为准）。其余批次的 spec 注见各组向量的 meta；§25.52H 为旧注（r3bb），不再作为本文件的依据。",
    "status": "final-pending-PM-gates",
    "generator": "gen-pgp-migration-vectors.mjs（r3bz）",
    "scope": "旧 PGP 私钥迁移（U5）。来源为 SDK 账户记录 L（只读）；目标为 N（每账户一条）；成功标记 M。只含状态与应答；不含密钥材料、armor、指纹全文、nonce 或签名输出。",
    "invariants": [
      "keygenCalls = 0：任何结果路径都不生成新 PGP 密钥（失败不自动换钥）",
      "bridgeKeyFields = 0：请求与事件都不含密钥字段；迁移入口不接收私钥参数",
      "每个请求最多一个结果事件（中断的运行不产生事件）",
      "L 在任何路径都不被删除、覆盖或修改（本版不清理 L）",
      "已有 N 且指纹 != F0：不覆盖、不删除，报 fingerprint_mismatch（failed）；N 指纹 == F0：幂等，不重写（r3at）",
      "已核验的 N（有 M）不被覆盖；与 L 不符时报 fingerprint_mismatch",
      "verify_unavailable 时不写入 N 或 M",
      "未在链上登记（读取为空）报 fingerprint_mismatch；读取失败报 chain_unavailable（r3av）",
      "注销：恢复源不满足时 unregister_refused 且不删除；通过后先删 M 后删 N，L 永不删除（r3av）"
    ],
    "fp": "fp 为合成指纹标签（A、B），不是真实指纹",
    "gates": {
      "G0": "no_key",
      "G1": "not_ready",
      "G2locked": "locked"
    },
    "eventFields": [
      "type",
      "reqId",
      "code",
      "fp"
    ],
    "eventCodes": [
      "ok",
      "already_verified",
      "none",
      "store_missing",
      "legacy_unreadable",
      "account_mismatch",
      "fingerprint_mismatch",
      "chain_unavailable",
      "write_failed",
      "reread_failed",
      "challenge_failed",
      "verify_unavailable"
    ],
    "requestFields": [
      "type",
      "reqId"
    ],
    "forbiddenKeys": [
      "privateKeyArmor",
      "pgpPrivateKeyArmored",
      "pgpPassphrase",
      "privateKeyHex",
      "walletPrivateKey",
      "mnemonic",
      "recoveryCode"
    ],
    "stateNotation": "L：SDK 账户记录是否存在（只读）；N：迁移目标指纹标签；M：成功标记指纹标签"
  },
  "cases": [
    {
      "id": "M-01",
      "title": "G0 无钥：返回 no_key，不读取",
      "group": "T-251",
      "given": {
        "gate": "G0",
        "L": null,
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "no_key",
            "event": null,
            "interrupted": false,
            "state": {
              "L": false,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "M-02",
      "title": "G1 有记录未 init：返回 not_ready，L 不变",
      "group": "T-251",
      "given": {
        "gate": "G1",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "not_ready",
            "event": null,
            "interrupted": false,
            "state": {
              "L": true,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "M-03",
      "title": "G2 锁定：返回 locked，L 不变",
      "group": "T-251",
      "given": {
        "gate": "G2locked",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "locked",
            "event": null,
            "interrupted": false,
            "state": {
              "L": true,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "M-04",
      "title": "运行中再次请求：返回 busy，不产生事件",
      "group": "T-251",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": null,
        "M": null,
        "busy": true
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "busy",
            "event": null,
            "interrupted": false,
            "state": {
              "L": true,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "R-01",
      "title": "请求含未知字段：bad_request，状态不变",
      "group": "T-251",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1",
            "note": "x"
          },
          "faults": {},
          "expect": {
            "ack": "bad_request",
            "fields": [
              "note"
            ],
            "event": null,
            "interrupted": false,
            "state": {
              "L": true,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "R-02",
      "title": "请求携带 PGP 私钥字段：key_over_bridge_refused，只记字段名（G0 下亦先于门控）",
      "group": "T-251",
      "given": {
        "gate": "G0",
        "L": null,
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1",
            "pgpPrivateKeyArmored": "x"
          },
          "faults": {},
          "expect": {
            "ack": "key_over_bridge_refused",
            "fields": [
              "pgpPrivateKeyArmored"
            ],
            "event": null,
            "interrupted": false,
            "state": {
              "L": false,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "M-05",
      "title": "无任何来源：none",
      "group": "T-252",
      "given": {
        "gate": "G2",
        "L": null,
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "ok",
            "event": "none",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": false,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "M-20",
      "title": "无 L，仅有未标记的 N：校验后补写 M，不删除 N",
      "group": "T-252",
      "given": {
        "gate": "G2",
        "L": null,
        "N": {
          "fp": "A"
        },
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "ok",
            "event": "ok",
            "fp": "A",
            "interrupted": false,
            "state": {
              "L": false,
              "N": "A",
              "M": "A"
            }
          }
        }
      ]
    },
    {
      "id": "M-21",
      "title": "有 M，但 N 与 L 都缺失：store_missing，M 保留",
      "group": "T-252",
      "given": {
        "gate": "G2",
        "L": null,
        "N": null,
        "M": {
          "fp": "A"
        },
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "ok",
            "event": "store_missing",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": false,
              "N": null,
              "M": "A"
            }
          }
        }
      ]
    },
    {
      "id": "M-22",
      "title": "无 L，N 与已核验的 M 指纹不一致：fingerprint_mismatch，全部保留",
      "group": "T-252",
      "given": {
        "gate": "G2",
        "L": null,
        "N": {
          "fp": "B"
        },
        "M": {
          "fp": "A"
        },
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "ok",
            "event": "fingerprint_mismatch",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": false,
              "N": "B",
              "M": "A"
            }
          }
        }
      ]
    },
    {
      "id": "M-06",
      "title": "成功路径：校验、写 N、重读、挑战、写 M；L 保留不改",
      "group": "T-253",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "ok",
            "event": "ok",
            "fp": "A",
            "interrupted": false,
            "state": {
              "L": true,
              "N": "A",
              "M": "A"
            }
          }
        }
      ]
    },
    {
      "id": "M-16",
      "title": "成功后重跑：already_verified，L 仍保留",
      "group": "T-253",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "ok",
            "event": "ok",
            "fp": "A",
            "interrupted": false,
            "state": {
              "L": true,
              "N": "A",
              "M": "A"
            }
          }
        },
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "ok",
            "event": "already_verified",
            "fp": "A",
            "interrupted": false,
            "state": {
              "L": true,
              "N": "A",
              "M": "A"
            }
          }
        }
      ]
    },
    {
      "id": "M-25",
      "title": "M 存在但 N 缺失且 L 存在：清除 M，重新迁移",
      "group": "T-253",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": null,
        "M": {
          "fp": "A"
        },
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "ok",
            "event": "ok",
            "fp": "A",
            "interrupted": false,
            "state": {
              "L": true,
              "N": "A",
              "M": "A"
            }
          }
        }
      ]
    },
    {
      "id": "M-17",
      "title": "已核验且 L 不存在：already_verified",
      "group": "T-253",
      "given": {
        "gate": "G2",
        "L": null,
        "N": {
          "fp": "A"
        },
        "M": {
          "fp": "A"
        },
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "ok",
            "event": "already_verified",
            "fp": "A",
            "interrupted": false,
            "state": {
              "L": false,
              "N": "A",
              "M": "A"
            }
          }
        }
      ]
    },
    {
      "id": "M-31",
      "title": "未核验的 N 与 L 不符（指纹 != F0）：不覆盖，不删除，fingerprint_mismatch（r3at）",
      "group": "T-254",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "B",
          "pubFp": "B",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": {
          "fp": "A"
        },
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "ok",
            "event": "fingerprint_mismatch",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": true,
              "N": "A",
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "M-32",
      "title": "未核验的 N 与 L 同指纹（F0）：幂等，不重写 N，继续核验并写 M（r3at）",
      "group": "T-255",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": {
          "fp": "A"
        },
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "ok",
            "event": "ok",
            "fp": "A",
            "interrupted": false,
            "state": {
              "L": true,
              "N": "A",
              "M": "A"
            }
          }
        }
      ]
    },
    {
      "id": "M-30",
      "title": "已核验的 N 与 L 不符：fingerprint_mismatch，N、M、L 全部保留",
      "group": "T-254",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "B",
          "pubFp": "B",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": {
          "fp": "A"
        },
        "M": {
          "fp": "A"
        },
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "ok",
            "event": "fingerprint_mismatch",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": true,
              "N": "A",
              "M": "A"
            }
          }
        }
      ]
    },
    {
      "id": "M-07",
      "title": "本地指纹与原公钥不符：fingerprint_mismatch，L 保留，不写 N",
      "group": "T-254",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "B",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "ok",
            "event": "fingerprint_mismatch",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": true,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "M-08",
      "title": "链上登记指纹不符：fingerprint_mismatch，L 保留",
      "group": "T-254",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {
            "chain": "mismatch"
          },
          "expect": {
            "ack": "ok",
            "event": "fingerprint_mismatch",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": true,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "M-09",
      "title": "链上不可达：chain_unavailable，L 保留，可重试",
      "group": "T-254",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {
            "chain": "unavailable"
          },
          "expect": {
            "ack": "ok",
            "event": "chain_unavailable",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": true,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "M-10",
      "title": "写入 N 失败：write_failed，N 保持原样（无），L 保留",
      "group": "T-254",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {
            "writeN": true
          },
          "expect": {
            "ack": "ok",
            "event": "write_failed",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": true,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "M-11",
      "title": "重读 N 不一致：reread_failed，N 删除，L 保留",
      "group": "T-254",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {
            "rereadN": true
          },
          "expect": {
            "ack": "ok",
            "event": "reread_failed",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": true,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "M-12",
      "title": "挑战签名验签失败：challenge_failed，N 删除，L 保留",
      "group": "T-254",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {
            "challenge": true
          },
          "expect": {
            "ack": "ok",
            "event": "challenge_failed",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": true,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "M-13",
      "title": "写 M 失败：write_failed，N 与 L 保留；重试成功",
      "group": "T-255",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {
            "writeM": true
          },
          "expect": {
            "ack": "ok",
            "event": "write_failed",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": true,
              "N": "A",
              "M": null
            }
          }
        },
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "ok",
            "event": "ok",
            "fp": "A",
            "interrupted": false,
            "state": {
              "L": true,
              "N": "A",
              "M": "A"
            }
          }
        }
      ]
    },
    {
      "id": "M-14",
      "title": "写 N 后中断：不产生事件；重启后重走并完成",
      "group": "T-255",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {
            "interrupt": "afterN"
          },
          "expect": {
            "ack": "ok",
            "event": null,
            "fp": null,
            "interrupted": true,
            "state": {
              "L": true,
              "N": "A",
              "M": null
            }
          }
        },
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "ok",
            "event": "ok",
            "fp": "A",
            "interrupted": false,
            "state": {
              "L": true,
              "N": "A",
              "M": "A"
            }
          }
        }
      ]
    },
    {
      "id": "M-15",
      "title": "写 M 后中断：不产生事件；重启后报 already_verified",
      "group": "T-255",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {
            "interrupt": "afterM"
          },
          "expect": {
            "ack": "ok",
            "event": null,
            "fp": null,
            "interrupted": true,
            "state": {
              "L": true,
              "N": "A",
              "M": "A"
            }
          }
        },
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "ok",
            "event": "already_verified",
            "fp": "A",
            "interrupted": false,
            "state": {
              "L": true,
              "N": "A",
              "M": "A"
            }
          }
        }
      ]
    },
    {
      "id": "M-23",
      "title": "挑战失败后重试成功（不自动换钥，不传入私钥）",
      "group": "T-255",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {
            "challenge": true
          },
          "expect": {
            "ack": "ok",
            "event": "challenge_failed",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": true,
              "N": null,
              "M": null
            }
          }
        },
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "ok",
            "event": "ok",
            "fp": "A",
            "interrupted": false,
            "state": {
              "L": true,
              "N": "A",
              "M": "A"
            }
          }
        }
      ]
    },
    {
      "id": "M-29",
      "title": "未核验的 N 残留（中断后），续作时链上不可达：chain_unavailable，N 与 L 保留",
      "group": "T-255",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": {
          "fp": "A"
        },
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {
            "chain": "unavailable"
          },
          "expect": {
            "ack": "ok",
            "event": "chain_unavailable",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": true,
              "N": "A",
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "M-26",
      "title": "X-19 签名或验签未明示批准：verify_unavailable，不写入；批准后续作成功",
      "group": "T-259",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {
            "x19Approved": false
          },
          "expect": {
            "ack": "ok",
            "event": "verify_unavailable",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": true,
              "N": null,
              "M": null
            }
          }
        },
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "ok",
            "event": "ok",
            "fp": "A",
            "interrupted": false,
            "state": {
              "L": true,
              "N": "A",
              "M": "A"
            }
          }
        }
      ]
    },
    {
      "id": "M-28",
      "title": "无 L，仅有 N，X-19 未批准：verify_unavailable，N 保留",
      "group": "T-259",
      "given": {
        "gate": "G2",
        "L": null,
        "N": {
          "fp": "A"
        },
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {
            "x19Approved": false
          },
          "expect": {
            "ack": "ok",
            "event": "verify_unavailable",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": false,
              "N": "A",
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "M-27",
      "title": "旧记录带口令（不可签名）：legacy_unreadable，不写入，L 保留",
      "group": "T-260",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "encrypted"
        },
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "ok",
            "event": "legacy_unreadable",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": true,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "M-18",
      "title": "L 无法解析：legacy_unreadable，L 保留",
      "group": "T-254",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "bad"
        },
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "ok",
            "event": "legacy_unreadable",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": true,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "M-19",
      "title": "L 的 EOA 与当前账户不符：account_mismatch，L 保留",
      "group": "T-254",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "other",
          "armor": "ok"
        },
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {},
          "expect": {
            "ack": "ok",
            "event": "account_mismatch",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": true,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "M-24",
      "title": "无 L，未标记的 N 与链上不符：fingerprint_mismatch，N 保留（不删除唯一副本）",
      "group": "T-254",
      "given": {
        "gate": "G2",
        "L": null,
        "N": {
          "fp": "A"
        },
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {
            "chain": "mismatch"
          },
          "expect": {
            "ack": "ok",
            "event": "fingerprint_mismatch",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": false,
              "N": "A",
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "M-33",
      "title": "链上未登记（读取为空）：fingerprint_mismatch，L 保留，不写 N（r3av）",
      "group": "T-269",
      "given": {
        "gate": "G2",
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": null,
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {
            "chain": "unregistered"
          },
          "expect": {
            "ack": "ok",
            "event": "fingerprint_mismatch",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": true,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "M-34",
      "title": "无 L，未标记的 N，链上未登记：fingerprint_mismatch，N 保留（r3av）",
      "group": "T-269",
      "given": {
        "gate": "G2",
        "L": null,
        "N": {
          "fp": "A"
        },
        "M": null,
        "busy": false
      },
      "steps": [
        {
          "req": {
            "type": "pgpMigrate",
            "reqId": "r1"
          },
          "faults": {
            "chain": "unregistered"
          },
          "expect": {
            "ack": "ok",
            "event": "fingerprint_mismatch",
            "fp": null,
            "interrupted": false,
            "state": {
              "L": false,
              "N": "A",
              "M": null
            }
          }
        }
      ]
    }
  ],
  "pwaEventCases": [
    {
      "id": "P-01",
      "title": "成功事件：ok",
      "evt": {
        "type": "pgpMigrateResult",
        "reqId": "r1",
        "code": "ok",
        "fp": "A"
      },
      "pending": "r1",
      "expect": {
        "action": "success",
        "reason": null,
        "fields": []
      }
    },
    {
      "id": "P-02",
      "title": "成功事件：already_verified",
      "evt": {
        "type": "pgpMigrateResult",
        "reqId": "r1",
        "code": "already_verified",
        "fp": "A"
      },
      "pending": "r1",
      "expect": {
        "action": "success",
        "reason": null,
        "fields": []
      }
    },
    {
      "id": "P-03",
      "title": "白名单外字段：整条丢弃，只记字段名",
      "evt": {
        "type": "pgpMigrateResult",
        "reqId": "r1",
        "code": "ok",
        "fp": "A",
        "privateKeyArmor": "x"
      },
      "pending": "r1",
      "expect": {
        "action": "drop",
        "reason": "field_not_allowed",
        "fields": [
          "privateKeyArmor"
        ]
      }
    },
    {
      "id": "P-04",
      "title": "reqId 不一致：丢弃",
      "evt": {
        "type": "pgpMigrateResult",
        "reqId": "r9",
        "code": "ok"
      },
      "pending": "r1",
      "expect": {
        "action": "drop",
        "reason": "reqid_mismatch",
        "fields": []
      }
    },
    {
      "id": "P-05",
      "title": "未知结果码：按失败处理，不当作成功",
      "evt": {
        "type": "pgpMigrateResult",
        "reqId": "r1",
        "code": "done"
      },
      "pending": "r1",
      "expect": {
        "action": "failure",
        "reason": "unknown_code",
        "fields": []
      }
    },
    {
      "id": "P-06",
      "title": "已知失败码：按失败处理，页面保持可重试",
      "evt": {
        "type": "pgpMigrateResult",
        "reqId": "r1",
        "code": "write_failed"
      },
      "pending": "r1",
      "expect": {
        "action": "failure",
        "reason": "reported_failure",
        "fields": []
      }
    }
  ],
  "shellRecordCases": [
    {
      "id": "TR-01",
      "title": "来源不是内嵌页面：origin_refused（读与写）",
      "kind": "read",
      "ctx": {
        "origin": "other"
      },
      "store": null,
      "expect": {
        "code": "origin_refused"
      }
    },
    {
      "id": "TR-02",
      "title": "reqId 缺失：bad_request，reqId 回为 null",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "code": "bad_request",
        "reqId": null,
        "store": null
      }
    },
    {
      "id": "TR-03",
      "title": "超过 2 MB：too_large",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "sizeBytes": 2097153
      },
      "store": null,
      "req": {
        "reqId": "w1",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "code": "too_large",
        "reqId": "w1",
        "store": null
      }
    },
    {
      "id": "TR-04",
      "title": "迁移中读取：migrating，不返回记录",
      "kind": "read",
      "ctx": {
        "origin": "allowed",
        "migrating": true
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 1
        }
      },
      "expect": {
        "code": "migrating"
      }
    },
    {
      "id": "TR-05",
      "title": "rev 不一致：conflict，返回当前 rev，存储不变",
      "kind": "write",
      "ctx": {
        "origin": "allowed"
      },
      "store": {
        "rev": 3,
        "record": {
          "rev": 3,
          "schemaVersion": 1
        }
      },
      "req": {
        "reqId": "w2",
        "record": {
          "rev": 2,
          "schemaVersion": 1,
          "profiles": [
            {
              "emailAddr": "b"
            }
          ]
        }
      },
      "expect": {
        "code": "conflict",
        "currentRev": 3,
        "reqId": "w2",
        "store": {
          "rev": 3,
          "record": {
            "rev": 3,
            "schemaVersion": 1
          }
        }
      }
    },
    {
      "id": "TR-06",
      "title": "任一字符串值含 PGP 私钥头（聊天记录内）：pgp_private_in_payload",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w3",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "profiles": [
            {
              "chats": [
                {
                  "chatData": {
                    "text": "x -----BEGIN PGP PRIVATE KEY BLOCK-----"
                  }
                }
              ]
            }
          ]
        }
      },
      "expect": {
        "code": "pgp_private_in_payload",
        "names": [],
        "reqId": "w3",
        "store": null
      }
    },
    {
      "id": "TR-07",
      "title": "禁止路径 chatManager.pgpKey.privateKey：pgp_private_in_payload，只记路径名",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w4",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "profiles": [
            {
              "chatManager": {
                "pgpKey": {
                  "privateKey": "x",
                  "keyID": "k"
                }
              }
            }
          ]
        }
      },
      "expect": {
        "code": "pgp_private_in_payload",
        "names": [
          "profiles[*].chatManager.pgpKey.privateKey"
        ],
        "reqId": "w4",
        "store": null
      }
    },
    {
      "id": "TR-08",
      "title": "W 类（EOA 私钥）写入（已批准，schemaVersion 2，档案 keyID 与账户匹配）：ok，原生加密副本保存",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "eoa": "a1"
      },
      "store": null,
      "req": {
        "reqId": "w5",
        "record": {
          "rev": 0,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "code": "ok",
        "rev": 1,
        "reqId": "w5",
        "store": {
          "rev": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a1",
                "privateKeyArmor": "EOA"
              }
            ]
          }
        }
      }
    },
    {
      "id": "TR-08b",
      "title": "W 类写入，旧版本兼容路径（schemaVersion 1）：wallet_copy_not_approved，存储不变",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w5b",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "profiles": [
            {
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "code": "wallet_copy_not_approved",
        "names": [
          "profiles[*].privateKeyArmor"
        ],
        "reqId": "w5b",
        "store": null
      }
    },
    {
      "id": "TR-09",
      "title": "白名单外字段：bad_request，只记路径名",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w6",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "profiles": [
            {
              "foo": 1
            }
          ]
        }
      },
      "expect": {
        "code": "bad_request",
        "names": [
          "profiles[*].foo"
        ],
        "reqId": "w6",
        "store": null
      }
    },
    {
      "id": "TR-10",
      "title": "合法写入：ok，rev 递增；随后读取返回新 rev",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w7",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "profiles": [
            {
              "emailAddr": "c",
              "chatManager": {
                "router": "r"
              }
            }
          ]
        }
      },
      "expect": {
        "code": "ok",
        "rev": 1,
        "reqId": "w7",
        "store": {
          "rev": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 1,
            "profiles": [
              {
                "emailAddr": "c",
                "chatManager": {
                  "router": "r"
                }
              }
            ]
          }
        }
      }
    },
    {
      "id": "TR-11",
      "title": "写入失败：write_failed，存储保持原样",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "writeFailed": true
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 1
        }
      },
      "req": {
        "reqId": "w8",
        "record": {
          "rev": 1,
          "schemaVersion": 1,
          "profiles": [
            {
              "emailAddr": "d"
            }
          ]
        }
      },
      "expect": {
        "code": "write_failed",
        "reqId": "w8",
        "store": {
          "rev": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 1
          }
        }
      }
    },
    {
      "id": "TR-12",
      "title": "读回携带 W 字段（EOA 私钥、助记词），PGP 字段一律剥离（r3bc，R393）",
      "kind": "read",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "mnemonicPhrase": "M",
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "a",
              "privateKeyArmor": "EOA",
              "chatManager": {
                "router": "r",
                "pgpKey": {
                  "privateKey": "PGPX",
                  "publicKey": "PUB",
                  "keyID": "K"
                }
              },
              "pgpKey": {
                "privateKey": "PGPY"
              }
            }
          ]
        }
      },
      "expect": {
        "code": "ok",
        "schemaVersion": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "mnemonicPhrase": "M",
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "a",
              "privateKeyArmor": "EOA",
              "chatManager": {
                "router": "r"
              }
            }
          ]
        }
      }
    },
    {
      "id": "TR-13",
      "title": "无页面记录，旧存储已确认不存在，指针为空：absent（r3bq：须先确认旧存储）",
      "kind": "read",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "expect": {
        "code": "absent"
      }
    },
    {
      "id": "TR-15",
      "title": "写入含 PGP 公开字段（不在白名单）：bad_request，只记路径名（r3bh，D10）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w12",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "profiles": [
            {
              "chatManager": {
                "router": "r",
                "pgpKey": {
                  "publicKey": "PUB",
                  "keyID": "K"
                }
              }
            }
          ]
        }
      },
      "expect": {
        "code": "bad_request",
        "names": [
          "profiles[*].chatManager.pgpKey.keyID",
          "profiles[*].chatManager.pgpKey.publicKey"
        ],
        "reqId": "w12",
        "store": null
      }
    },
    {
      "id": "TR-16",
      "title": "容器子树中的私钥形态键（profiles[*].data）：key_shaped_content（r3bh，D13）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w13",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "profiles": [
            {
              "keyID": "a1",
              "data": {
                "privateKeyArmor": "x"
              }
            }
          ]
        }
      },
      "expect": {
        "code": "key_shaped_content",
        "names": [
          "profiles[*].data.privateKeyArmor"
        ],
        "reqId": "w13",
        "store": null
      }
    },
    {
      "id": "TR-17",
      "title": "容器子树中的 mnemonic 键：key_shaped_content（r3bh，D13）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w14",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "profiles": [
            {
              "keyID": "a1",
              "data": {
                "mnemonic": "m"
              }
            }
          ]
        }
      },
      "expect": {
        "code": "key_shaped_content",
        "names": [
          "profiles[*].data.mnemonic"
        ],
        "reqId": "w14",
        "store": null
      }
    },
    {
      "id": "TR-18",
      "title": "精确路径：chatManager 下的非白名单键：bad_request（r3bh，D13）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w15",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "profiles": [
            {
              "keyID": "a1",
              "chatManager": {
                "router": "r",
                "extra": "x"
              }
            }
          ]
        }
      },
      "expect": {
        "code": "bad_request",
        "names": [
          "profiles[*].chatManager.extra"
        ],
        "reqId": "w15",
        "store": null
      }
    },
    {
      "id": "TR-19",
      "title": "读回应答超过 2 MB（信封计入）：too_large（r3bh，D14）",
      "kind": "read",
      "ctx": {
        "origin": "allowed",
        "responseBytes": 2097153
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2
        }
      },
      "expect": {
        "code": "too_large"
      }
    },
    {
      "id": "TR-20",
      "title": "真实字段形态（Android 实测 0.52.932 清单，不含 PGP）：ok，rev 递增（r3bj，R422）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "eoa": "a1"
      },
      "store": null,
      "req": {
        "reqId": "w20",
        "record": {
          "rev": 0,
          "schemaVersion": 2,
          "isReady": true,
          "nonce": "n",
          "ver": 1,
          "ChannelPartners": [],
          "referrals": [],
          "mnemonicPhrase": "M",
          "profiles": [
            {
              "aaAccount": "x",
              "chatManager": {
                "router": "r"
              },
              "hdPath": "h",
              "index": 0,
              "isNode": false,
              "isPrimary": true,
              "keyID": "a1",
              "privateKeyArmor": "EOA",
              "publicKeyArmor": "PUB",
              "referrer": "r",
              "tokens": [],
              "type": "t",
              "webFilter": "w"
            }
          ]
        }
      },
      "expect": {
        "code": "ok",
        "rev": 1,
        "reqId": "w20",
        "store": {
          "rev": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 2,
            "isReady": true,
            "nonce": "n",
            "ver": 1,
            "ChannelPartners": [],
            "referrals": [],
            "mnemonicPhrase": "M",
            "profiles": [
              {
                "aaAccount": "x",
                "chatManager": {
                  "router": "r"
                },
                "hdPath": "h",
                "index": 0,
                "isNode": false,
                "isPrimary": true,
                "keyID": "a1",
                "privateKeyArmor": "EOA",
                "publicKeyArmor": "PUB",
                "referrer": "r",
                "tokens": [],
                "type": "t",
                "webFilter": "w"
              }
            ]
          }
        }
      }
    },
    {
      "id": "TR-21",
      "title": "顶层 mnemonic（旧名，非精确 W 路径）：key_shaped_content，只记路径名（r3bj）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w21",
        "record": {
          "rev": 0,
          "schemaVersion": 2,
          "mnemonic": "m",
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "code": "key_shaped_content",
        "names": [
          "mnemonic"
        ],
        "reqId": "w21",
        "store": null
      }
    },
    {
      "id": "TR-22",
      "title": "walletVault.mnemonic（已移出白名单）：key_shaped_content，只记路径名（r3bj）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w22",
        "record": {
          "rev": 0,
          "schemaVersion": 2,
          "walletVault": {
            "mnemonic": "m"
          },
          "profiles": [
            {
              "keyID": "a1"
            }
          ]
        }
      },
      "expect": {
        "code": "key_shaped_content",
        "names": [
          "walletVault.mnemonic"
        ],
        "reqId": "w22",
        "store": null
      }
    },
    {
      "id": "TR-23",
      "title": "beamio 下的 PGP 公开字段（beamio 不在白名单）：bad_request，只记路径名（r3bj）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w23",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "beamio": {
            "pgpPublicKeyArmor": "PUB"
          }
        }
      },
      "expect": {
        "code": "bad_request",
        "names": [
          "beamio.pgpPublicKeyArmor"
        ],
        "reqId": "w23",
        "store": null
      }
    },
    {
      "id": "TR-24",
      "title": "真实结构写入（PWA 类型清单，不含 PGP、不含 keyObj）：ok（r3bk，R427）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "eoa": "a1"
      },
      "store": null,
      "req": {
        "reqId": "w24",
        "record": {
          "rev": 0,
          "schemaVersion": 2,
          "isReady": true,
          "ver": 1,
          "nonce": 3,
          "upgradev2": true,
          "webFilter": false,
          "preferences": {
            "theme": "x"
          },
          "fx168Order": [],
          "mnemonicPhrase": "M",
          "beamio": {
            "accountName": "n",
            "darkTheme": false,
            "language": "en",
            "currency": "USD",
            "localeCurrencyConfigured": true
          },
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA",
              "publicKeyArmor": "PUB",
              "chatManager": {
                "router": "r"
              }
            }
          ]
        }
      },
      "expect": {
        "code": "ok",
        "rev": 1,
        "reqId": "w24",
        "store": {
          "rev": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 2,
            "isReady": true,
            "ver": 1,
            "nonce": 3,
            "upgradev2": true,
            "webFilter": false,
            "preferences": {
              "theme": "x"
            },
            "fx168Order": [],
            "mnemonicPhrase": "M",
            "beamio": {
              "accountName": "n",
              "darkTheme": false,
              "language": "en",
              "currency": "USD",
              "localeCurrencyConfigured": true
            },
            "profiles": [
              {
                "keyID": "a1",
                "privateKeyArmor": "EOA",
                "publicKeyArmor": "PUB",
                "chatManager": {
                  "router": "r"
                }
              }
            ]
          }
        }
      }
    },
    {
      "id": "TR-25",
      "title": "privateKeyArmorWrap（设备封装，不是批准的 W 路径）：key_shaped_content，只记路径名（r3bk）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "eoa": "a1"
      },
      "store": null,
      "req": {
        "reqId": "w25",
        "record": {
          "rev": 0,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA",
              "privateKeyArmorWrap": {
                "ct": "x"
              }
            }
          ]
        }
      },
      "expect": {
        "code": "key_shaped_content",
        "names": [
          "profiles[*].privateKeyArmorWrap"
        ],
        "reqId": "w25",
        "store": null
      }
    },
    {
      "id": "TR-26",
      "title": "keyObj.privateKeyObj（私钥对象）：key_shaped_content，只记路径名（r3bk）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "eoa": "a1"
      },
      "store": null,
      "req": {
        "reqId": "w26",
        "record": {
          "rev": 0,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA",
              "keyObj": {
                "publicKeyObj": {},
                "privateKeyObj": {}
              }
            }
          ]
        }
      },
      "expect": {
        "code": "key_shaped_content",
        "names": [
          "profiles[*].keyObj.privateKeyObj"
        ],
        "reqId": "w26",
        "store": null
      }
    },
    {
      "id": "TR-27",
      "title": "keyObj.publicKeyObj（keyObj 不在白名单）：bad_request，只记路径名（r3bk）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "eoa": "a1"
      },
      "store": null,
      "req": {
        "reqId": "w27",
        "record": {
          "rev": 0,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA",
              "keyObj": {
                "publicKeyObj": {}
              }
            }
          ]
        }
      },
      "expect": {
        "code": "bad_request",
        "names": [
          "profiles[*].keyObj.publicKeyObj"
        ],
        "reqId": "w27",
        "store": null
      }
    },
    {
      "id": "TR-28",
      "title": "encryptedString（恢复备份，不在白名单）：bad_request，只记路径名（r3bk）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w28",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "encryptedString": "Q"
        }
      },
      "expect": {
        "code": "bad_request",
        "names": [
          "encryptedString"
        ],
        "reqId": "w28",
        "store": null
      }
    },
    {
      "id": "TR-29",
      "title": "duplicatePassword（旧版秘密字段，非 W）：key_shaped_content，只记路径名（r3bk，r3bl 改用此名）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w29",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "duplicatePassword": "p"
        }
      },
      "expect": {
        "code": "key_shaped_content",
        "names": [
          "duplicatePassword"
        ],
        "reqId": "w29",
        "store": null
      }
    },
    {
      "id": "TR-30",
      "title": "多个非白名单字段：整条拒绝，names 列全部路径（按 UTF-8 字节序），不静默丢弃（r3bk，R427 第 3 点）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w30",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "zeta": 1,
          "alpha": 2,
          "profiles": [
            {
              "keyID": "a1",
              "foo": 3
            }
          ]
        }
      },
      "expect": {
        "code": "bad_request",
        "names": [
          "alpha",
          "profiles[*].foo",
          "zeta"
        ],
        "reqId": "w30",
        "store": null
      }
    },
    {
      "id": "TR-31",
      "title": "读回：schemaVersion 2 且无 privateKeyArmor：error（needs_native_recovery），页面不进页面口令恢复、不新建钱包（r3bl，R428；r3bo，R430）",
      "kind": "read",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "mnemonicPhrase": "M",
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "a"
            }
          ]
        }
      },
      "expect": {
        "code": "error",
        "sub": "needs_native_recovery"
      }
    },
    {
      "id": "TR-32",
      "title": "读回：PGP 公开字段（beamio 下）读回时删除，其余保留（r3bl，R428）",
      "kind": "read",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "mnemonicPhrase": "M",
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ],
          "beamio": {
            "accountName": "n",
            "pgpPublicKeyArmor": "PUB",
            "pgpPublicKeyID": "K"
          }
        }
      },
      "expect": {
        "code": "ok",
        "schemaVersion": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "mnemonicPhrase": "M",
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ],
          "beamio": {
            "accountName": "n"
          }
        }
      }
    },
    {
      "id": "TR-33",
      "title": "recoveryWords 为 W（schemaVersion 2，档案持有 privateKeyArmor）：ok，原生保存（r3bl，R428）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "eoa": "a1"
      },
      "store": null,
      "req": {
        "reqId": "w33",
        "record": {
          "rev": 0,
          "schemaVersion": 2,
          "recoveryWords": "R",
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "code": "ok",
        "rev": 1,
        "reqId": "w33",
        "store": {
          "rev": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 2,
            "recoveryWords": "R",
            "profiles": [
              {
                "keyID": "a1",
                "privateKeyArmor": "EOA"
              }
            ]
          }
        }
      }
    },
    {
      "id": "TR-34",
      "title": "recoveryWords 在 schemaVersion 1 中：wallet_copy_not_approved，存储不变（r3bl，R428）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w34",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "recoveryWords": "R"
        }
      },
      "expect": {
        "code": "wallet_copy_not_approved",
        "names": [
          "recoveryWords"
        ],
        "reqId": "w34",
        "store": null
      }
    },
    {
      "id": "TR-35",
      "title": "schemaVersion 2 且合并后无 privateKeyArmor：wallet_fields_missing，存储不变（r3bl，R428）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "eoa": "a1"
      },
      "store": null,
      "req": {
        "reqId": "w35",
        "record": {
          "rev": 0,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "x"
            }
          ]
        }
      },
      "expect": {
        "code": "wallet_fields_missing",
        "names": [
          "profiles[*].privateKeyArmor"
        ],
        "reqId": "w35",
        "store": null
      }
    },
    {
      "id": "TR-36",
      "title": "recoveryWords 与原生已存值不同：conflict（w_differs），存储不变（r3bl，R428）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "recoveryWords": "R1",
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "req": {
        "reqId": "w36",
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "recoveryWords": "R2",
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "code": "conflict",
        "currentRev": 1,
        "names": [
          "recoveryWords"
        ],
        "reqId": "w36",
        "store": {
          "rev": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 2,
            "recoveryWords": "R1",
            "profiles": [
              {
                "keyID": "a1",
                "privateKeyArmor": "EOA"
              }
            ]
          }
        }
      }
    },
    {
      "id": "TR-37",
      "title": "chats 子树中的 chatData.publicArmored（PGP 公开）：bad_request，只记路径名（r3bm）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w37",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "profiles": [
            {
              "chats": [
                {
                  "address": "a",
                  "chatData": {
                    "publicArmored": "P",
                    "online": true
                  }
                }
              ]
            }
          ]
        }
      },
      "expect": {
        "code": "bad_request",
        "names": [
          "profiles[*].chats[*].chatData.publicArmored"
        ],
        "reqId": "w37",
        "store": null
      }
    },
    {
      "id": "TR-38",
      "title": "chats 子树中的 routePgpKeyID 与 routersArmoreds（PGP 公开）：bad_request，路径名按 UTF-8 字节序（r3bm）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w38",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "profiles": [
            {
              "chats": [
                {
                  "address": "a",
                  "chatData": {
                    "routePgpKeyID": "K",
                    "routersArmoreds": "R"
                  }
                }
              ]
            }
          ]
        }
      },
      "expect": {
        "code": "bad_request",
        "names": [
          "profiles[*].chats[*].chatData.routePgpKeyID",
          "profiles[*].chats[*].chatData.routersArmoreds"
        ],
        "reqId": "w38",
        "store": null
      }
    },
    {
      "id": "TR-39",
      "title": "读回：chats 子树中的 PGP 公开字段读回时删除，其余保留（r3bm）",
      "kind": "read",
      "ctx": {
        "origin": "allowed"
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 1,
          "profiles": [
            {
              "chats": [
                {
                  "address": "a",
                  "chatData": {
                    "publicArmored": "P",
                    "routersArmoreds": "R",
                    "online": true,
                    "routePgpKeyID": "K"
                  }
                }
              ]
            }
          ]
        }
      },
      "expect": {
        "code": "ok",
        "schemaVersion": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 1,
          "profiles": [
            {
              "chats": [
                {
                  "address": "a",
                  "chatData": {
                    "online": true
                  }
                }
              ]
            }
          ]
        }
      }
    },
    {
      "id": "TR-40",
      "title": "passcode（整体不在白名单，清单仅列顶层 passcode）：bad_request，路径名按 UTF-8 字节序（r3bp，撤销 r3bm 的 passcode.status）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w40",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "passcode": {
            "status": "s",
            "verifier": "v"
          }
        }
      },
      "expect": {
        "code": "bad_request",
        "names": [
          "passcode.status",
          "passcode.verifier"
        ],
        "reqId": "w40",
        "store": null
      }
    },
    {
      "id": "TR-41",
      "title": "duplicateMnemonicPhrase（助记词副本，非 W）：key_shaped_content，只记路径名（r3bm）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w41",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "duplicateMnemonicPhrase": "m"
        }
      },
      "expect": {
        "code": "key_shaped_content",
        "names": [
          "duplicateMnemonicPhrase"
        ],
        "reqId": "w41",
        "store": null
      }
    },
    {
      "id": "TR-42",
      "title": "fragmentClass 与 search（明文，暂定容器）：ok（r3bm）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w42",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "fragmentClass": {
            "kind": "x"
          },
          "search": {
            "q": "x"
          }
        }
      },
      "expect": {
        "code": "ok",
        "rev": 1,
        "reqId": "w42",
        "store": {
          "rev": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 1,
            "fragmentClass": {
              "kind": "x"
            },
            "search": {
              "q": "x"
            }
          }
        }
      }
    },
    {
      "id": "TR-43",
      "title": "beamio.pgpPublicKeyID（PGP 公开）：bad_request，只记路径名（r3bm）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w43",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "beamio": {
            "accountName": "n",
            "pgpPublicKeyID": "K"
          }
        }
      },
      "expect": {
        "code": "bad_request",
        "names": [
          "beamio.pgpPublicKeyID"
        ],
        "reqId": "w43",
        "store": null
      }
    },
    {
      "id": "TR-44",
      "title": "原生已存 beamio PGP 公开字段：页面整份写入不携带则不保留（非 W 字段整份替换），mnemonicPhrase 省略保留（r3bn，集成 a）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "mnemonicPhrase": "M",
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ],
          "beamio": {
            "accountName": "n",
            "pgpPublicKeyArmor": "PUB",
            "pgpPublicKeyID": "K"
          }
        }
      },
      "req": {
        "reqId": "w44",
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ],
          "beamio": {
            "accountName": "n"
          }
        }
      },
      "expect": {
        "code": "ok",
        "rev": 2,
        "reqId": "w44",
        "store": {
          "rev": 2,
          "record": {
            "rev": 2,
            "schemaVersion": 2,
            "mnemonicPhrase": "M",
            "profiles": [
              {
                "keyID": "a1",
                "privateKeyArmor": "EOA"
              }
            ],
            "beamio": {
              "accountName": "n"
            }
          }
        }
      }
    },
    {
      "id": "TR-45",
      "title": "recoveryWords 省略：原生保留（W，省略保留）（r3bn，集成 1）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "recoveryWords": "R1",
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "req": {
        "reqId": "w45",
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "code": "ok",
        "rev": 2,
        "reqId": "w45",
        "store": {
          "rev": 2,
          "record": {
            "rev": 2,
            "schemaVersion": 2,
            "recoveryWords": "R1",
            "profiles": [
              {
                "keyID": "a1",
                "privateKeyArmor": "EOA"
              }
            ]
          }
        }
      }
    },
    {
      "id": "TR-46",
      "title": "recoveryWords 不同值：页面写入 conflict（TR-36）；仅原生建号或恢复可替换（本例为原生写入，接受）（r3bn，集成 1）",
      "kind": "write",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "nativeWrite": true
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "recoveryWords": "R1",
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "req": {
        "reqId": "w46",
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "recoveryWords": "R2",
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA2"
            }
          ]
        }
      },
      "expect": {
        "code": "ok",
        "rev": 2,
        "reqId": "w46",
        "store": {
          "rev": 2,
          "record": {
            "rev": 2,
            "schemaVersion": 2,
            "recoveryWords": "R2",
            "profiles": [
              {
                "keyID": "a1",
                "privateKeyArmor": "EOA2"
              }
            ]
          }
        }
      }
    },
    {
      "id": "TR-47",
      "title": "r3cj（AJ.4，R634 第 2 条）：读回时记录残留 PGP 私钥头（未剥离路径）：error（record_unreadable），不返回记录，存储不变",
      "kind": "read",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "mnemonicPhrase": "M",
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA",
              "emailAddr": "BEGIN PGP PRIVATE KEY"
            }
          ]
        }
      },
      "expect": {
        "code": "error",
        "sub": "record_unreadable"
      }
    }
  ],
  "migrationStateCases": [
    {
      "id": "SS-01",
      "title": "N 与 M 指纹一致：verified",
      "st": {
        "N": {
          "fp": "A"
        },
        "M": {
          "fp": "A"
        },
        "lastCode": "ok"
      },
      "expect": "verified"
    },
    {
      "id": "SS-02",
      "title": "只有 N，最近结果非失败（中断或未运行）：pending",
      "st": {
        "N": {
          "fp": "A"
        },
        "M": null,
        "lastCode": null
      },
      "expect": "pending"
    },
    {
      "id": "SS-03",
      "title": "只有 N，最近结果为 fingerprint_mismatch：failed",
      "st": {
        "N": {
          "fp": "A"
        },
        "M": null,
        "lastCode": "fingerprint_mismatch"
      },
      "expect": "failed"
    },
    {
      "id": "SS-04",
      "title": "无 N、无 M：none",
      "st": {
        "N": null,
        "M": null,
        "lastCode": null
      },
      "expect": "none"
    },
    {
      "id": "SS-05",
      "title": "M 存在但 N 缺失，最近结果 store_missing：failed",
      "st": {
        "N": null,
        "M": {
          "fp": "A"
        },
        "lastCode": "store_missing"
      },
      "expect": "failed"
    },
    {
      "id": "SS-06",
      "title": "N 存在，最近结果 chain_unavailable（可重试）：failed",
      "st": {
        "N": {
          "fp": "A"
        },
        "M": null,
        "lastCode": "chain_unavailable"
      },
      "expect": "failed"
    },
    {
      "id": "SS-07",
      "title": "M 与 N 一致，但 L 存在且指纹不同：failed（verified 须与 L 一致）",
      "st": {
        "L": {
          "fp": "B"
        },
        "N": {
          "fp": "A"
        },
        "M": {
          "fp": "A"
        },
        "lastCode": "ok"
      },
      "expect": "failed"
    }
  ],
  "sourceCases": [
    {
      "id": "SR-01",
      "title": "P 可读且与 L 一致：来源 P",
      "input": {
        "P": {
          "layout": "measured",
          "matched": true,
          "fp": "A"
        },
        "L": {
          "fp": "A"
        }
      },
      "expect": {
        "use": "P",
        "code": null
      }
    },
    {
      "id": "SR-02",
      "title": "P 可读，L 缺失：来源 P",
      "input": {
        "P": {
          "layout": "measured",
          "matched": true,
          "fp": "A"
        },
        "L": null
      },
      "expect": {
        "use": "P",
        "code": null
      }
    },
    {
      "id": "SR-03",
      "title": "P 与 L 指纹不一致：fingerprint_mismatch，不写入",
      "input": {
        "P": {
          "layout": "measured",
          "matched": true,
          "fp": "A"
        },
        "L": {
          "fp": "B"
        }
      },
      "expect": {
        "use": null,
        "code": "fingerprint_mismatch"
      }
    },
    {
      "id": "SR-04",
      "title": "P 中无与账户匹配的记录：account_mismatch",
      "input": {
        "P": {
          "layout": "measured",
          "matched": false,
          "fp": "A"
        },
        "L": {
          "fp": "A"
        }
      },
      "expect": {
        "use": null,
        "code": "account_mismatch"
      }
    },
    {
      "id": "SR-05",
      "title": "仅有 profiles[].pgpKey（未实测布局）：legacy_unreadable，不读取",
      "input": {
        "P": {
          "layout": "profileLevelOnly"
        },
        "L": {
          "fp": "A"
        }
      },
      "expect": {
        "use": null,
        "code": "legacy_unreadable"
      }
    },
    {
      "id": "SR-06",
      "title": "P 不可读，L 存在：来源 L",
      "input": {
        "P": null,
        "L": {
          "fp": "A"
        }
      },
      "expect": {
        "use": "L",
        "code": null
      }
    },
    {
      "id": "SR-07",
      "title": "P 与 L 均缺失：none",
      "input": {
        "P": null,
        "L": null
      },
      "expect": {
        "use": null,
        "code": "none"
      }
    }
  ],
  "pageReadCases": [
    {
      "id": "RD-01",
      "title": "读回 ok 且 record.rev 为整数：接受",
      "resp": {
        "code": "ok",
        "record": {
          "rev": 2,
          "schemaVersion": 1
        }
      },
      "expect": {
        "action": "accept",
        "rev": 2
      }
    },
    {
      "id": "RD-02",
      "title": "读回 absent：接受（首次进入）",
      "resp": {
        "code": "absent"
      },
      "expect": {
        "action": "accept_absent"
      }
    },
    {
      "id": "RD-03",
      "title": "读回 migrating：失败关闭，不当作 absent",
      "resp": {
        "code": "migrating"
      },
      "expect": {
        "action": "fail_closed"
      }
    },
    {
      "id": "RD-04",
      "title": "读回 error（wallet_copy_not_approved，旧版兼容码）：失败关闭",
      "resp": {
        "code": "error",
        "sub": "wallet_copy_not_approved"
      },
      "expect": {
        "action": "fail_closed"
      }
    },
    {
      "id": "RD-07",
      "title": "读回 ok，W 类字段已剥离：接受（accept_redacted），页面不把缺失的 W 字段当作不存在",
      "resp": {
        "code": "ok",
        "walletFieldsRedacted": true,
        "record": {
          "rev": 2,
          "schemaVersion": 2,
          "profiles": [
            {
              "emailAddr": "a"
            }
          ]
        }
      },
      "expect": {
        "action": "accept_redacted",
        "rev": 2
      }
    },
    {
      "id": "RD-05",
      "title": "读回 ok 但缺少 record.rev：失败关闭",
      "resp": {
        "code": "ok",
        "record": {
          "schemaVersion": 1
        }
      },
      "expect": {
        "action": "fail_closed"
      }
    },
    {
      "id": "RD-06",
      "title": "读回未知码：失败关闭",
      "resp": {
        "code": "done"
      },
      "expect": {
        "action": "fail_closed"
      }
    },
    {
      "id": "RD-08",
      "title": "读回 error（needs_native_recovery）：停在 unavailable，给出原生恢复入口；不进页面口令恢复，不新建钱包（r3bo，R430）",
      "resp": {
        "code": "error",
        "sub": "needs_native_recovery"
      },
      "expect": {
        "action": "unavailable_native_recovery"
      }
    },
    {
      "id": "RD-09",
      "title": "读回 error（import_not_done）：失败关闭，不进引导，稍后重试（r3bq，R439 第 1 条）",
      "resp": {
        "code": "error",
        "sub": "import_not_done"
      },
      "expect": {
        "action": "fail_closed"
      }
    },
    {
      "id": "RD-10",
      "title": "读回 migrating（r3rz 前为 legacy_store_unreadable 读取码）：失败关闭，不进引导，稍后重试（r3bq，U.6）",
      "resp": {
        "code": "migrating"
      },
      "expect": {
        "action": "fail_closed"
      }
    },
    {
      "id": "RD-11",
      "title": "读回 error（account_mismatch）：失败关闭，不进引导，不新建钱包（r3bq，R439 第 2 条）",
      "resp": {
        "code": "error",
        "sub": "account_mismatch"
      },
      "expect": {
        "action": "fail_closed"
      }
    },
    {
      "id": "RD-12",
      "title": "读回 error（account_record_missing）：失败关闭，不进引导，不新建钱包（r3bq）",
      "resp": {
        "code": "error",
        "sub": "account_record_missing"
      },
      "expect": {
        "action": "fail_closed"
      }
    }
  ],
  "pageWriteCases": [
    {
      "id": "WR-01",
      "title": "写入 ok：接受并采用新 rev",
      "resp": {
        "code": "ok",
        "rev": 3
      },
      "expect": {
        "action": "accept",
        "rev": 3
      }
    },
    {
      "id": "WR-02",
      "title": "写入 conflict：失败关闭，须重新读取",
      "resp": {
        "code": "conflict",
        "currentRev": 4
      },
      "expect": {
        "action": "fail_closed",
        "reason": "reread_required"
      }
    }
  ],
  "pageRefuseCases": [
    {
      "id": "PW-01",
      "title": "写入前：记录含 PGP 私钥头（聊天记录内）：页面拒绝发送",
      "record": {
        "profiles": [
          {
            "chats": [
              {
                "chatData": {
                  "text": "x -----BEGIN PGP PRIVATE KEY BLOCK-----"
                }
              }
            ]
          }
        ]
      },
      "expect": {
        "action": "refuse",
        "reason": "pgp_header"
      }
    },
    {
      "id": "PW-02",
      "title": "写入前：命中 chatManager.pgpKey.privateKey：页面拒绝发送，只记路径名",
      "record": {
        "profiles": [
          {
            "chatManager": {
              "pgpKey": {
                "privateKey": "x"
              }
            }
          }
        ]
      },
      "expect": {
        "action": "refuse",
        "reason": "pgp_path",
        "names": [
          "profiles[*].chatManager.pgpKey.privateKey"
        ]
      }
    },
    {
      "id": "PW-03",
      "title": "写入前：不含 PGP 字段的记录（页面副本）：发送",
      "record": {
        "profiles": [
          {
            "emailAddr": "a",
            "chatManager": {
              "router": "r"
            }
          }
        ]
      },
      "expect": {
        "action": "send",
        "reason": null
      }
    },
    {
      "id": "PW-04",
      "title": "写入前：记录含 PGP 公开字段（不在页面副本内）：页面拒绝发送（r3bh，D10）",
      "record": {
        "profiles": [
          {
            "chatManager": {
              "router": "r",
              "pgpKey": {
                "publicKey": "PUB",
                "keyID": "K"
              }
            }
          }
        ]
      },
      "expect": {
        "action": "refuse",
        "reason": "pgp_field_not_allowed",
        "names": [
          "profiles[*].chatManager.pgpKey.keyID",
          "profiles[*].chatManager.pgpKey.publicKey"
        ]
      }
    },
    {
      "id": "PW-05",
      "title": "写入前：beamio 下的 PGP 公开字段与 chats 子树中的 PGP 公开字段：页面拒绝发送，报路径名（r3bm）",
      "record": {
        "beamio": {
          "accountName": "n",
          "pgpPublicKeyID": "K"
        },
        "profiles": [
          {
            "chats": [
              {
                "chatData": {
                  "publicArmored": "P"
                }
              }
            ]
          }
        ]
      },
      "expect": {
        "action": "refuse",
        "reason": "pgp_field_not_allowed",
        "names": [
          "beamio.pgpPublicKeyID",
          "profiles[*].chats[*].chatData.publicArmored"
        ]
      }
    }
  ],
  "walletMergeCases": [
    {
      "id": "WM-01",
      "title": "页面写入省略 W 字段：原生保留现有 W 字段（不能以省略删除）",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "a",
              "privateKeyArmor": "EOA"
            }
          ],
          "mnemonicPhrase": "M"
        }
      },
      "req": {
        "reqId": "m1",
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "b"
            }
          ]
        }
      },
      "expect": {
        "code": "ok",
        "rev": 2,
        "reqId": "m1",
        "store": {
          "rev": 2,
          "record": {
            "rev": 2,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a1",
                "emailAddr": "b",
                "privateKeyArmor": "EOA"
              }
            ],
            "mnemonicPhrase": "M"
          }
        }
      }
    },
    {
      "id": "WM-02",
      "title": "页面带不同的 W 字段：conflict（reason w_differs），不覆盖，存储不变",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "a",
              "privateKeyArmor": "EOA"
            }
          ],
          "mnemonicPhrase": "M"
        }
      },
      "req": {
        "reqId": "m2",
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "b",
              "privateKeyArmor": "OTHER"
            }
          ],
          "mnemonicPhrase": "M"
        }
      },
      "expect": {
        "code": "conflict",
        "currentRev": 1,
        "reason": "w_differs",
        "names": [
          "profiles[*].privateKeyArmor"
        ],
        "reqId": "m2",
        "store": {
          "rev": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a1",
                "emailAddr": "a",
                "privateKeyArmor": "EOA"
              }
            ],
            "mnemonicPhrase": "M"
          }
        }
      }
    },
    {
      "id": "WM-03",
      "title": "首次写入携带 W 字段（privateKeyArmor 与 mnemonicPhrase；原生尚无）：接受（r3bl：privateKeyArmor 为持有的必需字段）",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "a"
            }
          ]
        }
      },
      "req": {
        "reqId": "m3",
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "a",
              "privateKeyArmor": "EOA"
            }
          ],
          "mnemonicPhrase": "M"
        }
      },
      "expect": {
        "code": "ok",
        "rev": 2,
        "reqId": "m3",
        "store": {
          "rev": 2,
          "record": {
            "rev": 2,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a1",
                "emailAddr": "a",
                "privateKeyArmor": "EOA"
              }
            ],
            "mnemonicPhrase": "M"
          }
        }
      }
    },
    {
      "id": "WM-04",
      "title": "页面带相同的 W 字段：接受",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "a",
              "privateKeyArmor": "EOA"
            }
          ],
          "mnemonicPhrase": "M"
        }
      },
      "req": {
        "reqId": "m4",
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "b",
              "privateKeyArmor": "EOA"
            }
          ],
          "mnemonicPhrase": "M"
        }
      },
      "expect": {
        "code": "ok",
        "rev": 2,
        "reqId": "m4",
        "store": {
          "rev": 2,
          "record": {
            "rev": 2,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a1",
                "emailAddr": "b",
                "privateKeyArmor": "EOA"
              }
            ],
            "mnemonicPhrase": "M"
          }
        }
      }
    },
    {
      "id": "WM-05",
      "title": "页面以 null 删除 W 字段：conflict（reason w_differs），存储不变",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "a",
              "privateKeyArmor": "EOA"
            }
          ],
          "mnemonicPhrase": "M"
        }
      },
      "req": {
        "reqId": "m5",
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "b",
              "privateKeyArmor": null
            }
          ],
          "mnemonicPhrase": "M"
        }
      },
      "expect": {
        "code": "conflict",
        "currentRev": 1,
        "reason": "w_differs",
        "names": [
          "profiles[*].privateKeyArmor"
        ],
        "reqId": "m5",
        "store": {
          "rev": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a1",
                "emailAddr": "a",
                "privateKeyArmor": "EOA"
              }
            ],
            "mnemonicPhrase": "M"
          }
        }
      }
    },
    {
      "id": "WM-06",
      "title": "原生建号或恢复替换 W 字段：接受（页面路径不可替换）",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "nativeWrite": true
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "a",
              "privateKeyArmor": "EOA"
            }
          ],
          "mnemonicPhrase": "M"
        }
      },
      "req": {
        "reqId": "m6",
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "b",
              "privateKeyArmor": "NEW"
            }
          ],
          "mnemonicPhrase": "N2"
        }
      },
      "expect": {
        "code": "ok",
        "rev": 2,
        "reqId": "m6",
        "store": {
          "rev": 2,
          "record": {
            "rev": 2,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a1",
                "emailAddr": "b",
                "privateKeyArmor": "NEW"
              }
            ],
            "mnemonicPhrase": "N2"
          }
        }
      }
    },
    {
      "id": "WM-07",
      "title": "D5：存储含 W 字段，写入 schemaVersion 1（或缺失）一律拒绝：wallet_copy_not_approved，存储不变",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "a",
              "privateKeyArmor": "EOA"
            }
          ],
          "mnemonicPhrase": "M"
        }
      },
      "req": {
        "reqId": "m7",
        "record": {
          "rev": 1,
          "schemaVersion": 1,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "b"
            }
          ]
        }
      },
      "expect": {
        "code": "wallet_copy_not_approved",
        "names": [
          "mnemonicPhrase",
          "profiles[*].privateKeyArmor"
        ],
        "reqId": "m7",
        "store": {
          "rev": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a1",
                "emailAddr": "a",
                "privateKeyArmor": "EOA"
              }
            ],
            "mnemonicPhrase": "M"
          }
        }
      }
    },
    {
      "id": "WM-08",
      "title": "D6（r3ch，R628 恢复 r3bh）：W 字段所在档案的 keyID 与账户不匹配：conflict（w_account_unmatched），原生为主，页面值不写入、不回显",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "a",
              "privateKeyArmor": "EOA"
            }
          ],
          "mnemonicPhrase": "M"
        }
      },
      "req": {
        "reqId": "m8",
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "zz",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "code": "conflict",
        "currentRev": 1,
        "reason": "w_account_unmatched",
        "names": [
          "profiles[*].privateKeyArmor"
        ],
        "reqId": "m8",
        "store": {
          "rev": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a1",
                "emailAddr": "a",
                "privateKeyArmor": "EOA"
              }
            ],
            "mnemonicPhrase": "M"
          }
        }
      }
    },
    {
      "id": "WM-09",
      "title": "r3ch（R628）：首次写入（原生尚无 W），另一档案 keyID 与账户不匹配而携带 privateKeyArmor：conflict（w_account_unmatched），整条不写入",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "a"
            }
          ]
        }
      },
      "req": {
        "reqId": "m9",
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "a"
            },
            {
              "keyID": "zz",
              "privateKeyArmor": "OTHER"
            }
          ],
          "mnemonicPhrase": "M"
        }
      },
      "expect": {
        "code": "conflict",
        "currentRev": 1,
        "reason": "w_account_unmatched",
        "names": [
          "profiles[*].privateKeyArmor"
        ],
        "reqId": "m9",
        "store": {
          "rev": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a1",
                "emailAddr": "a"
              }
            ]
          }
        }
      }
    },
    {
      "id": "WM-10",
      "title": "r3cf（AF.3 第 1 条）：mnemonicPhrase 为对象（包装形式 {ct, eoa, iv, kdf, mode, salt, v}）：bad_request，names 为 mnemonicPhrase，存储不变",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "a",
              "privateKeyArmor": "EOA"
            }
          ],
          "mnemonicPhrase": "M"
        }
      },
      "req": {
        "reqId": "m10",
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "a",
              "privateKeyArmor": "EOA"
            }
          ],
          "mnemonicPhrase": {
            "ct": "x",
            "eoa": "a1",
            "iv": "i",
            "kdf": "k",
            "mode": "m",
            "salt": "s",
            "v": 1
          }
        }
      },
      "expect": {
        "code": "bad_request",
        "names": [
          "mnemonicPhrase"
        ],
        "reqId": "m10",
        "store": {
          "rev": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a1",
                "emailAddr": "a",
                "privateKeyArmor": "EOA"
              }
            ],
            "mnemonicPhrase": "M"
          }
        }
      }
    },
    {
      "id": "WM-11",
      "title": "r3cf（AF.3 第 1 条）：首次写入，profiles[*].privateKeyArmor 为数组（keyID 匹配）：bad_request，names 为 profiles[*].privateKeyArmor，不写入",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": null,
      "req": {
        "reqId": "m11",
        "record": {
          "rev": 0,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "a",
              "privateKeyArmor": [
                "EOA"
              ]
            }
          ],
          "mnemonicPhrase": "M"
        }
      },
      "expect": {
        "code": "bad_request",
        "names": [
          "profiles[*].privateKeyArmor"
        ],
        "reqId": "m11",
        "store": null
      }
    },
    {
      "id": "WM-12",
      "title": "r3cf（AF.3 第 2 条）：privateKeyArmorWrap 下为包装形式对象（{v, mode, eoa, kdf, salt, iv, ct}）：key_shaped_content，只记路径名",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": null,
      "req": {
        "reqId": "m12",
        "record": {
          "rev": 0,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA",
              "privateKeyArmorWrap": {
                "v": 1,
                "mode": "m",
                "eoa": "a1",
                "kdf": "k",
                "salt": "s",
                "iv": "i",
                "ct": "c"
              }
            }
          ]
        }
      },
      "expect": {
        "code": "key_shaped_content",
        "names": [
          "profiles[*].privateKeyArmorWrap"
        ],
        "reqId": "m12",
        "store": null
      }
    },
    {
      "id": "WM-13",
      "title": "r3cf（AF.3 第 3 条，判定顺序）：同一写入中 privateKeyArmorWrap（键形态）与 mnemonicPhrase 对象并存：先键形态，返回 key_shaped_content，names 只列 privateKeyArmorWrap",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": null,
      "req": {
        "reqId": "m13",
        "record": {
          "rev": 0,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA",
              "privateKeyArmorWrap": {
                "ct": "c"
              }
            }
          ],
          "mnemonicPhrase": {
            "ct": "x",
            "v": 1
          }
        }
      },
      "expect": {
        "code": "key_shaped_content",
        "names": [
          "profiles[*].privateKeyArmorWrap"
        ],
        "reqId": "m13",
        "store": null
      }
    }
  ],
  "formatCases": [
    {
      "id": "FM-01",
      "title": "AAD 为小写 \"eoa:workspace\" 加 1 个版本字节（十六进制）",
      "result": "3078616263303030303030303030303030303030303030303030303030303030303030303030303030313a64656661756c7401",
      "expect": "3078616263303030303030303030303030303030303030303030303030303030303030303030303030313a64656661756c7401"
    },
    {
      "id": "FM-02",
      "title": "文件布局：版本 1 字节、nonce 12 字节、密文 n 字节、tag 16 字节；总长 29 + n",
      "result": {
        "version": [
          0,
          1
        ],
        "nonce": [
          1,
          13
        ],
        "ciphertext": [
          13,
          23
        ],
        "tag": [
          23,
          39
        ],
        "total": 39
      },
      "expect": {
        "version": [
          0,
          1
        ],
        "nonce": [
          1,
          13
        ],
        "ciphertext": [
          13,
          23
        ],
        "tag": [
          23,
          39
        ],
        "total": 39
      }
    },
    {
      "id": "FM-03",
      "title": "版本字节不是 0x01：record_unreadable，不解密",
      "result": "record_unreadable",
      "expect": "record_unreadable"
    },
    {
      "id": "FM-04",
      "title": "文件属于另一个账户（AAD 不符）：record_unreadable，不解密，不返回 absent",
      "result": "record_unreadable",
      "expect": "record_unreadable"
    },
    {
      "id": "FM-05",
      "title": "文件长度不足 29 字节：record_unreadable",
      "result": "record_unreadable",
      "expect": "record_unreadable"
    }
  ],
  "canonicalCases": [
    {
      "id": "CJ-01",
      "title": "对象键按 UTF-8 字节序排列，无空白",
      "input": {
        "b": 1,
        "a": {
          "d": "x",
          "c": [
            2,
            1
          ]
        }
      },
      "expect": "{\"a\":{\"c\":[2,1],\"d\":\"x\"},\"b\":1}"
    },
    {
      "id": "CJ-02",
      "title": "非 ASCII 键按 UTF-8 字节序（é 的字节大于 z，故 z 在前）",
      "input": {
        "é": 1,
        "z": 2
      },
      "expect": "{\"z\":2,\"é\":1}"
    }
  ],
  "importCases": [
    {
      "id": "IM-01",
      "title": "首次导入：旧记录可读，地址一致，首次写入（rev 0→1），W 字段加密保存，PGP 字段剥离",
      "init": {
        "store": null,
        "legacy": {
          "state": "found",
          "recordAddr": "A1",
          "record": {
            "profiles": [
              {
                "keyID": "A1",
                "emailAddr": "x",
                "privateKeyArmor": "EOA",
                "chatManager": {
                  "router": "r",
                  "pgpKey": {
                    "privateKey": "PGPX",
                    "publicKey": "PUB",
                    "keyID": "K"
                  }
                },
                "pgpKey": {
                  "privateKey": "PGPY"
                }
              }
            ],
            "mnemonicPhrase": "M",
            "pgpPassphrase": ""
          }
        },
        "derivedAddr": "A1"
      },
      "steps": [
        {
          "faults": {},
          "expect": {
            "importCode": "import_ok",
            "store": {
              "rev": 1,
              "record": {
                "rev": 1,
                "schemaVersion": 2,
                "profiles": [
                  {
                    "keyID": "A1",
                    "emailAddr": "x",
                    "privateKeyArmor": "EOA",
                    "chatManager": {
                      "router": "r"
                    }
                  }
                ],
                "mnemonicPhrase": "M"
              }
            },
            "read": {
              "code": "ok",
              "schemaVersion": 1,
              "record": {
                "rev": 1,
                "schemaVersion": 2,
                "profiles": [
                  {
                    "keyID": "A1",
                    "emailAddr": "x",
                    "privateKeyArmor": "EOA",
                    "chatManager": {
                      "router": "r"
                    }
                  }
                ],
                "mnemonicPhrase": "M"
              }
            }
          }
        }
      ]
    },
    {
      "id": "IM-02",
      "title": "旧存储确认为空：不导入，读取为 absent（唯一可返回 absent 的条件）",
      "init": {
        "store": null,
        "legacy": {
          "state": "absent"
        },
        "derivedAddr": null
      },
      "steps": [
        {
          "faults": {},
          "expect": {
            "importCode": "absent",
            "store": null,
            "read": {
              "code": "absent"
            }
          }
        }
      ]
    },
    {
      "id": "IM-03",
      "title": "旧存储暂时不可读：不导入，读取为 error（不是 absent），不生成新钱包，旧存储不动",
      "init": {
        "store": null,
        "legacy": {
          "state": "unreadable"
        },
        "derivedAddr": null
      },
      "steps": [
        {
          "faults": {},
          "expect": {
            "importCode": "legacy_unreadable",
            "store": null,
            "read": {
              "code": "migrating"
            }
          }
        }
      ]
    },
    {
      "id": "IM-04",
      "title": "导入写入失败：原生无数据，旧存储原样保留，读取为 error（import_not_done），不是 absent",
      "init": {
        "store": null,
        "legacy": {
          "state": "found",
          "recordAddr": "A1",
          "record": {
            "profiles": [
              {
                "keyID": "A1",
                "emailAddr": "x",
                "privateKeyArmor": "EOA",
                "chatManager": {
                  "router": "r",
                  "pgpKey": {
                    "privateKey": "PGPX",
                    "publicKey": "PUB",
                    "keyID": "K"
                  }
                },
                "pgpKey": {
                  "privateKey": "PGPY"
                }
              }
            ],
            "mnemonicPhrase": "M",
            "pgpPassphrase": ""
          }
        },
        "derivedAddr": "A1"
      },
      "steps": [
        {
          "faults": {
            "writeFailed": true
          },
          "expect": {
            "importCode": "import_failed",
            "store": null,
            "read": {
              "code": "error",
              "sub": "import_not_done"
            },
            "legacyKept": true
          }
        }
      ]
    },
    {
      "id": "IM-05",
      "title": "导入失败后重试成功：旧存储在成功前保留；成功后读取为 ok",
      "init": {
        "store": null,
        "legacy": {
          "state": "found",
          "recordAddr": "A1",
          "record": {
            "profiles": [
              {
                "keyID": "A1",
                "emailAddr": "x",
                "privateKeyArmor": "EOA",
                "chatManager": {
                  "router": "r",
                  "pgpKey": {
                    "privateKey": "PGPX",
                    "publicKey": "PUB",
                    "keyID": "K"
                  }
                },
                "pgpKey": {
                  "privateKey": "PGPY"
                }
              }
            ],
            "mnemonicPhrase": "M",
            "pgpPassphrase": ""
          }
        },
        "derivedAddr": "A1"
      },
      "steps": [
        {
          "faults": {
            "writeFailed": true
          },
          "expect": {
            "importCode": "import_failed",
            "store": null,
            "read": {
              "code": "error",
              "sub": "import_not_done"
            },
            "legacyKept": true
          }
        },
        {
          "faults": {},
          "expect": {
            "importCode": "import_ok",
            "store": {
              "rev": 1,
              "record": {
                "rev": 1,
                "schemaVersion": 2,
                "profiles": [
                  {
                    "keyID": "A1",
                    "emailAddr": "x",
                    "privateKeyArmor": "EOA",
                    "chatManager": {
                      "router": "r"
                    }
                  }
                ],
                "mnemonicPhrase": "M"
              }
            },
            "read": {
              "code": "ok",
              "schemaVersion": 1,
              "record": {
                "rev": 1,
                "schemaVersion": 2,
                "profiles": [
                  {
                    "keyID": "A1",
                    "emailAddr": "x",
                    "privateKeyArmor": "EOA",
                    "chatManager": {
                      "router": "r"
                    }
                  }
                ],
                "mnemonicPhrase": "M"
              }
            },
            "legacyKept": true
          }
        }
      ]
    },
    {
      "id": "IM-06",
      "title": "地址不一致：由私钥派生的地址 A2 不等于旧记录 A1，判失败，旧数据保留，不写入",
      "init": {
        "store": null,
        "legacy": {
          "state": "found",
          "recordAddr": "A1",
          "record": {
            "profiles": [
              {
                "keyID": "A1",
                "emailAddr": "x",
                "privateKeyArmor": "EOA",
                "chatManager": {
                  "router": "r",
                  "pgpKey": {
                    "privateKey": "PGPX",
                    "publicKey": "PUB",
                    "keyID": "K"
                  }
                },
                "pgpKey": {
                  "privateKey": "PGPY"
                }
              }
            ],
            "mnemonicPhrase": "M",
            "pgpPassphrase": ""
          }
        },
        "derivedAddr": "A2"
      },
      "steps": [
        {
          "faults": {},
          "expect": {
            "importCode": "address_mismatch",
            "store": null,
            "read": {
              "code": "error",
              "sub": "import_not_done"
            },
            "legacyKept": true
          }
        }
      ]
    },
    {
      "id": "IM-07",
      "title": "原生已有页面钱包副本：不再导入，旧存储不读取",
      "init": {
        "store": {
          "rev": 2,
          "record": {
            "rev": 2,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "A1",
                "privateKeyArmor": "EOA"
              }
            ],
            "mnemonicPhrase": "M"
          }
        },
        "legacy": {
          "state": "unreadable"
        },
        "derivedAddr": null
      },
      "steps": [
        {
          "faults": {},
          "expect": {
            "importCode": "exists",
            "store": {
              "rev": 2,
              "record": {
                "rev": 2,
                "schemaVersion": 2,
                "profiles": [
                  {
                    "keyID": "A1",
                    "privateKeyArmor": "EOA"
                  }
                ],
                "mnemonicPhrase": "M"
              }
            },
            "read": {
              "code": "ok",
              "schemaVersion": 1,
              "record": {
                "rev": 2,
                "schemaVersion": 2,
                "profiles": [
                  {
                    "keyID": "A1",
                    "privateKeyArmor": "EOA"
                  }
                ],
                "mnemonicPhrase": "M"
              }
            }
          }
        }
      ]
    },
    {
      "id": "IM-08",
      "title": "先不可读、后可读：不可读期间不得返回 absent；可读后导入成功",
      "init": {
        "store": null,
        "legacy": {
          "state": "unreadable"
        },
        "derivedAddr": "A1"
      },
      "steps": [
        {
          "faults": {},
          "legacyNext": "unreadable",
          "expect": {
            "importCode": "legacy_unreadable",
            "store": null,
            "read": {
              "code": "migrating"
            }
          }
        },
        {
          "faults": {},
          "legacyNext": {
            "state": "found",
            "recordAddr": "A1",
            "record": {
              "profiles": [
                {
                  "keyID": "A1",
                  "emailAddr": "x",
                  "privateKeyArmor": "EOA",
                  "chatManager": {
                    "router": "r",
                    "pgpKey": {
                      "privateKey": "PGPX",
                      "publicKey": "PUB",
                      "keyID": "K"
                    }
                  },
                  "pgpKey": {
                    "privateKey": "PGPY"
                  }
                }
              ],
              "mnemonicPhrase": "M",
              "pgpPassphrase": ""
            }
          },
          "expect": {
            "importCode": "import_ok",
            "store": {
              "rev": 1,
              "record": {
                "rev": 1,
                "schemaVersion": 2,
                "profiles": [
                  {
                    "keyID": "A1",
                    "emailAddr": "x",
                    "privateKeyArmor": "EOA",
                    "chatManager": {
                      "router": "r"
                    }
                  }
                ],
                "mnemonicPhrase": "M"
              }
            },
            "read": {
              "code": "ok",
              "schemaVersion": 1,
              "record": {
                "rev": 1,
                "schemaVersion": 2,
                "profiles": [
                  {
                    "keyID": "A1",
                    "emailAddr": "x",
                    "privateKeyArmor": "EOA",
                    "chatManager": {
                      "router": "r"
                    }
                  }
                ],
                "mnemonicPhrase": "M"
              }
            }
          }
        }
      ]
    },
    {
      "id": "IM-09",
      "title": "首次导入：旧记录残留 beamio.pgpPublicKeyArmor、beamio.pgpPublicKeyID：导入时剥离，其余 beamio 字段保留（r3bo，R430）",
      "init": {
        "store": null,
        "legacy": {
          "state": "found",
          "recordAddr": "A1",
          "record": {
            "profiles": [
              {
                "keyID": "A1",
                "emailAddr": "x",
                "privateKeyArmor": "EOA"
              }
            ],
            "mnemonicPhrase": "M",
            "beamio": {
              "accountName": "n",
              "pgpPublicKeyArmor": "PUB",
              "pgpPublicKeyID": "K"
            }
          }
        },
        "derivedAddr": "A1"
      },
      "steps": [
        {
          "faults": {},
          "expect": {
            "importCode": "import_ok",
            "store": {
              "rev": 1,
              "record": {
                "rev": 1,
                "schemaVersion": 2,
                "profiles": [
                  {
                    "keyID": "A1",
                    "emailAddr": "x",
                    "privateKeyArmor": "EOA"
                  }
                ],
                "mnemonicPhrase": "M",
                "beamio": {
                  "accountName": "n"
                }
              }
            },
            "read": {
              "code": "ok",
              "schemaVersion": 1,
              "record": {
                "rev": 1,
                "schemaVersion": 2,
                "profiles": [
                  {
                    "keyID": "A1",
                    "emailAddr": "x",
                    "privateKeyArmor": "EOA"
                  }
                ],
                "mnemonicPhrase": "M",
                "beamio": {
                  "accountName": "n"
                }
              }
            }
          }
        }
      ]
    },
    {
      "id": "IM-10",
      "title": "r3cj（AJ.4，R634 第 2 条）：首次导入时旧记录残留 PGP 私钥头（未剥离路径）：import_failed（outcome not_done，读回 import_not_done），旧存储保留，不写入",
      "init": {
        "store": null,
        "legacy": {
          "state": "found",
          "recordAddr": "A1",
          "record": {
            "profiles": [
              {
                "keyID": "A1",
                "emailAddr": "BEGIN PGP PRIVATE KEY",
                "privateKeyArmor": "EOA"
              }
            ],
            "mnemonicPhrase": "M"
          }
        },
        "derivedAddr": "A1"
      },
      "steps": [
        {
          "faults": {},
          "expect": {
            "importCode": "import_failed",
            "store": null,
            "read": {
              "code": "error",
              "sub": "import_not_done"
            },
            "legacyKept": true
          }
        }
      ]
    },
    {
      "id": "IM-11",
      "title": "r3lh（iOS 用例 6）：原生记录已存在，旧存储确认为空：importCode exists（不是 absent），原生记录不变，读回 ok",
      "init": {
        "store": {
          "rev": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "A1",
                "emailAddr": "x",
                "privateKeyArmor": "EOA",
                "chatManager": {
                  "router": "r"
                }
              }
            ],
            "mnemonicPhrase": "M"
          }
        },
        "legacy": {
          "state": "absent"
        },
        "derivedAddr": null
      },
      "steps": [
        {
          "faults": {},
          "expect": {
            "importCode": "exists",
            "store": {
              "rev": 1,
              "record": {
                "rev": 1,
                "schemaVersion": 2,
                "profiles": [
                  {
                    "keyID": "A1",
                    "emailAddr": "x",
                    "privateKeyArmor": "EOA",
                    "chatManager": {
                      "router": "r"
                    }
                  }
                ],
                "mnemonicPhrase": "M"
              }
            },
            "read": {
              "code": "ok",
              "schemaVersion": 1,
              "record": {
                "rev": 1,
                "schemaVersion": 2,
                "profiles": [
                  {
                    "keyID": "A1",
                    "emailAddr": "x",
                    "privateKeyArmor": "EOA",
                    "chatManager": {
                      "router": "r"
                    }
                  }
                ],
                "mnemonicPhrase": "M"
              }
            }
          }
        }
      ]
    }
  ],
  "ackCases": [
    {
      "id": "AK-01",
      "title": "读回 ok：ack 信封，数据在 result 中（r3bp，R431 第 1 条）",
      "kind": "read",
      "reqId": "r1",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "r1",
        "ok": true,
        "result": {
          "code": "ok",
          "schemaVersion": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a1",
                "privateKeyArmor": "EOA"
              }
            ]
          }
        }
      }
    },
    {
      "id": "AK-02",
      "title": "全新安装：旧存储确认不存在，指针为空：absent（唯一条件，r3bp，R431 第 2 条）",
      "kind": "read",
      "reqId": "r2",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "pointer": false
      },
      "store": null,
      "expect": {
        "type": "ack",
        "reqId": "r2",
        "ok": true,
        "result": {
          "code": "absent"
        }
      }
    },
    {
      "id": "AK-03",
      "title": "全新安装：旧存储确认为空，指针为空：absent（r3bp）",
      "kind": "read",
      "reqId": "r3",
      "ctx": {
        "origin": "allowed",
        "legacy": "empty",
        "pointer": false
      },
      "store": null,
      "expect": {
        "type": "ack",
        "reqId": "r3",
        "ok": true,
        "result": {
          "code": "absent"
        }
      }
    },
    {
      "id": "AK-04",
      "title": "旧存储读不到，指针为空：migrating（r3rz，U.6），不得 absent，设备标记置位（r3bp，R431 第 3 条）",
      "kind": "read",
      "reqId": "r4",
      "ctx": {
        "origin": "allowed",
        "legacy": "unreadable",
        "pointer": false
      },
      "store": null,
      "expect": {
        "type": "ack",
        "reqId": "r4",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-05",
      "title": "标记存在，之后旧存储确认不存在：absent，标记清除（r3bp）",
      "kind": "read",
      "reqId": "r5",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "marker": true,
        "pointer": false
      },
      "store": null,
      "expect": {
        "type": "ack",
        "reqId": "r5",
        "ok": true,
        "result": {
          "code": "absent"
        }
      }
    },
    {
      "id": "AK-06",
      "title": "标记存在，旧存储仍读不到：error，不得 absent（r3bp）",
      "kind": "read",
      "reqId": "r6",
      "ctx": {
        "origin": "allowed",
        "legacy": "unreadable",
        "marker": true,
        "pointer": false
      },
      "store": null,
      "expect": {
        "type": "ack",
        "reqId": "r6",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-07",
      "title": "标记存在，未重新读取旧存储：error，不得 absent（r3bp）",
      "kind": "read",
      "reqId": "r7",
      "ctx": {
        "origin": "allowed",
        "marker": true,
        "pointer": false
      },
      "store": null,
      "expect": {
        "type": "ack",
        "reqId": "r7",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-08",
      "title": "指针存在而记录缺失，旧存储确认不存在：error（account_record_missing），不得 absent（r3bp）",
      "kind": "read",
      "reqId": "r8",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "pointer": true
      },
      "store": null,
      "expect": {
        "type": "ack",
        "reqId": "r8",
        "ok": true,
        "result": {
          "code": "error",
          "sub": "account_record_missing"
        }
      }
    },
    {
      "id": "AK-09",
      "title": "旧记录存在但导入未完成：error（import_not_done），不得 absent（r3bp）",
      "kind": "read",
      "reqId": "r9",
      "ctx": {
        "origin": "allowed",
        "legacy": "found",
        "pointer": false
      },
      "store": null,
      "expect": {
        "type": "ack",
        "reqId": "r9",
        "ok": true,
        "result": {
          "code": "error",
          "sub": "import_not_done"
        }
      }
    },
    {
      "id": "AK-10",
      "title": "无钥（N）且无记录，旧存储确认为空，指针为空：写入 migrating（R1520b 第 9 项统一；R1532 第 2 项；r3mg；原 ok 作废）",
      "kind": "write",
      "reqId": "w1",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "acctUnknown": true
      },
      "store": null,
      "req": {
        "reqId": "w1",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w1",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-11",
      "title": "写入 rev 不一致：ack 结果 conflict，含 currentRev（r3bp）",
      "kind": "write",
      "reqId": "w2",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "nativeKey": true
      },
      "store": {
        "rev": 3,
        "record": {
          "rev": 3,
          "schemaVersion": 1
        }
      },
      "req": {
        "reqId": "w2",
        "record": {
          "rev": 2,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w2",
        "ok": true,
        "result": {
          "code": "conflict",
          "currentRev": 3
        }
      }
    },
    {
      "id": "AK-12",
      "title": "写入内容拒绝（W 在 schemaVersion 1）：ack 结果含路径名（r3bp）",
      "kind": "write",
      "reqId": "w3",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "reqId": "w3",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "profiles": [
            {
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w3",
        "ok": true,
        "result": {
          "code": "wallet_copy_not_approved",
          "names": [
            "profiles[*].privateKeyArmor"
          ]
        }
      }
    },
    {
      "id": "AK-13",
      "title": "reqId 缺失（信封级）：ok:false，reqId 为 null，error 为 bad_request（r3bp）",
      "kind": "write",
      "reqId": "x13",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent"
      },
      "store": null,
      "req": {
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": null,
        "ok": false,
        "error": "bad_request"
      }
    },
    {
      "id": "AK-14",
      "title": "超过 2 MB（信封级）：ok:false，error 为 too_large（r3bp）",
      "kind": "write",
      "reqId": "w4",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "sizeBytes": 2097153
      },
      "store": null,
      "req": {
        "reqId": "w4",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w4",
        "ok": false,
        "error": "too_large"
      }
    },
    {
      "id": "AK-15",
      "title": "标记存在且无记录（旧存储未确认不存在）：写入拒绝为 migrating，不首次写入（r3bp）",
      "kind": "write",
      "reqId": "w5",
      "ctx": {
        "origin": "allowed",
        "marker": true,
        "legacy": "unreadable"
      },
      "store": null,
      "req": {
        "reqId": "w5",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w5",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-16",
      "title": "来源拒绝（信封级）：ok:false，error 为 origin_refused（r3bp）",
      "kind": "read",
      "reqId": "r16",
      "ctx": {
        "origin": "refused"
      },
      "store": null,
      "expect": {
        "type": "ack",
        "reqId": "r16",
        "ok": false,
        "error": "origin_refused"
      }
    },
    {
      "id": "AK-17",
      "title": "记录存在、设备标记存在（旧存储不可读）：以记录为准，返回 ok（r3bq，R439 第 3 条）",
      "kind": "read",
      "reqId": "r17",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "legacy": "unreadable",
        "marker": true,
        "pointer": false
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "mnemonicPhrase": "M",
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "r17",
        "ok": true,
        "result": {
          "code": "ok",
          "schemaVersion": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 2,
            "mnemonicPhrase": "M",
            "profiles": [
              {
                "keyID": "a1",
                "privateKeyArmor": "EOA"
              }
            ]
          }
        }
      }
    },
    {
      "id": "AK-18",
      "title": "未读取旧存储、指针为空、无标记、无记录：migrating，不进引导，稍后重试（r3bq，R439 第 1 条）",
      "kind": "read",
      "reqId": "r18",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": null,
      "expect": {
        "type": "ack",
        "reqId": "r18",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-19",
      "title": "记录存在但无与账户 EOA 匹配的档案：error（account_mismatch），不新建钱包（r3bq，R439 第 2 条）",
      "kind": "read",
      "reqId": "r19",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "b2",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "r19",
        "ok": true,
        "result": {
          "code": "error",
          "sub": "account_mismatch"
        }
      }
    },
    {
      "id": "AK-20",
      "title": "记录存在，匹配档案缺 privateKeyArmor：error（needs_native_recovery）（r3bq，R432、R439 第 2 条）",
      "kind": "read",
      "reqId": "r20",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "emailAddr": "x"
            }
          ]
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "r20",
        "ok": true,
        "result": {
          "code": "error",
          "sub": "needs_native_recovery"
        }
      }
    },
    {
      "id": "AK-21",
      "title": "每次读回均剥离残留 PGP 公开字段（chatManager.pgpKey.*、beamio.pgpPublicKeyArmor/ID）；存储不改写（r3br，R441 第 2 条）",
      "kind": "read",
      "reqId": "r21",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 1,
          "profiles": [
            {
              "keyID": "a1",
              "chatManager": {
                "router": "r",
                "pgpKey": {
                  "publicKey": "P",
                  "keyID": "K"
                }
              }
            }
          ],
          "beamio": {
            "accountName": "n",
            "pgpPublicKeyArmor": "PUB",
            "pgpPublicKeyID": "K"
          }
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "r21",
        "ok": true,
        "result": {
          "code": "ok",
          "schemaVersion": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 1,
            "profiles": [
              {
                "keyID": "a1",
                "chatManager": {
                  "router": "r"
                }
              }
            ],
            "beamio": {
              "accountName": "n"
            }
          }
        }
      }
    },
    {
      "id": "AK-22",
      "title": "原生创建写入亦不得携带 PGP 公开字段：页面记录不含 PGP，原生写入同样 bad_request（r3br，R441 第 1 条）",
      "kind": "write",
      "reqId": "w22",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "eoa": "a1",
        "nativeWrite": true
      },
      "store": null,
      "req": {
        "reqId": "w22",
        "record": {
          "rev": 0,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA",
              "chatManager": {
                "router": "r",
                "pgpKey": {
                  "publicKey": "PUB",
                  "keyID": "K"
                }
              }
            }
          ]
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w22",
        "ok": true,
        "result": {
          "code": "bad_request",
          "names": [
            "profiles[*].chatManager.pgpKey.keyID",
            "profiles[*].chatManager.pgpKey.publicKey"
          ]
        }
      }
    },
    {
      "id": "AK-23",
      "title": "未完成读取（旧存储未读取）、原生记录为空：写入一律拒绝为 migrating（r3bs，R442 第 3 条）",
      "kind": "write",
      "reqId": "w23",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1"
      },
      "store": null,
      "req": {
        "reqId": "w23",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w23",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-24",
      "title": "旧记录已找到、导入未完成：写入拒绝为 migrating，不覆盖旧数据（r3bs）",
      "kind": "write",
      "reqId": "w24",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "legacy": "found"
      },
      "store": null,
      "req": {
        "reqId": "w24",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w24",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-25",
      "title": "旧存储不可读：写入拒绝为 migrating（r3bs）",
      "kind": "write",
      "reqId": "w25",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "legacy": "unreadable"
      },
      "store": null,
      "req": {
        "reqId": "w25",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w25",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-26",
      "title": "原生记录存在（读取已为 ok）：写入按 rev 正常处理（r3bs）",
      "kind": "write",
      "reqId": "w26",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "nativeKey": true
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 1
        }
      },
      "req": {
        "reqId": "w26",
        "record": {
          "rev": 1,
          "schemaVersion": 1,
          "profiles": [
            {
              "emailAddr": "x"
            }
          ]
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w26",
        "ok": true,
        "result": {
          "code": "ok",
          "rev": 2
        }
      }
    },
    {
      "id": "AK-27",
      "title": "指针存在而记录为空：写入拒绝为 migrating，不新建记录（r3bs）",
      "kind": "write",
      "reqId": "w27",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "legacy": "absent",
        "pointer": true
      },
      "store": null,
      "req": {
        "reqId": "w27",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w27",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-28",
      "title": "设备标记存在且原生记录存在：写入一律拒绝为 migrating（r3bu，R447 第 1 项，已定）",
      "kind": "write",
      "reqId": "w28",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "marker": true
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 1
        }
      },
      "req": {
        "reqId": "w28",
        "record": {
          "rev": 1,
          "schemaVersion": 1,
          "profiles": [
            {
              "emailAddr": "x"
            }
          ]
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w28",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-29",
      "title": "账户 a1（有钥匙）的页面副本不含 a1 档案（A：他账户记录不可见，§25.52U.4）；旧存储确认为空：error（account_mismatch），不答 absent（iOS 用例 1；规格 §25.52U.4）。iOS 原期望 account_record_missing，与规格不符，待 PM 裁定",
      "kind": "read",
      "reqId": "r29",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "legacy": "empty",
        "pointer": false
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "b2",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "r29",
        "ok": true,
        "result": {
          "code": "error",
          "sub": "account_mismatch"
        }
      }
    },
    {
      "id": "AK-30",
      "title": "同 AK-29 的记录（无匹配档案）；指针为空；旧存储确认为空：写入按 rev 处理，返回 conflict（currentRev 1），不返回 migrating（iOS 用例 2 的写入部分；规格 §25.52W 表“原生记录存在，无匹配档案：按 rev 处理”）。iOS 原期望写入门闸关闭，与规格不符；PM 已裁定（总PM：conflict，currentRev 1，依据 r3lo：rev 校验先于 W 字段与 schema 校验）",
      "kind": "write",
      "reqId": "w30",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "legacy": "empty",
        "pointer": false
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "b2",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "req": {
        "reqId": "w30",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w30",
        "ok": true,
        "result": {
          "code": "conflict",
          "currentRev": 1
        }
      }
    },
    {
      "id": "AK-31",
      "title": "指针为空；原生记录存在且与账户 EOA 匹配、档案有 privateKeyArmor；旧存储确认为空：ok（记录优先，§25.52U.5；读到记录时指针修复置位）。iOS 原期望 account_record_missing，与规格不符，待 PM 裁定（iOS 用例 2 的读取部分，若记录为匹配账户）",
      "kind": "read",
      "reqId": "r31",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "legacy": "empty",
        "pointer": false
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "r31",
        "ok": true,
        "result": {
          "code": "ok",
          "schemaVersion": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a1",
                "privateKeyArmor": "EOA"
              }
            ]
          }
        }
      }
    },
    {
      "id": "AK-33",
      "title": "原生记录存在且与账户 EOA 匹配、档案有 privateKeyArmor；旧存储未读取（legacy 未读）：ok，不答 migrating（记录优先；§25.52U.3 的 migrating 只用于无记录）。iOS 原期望 migrating，与规格不符，待 PM 裁定（iOS 用例 4）",
      "kind": "read",
      "reqId": "r33",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "pointer": false
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "r33",
        "ok": true,
        "result": {
          "code": "ok",
          "schemaVersion": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a1",
                "privateKeyArmor": "EOA"
              }
            ]
          }
        }
      }
    },
    {
      "id": "AK-34",
      "title": "无原生钥；指针为空；旧存储确认为空；壳存储的副本内有 EOA 私钥（b2）：副本内的钥计为原生钥，账户为 b2，ok（r3mh，R1539 第 (a) 项；原 account_mismatch 作废）",
      "kind": "read",
      "reqId": "r34",
      "ctx": {
        "origin": "allowed",
        "legacy": "empty",
        "pointer": false,
        "acctUnknown": true
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "b2",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "r34",
        "ok": true,
        "result": {
          "code": "ok",
          "schemaVersion": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "b2",
                "privateKeyArmor": "EOA"
              }
            ]
          }
        }
      }
    },
    {
      "id": "AK-35",
      "title": "无原生钥；指针已置位；旧存储确认不存在；壳存储的副本内有 EOA 私钥（b2）：副本内的钥计为原生钥，账户为 b2，ok（r3mh，R1539 第 (a) 项；原 account_mismatch 作废）",
      "kind": "read",
      "reqId": "r35",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "pointer": true,
        "acctUnknown": true
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "b2",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "r35",
        "ok": true,
        "result": {
          "code": "ok",
          "schemaVersion": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "b2",
                "privateKeyArmor": "EOA"
              }
            ]
          }
        }
      }
    },
    {
      "id": "AK-36",
      "title": "设备标记存在、页面副本缺失、旧存储尚未读取（未确认）：写入一律 migrating（Y.2；与钥是否存在无关；钥存在的变体同样 migrating，按 B；对照 AK-10；r3me）",
      "kind": "write",
      "reqId": "w36",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "marker": true,
        "pointer": false
      },
      "store": null,
      "req": {
        "reqId": "w36",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w36",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-37",
      "title": "残留钥匙：页面副本缺失、原生钥匙存在、旧存储确认为空、指针为空，且不属于建号事务：写入 migrating（B；R1519 2；建号事务见 AK-42；r3md）",
      "kind": "write",
      "reqId": "w37",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "legacy": "absent",
        "pointer": false,
        "nativeKey": true
      },
      "store": null,
      "req": {
        "reqId": "w37",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w37",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-38",
      "title": "存储被锁、设备标记不存在、rev 相符、页面副本存在：write_failed，恰好一次（CH.1；W.3 次序：守卫、rev 之后；r3ls）",
      "kind": "write",
      "reqId": "w38",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "locked": true
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 1
        }
      },
      "req": {
        "reqId": "w38",
        "record": {
          "rev": 1,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w38",
        "ok": true,
        "result": {
          "code": "write_failed"
        }
      }
    },
    {
      "id": "AK-39",
      "title": "设备标记存在且存储被锁、页面副本存在、rev 相符：migrating（守卫先于存储锁定，r3lm；r3ls）",
      "kind": "write",
      "reqId": "w39",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "marker": true,
        "locked": true
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 1
        }
      },
      "req": {
        "reqId": "w39",
        "record": {
          "rev": 1,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w39",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-40",
      "title": "账户未知，页面副本枚举失败（不完整或失败），旧存储确认为空，指针为空：读取答 error/record_unreadable，不答 absent，不答 account_mismatch（r3lz；CH.1）",
      "kind": "read",
      "reqId": "r40",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "pointer": false,
        "enumFailed": true
      },
      "store": null,
      "expect": {
        "type": "ack",
        "reqId": "r40",
        "ok": true,
        "result": {
          "code": "error",
          "sub": "record_unreadable"
        }
      }
    },
    {
      "id": "AK-41",
      "title": "账户未知，页面副本枚举失败，旧存储确认为空，指针为空：写入拒绝，返回 migrating（未完成读取；r3lz；与 r3lw 第 4 条同一读法）",
      "kind": "write",
      "reqId": "w41",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "pointer": false,
        "enumFailed": true
      },
      "store": null,
      "req": {
        "reqId": "w41",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w41",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-42",
      "title": "建号事务：钥匙由本事务生成（账户 a1），钥匙生成前已取得 absent，旧存储确认为空，指针为空，页面副本缺失：首次页面副本写入放行，按 rev 落盘（r3md，R1519 3）",
      "kind": "write",
      "reqId": "w42",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "nativeKey": true,
        "legacy": "absent",
        "pointer": false,
        "creationTxn": true,
        "explicitChoice": true
      },
      "store": null,
      "req": {
        "reqId": "w42",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w42",
        "ok": true,
        "result": {
          "code": "ok",
          "rev": 1
        }
      }
    },
    {
      "id": "AK-43",
      "title": "PY.18(b)，第二账户建号本版不支持：第二个账户、指针已置位、建号事务内写入：写入答 migrating，不写入、不切换指针、不删钥、不改现有副本（r3rz 总PM 确认 (b)；原“首次写入放行”期望作废）",
      "kind": "write",
      "reqId": "w43",
      "ctx": {
        "origin": "allowed",
        "eoa": "a2",
        "nativeKey": true,
        "legacy": "absent",
        "pointer": true,
        "creationTxn": true,
        "explicitChoice": true
      },
      "store": null,
      "req": {
        "reqId": "w43",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w43",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-44",
      "title": "第二个账户：指针已置位，事务外（无建号事务），钥存在而页面副本缺失：migrating（W.3 第 3 条与 B；r3me）",
      "kind": "write",
      "reqId": "w44",
      "ctx": {
        "origin": "allowed",
        "eoa": "a2",
        "nativeKey": true,
        "legacy": "absent",
        "pointer": true
      },
      "store": null,
      "req": {
        "reqId": "w44",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w44",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-46",
      "title": "存储被锁、页面副本存在、rev 不符：write_failed（锁定先于 rev 判定，R1520b 6；r3me）",
      "kind": "write",
      "reqId": "w46",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "locked": true
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 1
        }
      },
      "req": {
        "reqId": "w46",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w46",
        "ok": true,
        "result": {
          "code": "write_failed"
        }
      }
    },
    {
      "id": "AK-47",
      "title": "建号事务无明确用户选择（creationTxn 为真，explicitChoice 为假）：写入 migrating；不进入建号模式（R1525 第 1 项）",
      "kind": "write",
      "reqId": "w47",
      "ctx": {
        "origin": "allowed",
        "eoa": "a2",
        "nativeKey": true,
        "legacy": "absent",
        "pointer": true,
        "creationTxn": true,
        "explicitChoice": false
      },
      "store": null,
      "req": {
        "reqId": "w47",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w47",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-48",
      "title": "PY.18(b)，第二账户建号本版不支持：建号模式（用户明确选择）但指针指向 a1（非空）：读取答 migrating，不进入建号，不删钥，不改现有副本（r3rz 总PM 裁定；原“absent”期望作废；R1525 第 3 项 A 的 absent 仅适用于指针为空）",
      "kind": "read",
      "reqId": "r48",
      "ctx": {
        "origin": "allowed",
        "creationMode": true,
        "explicitChoice": true,
        "legacy": "absent",
        "pointer": true,
        "pointerAcct": "a1",
        "keys": [
          "a1"
        ]
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "r48",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-49",
      "title": "建号模式：旧存储读不到：migrating（r3rz，U.6），不答 absent（未确定即不建号，R1520b 第 4 项）",
      "kind": "read",
      "reqId": "r49",
      "ctx": {
        "origin": "allowed",
        "creationMode": true,
        "explicitChoice": true,
        "legacy": "unreadable",
        "pointer": true,
        "pointerAcct": "a1",
        "keys": [
          "a1"
        ]
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "r49",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-50",
      "title": "建号模式：旧记录已找到、导入未完成：import_not_done，不答 absent（R1525 第 3 项）。判定依据：legacyFound 的 import_not_done 先于 PY.18(b) 的通用拒绝（总PM 确认 (a)，与 creationModeReadAnswer 顺序一致）",
      "kind": "read",
      "reqId": "r50",
      "ctx": {
        "origin": "allowed",
        "creationMode": true,
        "explicitChoice": true,
        "legacy": "found",
        "pointer": true,
        "pointerAcct": "a1",
        "keys": [
          "a1"
        ]
      },
      "store": null,
      "expect": {
        "type": "ack",
        "reqId": "r50",
        "ok": true,
        "result": {
          "code": "error",
          "sub": "import_not_done"
        }
      }
    },
    {
      "id": "AK-51",
      "title": "无明确用户选择：creationMode 不生效，按既有规则读取指针账户 a1 的记录，答 ok（R1525 第 1 项）",
      "kind": "read",
      "reqId": "r51",
      "ctx": {
        "origin": "allowed",
        "creationMode": true,
        "explicitChoice": false,
        "legacy": "absent",
        "pointer": true,
        "pointerAcct": "a1",
        "keys": [
          "a1"
        ]
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "r51",
        "ok": true,
        "result": {
          "code": "ok",
          "schemaVersion": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a1",
                "privateKeyArmor": "EOA"
              }
            ]
          }
        }
      }
    },
    {
      "id": "AK-52",
      "title": "建号完成（指针已切换到 a2，a2 记录存在；a1 的记录不在本存储视图中）：读取 a2 答 ok（R1525 第 2 项、第 3 项后段）",
      "kind": "read",
      "reqId": "r52",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "pointer": true,
        "pointerAcct": "a2",
        "keys": [
          "a1",
          "a2"
        ]
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a2",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "r52",
        "ok": true,
        "result": {
          "code": "ok",
          "schemaVersion": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a2",
                "privateKeyArmor": "EOA"
              }
            ]
          }
        }
      }
    },
    {
      "id": "AK-53",
      "title": "建号中断（指针保持旧值 a1，残留 a2 钥，a2 页面副本缺失）：读取答 a1 的记录 ok；残留钥不改变账户（R1525 第 2 项；R1533 两钥加指针）",
      "kind": "read",
      "reqId": "r53",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "pointer": true,
        "pointerAcct": "a1",
        "keys": [
          "a1",
          "a2"
        ]
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "r53",
        "ok": true,
        "result": {
          "code": "ok",
          "schemaVersion": 1,
          "record": {
            "rev": 1,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a1",
                "privateKeyArmor": "EOA"
              }
            ]
          }
        }
      }
    },
    {
      "id": "AK-54",
      "title": "指针指向 a2 而 a2 的钥缺失（指针不得指向无页面副本的账户之外的情形，失败关闭）：error account_record_missing（R1533 第 2 条；T.6）",
      "kind": "read",
      "reqId": "r54",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "pointer": true,
        "pointerAcct": "a2",
        "keys": [
          "a1"
        ]
      },
      "store": null,
      "expect": {
        "type": "ack",
        "reqId": "r54",
        "ok": true,
        "result": {
          "code": "error",
          "sub": "account_record_missing"
        }
      }
    },
    {
      "id": "AK-55",
      "title": "指针为空、两把钥：读取 not_ready，不自动选择（R1533 第 3 条；N 第 2 项）",
      "kind": "read",
      "reqId": "r55",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "pointer": false,
        "keys": [
          "a1",
          "a2"
        ]
      },
      "store": null,
      "expect": {
        "type": "ack",
        "reqId": "r55",
        "ok": true,
        "result": {
          "code": "not_ready"
        }
      }
    },
    {
      "id": "AK-56",
      "title": "指针已指向 a1、两把钥、a1 记录存在：写入按 rev 落盘，答 ok（R1533 第 1 条）",
      "kind": "write",
      "reqId": "w56",
      "ctx": {
        "origin": "allowed",
        "pointer": true,
        "pointerAcct": "a1",
        "keys": [
          "a1",
          "a2"
        ]
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "req": {
        "reqId": "w56",
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ]
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w56",
        "ok": true,
        "result": {
          "code": "ok",
          "rev": 2
        }
      }
    },
    {
      "id": "AK-57",
      "title": "指针指向 a2 而 a2 的钥缺失：写入 migrating（失败关闭；R1533 第 2 条）",
      "kind": "write",
      "reqId": "w57",
      "ctx": {
        "origin": "allowed",
        "pointer": true,
        "pointerAcct": "a2",
        "keys": [
          "a1"
        ]
      },
      "store": null,
      "req": {
        "reqId": "w57",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w57",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-58",
      "title": "指针为空、两把钥：写入 migrating（不自动选择；R1533 第 3 条）",
      "kind": "write",
      "reqId": "w58",
      "ctx": {
        "origin": "allowed",
        "pointer": false,
        "keys": [
          "a1",
          "a2"
        ]
      },
      "store": null,
      "req": {
        "reqId": "w58",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w58",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-59",
      "title": "建号模式、钥生成之前（待建账户，尚无钥）：写入 migrating；写入须在钥生成之后（R1520b 第 4 项）",
      "kind": "write",
      "reqId": "w59",
      "ctx": {
        "origin": "allowed",
        "creationMode": true,
        "explicitChoice": true,
        "legacy": "absent",
        "pointer": true,
        "pointerAcct": "a1",
        "keys": [
          "a1"
        ]
      },
      "store": null,
      "req": {
        "reqId": "w59",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w59",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "AK-60",
      "title": "指针指向 a2，a2 钥存在而页面副本缺失：读取 error account_record_missing，不答 absent、不答 migrating（r2.5.12：第 57(1) 项取代 25.52Y.110(b) 的读路径 migrating；U.6 第 1 行）",
      "kind": "read",
      "reqId": "r60",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "pointer": true,
        "pointerAcct": "a2",
        "keys": [
          "a1",
          "a2"
        ],
        "nativeKey": true
      },
      "store": null,
      "expect": {
        "type": "ack",
        "reqId": "r60",
        "ok": true,
        "result": {
          "code": "error",
          "sub": "account_record_missing"
        }
      }
    },
    {
      "id": "AK-61",
      "title": "无原生钥；指针为空；旧存储确认为空；壳存储的副本内无 EOA 私钥：无账户，error account_mismatch，不答 absent（原 AK-34 的意义，r3mh）",
      "kind": "read",
      "reqId": "r61",
      "ctx": {
        "origin": "allowed",
        "legacy": "empty",
        "pointer": false,
        "acctUnknown": true
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "b2",
              "emailAddr": "x"
            }
          ]
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "r61",
        "ok": true,
        "result": {
          "code": "error",
          "sub": "account_mismatch"
        }
      }
    },
    {
      "id": "AK-62",
      "title": "无原生钥；指针已置位；旧存储确认不存在；壳存储的副本内无 EOA 私钥：error account_mismatch，不答 account_record_missing（原 AK-35 的意义，r3mh）",
      "kind": "read",
      "reqId": "r62",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "pointer": true,
        "acctUnknown": true
      },
      "store": {
        "rev": 1,
        "record": {
          "rev": 1,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "b2",
              "emailAddr": "x"
            }
          ]
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "r62",
        "ok": true,
        "result": {
          "code": "error",
          "sub": "account_mismatch"
        }
      }
    },
    {
      "id": "AK-63",
      "title": "建号事务（有明确选择、钥生成前已取得 absent）但设备标记存在：写入 migrating；同会话建号被拒绝，直到下次启动或读取器重读（R1520b 第 4 项；Y.13 第 6 项；r3mh）",
      "kind": "write",
      "reqId": "w63",
      "ctx": {
        "origin": "allowed",
        "eoa": "a2",
        "nativeKey": true,
        "legacy": "absent",
        "pointer": false,
        "marker": true,
        "creationTxn": true,
        "explicitChoice": true
      },
      "store": null,
      "req": {
        "reqId": "w63",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "w63",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "CL-01",
      "title": "清除身份完成后（钥与页面副本已清除，指针已清除）：读取为 absent（clean 状态；R1545 第 (a) 项）",
      "kind": "read",
      "reqId": "r_cl1",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "pointer": false,
        "acctUnknown": true
      },
      "store": null,
      "expect": {
        "type": "ack",
        "reqId": "r_cl1",
        "ok": true,
        "result": {
          "code": "absent"
        }
      }
    }
  ],
  "ackStepCases": [
    {
      "id": "AK-32",
      "title": "iOS 用例 3：旧存储确认为空、无记录：absent；随后出现他账户记录：error（account_mismatch），不答 absent；记录移除且本步未读取旧存储：migrating，不答 absent（§25.52U.6）",
      "steps": [
        {
          "ctx": {
            "origin": "allowed",
            "legacy": "empty",
            "pointer": false
          },
          "store": null,
          "expect": {
            "code": "absent"
          }
        },
        {
          "ctx": {
            "origin": "allowed",
            "legacy": "empty",
            "pointer": false,
            "acctUnknown": true
          },
          "store": {
            "rev": 1,
            "record": {
              "rev": 1,
              "schemaVersion": 2,
              "profiles": [
                {
                  "keyID": "b2",
                  "emailAddr": "x"
                }
              ]
            }
          },
          "expect": {
            "code": "error",
            "sub": "account_mismatch"
          }
        },
        {
          "ctx": {
            "origin": "allowed",
            "pointer": false
          },
          "store": null,
          "expect": {
            "code": "migrating"
          }
        }
      ]
    },
    {
      "id": "CL-02",
      "title": "清除身份中断（钥与页面副本已清除，指针仍置位，清除阻塞仍在）：读取为 account_record_missing（失败关闭）；重做完成后指针已清除，读取为 absent（R1545 第 (a) 项，第 (b) 项的重做）",
      "steps": [
        {
          "ctx": {
            "origin": "allowed",
            "legacy": "absent",
            "pointer": true,
            "pointerAcct": "a1",
            "keys": []
          },
          "store": null,
          "expect": {
            "code": "error",
            "sub": "account_record_missing"
          }
        },
        {
          "ctx": {
            "origin": "allowed",
            "legacy": "absent",
            "pointer": false,
            "acctUnknown": true
          },
          "store": null,
          "expect": {
            "code": "absent"
          }
        }
      ]
    }
  ],
  "nativeCreateCases": [
    {
      "id": "NC-01",
      "title": "G0，account 为 BeamioTag，现行注册表确认无记录，无 SDK 记录：create，进入第一屏（r3bv，R454；r3jw 改注册表范围）",
      "input": {
        "gate": "G0",
        "hasAccount": true,
        "account": "alice",
        "registry": "unbound",
        "sdkRecord": false
      },
      "expect": {
        "code": "create",
        "page": "first_screen",
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "NC-02",
      "title": "G0，account 为 BeamioTag，现行注册表返回有效非零地址：already_bound，打开 nativeRecoveryOpen，不生成 EOA（r3bv；r3jw 改注册表范围）",
      "input": {
        "gate": "G0",
        "hasAccount": true,
        "account": "alice",
        "registry": "bound",
        "sdkRecord": false
      },
      "expect": {
        "code": "already_bound",
        "page": "nativeRecoveryOpen",
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "NC-03",
      "title": "G0，account 为 EOA，SDK 既有记录存在：already_bound，不生成 EOA（r3bv）",
      "input": {
        "gate": "G0",
        "hasAccount": true,
        "account": "0x1111111111111111111111111111111111111111",
        "registry": "unbound",
        "sdkRecord": true
      },
      "expect": {
        "code": "already_bound",
        "page": "nativeRecoveryOpen",
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "NC-04",
      "title": "G0，绑定查询失败：lookup_unavailable，不生成 EOA，页面稍后重试（r3bv，失败关闭）",
      "input": {
        "gate": "G0",
        "hasAccount": true,
        "account": "alice",
        "registry": "unavailable",
        "sdkRecord": false
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "NC-05",
      "title": "G1（设备已有钥）：not_available，门控不变，与绑定无关（r3bv）",
      "input": {
        "gate": "G1",
        "hasAccount": true,
        "account": "alice",
        "registry": "unbound",
        "sdkRecord": false
      },
      "expect": {
        "code": "not_available",
        "page": "none",
        "queried": []
      }
    },
    {
      "id": "NC-06",
      "title": "G2（已锁定）：not_available，门控不变；已绑定也不改变门控（r3bv）",
      "input": {
        "gate": "G2",
        "hasAccount": true,
        "account": "alice",
        "registry": "bound",
        "sdkRecord": false
      },
      "expect": {
        "code": "not_available",
        "page": "none",
        "queried": []
      }
    },
    {
      "id": "NC-07",
      "title": "G0，缺少 account：bad_request（account 必填，无法确认绑定，不生成 EOA）（r3bv）",
      "input": {
        "gate": "G0",
        "hasAccount": false,
        "registry": "unbound",
        "sdkRecord": false
      },
      "expect": {
        "code": "bad_request",
        "page": "none",
        "queried": []
      }
    },
    {
      "id": "NC-08",
      "title": "G0，account 为格式错误的 EOA：bad_request（r3bv）",
      "input": {
        "gate": "G0",
        "hasAccount": true,
        "account": "0x12",
        "registry": "unbound",
        "sdkRecord": false
      },
      "expect": {
        "code": "bad_request",
        "page": "none",
        "queried": []
      }
    },
    {
      "id": "NC-09",
      "title": "G0，account 为 BeamioTag，现行注册表确认无记录，但 SDK 既有记录存在（防御性）：already_bound（r3bv；r3jw 改注册表范围）",
      "input": {
        "gate": "G0",
        "hasAccount": true,
        "account": "alice",
        "registry": "unbound",
        "sdkRecord": true
      },
      "expect": {
        "code": "already_bound",
        "page": "nativeRecoveryOpen",
        "queried": [
          "current"
        ]
      }
    }
  ],
  "bindingLookupCases": [
    {
      "id": "BL-01",
      "title": "BeamioTag：getOwnerByAccountName 成功、解码通过、零地址（明确无记录），无 SDK 记录：create，进入第一屏",
      "ctx": {
        "path": "creation",
        "queryKind": "tag",
        "lookupResult": "empty",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "create",
        "page": "first_screen",
        "creationEntered": true,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "empty",
        "preconditions": {
          "legacyConfirmedAbsent": true,
          "pointerEmpty": true,
          "nativeKey": false,
          "pageCopy": false,
          "writeFailure": false
        }
      },
      "expect": {
        "code": "create",
        "page": "first_screen",
        "creationEntered": true,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-02",
      "title": "EOA：getAccount 明确 revert 且完整错误数据恰为 0xfaba8ebe（无参 AccountNotFound），无 SDK 记录：明确无记录，create（R1455 选项 B）",
      "ctx": {
        "path": "creation",
        "queryKind": "eoa",
        "lookupResult": "absent_exact",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "create",
        "page": "first_screen",
        "creationEntered": true,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "outcome": "revert_not_found",
        "preconditions": {
          "legacyConfirmedAbsent": true,
          "pointerEmpty": true,
          "nativeKey": false,
          "pageCopy": false,
          "writeFailure": false
        }
      },
      "expect": {
        "code": "create",
        "page": "first_screen",
        "creationEntered": true,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-03",
      "title": "BeamioTag：getOwnerByAccountName 返回有效非零地址：already_bound，打开 nativeRecoveryOpen，不生成 EOA",
      "ctx": {
        "path": "lookup",
        "queryKind": "tag",
        "lookupResult": "bound",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "already_bound",
        "page": "nativeRecoveryOpen",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "bound"
      },
      "expect": {
        "code": "already_bound",
        "page": "nativeRecoveryOpen",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-04",
      "title": "EOA：getAccount 成功返回 exists 为真且账户名非空：already_bound（有效非空记录）",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "bound",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "already_bound",
        "page": "nativeRecoveryOpen",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "outcome": "bound"
      },
      "expect": {
        "code": "already_bound",
        "page": "nativeRecoveryOpen",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-05",
      "title": "EOA：精确 AccountNotFound，但钱包私钥记录存在（R1199）：already_bound（正向来源优先）",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "absent_exact",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": true,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "already_bound",
        "page": "nativeRecoveryOpen",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "outcome": "revert_not_found",
        "sdkWalletKey": true
      },
      "expect": {
        "code": "already_bound",
        "page": "nativeRecoveryOpen",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-06",
      "title": "EOA：精确 AccountNotFound，但 SDK 账户记录 K 存在（§25.52Y.1）：already_bound",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "absent_exact",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": true,
        "kNonActive": false,
        "kPresent": true,
        "readFailed": false
      },
      "expected": {
        "code": "already_bound",
        "page": "nativeRecoveryOpen",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "outcome": "revert_not_found",
        "sdkK": true
      },
      "expect": {
        "code": "already_bound",
        "page": "nativeRecoveryOpen",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-07",
      "title": "EOA：精确 AccountNotFound，SDK 来源不可读：lookup_unavailable，不判无绑定（§25.52HH.2 失败关闭）",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "absent_exact",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": true
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "outcome": "revert_not_found",
        "sdkReadFailed": true
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-08",
      "title": "BeamioTag：RPC 错误：lookup_unavailable，不判无绑定",
      "ctx": {
        "path": "lookup",
        "queryKind": "tag",
        "lookupResult": "rpc_error",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "rpc_error"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-09",
      "title": "EOA：HTTP 错误：lookup_unavailable，不判无绑定",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "http_error",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "outcome": "http_error"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-10",
      "title": "BeamioTag：单次读取超时（合计未超上限）：lookup_unavailable，不判无绑定",
      "ctx": {
        "path": "lookup",
        "queryKind": "tag",
        "lookupResult": "timeout",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "timeout"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-11",
      "title": "EOA：其它选择器的 revert（Error(string)，0x08c379a0）：lookup_unavailable，不判无绑定",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "revert",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "outcome": "revert"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-12",
      "title": "BeamioTag：响应解码失败：lookup_unavailable",
      "ctx": {
        "path": "lookup",
        "queryKind": "tag",
        "lookupResult": "invalid_response",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "invalid_response",
        "detail": "decode_failed"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-13",
      "title": "EOA：成功返回，exists 为真而账户名为空（语义不一致）：lookup_unavailable",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "invalid_response",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "outcome": "invalid_response",
        "detail": "exists_true_name_empty"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-14",
      "title": "BeamioTag：返回值不是 20 字节地址（语义校验失败）：lookup_unavailable",
      "ctx": {
        "path": "lookup",
        "queryKind": "tag",
        "lookupResult": "invalid_response",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "invalid_response",
        "detail": "owner_not_20_bytes"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-15",
      "title": "EOA：精确 AccountNotFound，合计超过 10 秒：lookup_unavailable（超上限优先于明确无记录）",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "absent_exact",
        "totalMs": 10001,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "outcome": "revert_not_found",
        "totalMs": 10001
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-16",
      "title": "BeamioTag：有效非零地址，但合计超过 10 秒：lookup_unavailable（总上限同样适用于正向结果）",
      "ctx": {
        "path": "lookup",
        "queryKind": "tag",
        "lookupResult": "bound",
        "totalMs": 10001,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "bound",
        "totalMs": 10001
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-17",
      "title": "BeamioTag：有效非零地址，同时 SDK 来源不可读：already_bound（正向结果优先，合计未超时）",
      "ctx": {
        "path": "lookup",
        "queryKind": "tag",
        "lookupResult": "bound",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": true
      },
      "expected": {
        "code": "already_bound",
        "page": "nativeRecoveryOpen",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "bound",
        "sdkReadFailed": true
      },
      "expect": {
        "code": "already_bound",
        "page": "nativeRecoveryOpen",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-18",
      "title": "BeamioTag：零地址（明确无记录），但 SDK 来源不可读：lookup_unavailable（失败关闭）",
      "ctx": {
        "path": "lookup",
        "queryKind": "tag",
        "lookupResult": "empty",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": true
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "empty",
        "sdkReadFailed": true
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-19",
      "title": "BeamioTag：零地址，合计恰为 10 秒（不超过上限）：create（上限边界）",
      "ctx": {
        "path": "creation",
        "queryKind": "tag",
        "lookupResult": "empty",
        "totalMs": 10000,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "create",
        "page": "first_screen",
        "creationEntered": true,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "empty",
        "totalMs": 10000,
        "preconditions": {
          "legacyConfirmedAbsent": true,
          "pointerEmpty": true,
          "nativeKey": false,
          "pageCopy": false,
          "writeFailure": false
        }
      },
      "expect": {
        "code": "create",
        "page": "first_screen",
        "creationEntered": true,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-20",
      "title": "BeamioTag：连接被拒（本地夹具）：lookup_unavailable",
      "ctx": {
        "path": "lookup",
        "queryKind": "tag",
        "lookupResult": "connection_refused",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "connection_refused"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-21",
      "title": "EOA：HTTP 5xx（本地夹具）：lookup_unavailable",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "http_error",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "outcome": "http_error"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-22",
      "title": "BeamioTag：JSON-RPC error（code -32000，本地夹具）：lookup_unavailable",
      "ctx": {
        "path": "lookup",
        "queryKind": "tag",
        "lookupResult": "rpc_error",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "rpc_error"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-23",
      "title": "EOA：revert 其它选择器（本地夹具）：lookup_unavailable",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "revert",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "outcome": "revert"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-24",
      "title": "EOA：eth_call 原始错误数据恰为 0xfaba8ebe（本地夹具 F-06 同源，按原始数据判定，r3kc）：明确无记录，create",
      "ctx": {
        "path": "creation",
        "queryKind": "eoa",
        "lookupResult": "absent_exact",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "create",
        "page": "first_screen",
        "creationEntered": true,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "revertData": "0xfaba8ebe",
        "preconditions": {
          "legacyConfirmedAbsent": true,
          "pointerEmpty": true,
          "nativeKey": false,
          "pageCopy": false,
          "writeFailure": false
        }
      },
      "expect": {
        "code": "create",
        "page": "first_screen",
        "creationEntered": true,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-25",
      "title": "BeamioTag：返回截断为 31 字节（本地夹具）：lookup_unavailable",
      "ctx": {
        "path": "lookup",
        "queryKind": "tag",
        "lookupResult": "truncated",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "truncated"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-26",
      "title": "BeamioTag：返回不可解码（非十六进制，本地夹具）：lookup_unavailable",
      "ctx": {
        "path": "lookup",
        "queryKind": "tag",
        "lookupResult": "undecodable",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "undecodable"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-27",
      "title": "BeamioTag：结构正确但语义失败（地址字段高位非零，本地夹具）：lookup_unavailable",
      "ctx": {
        "path": "lookup",
        "queryKind": "tag",
        "lookupResult": "semantic_invalid",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "semantic_invalid",
        "detail": "owner_high_bits"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-28",
      "title": "EOA：成功返回但 exists 为假而账户名非空（语义失败，本地夹具）：lookup_unavailable",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "semantic_invalid",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "outcome": "semantic_invalid",
        "detail": "exists_false_name_nonempty"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-29",
      "title": "BeamioTag：非 JSON 响应（本地夹具）：lookup_unavailable",
      "ctx": {
        "path": "lookup",
        "queryKind": "tag",
        "lookupResult": "non_json",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "non_json"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-30",
      "title": "BeamioTag：无 result 也无 error（本地夹具）：lookup_unavailable",
      "ctx": {
        "path": "lookup",
        "queryKind": "tag",
        "lookupResult": "no_result",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "no_result"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-31",
      "title": "BeamioTag：零地址，响应慢于 3 秒但未超上限（本地夹具）：create",
      "ctx": {
        "path": "creation",
        "queryKind": "tag",
        "lookupResult": "empty",
        "totalMs": 3000,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "create",
        "page": "first_screen",
        "creationEntered": true,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "empty",
        "totalMs": 3000,
        "preconditions": {
          "legacyConfirmedAbsent": true,
          "pointerEmpty": true,
          "nativeKey": false,
          "pageCopy": false,
          "writeFailure": false
        }
      },
      "expect": {
        "code": "create",
        "page": "first_screen",
        "creationEntered": true,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-32",
      "title": "BeamioTag：RPC 错误，设备有钱包私钥记录：tag 路径不以设备记录为正向来源（R1483），lookup_unavailable（G1、G2 已在查询前被门控，本输入在创建路径不可达）",
      "ctx": {
        "path": "lookup",
        "queryKind": "tag",
        "lookupResult": "rpc_error",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": true,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "rpc_error",
        "sdkWalletKey": true
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-33",
      "title": "EOA：revert 其它选择器，但 SDK 有账户记录 K（正向来源）：already_bound（G2）",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "revert",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": true,
        "kNonActive": false,
        "kPresent": true,
        "readFailed": false
      },
      "expected": {
        "code": "already_bound",
        "page": "nativeRecoveryOpen",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "outcome": "revert",
        "sdkK": true
      },
      "expect": {
        "code": "already_bound",
        "page": "nativeRecoveryOpen",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-34",
      "title": "BeamioTag：单次读取超时（合计 9 秒，未超上限），设备有钱包私钥记录：tag 路径不以设备记录为正向来源（R1483），lookup_unavailable（本输入在创建路径不可达）",
      "ctx": {
        "path": "lookup",
        "queryKind": "tag",
        "lookupResult": "timeout",
        "totalMs": 9000,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": true,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "timeout",
        "sdkWalletKey": true,
        "totalMs": 9000
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-35",
      "title": "BeamioTag：有效非零地址，SDK 有 K，但合计超过 10 秒：lookup_unavailable（G1）",
      "ctx": {
        "path": "lookup",
        "queryKind": "tag",
        "lookupResult": "bound",
        "totalMs": 10001,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": true,
        "kNonActive": false,
        "kPresent": true,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "bound",
        "sdkK": true,
        "totalMs": 10001
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-36",
      "title": "EOA：revert 选择器相同但带参数（0xfaba8ebe 加 32 字节零字）：不是明确无记录，lookup_unavailable（R1455）",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "revert_args",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "outcome": "revert_args"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-37",
      "title": "EOA：revert 错误数据为空：不是明确无记录，lookup_unavailable（R1455）",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "revert_empty",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "outcome": "revert_empty"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-38",
      "title": "EOA：成功返回但 exists 为假、账户名为空（不可验证，非 AccountNotFound revert）：lookup_unavailable，不判无绑定（R1455）",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "success_exists_false",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "outcome": "success_exists_false"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-39",
      "title": "BeamioTag：revert 错误数据恰为 0xfaba8ebe：tag 路径不适用 getAccount 的无记录规则，lookup_unavailable（R1455）",
      "ctx": {
        "path": "lookup",
        "queryKind": "tag",
        "lookupResult": "revert",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "revert_not_found"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-40",
      "title": "EOA：原始错误数据 0xfaba8ebe（小写，无参）：明确无记录，create（r3kc）",
      "ctx": {
        "path": "creation",
        "queryKind": "eoa",
        "lookupResult": "absent_exact",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "create",
        "page": "first_screen",
        "creationEntered": true,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "revertData": "0xfaba8ebe",
        "preconditions": {
          "legacyConfirmedAbsent": true,
          "pointerEmpty": true,
          "nativeKey": false,
          "pageCopy": false,
          "writeFailure": false
        }
      },
      "expect": {
        "code": "create",
        "page": "first_screen",
        "creationEntered": true,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-41",
      "title": "EOA：原始错误数据 0xFABA8EBE（大写，无参）：小写化后精确匹配，明确无记录，create（r3kc，F2）",
      "ctx": {
        "path": "creation",
        "queryKind": "eoa",
        "lookupResult": "absent_exact",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "create",
        "page": "first_screen",
        "creationEntered": true,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "revertData": "0xFABA8EBE",
        "preconditions": {
          "legacyConfirmedAbsent": true,
          "pointerEmpty": true,
          "nativeKey": false,
          "pageCopy": false,
          "writeFailure": false
        }
      },
      "expect": {
        "code": "create",
        "page": "first_screen",
        "creationEntered": true,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-42",
      "title": "EOA：原始错误数据为 0xfaba8ebe 加 32 字节零字（选择器相同但带参数）：lookup_unavailable，不进入创建（r3kc）",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "revert_args",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "revertData": "0xfaba8ebe0000000000000000000000000000000000000000000000000000000000000000"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-43",
      "title": "EOA：原始错误数据为 0x（空字节）：lookup_unavailable，不进入创建（r3kc）",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "revert_empty",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "revertData": "0x"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-44",
      "title": "EOA：原始错误数据缺失（空字符串）：lookup_unavailable，不进入创建（r3kc）",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "revert_empty",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "revertData": ""
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-45",
      "title": "EOA：原始错误数据为 Error(string) 0x08c379a0 加字符串编码：其它选择器，lookup_unavailable（r3kc）",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "revert",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "revertData": "0x08c379a0000000000000000000000000000000000000000000000000000000000000000000000000"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-46",
      "title": "EOA：原始错误数据为 0xfaba8eb（7 位十六进制，截断选择器）：lookup_unavailable（r3kc）",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "revert",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "revertData": "0xfaba8eb"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-47",
      "title": "EOA：原始错误数据为 0xfaba8ebf（末位不同）：其它选择器，lookup_unavailable（r3kc）",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "revert",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "revertData": "0xfaba8ebf"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-48",
      "title": "EOA：原始错误数据为 0xfaba8ebe00（选择器加一个字节）：带参数，lookup_unavailable（r3kc）",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "revert_args",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "revertData": "0xfaba8ebe00"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-49",
      "title": "BeamioTag：原始错误数据恰为 0xfaba8ebe：tag 路径不适用，lookup_unavailable（r3kc）",
      "ctx": {
        "path": "lookup",
        "queryKind": "tag",
        "lookupResult": "revert",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": false,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "revertData": "0xfaba8ebe"
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-50",
      "title": "r3kj（F-3）：创建路径 G0，设备存在 K 而无钱包私钥，tag 路径零地址：lookup_unavailable（fail-closed，待 PM 裁定）",
      "ctx": {
        "path": "creation_G0",
        "queryKind": "tag",
        "lookupResult": "empty",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": true,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "empty",
        "createG0KPresent": true
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-51",
      "title": "r3kj（F-3）：创建路径 G0，设备存在 K，tag 路径有效非零地址：already_bound（注册表正向优先）",
      "ctx": {
        "path": "creation_G0",
        "queryKind": "tag",
        "lookupResult": "bound",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": false,
        "kPresent": true,
        "readFailed": false
      },
      "expected": {
        "code": "already_bound",
        "page": "nativeRecoveryOpen",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "bound",
        "createG0KPresent": true
      },
      "expect": {
        "code": "already_bound",
        "page": "nativeRecoveryOpen",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-52",
      "title": "r3kk（审阅席 c71ae9b F-3）：tag 路径注册表 RPC 失败，设备可读（K 与钱包私钥记录存在）：lookup_unavailable，设备状态不改变结果（HH.2 固定读法）",
      "ctx": {
        "path": "lookup",
        "queryKind": "tag",
        "lookupResult": "rpc_error",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": true,
        "kActive": true,
        "kNonActive": false,
        "kPresent": true,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "rpc_error",
        "sdkK": true,
        "sdkWalletKey": true
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-53",
      "title": "r3rz（§25.52Z.3 第 7 项）：tag 路径，注册表零地址，仅非 ACTIVE 槽位有 K，创建路径 G0：kPresent 计入，lookup_unavailable（失败关闭），不进入创建，不作正向来源",
      "ctx": {
        "path": "creation_G0",
        "queryKind": "tag",
        "lookupResult": "empty",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": true,
        "kPresent": true,
        "readFailed": false
      },
      "expected": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "tag",
        "outcome": "empty",
        "sdkKNonActive": true,
        "createG0KPresent": true
      },
      "expect": {
        "code": "lookup_unavailable",
        "page": "retry",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    },
    {
      "id": "BL-54",
      "title": "r3rz（§25.52Z.3 第 7 项）：EOA 路径，精确无记录，仅非 ACTIVE 槽位有该账户的 K：已绑定（同一账户记录），打开 nativeRecoveryOpen",
      "ctx": {
        "path": "lookup",
        "queryKind": "eoa",
        "lookupResult": "absent_exact",
        "totalMs": 0,
        "endpointCount": 1,
        "endpoint": "current"
      },
      "local": {
        "walletKey": false,
        "kActive": false,
        "kNonActive": true,
        "kPresent": true,
        "readFailed": false
      },
      "expected": {
        "code": "already_bound",
        "page": "nativeRecoveryOpen",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      },
      "input": {
        "kind": "eoa",
        "outcome": "revert_not_found",
        "sdkKNonActive": true
      },
      "expect": {
        "code": "already_bound",
        "page": "nativeRecoveryOpen",
        "creationEntered": false,
        "queried": [
          "current"
        ]
      }
    }
  ],
  "kpgpCases": [
    {
      "id": "KP-01",
      "title": "新建：生成成功，与 W 同一事务写入，读回一致：created",
      "input": {
        "kind": "create",
        "kPgpExists": false,
        "generateOk": true,
        "writeOk": true,
        "readbackOk": true
      },
      "expect": {
        "action": "created",
        "writes": [
          "K_pgp",
          "W"
        ],
        "deletes": [],
        "page": "first_screen_done",
        "rollback": false
      }
    },
    {
      "id": "KP-02",
      "title": "新建：生成失败：write_failed，不写 K_pgp 与 W",
      "input": {
        "kind": "create",
        "kPgpExists": false,
        "generateOk": false
      },
      "expect": {
        "action": "write_failed",
        "writes": [],
        "deletes": [],
        "page": "none",
        "rollback": true
      }
    },
    {
      "id": "KP-03",
      "title": "新建：写入失败：整体回滚（删除 K_pgp 与 W），write_failed",
      "input": {
        "kind": "create",
        "kPgpExists": false,
        "generateOk": true,
        "writeOk": false,
        "readbackOk": false
      },
      "expect": {
        "action": "write_failed",
        "writes": [
          "K_pgp",
          "W"
        ],
        "deletes": [
          "K_pgp",
          "W"
        ],
        "page": "none",
        "rollback": true
      }
    },
    {
      "id": "KP-04",
      "title": "新建：读回 keyId 或公钥不一致：整体回滚，write_failed",
      "input": {
        "kind": "create",
        "kPgpExists": false,
        "generateOk": true,
        "writeOk": true,
        "readbackOk": false
      },
      "expect": {
        "action": "write_failed",
        "writes": [
          "K_pgp",
          "W"
        ],
        "deletes": [
          "K_pgp",
          "W"
        ],
        "page": "none",
        "rollback": true
      }
    },
    {
      "id": "KP-05",
      "title": "新建：K_pgp 已存在：不新建，not_available（不覆盖）",
      "input": {
        "kind": "create",
        "kPgpExists": true
      },
      "expect": {
        "action": "not_available",
        "writes": [],
        "deletes": [],
        "page": "none"
      }
    },
    {
      "id": "KP-06",
      "title": "升级：K_pgp 已存在：保留，不覆盖",
      "input": {
        "kind": "upgrade",
        "kPgpExists": true
      },
      "expect": {
        "action": "keep_existing",
        "writes": [],
        "deletes": [],
        "page": "home"
      }
    },
    {
      "id": "KP-07",
      "title": "升级：原生 PGP 记录 L 有效：由 L 写入 K_pgp，L 不删除",
      "input": {
        "kind": "upgrade",
        "kPgpExists": false,
        "lPresent": true,
        "lValid": true,
        "writeOk": true,
        "readbackOk": true
      },
      "expect": {
        "action": "upgraded_from_L",
        "writes": [
          "K_pgp"
        ],
        "deletes": [],
        "page": "home",
        "rollback": false
      }
    },
    {
      "id": "KP-08",
      "title": "升级：L 有效但写入失败：不删除 L，pgp_migration_retry，不自动生成",
      "input": {
        "kind": "upgrade",
        "kPgpExists": false,
        "lPresent": true,
        "lValid": true,
        "writeOk": false,
        "readbackOk": false
      },
      "expect": {
        "action": "pgp_migration_retry",
        "writes": [],
        "deletes": [],
        "page": "pgp_migration_retry",
        "rollback": true
      }
    },
    {
      "id": "KP-09",
      "title": "升级：L 不存在，链上备份恢复且指纹、子钥、挑战签验通过：写入 K_pgp",
      "input": {
        "kind": "upgrade",
        "kPgpExists": false,
        "lPresent": false,
        "chainBackupPresent": true,
        "chainVerify": true,
        "writeOk": true,
        "readbackOk": true
      },
      "expect": {
        "action": "upgraded_from_chain",
        "writes": [
          "K_pgp"
        ],
        "deletes": [],
        "page": "home",
        "rollback": false
      }
    },
    {
      "id": "KP-10",
      "title": "升级：链上备份校验失败（指纹或挑战签验不过）：不写入，pgp_migration_retry，不自动生成",
      "input": {
        "kind": "upgrade",
        "kPgpExists": false,
        "lPresent": false,
        "chainBackupPresent": true,
        "chainVerify": false
      },
      "expect": {
        "action": "pgp_migration_retry",
        "writes": [],
        "deletes": [],
        "page": "pgp_migration_retry",
        "rollback": true
      }
    },
    {
      "id": "KP-11",
      "title": "升级：L 与链上备份均不存在，用户未点击：pgp_migration_retry，不生成新钥",
      "input": {
        "kind": "upgrade",
        "kPgpExists": false,
        "lPresent": false,
        "chainBackupPresent": false,
        "userClick": false
      },
      "expect": {
        "action": "pgp_migration_retry",
        "writes": [],
        "deletes": [],
        "page": "pgp_migration_retry",
        "rollback": false
      }
    },
    {
      "id": "KP-12",
      "title": "升级：L 与链上备份均不存在，用户明确点击：生成新钥，按注册流程替换链上记录",
      "input": {
        "kind": "upgrade",
        "kPgpExists": false,
        "lPresent": false,
        "chainBackupPresent": false,
        "userClick": true,
        "nativeConfirm": true
      },
      "expect": {
        "action": "generated_on_user_click",
        "writes": [
          "K_pgp"
        ],
        "deletes": [],
        "page": "home",
        "rollback": false,
        "registryReplace": true
      }
    },
    {
      "id": "KP-13",
      "title": "升级：L 无效而链上备份有效：以链上备份恢复，L 不删除",
      "input": {
        "kind": "upgrade",
        "kPgpExists": false,
        "lPresent": true,
        "lValid": false,
        "chainBackupPresent": true,
        "chainVerify": true,
        "writeOk": true,
        "readbackOk": true
      },
      "expect": {
        "action": "upgraded_from_chain",
        "writes": [
          "K_pgp"
        ],
        "deletes": [],
        "page": "home",
        "rollback": false
      }
    },
    {
      "id": "KP-14",
      "title": "升级：L 存在但无效，无链上备份，用户在原生确认界面确认后点击：生成新钥写入 K_pgp，L 不删除不改写，链上替换按注册流程",
      "input": {
        "kind": "upgrade",
        "kPgpExists": false,
        "lPresent": true,
        "lValid": false,
        "chainBackupPresent": false,
        "userClick": true,
        "nativeConfirm": true
      },
      "expect": {
        "action": "generated_on_user_click",
        "writes": [
          "K_pgp"
        ],
        "deletes": [],
        "page": "home",
        "rollback": false,
        "registryReplace": true
      }
    },
    {
      "id": "KP-15",
      "title": "升级：用户点击但未经原生确认界面确认：不生成，pgp_migration_retry",
      "input": {
        "kind": "upgrade",
        "kPgpExists": false,
        "lPresent": true,
        "lValid": false,
        "chainBackupPresent": false,
        "userClick": true,
        "nativeConfirm": false
      },
      "expect": {
        "action": "pgp_migration_retry",
        "writes": [],
        "deletes": [],
        "page": "pgp_migration_retry",
        "rollback": false
      }
    }
  ],
  "pgpIdCases": [
    {
      "id": "PI-01",
      "title": "新生成密钥：用户 ID name 写小写 EOA（输入为混合大小写）",
      "input": {
        "isNewKey": true,
        "eoa": "0xAbC0000000000000000000000000000000000DeF",
        "profileAccount": "0xabc0000000000000000000000000000000000def",
        "keyIdLocal": "ab12cd34ef567890",
        "keyIdRemote": "AB12CD34EF567890"
      },
      "expect": {
        "userIdName": "0xabc0000000000000000000000000000000000def",
        "accountMatch": true,
        "keyIdMatch": true,
        "registryKeyId": "AB12CD34EF567890"
      }
    },
    {
      "id": "PI-02",
      "title": "已有密钥：不重写用户 ID，name 保持原值（混合大小写）",
      "input": {
        "isNewKey": false,
        "existingUserIdName": "0xAbC0000000000000000000000000000000000DeF",
        "eoa": "0xabc0000000000000000000000000000000000def",
        "profileAccount": "0xabc0000000000000000000000000000000000def",
        "keyIdLocal": "AB12",
        "keyIdRemote": "ab12"
      },
      "expect": {
        "userIdName": "0xAbC0000000000000000000000000000000000DeF",
        "accountMatch": true,
        "keyIdMatch": true,
        "registryKeyId": "AB12"
      }
    },
    {
      "id": "PI-03",
      "title": "账户比较：profile 的混合大小写 EOA 与小写 EOA 规范化后相等",
      "input": {
        "isNewKey": false,
        "existingUserIdName": "x",
        "eoa": "0xabc0000000000000000000000000000000000def",
        "profileAccount": "0xABC0000000000000000000000000000000000DEF",
        "keyIdLocal": "AB12",
        "keyIdRemote": "AB12"
      },
      "expect": {
        "userIdName": "x",
        "accountMatch": true,
        "keyIdMatch": true,
        "registryKeyId": "AB12"
      }
    },
    {
      "id": "PI-04",
      "title": "keyID 比较：去空白并转大写后相等（输入含空白与小写）",
      "input": {
        "isNewKey": false,
        "existingUserIdName": "x",
        "eoa": "0xabc0000000000000000000000000000000000def",
        "profileAccount": "0xabc0000000000000000000000000000000000def",
        "keyIdLocal": " ab12 cd34 ",
        "keyIdRemote": "AB12CD34"
      },
      "expect": {
        "userIdName": "x",
        "accountMatch": true,
        "keyIdMatch": true,
        "registryKeyId": "AB12CD34"
      }
    },
    {
      "id": "PI-05",
      "title": "用户 ID 混合大小写不影响匹配：name 与 EOA 原文不同，匹配仍只看规范化后的账户",
      "input": {
        "isNewKey": false,
        "existingUserIdName": "0XABC0000000000000000000000000000000000DEF",
        "eoa": "0xabc0000000000000000000000000000000000def",
        "profileAccount": "0xabc0000000000000000000000000000000000def",
        "keyIdLocal": "AB12",
        "keyIdRemote": "ab12"
      },
      "expect": {
        "userIdName": "0XABC0000000000000000000000000000000000DEF",
        "accountMatch": true,
        "keyIdMatch": true,
        "registryKeyId": "AB12"
      }
    },
    {
      "id": "PI-06",
      "title": "不同账户：规范化后不等，不匹配（与大小写无关）",
      "input": {
        "isNewKey": false,
        "existingUserIdName": "x",
        "eoa": "0xabc0000000000000000000000000000000000def",
        "profileAccount": "0xABC0000000000000000000000000000000000001",
        "keyIdLocal": "AB12",
        "keyIdRemote": "AB12"
      },
      "expect": {
        "userIdName": "x",
        "accountMatch": false,
        "keyIdMatch": true,
        "registryKeyId": "AB12"
      }
    },
    {
      "id": "PI-07",
      "title": "链上目录 keyID：本地小写 keyId 登记为大写子钥 keyId",
      "input": {
        "isNewKey": true,
        "eoa": "0xabc0000000000000000000000000000000000def",
        "profileAccount": "0xabc0000000000000000000000000000000000def",
        "keyIdLocal": "deadbeef00112233",
        "keyIdRemote": "DEADBEEF00112233"
      },
      "expect": {
        "userIdName": "0xabc0000000000000000000000000000000000def",
        "accountMatch": true,
        "keyIdMatch": true,
        "registryKeyId": "DEADBEEF00112233"
      }
    }
  ],
  "registrationMaterialCases": [
    {
      "id": "RM-01",
      "title": "登记材料成功：返回公钥 armor、大写子钥 keyId、备份密文、登记签名与地址；不返回私钥",
      "input": {
        "payloadKeys": [
          "accountKey",
          "routeKeyID",
          "timestamp",
          "nonce"
        ],
        "accountMatch": true,
        "unlocked": true,
        "storageLocked": false,
        "kPgpExists": true,
        "sealOk": true,
        "openOk": true,
        "keyIdMatchesStored": true,
        "signOk": true
      },
      "expect": {
        "code": "ok",
        "returned": [
          "pubArmor",
          "keyId",
          "backupCiphertext",
          "walletSignature",
          "wallet"
        ]
      }
    },
    {
      "id": "RM-02",
      "title": "请求载荷含 privateKeyArmor：key_over_bridge_refused，不处理",
      "input": {
        "payloadKeys": [
          "accountKey",
          "privateKeyArmor"
        ],
        "accountMatch": true,
        "unlocked": true,
        "storageLocked": false,
        "kPgpExists": true,
        "sealOk": true,
        "openOk": true,
        "keyIdMatchesStored": true,
        "signOk": true
      },
      "expect": {
        "code": "key_over_bridge_refused",
        "returned": []
      }
    },
    {
      "id": "RM-03",
      "title": "账户不符：account_mismatch，无字段",
      "input": {
        "payloadKeys": [
          "accountKey"
        ],
        "accountMatch": false,
        "unlocked": true,
        "storageLocked": false,
        "kPgpExists": true,
        "sealOk": true,
        "openOk": true,
        "keyIdMatchesStored": true,
        "signOk": true
      },
      "expect": {
        "code": "account_mismatch",
        "returned": []
      }
    },
    {
      "id": "RM-04",
      "title": "存储派生 Locked：not_ready（§25.52CS.2），无字段",
      "input": {
        "payloadKeys": [
          "accountKey"
        ],
        "accountMatch": true,
        "unlocked": false,
        "storageLocked": true,
        "kPgpExists": true,
        "sealOk": true,
        "openOk": true,
        "keyIdMatchesStored": true,
        "signOk": true
      },
      "expect": {
        "code": "not_ready",
        "returned": []
      }
    },
    {
      "id": "RM-05",
      "title": "口令锁定（iOS）：locked，无字段",
      "input": {
        "payloadKeys": [
          "accountKey"
        ],
        "accountMatch": true,
        "unlocked": false,
        "storageLocked": false,
        "kPgpExists": true,
        "sealOk": true,
        "openOk": true,
        "keyIdMatchesStored": true,
        "signOk": true
      },
      "expect": {
        "code": "locked",
        "returned": []
      }
    },
    {
      "id": "RM-06",
      "title": "K_pgp 不存在：no_pgp_key，不生成备份，不签名",
      "input": {
        "payloadKeys": [
          "accountKey"
        ],
        "accountMatch": true,
        "unlocked": true,
        "storageLocked": false,
        "kPgpExists": false
      },
      "expect": {
        "code": "no_pgp_key",
        "returned": []
      }
    },
    {
      "id": "RM-07",
      "title": "备份加密失败：backup_failed，无字段（失败关闭）",
      "input": {
        "payloadKeys": [
          "accountKey"
        ],
        "accountMatch": true,
        "unlocked": true,
        "storageLocked": false,
        "kPgpExists": true,
        "sealOk": false
      },
      "expect": {
        "code": "backup_failed",
        "returned": []
      }
    },
    {
      "id": "RM-08",
      "title": "备份回读解封失败：backup_readback_failed，不返回备份密文",
      "input": {
        "payloadKeys": [
          "accountKey"
        ],
        "accountMatch": true,
        "unlocked": true,
        "storageLocked": false,
        "kPgpExists": true,
        "sealOk": true,
        "openOk": false
      },
      "expect": {
        "code": "backup_readback_failed",
        "returned": []
      }
    },
    {
      "id": "RM-09",
      "title": "备份解出的私钥与 K_pgp 的 keyId 不一致：key_mismatch，无字段",
      "input": {
        "payloadKeys": [
          "accountKey"
        ],
        "accountMatch": true,
        "unlocked": true,
        "storageLocked": false,
        "kPgpExists": true,
        "sealOk": true,
        "openOk": true,
        "keyIdMatchesStored": false
      },
      "expect": {
        "code": "key_mismatch",
        "returned": []
      }
    },
    {
      "id": "RM-10",
      "title": "签名失败：sign_failed，无字段（不返回未签名的备份）",
      "input": {
        "payloadKeys": [
          "accountKey"
        ],
        "accountMatch": true,
        "unlocked": true,
        "storageLocked": false,
        "kPgpExists": true,
        "sealOk": true,
        "openOk": true,
        "keyIdMatchesStored": true,
        "signOk": false
      },
      "expect": {
        "code": "sign_failed",
        "returned": []
      }
    },
    {
      "id": "RM-11",
      "title": "壳内：备份、签名齐备，登记提交被接受：submitted，页面不收到备份密文与签名",
      "input": {
        "mode": "shell",
        "payloadKeys": [
          "accountKey",
          "routeKeyID",
          "timestamp",
          "nonce"
        ],
        "accountMatch": true,
        "unlocked": true,
        "storageLocked": false,
        "kPgpExists": true,
        "sealOk": true,
        "openOk": true,
        "keyIdMatchesStored": true,
        "signOk": true,
        "submitOk": "accepted",
        "ipReachable": true
      },
      "expect": {
        "code": "submitted",
        "returned": []
      }
    },
    {
      "id": "RM-12",
      "title": "壳内：IP 路不通，域名 HTTPS 路提交被接受：submitted（回退顺序见 Y.61 第 4 项）",
      "input": {
        "mode": "shell",
        "payloadKeys": [
          "accountKey"
        ],
        "accountMatch": true,
        "unlocked": true,
        "storageLocked": false,
        "kPgpExists": true,
        "sealOk": true,
        "openOk": true,
        "keyIdMatchesStored": true,
        "signOk": true,
        "submitOk": "accepted",
        "ipReachable": false
      },
      "expect": {
        "code": "submitted",
        "returned": []
      }
    },
    {
      "id": "RM-13",
      "title": "壳内：IP 与域名两路都不通：network_unavailable，不留下可提交的备份给页面",
      "input": {
        "mode": "shell",
        "payloadKeys": [
          "accountKey"
        ],
        "accountMatch": true,
        "unlocked": true,
        "storageLocked": false,
        "kPgpExists": true,
        "sealOk": true,
        "openOk": true,
        "keyIdMatchesStored": true,
        "signOk": true,
        "submitOk": "unreachable",
        "ipReachable": false
      },
      "expect": {
        "code": "network_unavailable",
        "returned": []
      }
    },
    {
      "id": "RM-14",
      "title": "壳内：服务端拒绝登记（验签不通过等）：chain_refused，无字段",
      "input": {
        "mode": "shell",
        "payloadKeys": [
          "accountKey"
        ],
        "accountMatch": true,
        "unlocked": true,
        "storageLocked": false,
        "kPgpExists": true,
        "sealOk": true,
        "openOk": true,
        "keyIdMatchesStored": true,
        "signOk": true,
        "submitOk": "refused"
      },
      "expect": {
        "code": "chain_refused",
        "returned": []
      }
    },
    {
      "id": "RM-15",
      "title": "壳内：签名失败：sign_failed，不提交（不以未签名内容提交）",
      "input": {
        "mode": "shell",
        "payloadKeys": [
          "accountKey"
        ],
        "accountMatch": true,
        "unlocked": true,
        "storageLocked": false,
        "kPgpExists": true,
        "sealOk": true,
        "openOk": true,
        "keyIdMatchesStored": true,
        "signOk": false
      },
      "expect": {
        "code": "sign_failed",
        "returned": []
      }
    }
  ],
  "registrationMessageCases": [
    {
      "id": "MS-01",
      "title": "登记签名消息：字段顺序与 PWA 合成示例逐字节一致（哈希为 ethers 复算值）",
      "input": {
        "wallet": "0x1234567890abcdef1234567890abcdef12345678",
        "keyID": "0123456789ABCDEF",
        "publicKeyArmoredHash": "0xbfca643b8aa65e70e432fc525ea5088f59d9a0b1fcd511b8b8ef3c7eabf61c55",
        "encrypKeyArmoredHash": "0x1703e2670ef6c50a1d3f28c6b3fad223abacdccdb48ae96dae2f6b8113461963",
        "routeKeyID": "FEDCBA9876543210",
        "timestamp": 1763251200000,
        "nonce": "0xabababababababababababababababab"
      },
      "expect": {
        "message": "Beamio regiestChatRoute\nwallet:0x1234567890abcdef1234567890abcdef12345678\nkeyID:0123456789ABCDEF\npublicKeyArmoredHash:0xbfca643b8aa65e70e432fc525ea5088f59d9a0b1fcd511b8b8ef3c7eabf61c55\nencrypKeyArmoredHash:0x1703e2670ef6c50a1d3f28c6b3fad223abacdccdb48ae96dae2f6b8113461963\nrouteKeyID:FEDCBA9876543210\ntimestamp:1763251200000\nnonce:0xabababababababababababababababab",
        "endsWithNewline": false
      }
    },
    {
      "id": "MS-02",
      "title": "登记签名消息：wallet 混合大小写输入，消息内转小写（请求体另用校验和大小写）",
      "input": {
        "wallet": "0x1234567890ABCDEF1234567890abcdef12345678",
        "keyID": "0123456789ABCDEF",
        "publicKeyArmoredHash": "0xbfca643b8aa65e70e432fc525ea5088f59d9a0b1fcd511b8b8ef3c7eabf61c55",
        "encrypKeyArmoredHash": "0x1703e2670ef6c50a1d3f28c6b3fad223abacdccdb48ae96dae2f6b8113461963",
        "routeKeyID": "FEDCBA9876543210",
        "timestamp": 1763251200000,
        "nonce": "0xabababababababababababababababab"
      },
      "expect": {
        "message": "Beamio regiestChatRoute\nwallet:0x1234567890abcdef1234567890abcdef12345678\nkeyID:0123456789ABCDEF\npublicKeyArmoredHash:0xbfca643b8aa65e70e432fc525ea5088f59d9a0b1fcd511b8b8ef3c7eabf61c55\nencrypKeyArmoredHash:0x1703e2670ef6c50a1d3f28c6b3fad223abacdccdb48ae96dae2f6b8113461963\nrouteKeyID:FEDCBA9876543210\ntimestamp:1763251200000\nnonce:0xabababababababababababababababab",
        "endsWithNewline": false
      }
    },
    {
      "id": "MS-03",
      "title": "登记签名消息：nonce 大写输入，消息内转小写",
      "input": {
        "wallet": "0x1234567890abcdef1234567890abcdef12345678",
        "keyID": "0123456789ABCDEF",
        "publicKeyArmoredHash": "0xbfca643b8aa65e70e432fc525ea5088f59d9a0b1fcd511b8b8ef3c7eabf61c55",
        "encrypKeyArmoredHash": "0x1703e2670ef6c50a1d3f28c6b3fad223abacdccdb48ae96dae2f6b8113461963",
        "routeKeyID": "FEDCBA9876543210",
        "timestamp": 1763251200000,
        "nonce": "0xABABABABABABABABABABABABABABABAB"
      },
      "expect": {
        "message": "Beamio regiestChatRoute\nwallet:0x1234567890abcdef1234567890abcdef12345678\nkeyID:0123456789ABCDEF\npublicKeyArmoredHash:0xbfca643b8aa65e70e432fc525ea5088f59d9a0b1fcd511b8b8ef3c7eabf61c55\nencrypKeyArmoredHash:0x1703e2670ef6c50a1d3f28c6b3fad223abacdccdb48ae96dae2f6b8113461963\nrouteKeyID:FEDCBA9876543210\ntimestamp:1763251200000\nnonce:0xabababababababababababababababab",
        "endsWithNewline": false
      }
    },
    {
      "id": "MS-04",
      "title": "登记签名消息：keyID 与 routeKeyID 原样，不转换大小写（与 PWA 一致）",
      "input": {
        "wallet": "0x1234567890abcdef1234567890abcdef12345678",
        "keyID": "0123456789abcdef",
        "publicKeyArmoredHash": "0xbfca643b8aa65e70e432fc525ea5088f59d9a0b1fcd511b8b8ef3c7eabf61c55",
        "encrypKeyArmoredHash": "0x1703e2670ef6c50a1d3f28c6b3fad223abacdccdb48ae96dae2f6b8113461963",
        "routeKeyID": "FEDCBA9876543210",
        "timestamp": 1763251200000,
        "nonce": "0xabababababababababababababababab"
      },
      "expect": {
        "message": "Beamio regiestChatRoute\nwallet:0x1234567890abcdef1234567890abcdef12345678\nkeyID:0123456789abcdef\npublicKeyArmoredHash:0xbfca643b8aa65e70e432fc525ea5088f59d9a0b1fcd511b8b8ef3c7eabf61c55\nencrypKeyArmoredHash:0x1703e2670ef6c50a1d3f28c6b3fad223abacdccdb48ae96dae2f6b8113461963\nrouteKeyID:FEDCBA9876543210\ntimestamp:1763251200000\nnonce:0xabababababababababababababababab",
        "endsWithNewline": false
      }
    },
    {
      "id": "MS-05",
      "title": "带首尾空白的 keyID 与 routeKeyID：先 trim，签名消息与请求体中的值逐字节相同",
      "input": {
        "wallet": "0x1234567890abcdef1234567890abcdef12345678",
        "keyID": "  0123456789ABCDEF \n",
        "publicKeyArmoredHash": "0xbfca643b8aa65e70e432fc525ea5088f59d9a0b1fcd511b8b8ef3c7eabf61c55",
        "encrypKeyArmoredHash": "0x1703e2670ef6c50a1d3f28c6b3fad223abacdccdb48ae96dae2f6b8113461963",
        "routeKeyID": "\tFEDCBA9876543210 ",
        "timestamp": 1763251200000,
        "nonce": "0xabababababababababababababababab"
      },
      "expect": {
        "message": "Beamio regiestChatRoute\nwallet:0x1234567890abcdef1234567890abcdef12345678\nkeyID:0123456789ABCDEF\npublicKeyArmoredHash:0xbfca643b8aa65e70e432fc525ea5088f59d9a0b1fcd511b8b8ef3c7eabf61c55\nencrypKeyArmoredHash:0x1703e2670ef6c50a1d3f28c6b3fad223abacdccdb48ae96dae2f6b8113461963\nrouteKeyID:FEDCBA9876543210\ntimestamp:1763251200000\nnonce:0xabababababababababababababababab",
        "endsWithNewline": false
      }
    }
  ],
  "routeRegisterAckCases": [
    {
      "id": "RA-01",
      "title": "复用入口，壳内提交成功：ack ok:true，result 仅 code:submitted，无字段",
      "input": {
        "code": "submitted"
      },
      "expect": {
        "type": "ack",
        "ok": true,
        "result": {
          "code": "submitted"
        }
      }
    },
    {
      "id": "RA-02",
      "title": "复用入口，服务端拒绝：ack ok:false，error chain_refused，无字段",
      "input": {
        "code": "chain_refused"
      },
      "expect": {
        "type": "ack",
        "ok": false,
        "error": "chain_refused"
      }
    },
    {
      "id": "RA-03",
      "title": "复用入口，两路网络不通：ack ok:false，error network_unavailable",
      "input": {
        "code": "network_unavailable"
      },
      "expect": {
        "type": "ack",
        "ok": false,
        "error": "network_unavailable"
      }
    },
    {
      "id": "RA-04",
      "title": "复用入口，签名失败：ack ok:false，error sign_failed，不提交",
      "input": {
        "code": "sign_failed"
      },
      "expect": {
        "type": "ack",
        "ok": false,
        "error": "sign_failed"
      }
    },
    {
      "id": "RA-05",
      "title": "复用入口，备份回读失败：ack ok:false，error backup_readback_failed，不提交",
      "input": {
        "code": "backup_readback_failed"
      },
      "expect": {
        "type": "ack",
        "ok": false,
        "error": "backup_readback_failed"
      }
    },
    {
      "id": "RA-06",
      "title": "复用入口，无 K_pgp：ack ok:false，error no_pgp_key（沿用现有码）",
      "input": {
        "code": "no_pgp_key"
      },
      "expect": {
        "type": "ack",
        "ok": false,
        "error": "no_pgp_key"
      }
    }
  ],
  "pgpUpgradeStateCases": [
    {
      "id": "PU-01",
      "title": "事件 pgpUpgradeState：L 有效，写入成功：code upgraded_from_L，只含 type 与 code",
      "input": {
        "action": "upgraded_from_L"
      },
      "expect": {
        "type": "pgpUpgradeState",
        "code": "upgraded_from_L"
      }
    },
    {
      "id": "PU-02",
      "title": "事件 pgpUpgradeState：链上备份恢复成功：code upgraded_from_chain",
      "input": {
        "action": "upgraded_from_chain"
      },
      "expect": {
        "type": "pgpUpgradeState",
        "code": "upgraded_from_chain"
      }
    },
    {
      "id": "PU-03",
      "title": "事件 pgpUpgradeState：K_pgp 已存在：code keep_existing",
      "input": {
        "action": "keep_existing"
      },
      "expect": {
        "type": "pgpUpgradeState",
        "code": "keep_existing"
      }
    },
    {
      "id": "PU-04",
      "title": "事件 pgpUpgradeState：L 无效，用户经原生确认后点击：code generated_on_user_click（P-IMP-PGP 方案 A）",
      "input": {
        "action": "generated_on_user_click"
      },
      "expect": {
        "type": "pgpUpgradeState",
        "code": "generated_on_user_click"
      }
    },
    {
      "id": "PU-05",
      "title": "事件 pgpUpgradeState：需迁移待重试（自动路径或未确认）：code pgp_migration_retry",
      "input": {
        "action": "pgp_migration_retry"
      },
      "expect": {
        "type": "pgpUpgradeState",
        "code": "pgp_migration_retry"
      }
    },
    {
      "id": "PU-06",
      "title": "事件 pgpUpgradeState：fromDevice 等内部异常：一律 pgp_migration_retry，不泄露原因",
      "input": {
        "internalError": true
      },
      "expect": {
        "type": "pgpUpgradeState",
        "code": "pgp_migration_retry"
      }
    }
  ],
  "pgpUpgradeRetryCases": [
    {
      "id": "PR-01",
      "title": "用户点击重试：L 有效，写入成功：ack accepted，事件 upgraded_from_L",
      "input": {
        "accountMatch": true,
        "unlocked": true,
        "storageLocked": false,
        "kPgpExists": false,
        "lPresent": true,
        "lValid": true,
        "writeOk": true,
        "readbackOk": true
      },
      "expect": {
        "ack": {
          "ok": true,
          "accepted": true
        },
        "event": {
          "code": "upgraded_from_L"
        }
      }
    },
    {
      "id": "PR-02",
      "title": "用户点击重试：K_pgp 已存在：ack accepted，事件 keep_existing，不覆盖",
      "input": {
        "accountMatch": true,
        "unlocked": true,
        "storageLocked": false,
        "kPgpExists": true
      },
      "expect": {
        "ack": {
          "ok": true,
          "accepted": true
        },
        "event": {
          "code": "keep_existing"
        }
      }
    },
    {
      "id": "PR-03",
      "title": "用户点击重试：L 无效，无链上备份，经原生确认：ack accepted，事件 generated_on_user_click",
      "input": {
        "accountMatch": true,
        "unlocked": true,
        "storageLocked": false,
        "kPgpExists": false,
        "lPresent": true,
        "lValid": false,
        "chainBackupPresent": false,
        "nativeConfirm": true
      },
      "expect": {
        "ack": {
          "ok": true,
          "accepted": true
        },
        "event": {
          "code": "generated_on_user_click"
        }
      }
    },
    {
      "id": "PR-04",
      "title": "用户点击重试：L 无效，无链上备份，未经原生确认：ack accepted，事件 pgp_migration_retry，不生成",
      "input": {
        "accountMatch": true,
        "unlocked": true,
        "storageLocked": false,
        "kPgpExists": false,
        "lPresent": true,
        "lValid": false,
        "chainBackupPresent": false,
        "nativeConfirm": false
      },
      "expect": {
        "ack": {
          "ok": true,
          "accepted": true
        },
        "event": {
          "code": "pgp_migration_retry"
        }
      }
    },
    {
      "id": "PR-05",
      "title": "用户点击重试：账户不符：ack account_mismatch，无事件",
      "input": {
        "accountMatch": false,
        "unlocked": true,
        "storageLocked": false,
        "kPgpExists": false
      },
      "expect": {
        "ack": {
          "ok": false,
          "error": "account_mismatch"
        }
      }
    },
    {
      "id": "PR-06",
      "title": "用户点击重试：存储派生 Locked：ack not_ready，无事件",
      "input": {
        "accountMatch": true,
        "unlocked": true,
        "storageLocked": true,
        "kPgpExists": false
      },
      "expect": {
        "ack": {
          "ok": false,
          "error": "not_ready"
        }
      }
    },
    {
      "id": "PR-07",
      "title": "用户点击重试：口令锁定（iOS）：ack locked，无事件",
      "input": {
        "accountMatch": true,
        "unlocked": false,
        "storageLocked": false,
        "kPgpExists": false
      },
      "expect": {
        "ack": {
          "ok": false,
          "error": "locked"
        }
      }
    },
    {
      "id": "PR-08",
      "title": "用户点击重试：载荷含私钥或 armor 字段：ack key_over_bridge_refused，不处理",
      "input": {
        "payloadKeys": [
          "accountKey",
          "privateKeyArmor"
        ],
        "accountMatch": true,
        "unlocked": true,
        "storageLocked": false,
        "kPgpExists": false
      },
      "expect": {
        "ack": {
          "ok": false,
          "error": "key_over_bridge_refused"
        }
      }
    }
  ],
  "ipSubmitVerificationCases": [
    {
      "id": "IP-01",
      "title": "IP 成功应答，链上只读核对已登记：submitted",
      "input": {
        "ipResponse": "ok",
        "chainReadable": true,
        "chainRegistered": true
      },
      "expect": {
        "code": "submitted",
        "retried": false
      }
    },
    {
      "id": "IP-02",
      "title": "IP 成功应答，链上未登记：unverified_submit，不报 submitted",
      "input": {
        "ipResponse": "ok",
        "chainReadable": true,
        "chainRegistered": false
      },
      "expect": {
        "code": "unverified_submit",
        "retried": false
      }
    },
    {
      "id": "IP-03",
      "title": "IP 成功应答，读链不可达：network_unavailable，不报 submitted",
      "input": {
        "ipResponse": "ok",
        "chainReadable": false
      },
      "expect": {
        "code": "network_unavailable",
        "retried": false
      }
    },
    {
      "id": "IP-04",
      "title": "IP 返回 5xx，重试前核对链上已登记：submitted，不重复提交",
      "input": {
        "ipResponse": "5xx",
        "chainReadable": true,
        "chainRegistered": true
      },
      "expect": {
        "code": "submitted",
        "retried": false
      }
    },
    {
      "id": "IP-05",
      "title": "IP 超时，重试前核对链上未登记，重试成功且之后链上登记：submitted（重试一次）",
      "input": {
        "ipResponse": "timeout",
        "chainReadable": true,
        "chainRegistered": false,
        "retryOk": true,
        "chainRegisteredAfterRetry": true
      },
      "expect": {
        "code": "submitted",
        "retried": true
      }
    },
    {
      "id": "IP-06",
      "title": "IP 5xx，重试后链上仍未登记：network_unavailable，不报 submitted",
      "input": {
        "ipResponse": "5xx",
        "chainReadable": true,
        "chainRegistered": false,
        "retryOk": true,
        "chainRegisteredAfterRetry": false
      },
      "expect": {
        "code": "network_unavailable",
        "retried": true
      }
    },
    {
      "id": "IP-07",
      "title": "IP 5xx，读链不可达：network_unavailable，不盲目重试",
      "input": {
        "ipResponse": "5xx",
        "chainReadable": false
      },
      "expect": {
        "code": "network_unavailable",
        "retried": false
      }
    }
  ],
  "chatAvailabilityCases": [
    {
      "id": "CA-01",
      "title": "K_pgp 已核验可用：读写均开，无提示",
      "input": {
        "kPgpVerified": true,
        "kPgpUpgraded": true,
        "pgpSource": "ok",
        "offline": false,
        "localHistoryAvailable": true
      },
      "expect": {
        "history": "readwrite",
        "encryptActions": "enabled",
        "hint": null,
        "retry": null,
        "useL": false
      }
    },
    {
      "id": "CA-02",
      "title": "pgp_source_unavailable，本地历史可用：只读显示历史，发送与解密禁用，提示“聊天加密暂不可用，正在重试”，按退避重试",
      "input": {
        "kPgpVerified": false,
        "kPgpUpgraded": false,
        "pgpSource": "pgp_source_unavailable",
        "offline": false,
        "localHistoryAvailable": true
      },
      "expect": {
        "history": "readonly",
        "encryptActions": "disabled",
        "hint": "chat_crypto_retrying",
        "retry": "schedule",
        "useL": false
      }
    },
    {
      "id": "CA-03",
      "title": "离线冷启动，K_pgp 未完成升级，本地有旧 L：不用 L 签名或解密，只读历史",
      "input": {
        "kPgpVerified": false,
        "kPgpUpgraded": false,
        "pgpSource": "none",
        "offline": true,
        "localHistoryAvailable": true,
        "legacyLPresent": true
      },
      "expect": {
        "history": "readonly",
        "encryptActions": "disabled",
        "hint": "chat_crypto_retrying",
        "retry": "schedule",
        "useL": false
      }
    },
    {
      "id": "CA-04",
      "title": "本地历史不可用：不显示为无会话，提示重试，发送禁用（不得显示“无会话”）",
      "input": {
        "kPgpVerified": false,
        "kPgpUpgraded": false,
        "pgpSource": "pgp_source_unavailable",
        "offline": true,
        "localHistoryAvailable": false
      },
      "expect": {
        "history": "hidden_with_retry",
        "encryptActions": "disabled",
        "hint": "chat_crypto_retrying",
        "retry": "schedule",
        "useL": false
      }
    },
    {
      "id": "CA-05",
      "title": "重试退避序列为 30 秒、2 分钟、10 分钟，之后由用户手动重试",
      "input": {
        "retryAttempt": 3
      },
      "expect": {
        "delaysMs": [
          30000,
          120000,
          600000
        ],
        "afterSchedule": "manual"
      }
    },
    {
      "id": "CA-06",
      "title": "网络由离线恢复为在线：立即重试一次（由 PWA 发起）",
      "input": {
        "networkTransition": "offline_to_online"
      },
      "expect": {
        "immediateRetry": 1
      }
    }
  ],
  "accountResetCases": [
    {
      "id": "ST-01",
      "title": "双边确认无助记词（IDB absent，原生 absent）：进入 onboarding，不删除，不清理",
      "input": {
        "idb": "absent",
        "native": "absent",
        "pgpPresent": false,
        "userConfirmedRecovery": false,
        "newAccountEstablished": false
      },
      "expect": {
        "action": "onboarding",
        "deleteOld": false,
        "enterOnboarding": true,
        "keepNewAccount": false
      }
    },
    {
      "id": "ST-02",
      "title": "单边可恢复（IDB 有，原生无）：沿原账户，不误判无账号，不删除",
      "input": {
        "idb": "present",
        "native": "absent",
        "pgpPresent": true,
        "userConfirmedRecovery": false,
        "newAccountEstablished": false
      },
      "expect": {
        "action": "continue_account",
        "deleteOld": false,
        "enterOnboarding": false,
        "keepNewAccount": false
      }
    },
    {
      "id": "ST-03",
      "title": "单边可恢复（IDB 无，原生有）：沿原账户，不误判无账号，不删除",
      "input": {
        "idb": "absent",
        "native": "present",
        "pgpPresent": true,
        "userConfirmedRecovery": false,
        "newAccountEstablished": false
      },
      "expect": {
        "action": "continue_account",
        "deleteOld": false,
        "enterOnboarding": false,
        "keepNewAccount": false
      }
    },
    {
      "id": "ST-04",
      "title": "读取未知后重试（IDB 暂不可读）：不进入 onboarding，不删除，重试",
      "input": {
        "idb": "unknown",
        "native": "absent",
        "pgpPresent": true,
        "userConfirmedRecovery": false,
        "newAccountEstablished": false
      },
      "expect": {
        "action": "retry_unknown",
        "deleteOld": false,
        "enterOnboarding": false,
        "keepNewAccount": false
      }
    },
    {
      "id": "ST-05",
      "title": "仅 PGP 缺失（助记词在，PGP 缺）：沿原账户，修复 PGP，不判助记词丢失，不删除",
      "input": {
        "idb": "present",
        "native": "present",
        "pgpPresent": false,
        "userConfirmedRecovery": false,
        "newAccountEstablished": false
      },
      "expect": {
        "action": "continue_account",
        "deleteOld": false,
        "enterOnboarding": false,
        "keepNewAccount": false
      }
    },
    {
      "id": "ST-06",
      "title": "未确认不清理：进入 onboarding 后用户未完成恢复确认，不删除旧存储",
      "input": {
        "idb": "absent",
        "native": "absent",
        "pgpPresent": false,
        "userConfirmedRecovery": false,
        "newAccountEstablished": true
      },
      "expect": {
        "action": "onboarding",
        "deleteOld": false,
        "enterOnboarding": true,
        "keepNewAccount": false
      }
    },
    {
      "id": "ST-07",
      "title": "恢复确认后清旧保新：确认并已建立新账户，删除旧存储，保留新账户与新数据",
      "input": {
        "idb": "absent",
        "native": "absent",
        "pgpPresent": false,
        "userConfirmedRecovery": true,
        "newAccountEstablished": true
      },
      "expect": {
        "action": "cleanup_old",
        "deleteOld": true,
        "enterOnboarding": false,
        "keepNewAccount": true
      }
    },
    {
      "id": "ST-08",
      "title": "锁定或超时不当作确认无助记词：retry_unknown，不删除，不进入 onboarding",
      "input": {
        "idb": "absent",
        "native": "unknown",
        "locked": true,
        "pgpPresent": false,
        "userConfirmedRecovery": false,
        "newAccountEstablished": false
      },
      "expect": {
        "action": "retry_unknown",
        "deleteOld": false,
        "enterOnboarding": false,
        "keepNewAccount": false
      }
    }
  ],
  "nativeMnemonicTriStateCases": [
    {
      "id": "TS-01",
      "title": "双边确认无：walletStatus no_key 且 kPresent 假，读取成功：confirmed_none",
      "input": {
        "ws": "no_key",
        "kPresent": false,
        "snapshotUnknown": false
      },
      "expect": "confirmed_none"
    },
    {
      "id": "TS-02",
      "title": "G1（not_ready + g1_uninitialized）：has",
      "input": {
        "ws": "not_ready",
        "reason": "g1_uninitialized",
        "snapshotUnknown": false
      },
      "expect": "has"
    },
    {
      "id": "TS-03",
      "title": "G2 解锁或口令锁定（unlocked 或 locked，附 accountKey）：has",
      "input": {
        "ws": "unlocked",
        "snapshotUnknown": false
      },
      "expect": "has"
    },
    {
      "id": "TS-04",
      "title": "读取未知：not_ready + unreadable：unknown，不得判无助记词",
      "input": {
        "ws": "not_ready",
        "reason": "unreadable",
        "snapshotUnknown": false
      },
      "expect": "unknown"
    },
    {
      "id": "TS-05",
      "title": "快照未知（not_ready，unreadable）：unknown，重试，不进入 onboarding",
      "input": {
        "ws": "not_ready",
        "reason": "unreadable",
        "snapshotUnknown": true
      },
      "expect": "unknown"
    },
    {
      "id": "TS-06",
      "title": "no_key 且 kPresent 为真，读取成功：unknown（不判无账户，仅原生恢复入口；Y.155）",
      "input": {
        "ws": "no_key",
        "kPresent": true,
        "snapshotUnknown": false
      },
      "expect": "unknown"
    }
  ],
  "onboardingCompatCases": [
    {
      "id": "CP-01",
      "title": "口令锁定（walletStatus locked，G2）：原生有助记词，continue_account，不进入 onboarding",
      "input": {
        "shell": "native",
        "nativeKeys": true,
        "kpresentCap": true,
        "ws": "locked",
        "idb": "absent"
      },
      "expect": {
        "action": "continue_account",
        "enterOnboarding": false,
        "newAccountEntry": false
      }
    },
    {
      "id": "CP-02",
      "title": "存储派生锁（not_ready + unreadable）：未知，retry_unknown，不进入 onboarding，不提供新建账号入口",
      "input": {
        "shell": "native",
        "nativeKeys": true,
        "kpresentCap": true,
        "ws": "not_ready",
        "reason": "unreadable",
        "idb": "absent"
      },
      "expect": {
        "action": "retry_unknown",
        "enterOnboarding": false,
        "newAccountEntry": false
      }
    },
    {
      "id": "CP-03",
      "title": "浏览器（无原生侧）全新安装：IDB 空，onboarding，允许新建账号",
      "input": {
        "shell": "browser",
        "idb": "absent"
      },
      "expect": {
        "action": "onboarding",
        "enterOnboarding": true,
        "newAccountEntry": true
      }
    },
    {
      "id": "CP-04",
      "title": "原生壳未声明 native-keys（§25.29.5、选项 A）：不进入 onboarding，不新建账号，首页可进，聊天禁用（能力缺失）",
      "input": {
        "shell": "native",
        "nativeKeys": false,
        "kpresentCap": false,
        "idb": "absent"
      },
      "expect": {
        "action": "chat_unavailable_capability_missing",
        "enterOnboarding": false,
        "newAccountEntry": false
      }
    },
    {
      "id": "CP-05",
      "title": "声明 native-keys 而未声明 kpresent（不应出现）：原生未知，retry_unknown，不得进入 onboarding，不提供新建账号入口",
      "input": {
        "shell": "native",
        "nativeKeys": true,
        "kpresentCap": false,
        "idb": "absent"
      },
      "expect": {
        "action": "retry_unknown",
        "enterOnboarding": false,
        "newAccountEntry": false
      }
    },
    {
      "id": "CP-06",
      "title": "双边确认无（新 SDK，walletStatus no_key 且 kPresent 假，IDB 空）：onboarding，允许新建账号",
      "input": {
        "shell": "native",
        "nativeKeys": true,
        "kpresentCap": true,
        "ws": "no_key",
        "kPresent": false,
        "idb": "absent"
      },
      "expect": {
        "action": "onboarding",
        "enterOnboarding": true,
        "newAccountEntry": true
      }
    }
  ],
  "pgpMissingBoundaryCases": [
    {
      "id": "PG-01",
      "title": "PGP 缺失（pgpReady 假），助记词有：账户沿原账户，聊天禁用，不判账户丢失",
      "input": {
        "pgpReady": false,
        "nativeMnemonic": "has",
        "idb": "present"
      },
      "expect": {
        "account": "continue_account",
        "chatEnabled": false
      }
    },
    {
      "id": "PG-02",
      "title": "PGP 缺失，IDB 与原生均确认无助记词：账户判定只看助记词，onboarding；聊天不可用",
      "input": {
        "pgpReady": false,
        "nativeMnemonic": "confirmed_none",
        "idb": "absent"
      },
      "expect": {
        "account": "onboarding",
        "chatEnabled": false
      }
    },
    {
      "id": "PG-03",
      "title": "pgpUpgradeState 为 pgp_migration_retry，助记词有：沿原账户，聊天禁用",
      "input": {
        "pgpReady": true,
        "pgpUpgradeState": "pgp_migration_retry",
        "nativeMnemonic": "has",
        "idb": "absent"
      },
      "expect": {
        "account": "continue_account",
        "chatEnabled": false
      }
    },
    {
      "id": "PG-04",
      "title": "PGP 齐备，助记词有：沿原账户，聊天开启",
      "input": {
        "pgpReady": true,
        "pgpUpgradeState": "upgraded_from_L",
        "nativeMnemonic": "has",
        "idb": "present"
      },
      "expect": {
        "account": "continue_account",
        "chatEnabled": true
      }
    },
    {
      "id": "PG-05",
      "title": "walletStatus locked 且 status 键缺失：unknown，不判 has，不进入 onboarding",
      "input": {
        "ws": "locked",
        "statusKeyPresent": false
      },
      "expect": "unknown"
    },
    {
      "id": "PG-06",
      "title": "walletStatus locked 且 status 键存在（口令锁定）：has",
      "input": {
        "ws": "locked",
        "statusKeyPresent": true
      },
      "expect": "has"
    }
  ],
  "nativeResidueTriStateCases": [
    {
      "id": "TS-07",
      "title": "钥记录缺失，助记词可读：has（恢复原账户，不进入 onboarding）",
      "input": {
        "mnemonic": "readable",
        "snapshotUnknown": false
      },
      "expect": "has"
    },
    {
      "id": "TS-08",
      "title": "钥记录缺失，仅余留提交标记，读取成功：confirmed_none（残留不阻挡 onboarding）",
      "input": {
        "mnemonic": "absent",
        "commitOnly": true,
        "readError": false,
        "snapshotUnknown": false
      },
      "expect": "confirmed_none"
    },
    {
      "id": "TS-09",
      "title": "钥记录与所有余留均不存在，读取成功：confirmed_none",
      "input": {
        "mnemonic": "absent",
        "readError": false,
        "snapshotUnknown": false
      },
      "expect": "confirmed_none"
    },
    {
      "id": "TS-10",
      "title": "助记词条目存在但读取出错：unknown，保留重试，不进入 onboarding",
      "input": {
        "mnemonic": "error",
        "snapshotUnknown": false
      },
      "expect": "unknown"
    }
  ],
  "accountCleanupOldCases": [
    {
      "id": "CU-01",
      "title": "成功：新账户已建立可读，原生确认，删除全部旧存储，保留新账户与新数据",
      "input": {
        "payloadKeys": [
          "accountKey",
          "idempotencyKey"
        ],
        "accountKey": "eoa-new:default",
        "newAccountReadable": true,
        "nativeConfirmed": true,
        "accountKeyMatch": true,
        "storeItems": [
          {
            "name": "oldWallet",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldPgp",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldCopy",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldChat",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldMigrationResidue",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "newWallet",
            "accountKey": "eoa-new:default"
          },
          {
            "name": "newChat",
            "accountKey": "eoa-new:default"
          }
        ]
      },
      "expect": {
        "code": "ok",
        "deleted": [
          "oldWallet",
          "oldPgp",
          "oldCopy",
          "oldChat",
          "oldMigrationResidue"
        ],
        "kept": [
          "newWallet",
          "newChat"
        ],
        "resumable": false,
        "cleanupPending": false
      }
    },
    {
      "id": "CU-02",
      "title": "载荷携带确认标记（confirm/userConfirmed）：confirmation_not_native，不删除",
      "input": {
        "payloadKeys": [
          "accountKey",
          "idempotencyKey",
          "userConfirmed"
        ],
        "accountKey": "eoa-new:default",
        "newAccountReadable": true,
        "nativeConfirmed": true,
        "accountKeyMatch": true,
        "storeItems": [
          {
            "name": "oldWallet",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldPgp",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldCopy",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldChat",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldMigrationResidue",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "newWallet",
            "accountKey": "eoa-new:default"
          },
          {
            "name": "newChat",
            "accountKey": "eoa-new:default"
          }
        ]
      },
      "expect": {
        "code": "confirmation_not_native",
        "deleted": []
      }
    },
    {
      "id": "CU-03",
      "title": "原生未确认（确认界面未完成）：not_confirmed，不删除",
      "input": {
        "payloadKeys": [
          "accountKey",
          "idempotencyKey"
        ],
        "accountKey": "eoa-new:default",
        "newAccountReadable": true,
        "nativeConfirmed": false,
        "accountKeyMatch": true,
        "storeItems": [
          {
            "name": "oldWallet",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldPgp",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldCopy",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldChat",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldMigrationResidue",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "newWallet",
            "accountKey": "eoa-new:default"
          },
          {
            "name": "newChat",
            "accountKey": "eoa-new:default"
          }
        ]
      },
      "expect": {
        "code": "not_confirmed",
        "deleted": []
      }
    },
    {
      "id": "CU-04",
      "title": "新账户未建立或不可读：not_available，不删除",
      "input": {
        "payloadKeys": [
          "accountKey",
          "idempotencyKey"
        ],
        "accountKey": "eoa-new:default",
        "newAccountReadable": false,
        "nativeConfirmed": true,
        "accountKeyMatch": true,
        "storeItems": [
          {
            "name": "oldWallet",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldPgp",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldCopy",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldChat",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldMigrationResidue",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "newWallet",
            "accountKey": "eoa-new:default"
          },
          {
            "name": "newChat",
            "accountKey": "eoa-new:default"
          }
        ]
      },
      "expect": {
        "code": "not_available",
        "deleted": []
      }
    },
    {
      "id": "CU-05",
      "title": "载荷 accountKey 与原生新账户不符：account_mismatch，不删除",
      "input": {
        "payloadKeys": [
          "accountKey",
          "idempotencyKey"
        ],
        "accountKey": "eoa-new:default",
        "newAccountReadable": true,
        "nativeConfirmed": true,
        "accountKeyMatch": false,
        "storeItems": [
          {
            "name": "oldWallet",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldPgp",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldCopy",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldChat",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldMigrationResidue",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "newWallet",
            "accountKey": "eoa-new:default"
          },
          {
            "name": "newChat",
            "accountKey": "eoa-new:default"
          }
        ]
      },
      "expect": {
        "code": "account_mismatch",
        "deleted": []
      }
    },
    {
      "id": "CU-06",
      "title": "存储派生锁或锁定：not_ready，不删除",
      "input": {
        "payloadKeys": [
          "accountKey",
          "idempotencyKey"
        ],
        "accountKey": "eoa-new:default",
        "newAccountReadable": true,
        "nativeConfirmed": true,
        "accountKeyMatch": true,
        "storeItems": [
          {
            "name": "oldWallet",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldPgp",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldCopy",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldChat",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldMigrationResidue",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "newWallet",
            "accountKey": "eoa-new:default"
          },
          {
            "name": "newChat",
            "accountKey": "eoa-new:default"
          }
        ],
        "storeLocked": true
      },
      "expect": {
        "code": "not_ready",
        "deleted": []
      }
    },
    {
      "id": "CU-07",
      "title": "部分清理失败：clear_incomplete，已删项不回滚，未完成项保留，可续作（cleanupPending）",
      "input": {
        "payloadKeys": [
          "accountKey",
          "idempotencyKey"
        ],
        "accountKey": "eoa-new:default",
        "newAccountReadable": true,
        "nativeConfirmed": true,
        "accountKeyMatch": true,
        "storeItems": [
          {
            "name": "oldWallet",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldPgp",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldCopy",
            "accountKey": "eoa-old:default",
            "deleteFails": true
          },
          {
            "name": "oldChat",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "oldMigrationResidue",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "newWallet",
            "accountKey": "eoa-new:default"
          },
          {
            "name": "newChat",
            "accountKey": "eoa-new:default"
          }
        ]
      },
      "expect": {
        "code": "clear_incomplete",
        "deleted": [
          "oldWallet",
          "oldPgp",
          "oldChat",
          "oldMigrationResidue"
        ],
        "kept": [
          "newWallet",
          "newChat"
        ],
        "resumable": true,
        "cleanupPending": true
      }
    },
    {
      "id": "CU-08",
      "title": "幂等续作：再次调用（同 idempotencyKey）完成剩余旧项，应答 ok；已删项不重复",
      "input": {
        "payloadKeys": [
          "accountKey",
          "idempotencyKey"
        ],
        "accountKey": "eoa-new:default",
        "newAccountReadable": true,
        "nativeConfirmed": true,
        "accountKeyMatch": true,
        "storeItems": [
          {
            "name": "oldCopy",
            "accountKey": "eoa-old:default"
          },
          {
            "name": "newWallet",
            "accountKey": "eoa-new:default"
          },
          {
            "name": "newChat",
            "accountKey": "eoa-new:default"
          }
        ]
      },
      "expect": {
        "code": "ok",
        "deleted": [
          "oldCopy"
        ],
        "kept": [
          "newWallet",
          "newChat"
        ],
        "resumable": false,
        "cleanupPending": false
      }
    }
  ],
  "newUserCases": [
    {
      "id": "NU-01",
      "title": "G1（not_ready）且持久化 eoa 存在：existing_local（不 regenerate，R1484；EOA 路径不参与）",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "not_ready"
        },
        "persistedEoa": true,
        "eoaOutcome": "bound"
      },
      "expect": {
        "branch": "existing_local",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [],
        "page": "init",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-02",
      "title": "确认无本地身份（no_key、kPresent 假、无持久化 eoa），tag 路径零地址：newUser",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "no_key",
          "kPresent": false
        },
        "persistedEoa": false,
        "tagOutcome": "empty"
      },
      "expect": {
        "branch": "newUser",
        "enteredNewUser": true,
        "eoaPathQueried": false,
        "queried": [
          "current"
        ],
        "page": "first_screen",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-03",
      "title": "确认无本地身份，tag 路径有效非零地址：already_bound（nativeRecoveryOpen，既有账户路径，不生成 EOA）",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "no_key",
          "kPresent": false
        },
        "persistedEoa": false,
        "tagOutcome": "bound"
      },
      "expect": {
        "branch": "already_bound",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [
          "current"
        ],
        "page": "nativeRecoveryOpen",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-04",
      "title": "确认无本地身份，tag 路径 RPC 错误：unavailable，不走 newUser",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "no_key",
          "kPresent": false
        },
        "persistedEoa": false,
        "tagOutcome": "rpc_error"
      },
      "expect": {
        "branch": "unavailable",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [
          "current"
        ],
        "page": "retry",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-05",
      "title": "确认无本地身份，tag 路径 revert 恰为 0xfaba8ebe：tag 路径不适用无记录规则，unavailable（R1455）",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "no_key",
          "kPresent": false
        },
        "persistedEoa": false,
        "tagOutcome": "revert_not_found"
      },
      "expect": {
        "branch": "unavailable",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [
          "current"
        ],
        "page": "retry",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-06",
      "title": "确认无本地身份，tag 路径超时：unavailable，不走 newUser",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "no_key",
          "kPresent": false
        },
        "persistedEoa": false,
        "tagOutcome": "timeout"
      },
      "expect": {
        "branch": "unavailable",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [
          "current"
        ],
        "page": "retry",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-07",
      "title": "确认无本地身份，tag 路径响应无效：unavailable，不走 newUser",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "no_key",
          "kPresent": false
        },
        "persistedEoa": false,
        "tagOutcome": "invalid_response"
      },
      "expect": {
        "branch": "unavailable",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [
          "current"
        ],
        "page": "retry",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-08",
      "title": "R1472 第 1 项：no_key 且 kPresent 为真，tag 路径零地址：unavailable，不查注册表",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "no_key",
          "kPresent": true
        },
        "persistedEoa": false,
        "tagOutcome": "empty"
      },
      "expect": {
        "branch": "unavailable",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [],
        "page": "retry",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-09",
      "title": "R1472 第 1 项：no_key 且 kPresent 为真，tag 路径非零地址：unavailable（不得判为既有账户）",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "no_key",
          "kPresent": true
        },
        "persistedEoa": false,
        "tagOutcome": "bound"
      },
      "expect": {
        "branch": "unavailable",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [],
        "page": "retry",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-10",
      "title": "R1475 (a)：no_key 且 kPresent 假，持久化 eoa 存在：unavailable，不查注册表",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "no_key",
          "kPresent": false
        },
        "persistedEoa": true,
        "eoaOutcome": "revert_not_found"
      },
      "expect": {
        "branch": "unavailable",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [],
        "page": "retry",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-11",
      "title": "R1475 (b)：G1 且持久化 eoa 存在，EOA 路径精确无记录：existing_local（登记结果不改变分支）",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "not_ready"
        },
        "persistedEoa": true,
        "eoaOutcome": "revert_not_found"
      },
      "expect": {
        "branch": "existing_local",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [],
        "page": "init",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-12",
      "title": "R1475 (b)：G1 且持久化 eoa 存在，EOA 路径 RPC 错误：existing_local",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "not_ready"
        },
        "persistedEoa": true,
        "eoaOutcome": "rpc_error"
      },
      "expect": {
        "branch": "existing_local",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [],
        "page": "init",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-13",
      "title": "G1 且持久化 eoa 存在，EOA 路径成功返回 exists 为假：existing_local",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "not_ready"
        },
        "persistedEoa": true,
        "eoaOutcome": "success_exists_false"
      },
      "expect": {
        "branch": "existing_local",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [],
        "page": "init",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-14",
      "title": "R1473：G1 且无持久化 eoa（残留）：guide_recovery，不 newUser，不 RegenerateUser，不覆盖",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "not_ready"
        },
        "persistedEoa": false,
        "eoaOutcome": "bound"
      },
      "expect": {
        "branch": "guide_recovery",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [],
        "page": "nativeRecoveryOpen",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-15",
      "title": "R1484：本地不可读（bad_request），持久化 eoa 存在，EOA 路径有效非空：unavailable（不可判定，不 regenerate，不写入）",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "bad_request"
        },
        "persistedEoa": true,
        "eoaOutcome": "bound"
      },
      "expect": {
        "branch": "unavailable",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [],
        "page": "retry",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-16",
      "title": "本地不可读，无持久化 eoa：unavailable，不查 tag 路径",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "bad_request"
        },
        "persistedEoa": false,
        "tagOutcome": "empty"
      },
      "expect": {
        "branch": "unavailable",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [],
        "page": "retry",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-17",
      "title": "G2 结果 ok 且持久化 eoa 存在：existing_local（锁定与否不影响）",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": true,
          "result": {
            "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
            "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
            "pgpReady": false
          }
        },
        "persistedEoa": true,
        "eoaOutcome": "revert_not_found"
      },
      "expect": {
        "branch": "existing_local",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [],
        "page": "init",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-18",
      "title": "R1473：G1 且无持久化 eoa，注册表精确无记录：guide_recovery（不走 newUser）",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "not_ready"
        },
        "persistedEoa": false,
        "eoaOutcome": "revert_not_found"
      },
      "expect": {
        "branch": "guide_recovery",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [],
        "page": "nativeRecoveryOpen",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-19",
      "title": "no_key 且 kPresent 为真，持久化 eoa 存在：unavailable（不可判定）",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "no_key",
          "kPresent": true
        },
        "persistedEoa": true,
        "eoaOutcome": "revert_not_found"
      },
      "expect": {
        "branch": "unavailable",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [],
        "page": "retry",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-20",
      "title": "G1 且持久化 eoa 存在，EOA 路径应答无效：existing_local",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "not_ready"
        },
        "persistedEoa": true,
        "eoaOutcome": "invalid_response"
      },
      "expect": {
        "branch": "existing_local",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [],
        "page": "init",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-21",
      "title": "本地不可读且持久化 eoa 存在，EOA 路径 RPC 错误：unavailable",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "bad_request"
        },
        "persistedEoa": true,
        "eoaOutcome": "rpc_error"
      },
      "expect": {
        "branch": "unavailable",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [],
        "page": "retry",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-22",
      "title": "R1484：no_key（kPresent 假）且持久化 eoa 存在，EOA 路径有效非空：unavailable（原 regenerate 已撤销；regenerate 仅在确认无本地身份后考虑）",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "no_key",
          "kPresent": false
        },
        "persistedEoa": true,
        "eoaOutcome": "bound"
      },
      "expect": {
        "branch": "unavailable",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [],
        "page": "retry",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-23",
      "title": "R1475 (a)：no_key（kPresent 假）且持久化 eoa 存在，EOA 路径精确无记录：unavailable，不走 newUser",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "no_key",
          "kPresent": false
        },
        "persistedEoa": true,
        "eoaOutcome": "revert_not_found"
      },
      "expect": {
        "branch": "unavailable",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [],
        "page": "retry",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-24",
      "title": "本地状态超时，无持久化 eoa：unavailable（不可读）",
      "input": {
        "identity": "timeout",
        "persistedEoa": false,
        "tagOutcome": "empty"
      },
      "expect": {
        "branch": "unavailable",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [],
        "page": "retry",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-25",
      "title": "本地状态未知形状，持久化 eoa 存在：unavailable（不可读）",
      "input": {
        "identity": {
          "foo": 1
        },
        "persistedEoa": true,
        "eoaOutcome": "revert_not_found"
      },
      "expect": {
        "branch": "unavailable",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [],
        "page": "retry",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-26",
      "title": "R1481 O-A：no_key 缺少 kPresent，无持久化 eoa，tag 路径零地址：unavailable，不得落入 tag 路径",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "no_key"
        },
        "persistedEoa": false,
        "tagOutcome": "empty"
      },
      "expect": {
        "branch": "unavailable",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [],
        "page": "retry",
        "recordsWritten": false
      }
    },
    {
      "id": "NU-27",
      "title": "R1481 O-A：no_key 的 kPresent 为字符串，无持久化 eoa，tag 路径非零地址：unavailable",
      "input": {
        "identity": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "no_key",
          "kPresent": "false"
        },
        "persistedEoa": false,
        "tagOutcome": "bound"
      },
      "expect": {
        "branch": "unavailable",
        "enteredNewUser": false,
        "eoaPathQueried": false,
        "queried": [],
        "page": "retry",
        "recordsWritten": false
      }
    }
  ],
  "localStateCases": [
    {
      "id": "LS-01",
      "title": "no_key，附加 kPresent 为假：absent，无 K",
      "input": {
        "resp": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "no_key",
          "kPresent": false
        }
      },
      "expect": {
        "walletKey": "absent",
        "kPresent": false
      }
    },
    {
      "id": "LS-02",
      "title": "no_key，附加 kPresent 为真：absent，有 K（不可判定，NU-08）",
      "input": {
        "resp": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "no_key",
          "kPresent": true
        }
      },
      "expect": {
        "walletKey": "absent",
        "kPresent": true
      }
    },
    {
      "id": "LS-03",
      "title": "no_key 缺少 kPresent：不可读（fail-closed，r3kf）",
      "input": {
        "resp": {
          "type": "ack",
          "reqId": "LS",
          "ok": false,
          "error": "no_key"
        }
      },
      "expect": {
        "walletKey": "unreadable"
      }
    },
    {
      "id": "LS-04",
      "title": "no_key 的 kPresent 为字符串 \"true\"：不可读（非布尔，r3kf）",
      "input": {
        "resp": {
          "type": "ack",
          "reqId": "LS",
          "ok": false,
          "error": "no_key",
          "kPresent": "true"
        }
      },
      "expect": {
        "walletKey": "unreadable"
      }
    },
    {
      "id": "LS-05",
      "title": "G1 not_ready：有钥（positive）",
      "input": {
        "resp": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "not_ready"
        }
      },
      "expect": {
        "walletKey": "positive"
      }
    },
    {
      "id": "LS-06",
      "title": "G2 结果 ok，未锁定：有钥（positive）",
      "input": {
        "resp": {
          "type": "ack",
          "reqId": "NU",
          "ok": true,
          "result": {
            "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
            "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
            "pgpReady": false
          }
        },
        "passcodeLocked": false
      },
      "expect": {
        "walletKey": "positive"
      }
    },
    {
      "id": "LS-07",
      "title": "G2 结果 ok，Passcode 锁定：有钥（positive，锁定不影响，§25.48.2）",
      "input": {
        "resp": {
          "type": "ack",
          "reqId": "NU",
          "ok": true,
          "result": {
            "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
            "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
            "pgpReady": false
          }
        },
        "passcodeLocked": true
      },
      "expect": {
        "walletKey": "positive"
      }
    },
    {
      "id": "LS-08",
      "title": "错误 bad_request：不可读",
      "input": {
        "resp": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "bad_request"
        }
      },
      "expect": {
        "walletKey": "unreadable"
      }
    },
    {
      "id": "LS-09",
      "title": "错误 key_over_bridge_refused：不可读",
      "input": {
        "resp": {
          "type": "ack",
          "reqId": "LS",
          "ok": false,
          "error": "key_over_bridge_refused"
        }
      },
      "expect": {
        "walletKey": "unreadable"
      }
    },
    {
      "id": "LS-10",
      "title": "超时：不可读",
      "input": {
        "resp": "timeout"
      },
      "expect": {
        "walletKey": "unreadable"
      }
    },
    {
      "id": "LS-11",
      "title": "未知形状（无 type 为 ack）：不可读",
      "input": {
        "resp": {
          "ok": true,
          "result": {}
        }
      },
      "expect": {
        "walletKey": "unreadable"
      }
    },
    {
      "id": "LS-12",
      "title": "ok 为真但无 result：不可读（成功应答必须有 result，§25.48.4）",
      "input": {
        "resp": {
          "type": "ack",
          "reqId": "LS",
          "ok": true
        }
      },
      "expect": {
        "walletKey": "unreadable"
      }
    },
    {
      "id": "LS-13",
      "title": "r3ki（F-3）：G1 not_ready 附加 kPresent（非必须字段）：仍为有钥（positive），附加字段不改变结果",
      "input": {
        "resp": {
          "type": "ack",
          "reqId": "LS",
          "ok": false,
          "error": "not_ready",
          "kPresent": true
        }
      },
      "expect": {
        "walletKey": "positive"
      }
    },
    {
      "id": "LS-14",
      "title": "r3ki（F-3）：G2 结果 ok 附加 kPresent：仍为有钥（positive），kPresent 不改变结果",
      "input": {
        "resp": {
          "type": "ack",
          "reqId": "NU",
          "ok": true,
          "result": {
            "eoa": "0x9858effd232b4033e47d90003d41ec34ecaeda94",
            "accountKey": "0x9858effd232b4033e47d90003d41ec34ecaeda94:default",
            "pgpReady": false
          },
          "kPresent": false
        }
      },
      "expect": {
        "walletKey": "positive"
      }
    }
  ],
  "localInitCases": [
    {
      "id": "LI-01",
      "title": "init 应答 ok（EOA 与记录一致）：进入 G2，按既有账户进入，不建号",
      "input": {
        "resp": {
          "type": "ack",
          "reqId": "LI",
          "ok": true
        }
      },
      "expect": {
        "outcome": "enter_g2",
        "page": "session_g2",
        "enteredNewUser": false,
        "recordsWritten": false
      }
    },
    {
      "id": "LI-02",
      "title": "init 应答 address_mismatch：unavailable，不建号",
      "input": {
        "resp": {
          "type": "ack",
          "reqId": "LI",
          "ok": false,
          "error": "address_mismatch"
        }
      },
      "expect": {
        "outcome": "unavailable",
        "page": "retry",
        "enteredNewUser": false,
        "recordsWritten": false
      }
    },
    {
      "id": "LI-03",
      "title": "init 超时或不可读：unavailable，不建号",
      "input": {
        "resp": "timeout"
      },
      "expect": {
        "outcome": "unavailable",
        "page": "retry",
        "enteredNewUser": false,
        "recordsWritten": false
      }
    },
    {
      "id": "LI-04",
      "title": "init 应答 bad_request：unavailable",
      "input": {
        "resp": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "bad_request"
        }
      },
      "expect": {
        "outcome": "unavailable",
        "page": "retry",
        "enteredNewUser": false,
        "recordsWritten": false
      }
    },
    {
      "id": "LI-05",
      "title": "init 应答 not_ready（不应出现于有钥路径）：unavailable",
      "input": {
        "resp": {
          "type": "ack",
          "reqId": "NU",
          "ok": false,
          "error": "not_ready"
        }
      },
      "expect": {
        "outcome": "unavailable",
        "page": "retry",
        "enteredNewUser": false,
        "recordsWritten": false
      }
    },
    {
      "id": "LI-06",
      "title": "init 应答无 ack 类型：unavailable",
      "input": {
        "resp": {
          "ok": true
        }
      },
      "expect": {
        "outcome": "unavailable",
        "page": "retry",
        "enteredNewUser": false,
        "recordsWritten": false
      }
    }
  ],
  "residualExitCases": [
    {
      "id": "RR-01",
      "title": "残留出口：已有钥，原生派生 eoa 并持久化成功，already_exists 携带公开 eoa；PWA 持久化后进入 existing_local，以 init 进入 G2",
      "input": {
        "reply": "already_exists",
        "derive": "ok",
        "persist": "ok",
        "eoaValid": true,
        "pwaPersist": "ok"
      },
      "expect": {
        "overwritten": false,
        "deleted": false,
        "recordsWritten": false,
        "pageState": "existing_local_init",
        "uiShowsCreate": false,
        "eoaReturned": true
      }
    },
    {
      "id": "RR-02",
      "title": "残留出口：派生失败，already_exists 不携带 eoa；页面显示\"需要恢复账户\"，不显示建号，不覆盖，不删除",
      "input": {
        "reply": "already_exists",
        "derive": "fail",
        "persist": "ok",
        "eoaValid": false,
        "pwaPersist": "ok"
      },
      "expect": {
        "overwritten": false,
        "deleted": false,
        "recordsWritten": false,
        "pageState": "needs_recovery_ui",
        "uiShowsCreate": false,
        "eoaReturned": false
      }
    },
    {
      "id": "RR-03",
      "title": "残留出口：派生成功但原生持久化失败：不携带 eoa，unavailable，不覆盖，不删除",
      "input": {
        "reply": "already_exists",
        "derive": "ok",
        "persist": "fail",
        "eoaValid": true,
        "pwaPersist": "ok"
      },
      "expect": {
        "overwritten": false,
        "deleted": false,
        "recordsWritten": false,
        "pageState": "needs_recovery_ui",
        "uiShowsCreate": false,
        "eoaReturned": false
      }
    },
    {
      "id": "RR-04",
      "title": "残留出口：原生返回 eoa，但 PWA 持久化失败：unavailable（需要恢复账户），不进入 init",
      "input": {
        "reply": "already_exists",
        "derive": "ok",
        "persist": "ok",
        "eoaValid": true,
        "pwaPersist": "fail"
      },
      "expect": {
        "overwritten": false,
        "deleted": false,
        "recordsWritten": false,
        "pageState": "needs_recovery_ui",
        "uiShowsCreate": false,
        "eoaReturned": true
      }
    },
    {
      "id": "RR-05",
      "title": "残留出口：eoa 不是有效小写地址：视为无效，unavailable",
      "input": {
        "reply": "already_exists",
        "derive": "ok",
        "persist": "ok",
        "eoaValid": false,
        "pwaPersist": "ok"
      },
      "expect": {
        "overwritten": false,
        "deleted": false,
        "recordsWritten": false,
        "pageState": "needs_recovery_ui",
        "uiShowsCreate": false,
        "eoaReturned": false
      }
    },
    {
      "id": "RR-06",
      "title": "残留出口：非 already_exists 的应答不改变页面状态，不携带 eoa（只有 already_exists 与 ok 可携带 eoa）",
      "input": {
        "reply": "write_failed",
        "derive": "ok",
        "persist": "ok",
        "eoaValid": true,
        "pwaPersist": "ok"
      },
      "expect": {
        "overwritten": false,
        "deleted": false,
        "recordsWritten": false,
        "pageState": "unchanged",
        "uiShowsCreate": false,
        "eoaReturned": false
      }
    }
  ],
  "restoreAssessCases": [
    {
      "id": "RS-01",
      "title": "PGP 恢复评估：链上读取成功为有效空结果，备份确认缺失：confirmed_missing（可进入重建）",
      "input": {
        "chainRead": "ok_empty",
        "backup": "missing"
      },
      "expect": "confirmed_missing"
    },
    {
      "id": "RS-02",
      "title": "链上读取失败（RPC）：temporarily_unavailable，不得重建（pgp_source_unavailable）",
      "input": {
        "chainRead": "failed",
        "backup": "missing"
      },
      "expect": "temporarily_unavailable"
    },
    {
      "id": "RS-03",
      "title": "链上读取解码失败：temporarily_unavailable，不得重建",
      "input": {
        "chainRead": "undecodable",
        "backup": "missing"
      },
      "expect": "temporarily_unavailable"
    },
    {
      "id": "RS-04",
      "title": "备份读回失败（不可读）：temporarily_unavailable，不得重建",
      "input": {
        "chainRead": "ok_empty",
        "backup": "unreadable"
      },
      "expect": "temporarily_unavailable"
    },
    {
      "id": "RS-05",
      "title": "迁移中（migrating）：temporarily_unavailable，不得重建",
      "input": {
        "chainRead": "ok_empty",
        "backup": "missing",
        "migrating": true
      },
      "expect": "temporarily_unavailable"
    },
    {
      "id": "RS-06",
      "title": "链上已有登记：present（非确认缺失）",
      "input": {
        "chainRead": "ok_registered",
        "backup": "missing"
      },
      "expect": "present"
    },
    {
      "id": "RS-07",
      "title": "r3kj（F-6）：链上为有效空结果，备份存在且可用：present（已有数据，不重建）",
      "input": {
        "chainRead": "ok_empty",
        "backup": "present"
      },
      "expect": "present"
    },
    {
      "id": "RS-08",
      "title": "r3kj（F-6）：链上为有效空结果，备份存在但不可解码：present（备份已有，不重建，需用户处理）",
      "input": {
        "chainRead": "ok_empty",
        "backup": "undecodable"
      },
      "expect": "present"
    }
  ],
  "rebuildCases": [
    {
      "id": "RB-01",
      "title": "确认缺失、助记词归属已验证、用户确认、四步全部成功：rebuild（新 PGP 登记并公布新路由；不覆盖、不删除任何既有记录）",
      "input": {
        "restore": {
          "chainRead": "ok_empty",
          "backup": "missing",
          "mnemonicPresent": true,
          "derivedEoa": "0xaaaa",
          "walletEoa": "0xaaaa",
          "userConfirmed": true,
          "steps": {
            "generate": "ok",
            "register": "ok",
            "mailbox": "ok",
            "route": "ok"
          }
        }
      },
      "expect": {
        "action": "rebuild",
        "rebuilt": true,
        "rolledBack": false,
        "overwritten": false,
        "deleted": false,
        "keptLocalKey": true
      }
    },
    {
      "id": "RB-02",
      "title": "暂时不可用（RPC 失败）：retry，不重建，不回滚既有数据",
      "input": {
        "restore": {
          "chainRead": "failed",
          "backup": "missing",
          "mnemonicPresent": true,
          "derivedEoa": "0xaaaa",
          "walletEoa": "0xaaaa",
          "userConfirmed": true,
          "steps": {
            "generate": "ok",
            "register": "ok",
            "mailbox": "ok",
            "route": "ok"
          }
        }
      },
      "expect": {
        "action": "retry",
        "rebuilt": false,
        "rolledBack": false,
        "overwritten": false,
        "deleted": false,
        "keptLocalKey": false
      }
    },
    {
      "id": "RB-03",
      "title": "助记词派生 EOA 与当前钱包不一致（归属不符）：no_rebuild",
      "input": {
        "restore": {
          "chainRead": "ok_empty",
          "backup": "missing",
          "mnemonicPresent": true,
          "derivedEoa": "0xbbbb",
          "walletEoa": "0xaaaa",
          "userConfirmed": true,
          "steps": {
            "generate": "ok",
            "register": "ok",
            "mailbox": "ok",
            "route": "ok"
          }
        }
      },
      "expect": {
        "action": "no_rebuild",
        "rebuilt": false,
        "rolledBack": false,
        "overwritten": false,
        "deleted": false,
        "keptLocalKey": false
      }
    },
    {
      "id": "RB-04",
      "title": "本机没有助记词：no_rebuild（只能走恢复）",
      "input": {
        "restore": {
          "chainRead": "ok_empty",
          "backup": "missing",
          "mnemonicPresent": false,
          "derivedEoa": "0xaaaa",
          "walletEoa": "0xaaaa",
          "userConfirmed": true,
          "steps": {
            "generate": "ok",
            "register": "ok",
            "mailbox": "ok",
            "route": "ok"
          }
        }
      },
      "expect": {
        "action": "no_rebuild",
        "rebuilt": false,
        "rolledBack": false,
        "overwritten": false,
        "deleted": false,
        "keptLocalKey": false
      }
    },
    {
      "id": "RB-05",
      "title": "确认缺失且归属已验证，用户未确认：await_user_confirmation，不自动重建（P-IMP-PGP 方案 A）",
      "input": {
        "restore": {
          "chainRead": "ok_empty",
          "backup": "missing",
          "mnemonicPresent": true,
          "derivedEoa": "0xaaaa",
          "walletEoa": "0xaaaa",
          "userConfirmed": false,
          "steps": {
            "generate": "ok",
            "register": "ok",
            "mailbox": "ok",
            "route": "ok"
          }
        }
      },
      "expect": {
        "action": "await_user_confirmation",
        "rebuilt": false,
        "rolledBack": false,
        "overwritten": false,
        "deleted": false,
        "keptLocalKey": false
      }
    },
    {
      "id": "RB-06",
      "title": "r3kk（G-A）：确认缺失，登记确认失败（未提交，或回执与链上读取确认未登记）：unavailable_retry，回滚本次新生成的本地材料（链上无记录），不覆盖、不删除既有记录",
      "input": {
        "restore": {
          "chainRead": "ok_empty",
          "backup": "missing",
          "mnemonicPresent": true,
          "derivedEoa": "0xaaaa",
          "walletEoa": "0xaaaa",
          "userConfirmed": true,
          "steps": {
            "generate": "ok",
            "register": "fail",
            "mailbox": "ok",
            "route": "ok"
          }
        }
      },
      "expect": {
        "action": "unavailable_retry",
        "rebuilt": false,
        "rolledBack": true,
        "overwritten": false,
        "deleted": false,
        "keptLocalKey": false
      }
    },
    {
      "id": "RB-07",
      "title": "r3kj（F-1）：登记成功后，公布路由（步骤 4）失败：retry_idempotent，不回滚本地新钥（链上已有该公钥，回滚会留下无私钥登记），幂等重试步骤 3、4",
      "input": {
        "restore": {
          "chainRead": "ok_empty",
          "backup": "missing",
          "mnemonicPresent": true,
          "derivedEoa": "0xaaaa",
          "walletEoa": "0xaaaa",
          "userConfirmed": true,
          "steps": {
            "generate": "ok",
            "register": "ok",
            "mailbox": "ok",
            "route": "fail"
          }
        }
      },
      "expect": {
        "action": "retry_idempotent",
        "rebuilt": false,
        "rolledBack": false,
        "overwritten": false,
        "deleted": false,
        "keptLocalKey": true
      }
    },
    {
      "id": "RB-08",
      "title": "链上已有登记（present）：no_rebuild，不得以任何步骤覆盖",
      "input": {
        "restore": {
          "chainRead": "ok_registered",
          "backup": "missing",
          "mnemonicPresent": true,
          "derivedEoa": "0xaaaa",
          "walletEoa": "0xaaaa",
          "userConfirmed": true,
          "steps": {
            "generate": "ok",
            "register": "ok",
            "mailbox": "ok",
            "route": "ok"
          }
        }
      },
      "expect": {
        "action": "no_rebuild",
        "rebuilt": false,
        "rolledBack": false,
        "overwritten": false,
        "deleted": false,
        "keptLocalKey": false
      }
    },
    {
      "id": "RB-09",
      "title": "r3kj（F-1）：登记成功后 mailbox 步骤（步骤 3）失败：retry_idempotent，保留本地新钥，不回滚",
      "input": {
        "restore": {
          "chainRead": "ok_empty",
          "backup": "missing",
          "mnemonicPresent": true,
          "derivedEoa": "0xaaaa",
          "walletEoa": "0xaaaa",
          "userConfirmed": true,
          "steps": {
            "generate": "ok",
            "register": "ok",
            "mailbox": "fail",
            "route": "ok"
          }
        }
      },
      "expect": {
        "action": "retry_idempotent",
        "rebuilt": false,
        "rolledBack": false,
        "overwritten": false,
        "deleted": false,
        "keptLocalKey": true
      }
    },
    {
      "id": "RB-10",
      "title": "r3kk（G-A）：登记结果未知（交易已提交，回执丢失或超时）；重试前读链：链上无该公钥记录：retry_idempotent，不回滚，保留本地新钥，用同一新钥重新提交登记",
      "input": {
        "restore": {
          "chainRead": "ok_empty",
          "backup": "missing",
          "mnemonicPresent": true,
          "derivedEoa": "0xaaaa",
          "walletEoa": "0xaaaa",
          "userConfirmed": true,
          "steps": {
            "generate": "ok",
            "register": "unknown",
            "chainAfterUnknown": "absent",
            "mailbox": "ok",
            "route": "ok"
          }
        }
      },
      "expect": {
        "action": "retry_idempotent",
        "rebuilt": false,
        "rolledBack": false,
        "overwritten": false,
        "deleted": false,
        "keptLocalKey": true
      }
    },
    {
      "id": "RB-11",
      "title": "r3kk（G-A）、r3kl（L-1）：登记结果未知；重试前读链：链上已有本次新公钥：视为登记成功，继续步骤 3、4（动作 resume_steps_3_4，不重新生成，不回滚）",
      "input": {
        "restore": {
          "chainRead": "ok_empty",
          "backup": "missing",
          "mnemonicPresent": true,
          "derivedEoa": "0xaaaa",
          "walletEoa": "0xaaaa",
          "userConfirmed": true,
          "steps": {
            "generate": "ok",
            "register": "unknown",
            "chainAfterUnknown": "ours",
            "mailbox": "ok",
            "route": "ok"
          }
        }
      },
      "expect": {
        "action": "resume_steps_3_4",
        "rebuilt": true,
        "rolledBack": false,
        "overwritten": false,
        "deleted": false,
        "keptLocalKey": true
      }
    },
    {
      "id": "RB-12",
      "title": "r3kk（G-A）：登记结果未知；重试前读链：链上为其它公钥（已有数据）：no_rebuild，不覆盖，本地新钥不使用、不删除，待人工处理",
      "input": {
        "restore": {
          "chainRead": "ok_empty",
          "backup": "missing",
          "mnemonicPresent": true,
          "derivedEoa": "0xaaaa",
          "walletEoa": "0xaaaa",
          "userConfirmed": true,
          "steps": {
            "generate": "ok",
            "register": "unknown",
            "chainAfterUnknown": "other",
            "mailbox": "ok",
            "route": "ok"
          }
        }
      },
      "expect": {
        "action": "no_rebuild",
        "rebuilt": false,
        "rolledBack": false,
        "overwritten": false,
        "deleted": false,
        "keptLocalKey": true
      }
    },
    {
      "id": "RB-13",
      "title": "r3kk（G-A）：登记确认成功后备份写入失败：retry_idempotent，不回滚，保留本地新钥，重试备份写入",
      "input": {
        "restore": {
          "chainRead": "ok_empty",
          "backup": "missing",
          "mnemonicPresent": true,
          "derivedEoa": "0xaaaa",
          "walletEoa": "0xaaaa",
          "userConfirmed": true,
          "steps": {
            "generate": "ok",
            "register": "ok",
            "backup": "fail",
            "mailbox": "ok",
            "route": "ok"
          }
        }
      },
      "expect": {
        "action": "retry_idempotent",
        "rebuilt": false,
        "rolledBack": false,
        "overwritten": false,
        "deleted": false,
        "keptLocalKey": true
      }
    }
  ],
  "refreshCases": [
    {
      "id": "RF-01",
      "title": "发送前：每次都拉取（r3kj，F-2）；路由未变则用当前路由",
      "input": {
        "trigger": "pre_send",
        "cacheAgeMin": 2,
        "refetch": "ok",
        "changed": false
      },
      "expect": {
        "route": "cached",
        "refetched": true,
        "state": "sent",
        "sentViaUnconfirmedRoute": false
      }
    },
    {
      "id": "RF-02",
      "title": "发送前：拉取后路由已变（收件人轮换或新 mailbox）：用新路由",
      "input": {
        "trigger": "pre_send",
        "cacheAgeMin": 9,
        "refetch": "ok",
        "changed": true
      },
      "expect": {
        "route": "new",
        "refetched": true,
        "state": "sent",
        "sentViaUnconfirmedRoute": false
      }
    },
    {
      "id": "RF-03",
      "title": "发送失败：立即重新拉取，路由已变（mailbox 变更）：用新路由，旧缓存不再使用",
      "input": {
        "trigger": "send_failure",
        "cacheAgeMin": 1,
        "refetch": "ok",
        "changed": true
      },
      "expect": {
        "route": "new",
        "refetched": true,
        "state": "sent",
        "sentViaUnconfirmedRoute": false
      }
    },
    {
      "id": "RF-04",
      "title": "发送前拉取失败：挂起为 route_unconfirmed（退避见 RF-08 至 RF-11（backoffCases）），不用旧路由自动发送",
      "input": {
        "trigger": "pre_send",
        "cacheAgeMin": 9,
        "refetch": "fail",
        "changed": false
      },
      "expect": {
        "route": "none",
        "refetched": true,
        "state": "route_unconfirmed",
        "sentViaUnconfirmedRoute": false
      }
    },
    {
      "id": "RF-05",
      "title": "拉取失败后用户明确选择\"仍然发送\"：用缓存路由，且消息记录标记 sent_via_unconfirmed_route（显式，不静默）",
      "input": {
        "trigger": "pre_send",
        "cacheAgeMin": 9,
        "refetch": "fail",
        "changed": false,
        "userSendAnyway": true
      },
      "expect": {
        "route": "cached",
        "refetched": true,
        "state": "sent_via_unconfirmed_route",
        "sentViaUnconfirmedRoute": true
      }
    },
    {
      "id": "RF-06",
      "title": "定时刷新拉取失败：缓存路由不变，界面显示路由未确认；不自动发送（退避见 RF-08 至 RF-11（backoffCases））",
      "input": {
        "trigger": "timer",
        "cacheAgeMin": 30,
        "refetch": "fail",
        "changed": false
      },
      "expect": {
        "route": "none",
        "refetched": true,
        "state": "route_unconfirmed",
        "sentViaUnconfirmedRoute": false
      }
    },
    {
      "id": "RF-07",
      "title": "指纹变化（收件人 PGP 轮换）：重新拉取，路由与公钥更新为新值",
      "input": {
        "trigger": "fingerprint_change",
        "cacheAgeMin": 1,
        "refetch": "ok",
        "changed": true
      },
      "expect": {
        "route": "new",
        "refetched": true,
        "state": "sent",
        "sentViaUnconfirmedRoute": false
      }
    }
  ],
  "backoffCases": [
    {
      "id": "RF-08",
      "title": "r3kj（F-7）：拉取失败后第 1 次退避：30 秒",
      "input": {
        "attempt": 1
      },
      "expect": 30
    },
    {
      "id": "RF-09",
      "title": "r3kj（F-7）：第 2 次退避：2 分钟（120 秒）",
      "input": {
        "attempt": 2
      },
      "expect": 120
    },
    {
      "id": "RF-10",
      "title": "r3kj（F-7）：第 3 次退避：10 分钟（600 秒）",
      "input": {
        "attempt": 3
      },
      "expect": 600
    },
    {
      "id": "RF-11",
      "title": "r3kj（F-7）：第 5 次退避保持上限 10 分钟（600 秒）",
      "input": {
        "attempt": 5
      },
      "expect": 600
    }
  ],
  "transportCases": [
    {
      "id": "TP-01",
      "title": "Android，已注入 window.BeamioShellRecord，来源允许：window（r3bw，R460）",
      "input": {
        "platform": "android",
        "windowInjected": true,
        "chatChannel": false,
        "originAllowed": true
      },
      "expect": {
        "via": "window",
        "error": null
      }
    },
    {
      "id": "TP-02",
      "title": "Android，已注入，来源不允许：origin_refused，不回退（r3bw）",
      "input": {
        "platform": "android",
        "windowInjected": true,
        "chatChannel": false,
        "originAllowed": false
      },
      "expect": {
        "via": "refused",
        "error": "origin_refused"
      }
    },
    {
      "id": "TP-03",
      "title": "Android，未注入，聊天模块通道存在：not_supported，Android 不接受聊天通道（r3bw）",
      "input": {
        "platform": "android",
        "windowInjected": false,
        "chatChannel": true,
        "originAllowed": true
      },
      "expect": {
        "via": "refused",
        "error": "not_supported"
      }
    },
    {
      "id": "TP-04",
      "title": "iOS，已注入，来源允许：window（注入时优先）（r3bw）",
      "input": {
        "platform": "ios",
        "windowInjected": true,
        "chatChannel": true,
        "originAllowed": true
      },
      "expect": {
        "via": "window",
        "error": null
      }
    },
    {
      "id": "TP-05",
      "title": "iOS，已注入，来源不允许：origin_refused，不回退到聊天通道（r3bw）",
      "input": {
        "platform": "ios",
        "windowInjected": true,
        "chatChannel": true,
        "originAllowed": false
      },
      "expect": {
        "via": "refused",
        "error": "origin_refused"
      }
    },
    {
      "id": "TP-06",
      "title": "iOS，未注入，聊天模块通道，来源允许：chat（回退，r3bw）",
      "input": {
        "platform": "ios",
        "windowInjected": false,
        "chatChannel": true,
        "originAllowed": true
      },
      "expect": {
        "via": "chat",
        "error": null
      }
    },
    {
      "id": "TP-07",
      "title": "iOS，未注入，聊天模块通道，来源不允许：origin_refused（同一来源校验，r3bw）",
      "input": {
        "platform": "ios",
        "windowInjected": false,
        "chatChannel": true,
        "originAllowed": false
      },
      "expect": {
        "via": "refused",
        "error": "origin_refused"
      }
    },
    {
      "id": "TP-08",
      "title": "浏览器（非壳）：无通道，none，不走 shellRecord（r3bw）",
      "input": {
        "platform": "browser",
        "windowInjected": false,
        "chatChannel": false,
        "originAllowed": false
      },
      "expect": {
        "via": "none",
        "error": null
      }
    },
    {
      "id": "TP-09",
      "title": "Android，未注入，无聊天通道：not_supported（r3bw）",
      "input": {
        "platform": "android",
        "windowInjected": false,
        "chatChannel": false,
        "originAllowed": true
      },
      "expect": {
        "via": "refused",
        "error": "not_supported"
      }
    },
    {
      "id": "TP-10",
      "title": "iOS，未注入，无聊天通道：none（r3bw）",
      "input": {
        "platform": "ios",
        "windowInjected": false,
        "chatChannel": false,
        "originAllowed": true
      },
      "expect": {
        "via": "none",
        "error": null
      }
    }
  ],
  "sdkAcceptCases": [
    {
      "id": "SA-01",
      "title": "Android SDK 接受 window 入口（r3bw）",
      "input": {
        "platform": "android",
        "channel": "window"
      },
      "expect": true
    },
    {
      "id": "SA-02",
      "title": "Android SDK 不接受聊天模块入口（r3bw）",
      "input": {
        "platform": "android",
        "channel": "chat"
      },
      "expect": false
    },
    {
      "id": "SA-03",
      "title": "iOS SDK 接受 window 入口（r3bw）",
      "input": {
        "platform": "ios",
        "channel": "window"
      },
      "expect": true
    },
    {
      "id": "SA-04",
      "title": "iOS SDK 接受聊天模块入口，并执行同一来源校验（r3bw）",
      "input": {
        "platform": "ios",
        "channel": "chat"
      },
      "expect": true
    }
  ],
  "qaHookCases": [
    {
      "id": "HK-01",
      "title": "QA 构建：测试钩子存在，用于造出记录缺私钥状态（r3bw，R460）",
      "input": {
        "build": "qa"
      },
      "expect": {
        "available": true
      }
    },
    {
      "id": "HK-02",
      "title": "生产构建：测试钩子不存在（r3bw，R460）",
      "input": {
        "build": "production"
      },
      "expect": {
        "available": false
      }
    },
    {
      "id": "HK-03",
      "title": "测试钩子不经任何桥暴露（window、聊天模块、页面桥），QA 构建亦然（r3bw）",
      "input": {
        "build": "qa",
        "channel": "window"
      },
      "expect": {
        "exposed": false
      }
    }
  ],
  "replyCases": [
    {
      "id": "RP-01",
      "title": "回复经注入对象的 onmessage 到达，reqId 匹配，ack 信封 ok:true：resolve（r3bx，R471）",
      "events": [
        {
          "t": 0,
          "kind": "send",
          "reqId": "r1"
        },
        {
          "t": 1,
          "kind": "reply",
          "msg": {
            "type": "ack",
            "reqId": "r1",
            "ok": true,
            "result": {
              "code": "ok",
              "rev": 1
            }
          }
        }
      ],
      "expect": [
        {
          "reqId": "r1",
          "action": "resolve",
          "result": {
            "code": "ok",
            "rev": 1
          }
        }
      ]
    },
    {
      "id": "RP-02",
      "title": "回复的 reqId 未知：忽略（r3bx）",
      "events": [
        {
          "t": 0,
          "kind": "send",
          "reqId": "r1"
        },
        {
          "t": 1,
          "kind": "reply",
          "msg": {
            "type": "ack",
            "reqId": "r9",
            "ok": true,
            "result": {
              "code": "ok"
            }
          }
        }
      ],
      "expect": [
        {
          "action": "ignore",
          "why": "unknown_reqId"
        }
      ]
    },
    {
      "id": "RP-03",
      "title": "重复回复：首个生效，之后忽略（r3bx）",
      "events": [
        {
          "t": 0,
          "kind": "send",
          "reqId": "r1"
        },
        {
          "t": 1,
          "kind": "reply",
          "msg": {
            "type": "ack",
            "reqId": "r1",
            "ok": true,
            "result": {
              "code": "ok",
              "rev": 1
            }
          }
        },
        {
          "t": 2,
          "kind": "reply",
          "msg": {
            "type": "ack",
            "reqId": "r1",
            "ok": true,
            "result": {
              "code": "ok",
              "rev": 2
            }
          }
        }
      ],
      "expect": [
        {
          "reqId": "r1",
          "action": "resolve",
          "result": {
            "code": "ok",
            "rev": 1
          }
        },
        {
          "action": "ignore",
          "why": "unknown_reqId"
        }
      ]
    },
    {
      "id": "RP-04",
      "title": "超时 10 秒无回复：reject timeout；超时后的迟到回复忽略（r3bx）",
      "events": [
        {
          "t": 0,
          "kind": "send",
          "reqId": "r1"
        },
        {
          "t": 10000,
          "kind": "tick"
        },
        {
          "t": 10500,
          "kind": "reply",
          "msg": {
            "type": "ack",
            "reqId": "r1",
            "ok": true,
            "result": {
              "code": "ok",
              "rev": 1
            }
          }
        }
      ],
      "expect": [
        {
          "reqId": "r1",
          "action": "reject",
          "error": "timeout"
        },
        {
          "action": "ignore",
          "why": "unknown_reqId"
        }
      ]
    },
    {
      "id": "RP-05",
      "title": "回复不是 ack 信封（如旧的 shellRecordResult 事件）：忽略（r3bx）",
      "events": [
        {
          "t": 0,
          "kind": "send",
          "reqId": "r1"
        },
        {
          "t": 1,
          "kind": "reply",
          "msg": {
            "type": "shellRecordResult",
            "reqId": "r1",
            "code": "ok"
          }
        }
      ],
      "expect": [
        {
          "action": "ignore",
          "why": "not_ack"
        }
      ]
    },
    {
      "id": "RP-06",
      "title": "ack 信封 ok:false：reject，error 为原生代码（如 origin_refused）（r3bx）",
      "events": [
        {
          "t": 0,
          "kind": "send",
          "reqId": "r1"
        },
        {
          "t": 1,
          "kind": "reply",
          "msg": {
            "type": "ack",
            "reqId": "r1",
            "ok": false,
            "error": "origin_refused"
          }
        }
      ],
      "expect": [
        {
          "reqId": "r1",
          "action": "reject",
          "error": "origin_refused"
        }
      ]
    },
    {
      "id": "RP-07",
      "title": "畸形回复（ok:true 缺 result）：忽略，待定的请求仍可被后续有效回复完成（r3bx）",
      "events": [
        {
          "t": 0,
          "kind": "send",
          "reqId": "r1"
        },
        {
          "t": 1,
          "kind": "reply",
          "msg": {
            "type": "ack",
            "reqId": "r1",
            "ok": true
          }
        },
        {
          "t": 2,
          "kind": "reply",
          "msg": {
            "type": "ack",
            "reqId": "r1",
            "ok": true,
            "result": {
              "code": "ok",
              "rev": 1
            }
          }
        }
      ],
      "expect": [
        {
          "action": "ignore",
          "why": "malformed"
        },
        {
          "reqId": "r1",
          "action": "resolve",
          "result": {
            "code": "ok",
            "rev": 1
          }
        }
      ]
    },
    {
      "id": "RP-08a",
      "title": "写入超时后、未完成读取：不得再次写入（blocked）（r3bx，§25.52AB.4）",
      "expect": "blocked",
      "kind": "mayWrite",
      "readCompletedSinceTimeout": false
    },
    {
      "id": "RP-08b",
      "title": "写入超时后，已完成读取（ok 或 absent）：允许写入（allowed）（r3bx）",
      "expect": "allowed",
      "kind": "mayWrite",
      "readCompletedSinceTimeout": true
    }
  ],
  "originBoundaryCases": [
    {
      "id": "OR-01",
      "title": "原生边界：来源不允许：不处理，回复 origin_refused，恰好一次（r3ei，§25.52CJ.3；取代 r3bx 的不回复）",
      "input": {
        "allowed": false,
        "reqIdValid": true
      },
      "expect": {
        "processed": false,
        "replies": 1,
        "reply": {
          "type": "ack",
          "reqId": "echo-if-valid",
          "ok": false,
          "error": "origin_refused"
        }
      }
    },
    {
      "id": "OR-02",
      "title": "原生边界：来源允许，reqId 有效：处理，恰好一次回复（r3bx）",
      "input": {
        "allowed": true,
        "reqIdValid": true
      },
      "expect": {
        "processed": true,
        "replies": 1,
        "reply": null
      }
    },
    {
      "id": "OR-03",
      "title": "原生边界：来源允许，reqId 无效：bad_request，reqId 为 null，恰好一次回复（r3bx）",
      "input": {
        "allowed": true,
        "reqIdValid": false
      },
      "expect": {
        "processed": false,
        "replies": 1,
        "reply": {
          "type": "ack",
          "reqId": null,
          "ok": false,
          "error": "bad_request"
        }
      }
    }
  ],
  "nativeDeleteCases": [
    {
      "id": "DL-01",
      "title": "消息删除：只删被选中的一条（墓碑 state=1），同会话其它消息与其它会话不变（r3by，§25.52AC.2）",
      "cmd": {
        "type": "historyDeleteMessage",
        "reqId": "d1",
        "convKey": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "messageId": "m1"
      },
      "before": {
        "convs": {
          "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
            "msgs": {
              "m1": {
                "state": 0
              },
              "m2": {
                "state": 0
              }
            }
          },
          "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
            "msgs": {
              "m1": {
                "state": 0
              }
            }
          }
        }
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "d1",
          "ok": true,
          "result": {
            "code": "ok",
            "deleted": true
          }
        },
        "history": {
          "convs": {
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
              "msgs": {
                "m1": {
                  "state": 1
                },
                "m2": {
                  "state": 0
                }
              }
            },
            "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
              "msgs": {
                "m1": {
                  "state": 0
                }
              }
            }
          }
        },
        "pageRecordWrite": false
      }
    },
    {
      "id": "DL-02",
      "title": "消息删除：消息不存在：ok，deleted:false，不改动（幂等）（r3by）",
      "cmd": {
        "type": "historyDeleteMessage",
        "reqId": "d2",
        "convKey": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "messageId": "mX"
      },
      "before": {
        "convs": {
          "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
            "msgs": {
              "m1": {
                "state": 0
              },
              "m2": {
                "state": 0
              }
            }
          },
          "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
            "msgs": {
              "m1": {
                "state": 0
              }
            }
          }
        }
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "d2",
          "ok": true,
          "result": {
            "code": "ok",
            "deleted": false
          }
        },
        "history": {
          "convs": {
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
              "msgs": {
                "m1": {
                  "state": 0
                },
                "m2": {
                  "state": 0
                }
              }
            },
            "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
              "msgs": {
                "m1": {
                  "state": 0
                }
              }
            }
          }
        },
        "pageRecordWrite": false
      }
    },
    {
      "id": "DL-03",
      "title": "消息删除：已是墓碑：ok，deleted:false（幂等）（r3by）",
      "cmd": {
        "type": "historyDeleteMessage",
        "reqId": "d3",
        "convKey": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "messageId": "m1"
      },
      "before": {
        "convs": {
          "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
            "msgs": {
              "m1": {
                "state": 1
              }
            }
          }
        }
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "d3",
          "ok": true,
          "result": {
            "code": "ok",
            "deleted": false
          }
        },
        "history": {
          "convs": {
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
              "msgs": {
                "m1": {
                  "state": 1
                }
              }
            }
          }
        },
        "pageRecordWrite": false
      }
    },
    {
      "id": "DL-04",
      "title": "会话删除：只删被选中的会话；其它会话及其中新增的消息保留（r3by，§25.52AC.3）",
      "cmd": {
        "type": "historyDeleteConversation",
        "reqId": "d4",
        "convKey": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      },
      "before": {
        "convs": {
          "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
            "msgs": {
              "m1": {
                "state": 0
              }
            }
          },
          "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
            "msgs": {
              "m1": {
                "state": 0
              },
              "m3": {
                "state": 0
              }
            }
          }
        }
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "d4",
          "ok": true,
          "result": {
            "code": "ok",
            "deleted": true
          }
        },
        "history": {
          "convs": {
            "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
              "msgs": {
                "m1": {
                  "state": 0
                },
                "m3": {
                  "state": 0
                }
              }
            }
          }
        },
        "pageRecordWrite": false
      }
    },
    {
      "id": "DL-05",
      "title": "会话删除：会话不存在：ok，deleted:false（幂等）（r3by）",
      "cmd": {
        "type": "historyDeleteConversation",
        "reqId": "d5",
        "convKey": "0xcccccccccccccccccccccccccccccccccccccccc"
      },
      "before": {
        "convs": {
          "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
            "msgs": {
              "m1": {
                "state": 0
              },
              "m2": {
                "state": 0
              }
            }
          },
          "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
            "msgs": {
              "m1": {
                "state": 0
              }
            }
          }
        }
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "d5",
          "ok": true,
          "result": {
            "code": "ok",
            "deleted": false
          }
        },
        "history": {
          "convs": {
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
              "msgs": {
                "m1": {
                  "state": 0
                },
                "m2": {
                  "state": 0
                }
              }
            },
            "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
              "msgs": {
                "m1": {
                  "state": 0
                }
              }
            }
          }
        },
        "pageRecordWrite": false
      }
    },
    {
      "id": "DL-06",
      "title": "消息删除：convKey 不合法：bad_request，报路径名 convKey（内容级）（r3by）",
      "cmd": {
        "type": "historyDeleteMessage",
        "reqId": "d6",
        "convKey": "0xABC",
        "messageId": "m1"
      },
      "before": {
        "convs": {
          "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
            "msgs": {
              "m1": {
                "state": 0
              },
              "m2": {
                "state": 0
              }
            }
          },
          "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
            "msgs": {
              "m1": {
                "state": 0
              }
            }
          }
        }
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "d6",
          "ok": true,
          "result": {
            "code": "bad_request",
            "names": [
              "convKey"
            ]
          }
        },
        "history": {
          "convs": {
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
              "msgs": {
                "m1": {
                  "state": 0
                },
                "m2": {
                  "state": 0
                }
              }
            },
            "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
              "msgs": {
                "m1": {
                  "state": 0
                }
              }
            }
          }
        },
        "pageRecordWrite": false
      }
    },
    {
      "id": "DL-07",
      "title": "消息删除：messageId 为空：bad_request，报路径名 messageId（r3by）",
      "cmd": {
        "type": "historyDeleteMessage",
        "reqId": "d7",
        "convKey": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "messageId": ""
      },
      "before": {
        "convs": {
          "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
            "msgs": {
              "m1": {
                "state": 0
              },
              "m2": {
                "state": 0
              }
            }
          },
          "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
            "msgs": {
              "m1": {
                "state": 0
              }
            }
          }
        }
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "d7",
          "ok": true,
          "result": {
            "code": "bad_request",
            "names": [
              "messageId"
            ]
          }
        },
        "history": {
          "convs": {
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
              "msgs": {
                "m1": {
                  "state": 0
                },
                "m2": {
                  "state": 0
                }
              }
            },
            "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
              "msgs": {
                "m1": {
                  "state": 0
                }
              }
            }
          }
        },
        "pageRecordWrite": false
      }
    },
    {
      "id": "DL-08",
      "title": "reqId 不合法（信封级）：ok:false，reqId 为 null，error 为 bad_request（r3by）",
      "cmd": {
        "type": "historyDeleteMessage",
        "reqId": "",
        "convKey": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "messageId": "m1"
      },
      "before": {
        "convs": {
          "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
            "msgs": {
              "m1": {
                "state": 0
              },
              "m2": {
                "state": 0
              }
            }
          },
          "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
            "msgs": {
              "m1": {
                "state": 0
              }
            }
          }
        }
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": null,
          "ok": false,
          "error": "bad_request"
        },
        "history": {
          "convs": {
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
              "msgs": {
                "m1": {
                  "state": 0
                },
                "m2": {
                  "state": 0
                }
              }
            },
            "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
              "msgs": {
                "m1": {
                  "state": 0
                }
              }
            }
          }
        },
        "pageRecordWrite": false
      }
    },
    {
      "id": "DL-09",
      "title": "会话删除：convKey 不合法：bad_request，报路径名 convKey（r3by）",
      "cmd": {
        "type": "historyDeleteConversation",
        "reqId": "d9",
        "convKey": "nope"
      },
      "before": {
        "convs": {
          "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
            "msgs": {
              "m1": {
                "state": 0
              },
              "m2": {
                "state": 0
              }
            }
          },
          "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
            "msgs": {
              "m1": {
                "state": 0
              }
            }
          }
        }
      },
      "expect": {
        "ack": {
          "type": "ack",
          "reqId": "d9",
          "ok": true,
          "result": {
            "code": "bad_request",
            "names": [
              "convKey"
            ]
          }
        },
        "history": {
          "convs": {
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
              "msgs": {
                "m1": {
                  "state": 0
                },
                "m2": {
                  "state": 0
                }
              }
            },
            "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
              "msgs": {
                "m1": {
                  "state": 0
                }
              }
            }
          }
        },
        "pageRecordWrite": false
      }
    }
  ],
  "pageRecordDeleteCases": [
    {
      "id": "DL-10a",
      "title": "页面记录会话条目删除：写入 rev 与当前不符（陈旧副本）：conflict，不覆盖（r3by，§25.52AC.4）",
      "rec": {
        "rev": 3,
        "chats": [
          {
            "address": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "emailAddr": "a"
          },
          {
            "address": "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "emailAddr": "b"
          }
        ]
      },
      "writeRev": 2,
      "convKey": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "expect": {
        "code": "conflict",
        "currentRev": 3,
        "rec": {
          "rev": 3,
          "chats": [
            {
              "address": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              "emailAddr": "a"
            },
            {
              "address": "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
              "emailAddr": "b"
            }
          ]
        }
      }
    },
    {
      "id": "DL-10b",
      "title": "页面记录会话条目删除：从新鲜读回（rev 相符）构造：ok，rev 加一，仅删该会话条目（r3by）",
      "rec": {
        "rev": 3,
        "chats": [
          {
            "address": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "emailAddr": "a"
          },
          {
            "address": "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "emailAddr": "b"
          }
        ]
      },
      "writeRev": 3,
      "convKey": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "expect": {
        "code": "ok",
        "rev": 4,
        "rec": {
          "rev": 4,
          "chats": [
            {
              "address": "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
              "emailAddr": "b"
            }
          ]
        }
      }
    }
  ],
  "gateExceptionCases": [
    {
      "id": "GX-01",
      "title": "升级用户：G0 下已有导入副本：shellRecordRead 返回 ok，剥离 privateKeyArmor、mnemonicPhrase、recoveryWords，其余字段照返（Y.157 = Y.151 第 2 项，Y.153 批准；取代 r3bz 的携带）",
      "input": {
        "origin": "allowed",
        "gate": "G0",
        "copy": true,
        "eoa": "a1",
        "store": {
          "rev": 2,
          "record": {
            "rev": 2,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a1",
                "privateKeyArmor": "EOA"
              }
            ],
            "mnemonicPhrase": "M"
          }
        }
      },
      "kind": "read",
      "req": {
        "reqId": "g1"
      },
      "expect": {
        "type": "ack",
        "reqId": "g1",
        "ok": true,
        "result": {
          "code": "ok",
          "schemaVersion": 1,
          "record": {
            "rev": 2,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a1"
              }
            ]
          }
        }
      }
    },
    {
      "id": "GX-02",
      "title": "升级用户：G0 下已有导入副本：shellRecordWrite 按 rev 正常写入，返回 ok 与新 rev（r3bz，R480 第 1 条）",
      "input": {
        "origin": "allowed",
        "gate": "G0",
        "copy": true,
        "eoa": "a1",
        "store": {
          "rev": 2,
          "record": {
            "rev": 2,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a1",
                "privateKeyArmor": "EOA"
              }
            ],
            "mnemonicPhrase": "M"
          }
        }
      },
      "kind": "write",
      "req": {
        "reqId": "g2",
        "record": {
          "rev": 2,
          "schemaVersion": 2,
          "profiles": [
            {
              "keyID": "a1",
              "privateKeyArmor": "EOA"
            }
          ],
          "mnemonicPhrase": "M"
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "g2",
        "ok": true,
        "result": {
          "code": "ok",
          "rev": 3
        }
      }
    },
    {
      "id": "GX-03",
      "title": "全新设备：G0 无副本，旧存储确认不存在，指针为空：absent（r3bz，R480 第 2 条）",
      "input": {
        "origin": "allowed",
        "gate": "G0",
        "copy": false,
        "eoa": "a1",
        "legacy": "absent",
        "pointer": false,
        "marker": false,
        "store": null
      },
      "kind": "read",
      "req": {
        "reqId": "g3"
      },
      "expect": {
        "type": "ack",
        "reqId": "g3",
        "ok": true,
        "result": {
          "code": "absent"
        }
      }
    },
    {
      "id": "GX-04",
      "title": "G0 无副本，旧存储读不到，指针为空：migrating（r3rz，U.6），不返回 no_key 或 absent（r3bz，R480 第 3 条）",
      "input": {
        "origin": "allowed",
        "gate": "G0",
        "copy": false,
        "eoa": "a1",
        "legacy": "unreadable",
        "pointer": false,
        "marker": false,
        "store": null
      },
      "kind": "read",
      "req": {
        "reqId": "g4"
      },
      "expect": {
        "type": "ack",
        "reqId": "g4",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "GX-05",
      "title": "G0 无副本，读取器尚未完成读取：migrating（窗口通道与聊天通道一致，不得以 absent 应答）（r3bz，R480 第 4 条）",
      "input": {
        "origin": "allowed",
        "gate": "G0",
        "copy": false,
        "eoa": "a1",
        "pointer": false,
        "marker": false,
        "store": null
      },
      "kind": "read",
      "req": {
        "reqId": "g5"
      },
      "expect": {
        "type": "ack",
        "reqId": "g5",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "GX-06",
      "title": "G0 无副本，其它原生命令：no_key（§25.26.4c 不变，r3bz）",
      "input": {
        "gate": "G0",
        "copy": false
      },
      "kind": "other",
      "expect": {
        "type": "ack",
        "ok": false,
        "error": "no_key"
      }
    },
    {
      "id": "GX-07",
      "title": "G0 有副本，其它原生命令：仍为 no_key（例外只适用于 shellRecord，r3bz，R480 第 5 条）",
      "input": {
        "gate": "G0",
        "copy": true
      },
      "kind": "other",
      "expect": {
        "type": "ack",
        "ok": false,
        "error": "no_key"
      }
    },
    {
      "id": "GX-08",
      "title": "G1（已有原生钥记录，未 init）：shellRecordRead 仍为 not_ready（r3bz）",
      "input": {
        "origin": "allowed",
        "gate": "G1",
        "copy": true,
        "eoa": "a1",
        "store": {
          "rev": 2,
          "record": {
            "rev": 2,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a1",
                "privateKeyArmor": "EOA"
              }
            ],
            "mnemonicPhrase": "M"
          }
        }
      },
      "kind": "read",
      "req": {
        "reqId": "g8"
      },
      "expect": {
        "type": "ack",
        "reqId": "g8",
        "ok": false,
        "error": "not_ready"
      }
    },
    {
      "id": "GX-09",
      "title": "来源不符：先于一切判定，origin_refused，不处理（即使 G0 有副本）（r3bz，R480 第 3 条）",
      "input": {
        "origin": "refused",
        "gate": "G0",
        "copy": true,
        "eoa": "a1",
        "store": {
          "rev": 2,
          "record": {
            "rev": 2,
            "schemaVersion": 2,
            "profiles": [
              {
                "keyID": "a1",
                "privateKeyArmor": "EOA"
              }
            ],
            "mnemonicPhrase": "M"
          }
        }
      },
      "kind": "read",
      "req": {
        "reqId": "g9"
      },
      "expect": {
        "type": "ack",
        "reqId": "g9",
        "ok": false,
        "error": "origin_refused"
      }
    },
    {
      "id": "GX-10a",
      "title": "窗口通道：全新设备，读取完成后 absent，判定与聊天通道相同（r3bz，R480 第 4 条）",
      "input": {
        "origin": "allowed",
        "gate": "G0",
        "copy": false,
        "eoa": "a1",
        "legacy": "absent",
        "pointer": false,
        "marker": false,
        "store": null,
        "channel": "window"
      },
      "kind": "read",
      "req": {
        "reqId": "g10a"
      },
      "expect": {
        "type": "ack",
        "reqId": "g10a",
        "ok": true,
        "result": {
          "code": "absent"
        }
      }
    },
    {
      "id": "GX-10b",
      "title": "聊天通道：全新设备，读取完成后 absent，判定与窗口通道相同（r3bz，R480 第 4 条）",
      "input": {
        "origin": "allowed",
        "gate": "G0",
        "copy": false,
        "eoa": "a1",
        "legacy": "absent",
        "pointer": false,
        "marker": false,
        "store": null,
        "channel": "chat"
      },
      "kind": "read",
      "req": {
        "reqId": "g10b"
      },
      "expect": {
        "type": "ack",
        "reqId": "g10b",
        "ok": true,
        "result": {
          "code": "absent"
        }
      }
    }
  ],
  "unregisterCases": [
    {
      "id": "UG-01",
      "title": "注销：L 存在，删除 M 与 N，L 保留",
      "given": {
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": {
          "fp": "A"
        },
        "M": {
          "fp": "A"
        }
      },
      "steps": [
        {
          "faults": {},
          "expect": {
            "code": "ok",
            "interrupted": false,
            "state": {
              "L": true,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "UG-02",
      "title": "注销：无 L、P 不可读、链上未登记：unregister_refused，全部保留",
      "given": {
        "L": null,
        "N": {
          "fp": "A"
        },
        "M": {
          "fp": "A"
        }
      },
      "steps": [
        {
          "faults": {
            "pReadable": false,
            "chainRegistered": false
          },
          "expect": {
            "code": "unregister_refused",
            "interrupted": false,
            "state": {
              "L": false,
              "N": "A",
              "M": "A"
            }
          }
        }
      ]
    },
    {
      "id": "UG-03",
      "title": "注销：无 L，但 P 可读：删除 M 与 N",
      "given": {
        "L": null,
        "N": {
          "fp": "A"
        },
        "M": {
          "fp": "A"
        }
      },
      "steps": [
        {
          "faults": {
            "pReadable": true
          },
          "expect": {
            "code": "ok",
            "interrupted": false,
            "state": {
              "L": false,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "UG-04",
      "title": "注销：无 L，链上已登记：删除 M 与 N",
      "given": {
        "L": null,
        "N": {
          "fp": "A"
        },
        "M": {
          "fp": "A"
        }
      },
      "steps": [
        {
          "faults": {
            "chainRegistered": true
          },
          "expect": {
            "code": "ok",
            "interrupted": false,
            "state": {
              "L": false,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "UG-05",
      "title": "注销中断于删除 M 之后：不产生事件，N 保留（pending）；再次注销完成",
      "given": {
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": {
          "fp": "A"
        },
        "M": {
          "fp": "A"
        }
      },
      "steps": [
        {
          "faults": {
            "interrupt": "afterMarkerDeleted"
          },
          "expect": {
            "code": null,
            "interrupted": true,
            "state": {
              "L": true,
              "N": "A",
              "M": null
            }
          }
        },
        {
          "faults": {},
          "expect": {
            "code": "ok",
            "interrupted": false,
            "state": {
              "L": true,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "UG-06",
      "title": "注销：无 N、无 M：ok（幂等）",
      "given": {
        "L": null,
        "N": null,
        "M": null
      },
      "steps": [
        {
          "faults": {},
          "expect": {
            "code": "ok",
            "interrupted": false,
            "state": {
              "L": false,
              "N": null,
              "M": null
            }
          }
        }
      ]
    },
    {
      "id": "UG-07",
      "title": "注销：非法 EOA 或 workspace：bad_request，状态不变",
      "given": {
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": {
          "fp": "A"
        },
        "M": {
          "fp": "A"
        }
      },
      "steps": [
        {
          "faults": {
            "invalidEoa": true
          },
          "expect": {
            "code": "bad_request",
            "interrupted": false,
            "state": {
              "L": true,
              "N": "A",
              "M": "A"
            }
          }
        }
      ]
    },
    {
      "id": "UG-08",
      "title": "注销：同一账户运行中：busy，状态不变",
      "given": {
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": {
          "fp": "A"
        },
        "M": {
          "fp": "A"
        }
      },
      "steps": [
        {
          "faults": {
            "busy": true
          },
          "expect": {
            "code": "busy",
            "interrupted": false,
            "state": {
              "L": true,
              "N": "A",
              "M": "A"
            }
          }
        }
      ]
    },
    {
      "id": "UG-09",
      "title": "D9：注销删除 W 字段（L 存在，恢复源满足）：删除 M、N、W",
      "given": {
        "L": {
          "fp": "A",
          "pubFp": "A",
          "eoa": "ok",
          "armor": "ok"
        },
        "N": {
          "fp": "A"
        },
        "M": {
          "fp": "A"
        },
        "W": true
      },
      "steps": [
        {
          "faults": {},
          "expect": {
            "code": "ok",
            "interrupted": false,
            "state": {
              "L": true,
              "N": null,
              "M": null,
              "W": false
            }
          }
        }
      ]
    },
    {
      "id": "UG-10",
      "title": "D9：无 L、P 不可读、链上未登记：unregister_refused，W 字段与其它项全部保留",
      "given": {
        "L": null,
        "N": {
          "fp": "A"
        },
        "M": {
          "fp": "A"
        },
        "W": true
      },
      "steps": [
        {
          "faults": {
            "pReadable": false,
            "chainRegistered": false
          },
          "expect": {
            "code": "unregister_refused",
            "interrupted": false,
            "state": {
              "L": false,
              "N": "A",
              "M": "A",
              "W": true
            }
          }
        }
      ]
    },
    {
      "id": "UG-11",
      "title": "D9：无 L，但 P 可读：删除 M、N、W",
      "given": {
        "L": null,
        "N": {
          "fp": "A"
        },
        "M": {
          "fp": "A"
        },
        "W": true
      },
      "steps": [
        {
          "faults": {
            "pReadable": true
          },
          "expect": {
            "code": "ok",
            "interrupted": false,
            "state": {
              "L": false,
              "N": null,
              "M": null,
              "W": false
            }
          }
        }
      ]
    },
    {
      "id": "UG-12",
      "title": "D9：仅有 W 字段，无恢复源：unregister_refused，W 保留",
      "given": {
        "L": null,
        "N": null,
        "M": null,
        "W": true
      },
      "steps": [
        {
          "faults": {},
          "expect": {
            "code": "unregister_refused",
            "interrupted": false,
            "state": {
              "L": false,
              "N": null,
              "M": null,
              "W": true
            }
          }
        }
      ]
    }
  ],
  "unregisterCodes": [
    "ok",
    "unregister_refused",
    "bad_request",
    "busy"
  ],
  "entryCases": [
    {
      "id": "E-01",
      "title": "已有账户，无用户选择：恢复为默认主入口；不进入建号",
      "input": {
        "state": "account"
      },
      "expect": {
        "entry": "recovery_default",
        "creation": "none",
        "consequence": "none"
      }
    },
    {
      "id": "E-02",
      "title": "残留状态（标记存在，无账户），无用户选择：恢复为默认主入口；不建号",
      "input": {
        "state": "residual",
        "marker": true
      },
      "expect": {
        "entry": "recovery_default",
        "creation": "none",
        "consequence": "none"
      }
    },
    {
      "id": "E-03",
      "title": "全新设备，无用户选择：仅显示入口页，不建号",
      "input": {
        "state": "clean"
      },
      "expect": {
        "entry": "onboarding",
        "creation": "none",
        "consequence": "none"
      }
    },
    {
      "id": "E-04",
      "title": "全新设备，用户点“建立新账户”，未确认：只显示确认，不建号",
      "input": {
        "state": "clean",
        "userChoice": "create",
        "confirmed": false
      },
      "expect": {
        "entry": "create_confirm",
        "creation": "none",
        "consequence": "none"
      }
    },
    {
      "id": "E-05",
      "title": "已有账户，用户点“建立新账户”，未确认：确认页说明后果（另建独立账户），不建号",
      "input": {
        "state": "account",
        "userChoice": "create",
        "confirmed": false
      },
      "expect": {
        "entry": "create_confirm",
        "creation": "none",
        "consequence": "separate_new_account"
      }
    },
    {
      "id": "E-06",
      "title": "已有账户，用户点“建立新账户”并确认：进入建号模式（armed），后果为另建独立账户",
      "input": {
        "state": "account",
        "userChoice": "create",
        "confirmed": true
      },
      "expect": {
        "entry": "create_confirmed",
        "creation": "armed",
        "consequence": "separate_new_account"
      }
    },
    {
      "id": "E-07",
      "title": "已有账户，用户选择恢复：恢复入口；不进入建号",
      "input": {
        "state": "account",
        "userChoice": "recover"
      },
      "expect": {
        "entry": "recovery",
        "creation": "none",
        "consequence": "none"
      }
    },
    {
      "id": "E-08",
      "title": "残留状态，用户选择恢复：恢复入口；不进入建号",
      "input": {
        "state": "residual",
        "marker": true,
        "userChoice": "recover"
      },
      "expect": {
        "entry": "recovery",
        "creation": "none",
        "consequence": "none"
      }
    },
    {
      "id": "E-09",
      "title": "标记存在，用户点“建立新账户”并确认：建号被拒绝（create_refused），不进入建号模式（R1520b 第 4 项）",
      "input": {
        "state": "residual",
        "marker": true,
        "userChoice": "create",
        "confirmed": true
      },
      "expect": {
        "entry": "create_refused",
        "creation": "none",
        "consequence": "separate_new_account"
      }
    },
    {
      "id": "E-10",
      "title": "清除身份完成后（clean 状态），无用户选择：仅显示入口页，不建号（R1545；Y.18）",
      "input": {
        "state": "clean"
      },
      "expect": {
        "entry": "onboarding",
        "creation": "none",
        "consequence": "none"
      }
    },
    {
      "id": "E-11",
      "title": "清除身份中断（指针仍置位、无钥）：残留状态，恢复为默认主入口；清除在重做中完成（R1545；Y.18）",
      "input": {
        "state": "residual",
        "pointerSet": true
      },
      "expect": {
        "entry": "recovery_default",
        "creation": "none",
        "consequence": "none"
      }
    }
  ],
  "legacyReaderCases": [
    {
      "id": "LR-01",
      "title": "目录不存在：absent（唯一条件之一，R1554）",
      "input": {
        "dirExists": false
      },
      "expectState": "absent",
      "expectRead": {
        "code": "absent"
      }
    },
    {
      "id": "LR-02",
      "title": "目录可读且无任何条目（确认为空）：absent（R1554）",
      "input": {
        "dirExists": true,
        "listOk": true,
        "files": []
      },
      "expectState": "absent",
      "expectRead": {
        "code": "absent"
      }
    },
    {
      "id": "LR-03",
      "title": "一个可读文件，含钱包记录：found，读取为 import_not_done",
      "input": {
        "dirExists": true,
        "listOk": true,
        "files": [
          {
            "readable": true,
            "crcOk": true,
            "truncated": false,
            "validRecords": 1,
            "walletRecords": 1
          }
        ]
      },
      "expectState": "found",
      "expectRead": {
        "code": "error",
        "sub": "import_not_done"
      }
    },
    {
      "id": "LR-04",
      "title": "文件存在但不可读：unreadable，不得 absent（R1554）",
      "input": {
        "dirExists": true,
        "listOk": true,
        "files": [
          {
            "readable": false,
            "crcOk": true,
            "truncated": false,
            "validRecords": 1,
            "walletRecords": 1
          }
        ]
      },
      "expectState": "unreadable",
      "expectRead": {
        "code": "migrating"
      }
    },
    {
      "id": "LR-05",
      "title": "CRC 校验失败：unreadable，不得 absent（R1554）",
      "input": {
        "dirExists": true,
        "listOk": true,
        "files": [
          {
            "readable": true,
            "crcOk": false,
            "truncated": false,
            "validRecords": 1,
            "walletRecords": 1
          }
        ]
      },
      "expectState": "unreadable",
      "expectRead": {
        "code": "migrating"
      }
    },
    {
      "id": "LR-06",
      "title": "文件截断：unreadable，不得 absent（R1554）",
      "input": {
        "dirExists": true,
        "listOk": true,
        "files": [
          {
            "readable": true,
            "crcOk": true,
            "truncated": true,
            "validRecords": 1,
            "walletRecords": 1
          }
        ]
      },
      "expectState": "unreadable",
      "expectRead": {
        "code": "migrating"
      }
    },
    {
      "id": "LR-07",
      "title": "有效记录为 0（文件存在，内容无有效记录）：unreadable，不得 absent（R1554）",
      "input": {
        "dirExists": true,
        "listOk": true,
        "files": [
          {
            "readable": true,
            "crcOk": true,
            "truncated": false,
            "validRecords": 0,
            "walletRecords": 1
          }
        ]
      },
      "expectState": "unreadable",
      "expectRead": {
        "code": "migrating"
      }
    },
    {
      "id": "LR-08",
      "title": "列目录失败（目录存在但不能列出）：unreadable，不得 absent（R1554）",
      "input": {
        "dirExists": true,
        "listOk": false
      },
      "expectState": "unreadable",
      "expectRead": {
        "code": "migrating"
      }
    },
    {
      "id": "LR-09",
      "title": "一个有效文件加一个 CRC 失败的文件：unreadable（任一文件不可读即整体不可读，不得 found，不得 absent）（R1554）",
      "input": {
        "dirExists": true,
        "listOk": true,
        "files": [
          {
            "readable": true,
            "crcOk": true,
            "truncated": false,
            "validRecords": 1,
            "walletRecords": 1
          },
          {
            "readable": true,
            "crcOk": false,
            "truncated": false,
            "validRecords": 1,
            "walletRecords": 1
          }
        ]
      },
      "expectState": "unreadable",
      "expectRead": {
        "code": "migrating"
      }
    },
    {
      "id": "LR-10",
      "title": "零字节文件（无有效记录）：unreadable，不得 absent（R1554）",
      "input": {
        "dirExists": true,
        "listOk": true,
        "files": [
          {
            "readable": true,
            "crcOk": true,
            "truncated": false,
            "validRecords": 0
          }
        ]
      },
      "expectState": "unreadable",
      "expectRead": {
        "code": "migrating"
      }
    },
    {
      "id": "LR-12",
      "title": "可读、可核验的旧存储，只含其他文档（无钱包记录）：absent（确认为空，即无旧钱包；R1558）",
      "input": {
        "dirExists": true,
        "listOk": true,
        "files": [
          {
            "readable": true,
            "crcOk": true,
            "truncated": false,
            "validRecords": 2,
            "walletRecords": 0,
            "walletDistinguishable": true
          }
        ]
      },
      "expectState": "absent",
      "expectRead": {
        "code": "absent"
      }
    },
    {
      "id": "LR-15",
      "title": "只含其他文档（生产形态：无法区分钱包记录与其他文档）：found，读取为 import_not_done，不覆盖钱包，不判为无账户（R1733 B8 保守口径）",
      "input": {
        "dirExists": true,
        "listOk": true,
        "files": [
          {
            "readable": true,
            "crcOk": true,
            "truncated": false,
            "validRecords": 2,
            "walletDistinguishable": false
          }
        ]
      },
      "expectState": "found",
      "expectRead": {
        "code": "error",
        "sub": "import_not_done"
      }
    },
    {
      "id": "LR-13",
      "title": "可读、可核验的旧存储，钱包 init 记录已删除（两个文件，均无钱包记录）：absent（R1558）",
      "input": {
        "dirExists": true,
        "listOk": true,
        "files": [
          {
            "readable": true,
            "crcOk": true,
            "truncated": false,
            "validRecords": 3,
            "walletRecords": 0,
            "walletDistinguishable": true
          },
          {
            "readable": true,
            "crcOk": true,
            "truncated": false,
            "validRecords": 1,
            "walletRecords": 0,
            "walletDistinguishable": true
          }
        ]
      },
      "expectState": "absent",
      "expectRead": {
        "code": "absent"
      }
    },
    {
      "id": "LR-16",
      "title": "钱包 init 记录已删除（生产形态：无法区分）：found，读取为 import_not_done，不覆盖钱包（R1733 B8）",
      "input": {
        "dirExists": true,
        "listOk": true,
        "files": [
          {
            "readable": true,
            "crcOk": true,
            "truncated": false,
            "validRecords": 3,
            "walletDistinguishable": false
          },
          {
            "readable": true,
            "crcOk": true,
            "truncated": false,
            "validRecords": 1,
            "walletDistinguishable": false
          }
        ]
      },
      "expectState": "found",
      "expectRead": {
        "code": "error",
        "sub": "import_not_done"
      }
    },
    {
      "id": "LR-14",
      "title": "只含其他文档的旧存储，但另一文件 CRC 失败：unreadable（损坏优先；R1558）",
      "input": {
        "dirExists": true,
        "listOk": true,
        "files": [
          {
            "readable": true,
            "crcOk": true,
            "truncated": false,
            "validRecords": 2,
            "walletRecords": 0
          },
          {
            "readable": true,
            "crcOk": false,
            "truncated": false,
            "validRecords": 1,
            "walletRecords": 0
          }
        ]
      },
      "expectState": "unreadable",
      "expectRead": {
        "code": "migrating"
      }
    },
    {
      "id": "LR-11",
      "title": "Plan N 导入读取器：CRC 失败时同样为 unreadable，导入不开始，不得按 absent 处理（R1554，同一判定）",
      "input": {
        "dirExists": true,
        "listOk": true,
        "files": [
          {
            "readable": true,
            "crcOk": false,
            "truncated": false,
            "validRecords": 1,
            "walletRecords": 1
          }
        ]
      },
      "expectState": "unreadable",
      "expectRead": {
        "code": "migrating"
      }
    }
  ],
  "selfCheck": {
    "runs": 440,
    "result": "pass"
  }
}

"""#
		),
		EmbeddedVector(
			file: "shell-record-shape-and-kr04-write-vectors.v2.json",
			sha256: "d5940986aee72026540f461e2d9fadeb7fece7467f303919d15f7e85897fcceb",
			provenance: "chat-sdk-android @ 6b48bb05:spec/shell-record-shape-and-kr04-write-vectors.v2.json",
			text: #"""
{
  "file": "shell-record-shape-and-kr04-write-vectors.v2.json",
  "schema": "shell-record-shape-and-kr04-write-vectors.v2",
  "status": "final-pending-review",
  "generator": "none (written by hand, 2026-11-22)",
  "basis": [
    "n/a",
    "PROTOCOL-kr04-create-write-gloss-2026-11-22.md",
    "spec.md §25.52T.2",
    "PROTOCOL-ak22-content-level-bad-request-and-v171-191-2-2026-11-22.md",
    "item 4"
  ],
  "harnessRules": [
    "ctx 字段同 pgp-migration-vectors.v3.1（origin、legacy、pointer、eoa、nativeKey、creationTxn、explicitChoice）。",
    "req 是页面原样发出的 body（含顶层字段）；驱动不得补字段。",
    "内容级 bad_request 按类别判定：白名单外 record 路径、PGP 公开字段、未知顶层字段。信封级 bad_request 只用于 reqId 无效、缺 record、rev 非整数、请求超限（UF-03、UF-04；AK-14、TR-03）。不得按 names 是否存在判断（iOS 内部对缺 record、rev 非整数也带 names）。",
    "未知 type 为 unknown_command，信封级（UF-05），两端一致。",
    "UF-01 至 UF-06、KW-01 至 KW-03 全部为确定用例；UF-06 同 UF-01 口径。"
  ],
  "cases": [
    {
      "id": "UF-01",
      "title": "读请求带未知顶层字段 foo：内容级 bad_request（ok:true，result.code=bad_request，result.names=[foo]；spec §25.52T.2 字面）。Android 现行即如此，iOS 要改",
      "kind": "read",
      "reqId": "u1",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "pointer": false,
        "eoa": "a1"
      },
      "req": {
        "type": "shellRecordRead",
        "reqId": "u1",
        "foo": 1
      },
      "expect": {
        "type": "ack",
        "reqId": "u1",
        "ok": true,
        "result": {
          "code": "bad_request",
          "names": [
            "foo"
          ]
        }
      },
      "note": "取代：未知顶层字段为内容级，不再是信封级。"
    },
    {
      "id": "UF-02",
      "title": "写请求带未知顶层字段 foo：同 UF-01，内容级 bad_request",
      "kind": "write",
      "reqId": "u2",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "pointer": false,
        "eoa": "a1"
      },
      "req": {
        "type": "shellRecordWrite",
        "reqId": "u2",
        "foo": 1,
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "u2",
        "ok": true,
        "result": {
          "code": "bad_request",
          "names": [
            "foo"
          ]
        }
      }
    },
    {
      "id": "UF-03",
      "title": "写请求缺 record：bad_request，信封级，两端一致（§25.52T.2）",
      "kind": "write",
      "reqId": "u3",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "pointer": false,
        "eoa": "a1"
      },
      "req": {
        "type": "shellRecordWrite",
        "reqId": "u3"
      },
      "expect": {
        "type": "ack",
        "reqId": "u3",
        "ok": false,
        "error": "bad_request"
      },
      "note": "iOS 内部答复带 names:[record]，但经 ackEnvelope 为信封级且不回显 names。实现 AK-22 的'带 names 放 result'时不能按'有没有 names'判断，否则本例会被误翻成内容级。"
    },
    {
      "id": "UF-04",
      "title": "写请求 record.rev 不是整数：bad_request，信封级，两端一致（§25.52T.2）",
      "kind": "write",
      "reqId": "u4",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "pointer": false,
        "eoa": "a1"
      },
      "req": {
        "type": "shellRecordWrite",
        "reqId": "u4",
        "record": {
          "rev": "x",
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "u4",
        "ok": false,
        "error": "bad_request"
      },
      "note": "同 UF-03：iOS 内部带 names:[rev]，对外信封级、无 names。"
    },
    {
      "id": "UF-05",
      "title": "未知 type：unknown_command，信封级，两端一致；不是 bad_request（Android ShellRecord.kt 约 1223 行；iOS 在命令分发处，门控之前）",
      "kind": "write",
      "reqId": "u5",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "pointer": false,
        "eoa": "a1"
      },
      "req": {
        "type": "shellRecordFoo",
        "reqId": "u5"
      },
      "expect": {
        "type": "ack",
        "reqId": "u5",
        "ok": false,
        "error": "unknown_command"
      },
      "note": "本对 iOS 只核到分发层 unknown_command（BeamioConetChatModule.swift 约 759 行），没有逐路径跑过。"
    },
    {
      "id": "UF-06",
      "title": "白名单外的 record 路径（内容级）：ok:true，result.code bad_request，names 列路径（§25.52T.2、D.6）。与 AK-22 同形",
      "kind": "write",
      "reqId": "u6",
      "ctx": {
        "origin": "allowed",
        "legacy": "absent",
        "pointer": false,
        "eoa": "a1"
      },
      "req": {
        "type": "shellRecordWrite",
        "reqId": "u6",
        "record": {
          "rev": 0,
          "schemaVersion": 1,
          "zzUnknown": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "u6",
        "ok": true,
        "result": {
          "code": "bad_request",
          "names": [
            "zzUnknown"
          ]
        }
      },
      "note": "验收条件：iOS 的 ackEnvelope 按类别（白名单外路径、PGP 公开字段、未知顶层字段）放 result 之后才验收；按类别判定，不得按 names 是否存在。"
    },
    {
      "id": "KW-01",
      "title": "KR-04 状态下建号事务内的页面写入：旧记录已找到、指针空、原生钥匙存在：migrating，不写页面副本（keystore-replica v2.1 KR-04 create_write）",
      "kind": "write",
      "reqId": "k1",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "nativeKey": true,
        "legacy": "found",
        "pointer": false,
        "creationTxn": true,
        "explicitChoice": true
      },
      "req": {
        "type": "shellRecordWrite",
        "reqId": "k1",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "k1",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      },
      "note": "验收同时检查：页面副本未写入（store 仍为空）。"
    },
    {
      "id": "KW-02",
      "title": "KR-04 对照：旧存储读失败（不可读）、其余同 KW-01：migrating，不写",
      "kind": "write",
      "reqId": "k2",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "nativeKey": true,
        "legacy": "unreadable",
        "pointer": false,
        "creationTxn": true,
        "explicitChoice": true
      },
      "req": {
        "type": "shellRecordWrite",
        "reqId": "k2",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "k2",
        "ok": true,
        "result": {
          "code": "migrating"
        }
      }
    },
    {
      "id": "KW-03",
      "title": "KR-04 对照：旧存储确认为空（不是旧记录已找到）：建号事务首次写入放行（同 AK-42）",
      "kind": "write",
      "reqId": "k3",
      "ctx": {
        "origin": "allowed",
        "eoa": "a1",
        "nativeKey": true,
        "legacy": "absent",
        "pointer": false,
        "creationTxn": true,
        "explicitChoice": true
      },
      "req": {
        "type": "shellRecordWrite",
        "reqId": "k3",
        "record": {
          "rev": 0,
          "schemaVersion": 1
        }
      },
      "expect": {
        "type": "ack",
        "reqId": "k3",
        "ok": true,
        "result": {
          "code": "ok",
          "rev": 1
        }
      }
    }
  ],
  "supersedes": "shell-record-shape-and-kr04-write-vectors.v1.json : UF-01 and UF-02 expectation changed to content-level bad_request, altExpect removed ( item 4). All other cases unchanged. v1 unchanged on disk."
}

"""#
		),
	]
}
