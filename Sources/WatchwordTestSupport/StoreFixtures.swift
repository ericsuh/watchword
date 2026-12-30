import Foundation
import WatchwordEnvelope
import WatchwordStore

/// The account, the records and the paths the record store's suites use: the contract's, in `WatchwordStoreTests`, and
/// the database's own, in `WatchwordCommonServicesTests`.
public enum StoreFixtures {
    public static let vaultA = UUID(uuidString: "0A0A0A0A-0000-4000-8000-00000000000A")!
    public static let vaultB = UUID(uuidString: "0B0B0B0B-0000-4000-8000-00000000000B")!
    public static let device = UUID(uuidString: "D0D0D0D0-0000-4000-8000-0000000000D0")!

    public static func temporaryDatabaseURL() -> URL {
        FileManager.default.temporaryDirectory
            .appendingPathComponent("watchword-store-tests-\(UUID().uuidString)", isDirectory: true)
            .appendingPathComponent("Watchword.sqlite")
    }

    public static func account(keysetVersion: UInt64 = 0, confirmed: Date? = nil) -> AccountRecord {
        AccountRecord(
            accountID: UUID(uuidString: "ACC00000-0000-4000-8000-000000000001")!,
            deviceID: device,
            personalVaultID: vaultA,
            personalVaultKeyID: UUID(uuidString: "4E400000-0000-4000-8000-000000000001")!,
            kdf: .baseline,
            salt: Array(repeating: 0x5A, count: 32),
            unlockKeyID: UUID(uuidString: "A0C00000-0000-4000-8000-000000000001")!,
            wrappedKeyset: Array(0..<120),
            keysetVersion: keysetVersion,
            credentialGeneration: 3,
            createdAt: Date(timeIntervalSince1970: 1_800_000_000.5),
            emergencyKitConfirmedAt: confirmed
        )
    }

    public static func record(
        _ id: UUID = UUID(), vault: UUID = vaultA, kind: EnvelopeKind = .item, version: UInt64 = 1,
        envelope: [UInt8] = [1, 2, 3]
    ) -> StoredRecord {
        StoredRecord(
            recordID: id, kind: kind, vaultID: vault, keyID: UUID(), version: version, deviceID: device,
            envelope: envelope)
    }
}
