import Foundation
import WatchwordModel
import WatchwordSync

/// Simulated devices of one account under the band engine, sharing a band transport (docs/adr/0011-state-based-sync.md,
/// phase 1), for the band suites and the adversarial suite alike. Every ID it draws comes from a `SeededGenerator`, so
/// which band a record falls in is the same at every run.
public struct BandHousehold: Sendable {
    public enum Failure: Error, Equatable {
        /// `settle` ran out of rounds with devices still writing.
        case didNotSettle(rounds: Int)
    }

    public let keys: FakeAccountKeys
    public let base: InMemoryBandTransport
    public let devices: [BandTestClient]

    public static let vault = UUID(uuidString: "0A0A0A0A-0000-4000-8000-00000000000A")!
    public static let deviceIDs = [
        UUID(uuidString: "D0000000-0000-4000-8000-0000000000A0")!,
        UUID(uuidString: "D0000000-0000-4000-8000-0000000000B0")!,
        UUID(uuidString: "D0000000-0000-4000-8000-0000000000C0")!,
    ]

    public init(keys: FakeAccountKeys, base: InMemoryBandTransport, devices: [BandTestClient]) {
        self.keys = keys
        self.base = base
        self.devices = devices
    }

    public static func make(
        _ count: Int = 2, bandCount: Int = 32, conflicts: InMemoryBandTransport.ConflictBehaviour = .refuse,
        seed: UInt64 = 77
    ) async -> BandHousehold {
        let keys = FakeAccountKeys(seed: seed)
        await keys.addVaultKey(vaultID: vault)
        let base = InMemoryBandTransport(conflictBehaviour: conflicts)
        var generator = SeededGenerator(seed: seed ^ 0xDE71_CE)
        var devices: [BandTestClient] = []
        for index in 0..<count {
            let id = index < deviceIDs.count ? deviceIDs[index] : randomID(using: &generator)
            await keys.trust(device: id)
            devices.append(
                BandTestClient(deviceID: id, vaultID: vault, keys: keys, transport: base, bandCount: bandCount))
        }
        return BandHousehold(keys: keys, base: base, devices: devices)
    }

    /// Another device of the account on the same transport (or a view of it).
    public func device(_ id: UUID, transport: (any BandTransport)? = nil, bandCount: Int = 32) async -> BandTestClient {
        await keys.trust(device: id)
        return BandTestClient(
            deviceID: id, vaultID: Self.vault, keys: keys, transport: transport ?? base, bandCount: bandCount)
    }

    /// Syncs every device, round after round, until a full round writes nothing anywhere; throws `didNotSettle`
    /// otherwise.
    @discardableResult
    public func settle(_ clients: [BandTestClient]? = nil, maximumRounds: Int = 12) async throws -> Int {
        for round in 1...maximumRounds {
            var changed = false
            for device in clients ?? devices {
                let report = try await device.sync()
                if !report.bandsWritten.isEmpty { changed = true }
            }
            if !changed { return round }
        }
        throw Failure.didNotSettle(rounds: maximumRounds)
    }

    /// Every readable item of `client` as everything that must agree across devices: the whole item as sealed, but for
    /// the `version` its writer assigns.
    public static func current(_ client: BandTestClient) async throws -> [UUID: Item] {
        try await client.items().mapValues { ItemMerge.written($0, as: Revision(version: 0, device: deviceIDs[0])) }
    }

    /// A login item of the vault, with a username and a password field of fixed IDs.
    public static func login(_ id: UUID, title: String = "Bank", password: String = "hunter22") -> Item {
        Item(
            id: id, vaultID: vault, title: title, scopes: [ServiceScope(host: "firstbank.co.uk")],
            fields: [
                Field(id: fieldID(1), kind: .username, label: "Username", value: "pat"),
                Field(id: fieldID(2), kind: .password, label: "Password", value: password),
            ])
    }

    public static func fieldID(_ n: UInt8) -> UUID {
        UUID(uuid: (0xF1, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, n))
    }

    /// A login as `device` would write it at `version`, stamped: what a device of the account could put in a band.
    public static func stampedLogin(_ id: UUID, title: String, version: UInt64, device: UUID) -> Item {
        var item = login(id, title: title)
        item.version = version
        return ItemMerge.stamped(item, previous: nil, revision: Revision(version: version, device: device))
    }

    /// A version 4 UUID from `generator`.
    public static func randomID(using generator: inout SeededGenerator) -> UUID {
        let b = (0..<2).flatMap { _ in
            let word = generator.next()
            return (0..<8).map { UInt8(truncatingIfNeeded: word >> (8 * $0)) }
        }
        return UUID(
            uuid: (
                b[0], b[1], b[2], b[3], b[4], b[5], b[6] & 0x0F | 0x40, b[7], b[8] & 0x3F | 0x80, b[9], b[10], b[11],
                b[12], b[13], b[14], b[15]
            ))
    }

    /// `count` record IDs drawn from `seed`, each in a band of its own under `client`'s current key.
    public static func idsInDistinctBands(_ count: Int, of client: BandTestClient, seed: UInt64) async throws -> [UUID]
    {
        var generator = SeededGenerator(seed: seed)
        var ids: [UUID] = []
        var bands: Set<Int> = []
        while ids.count < count {
            let id = randomID(using: &generator)
            if bands.insert(try await client.band(of: id)).inserted { ids.append(id) }
        }
        return ids
    }

    /// A record ID drawn from `generator` that falls in band `index` (or, with `notIn`, in none of those).
    public static func id(
        inBand index: Int? = nil, notIn excluded: Set<Int> = [], of client: BandTestClient,
        using generator: inout SeededGenerator
    ) async throws -> UUID {
        while true {
            let id = randomID(using: &generator)
            let band = try await client.band(of: id)
            if let index, band != index { continue }
            if excluded.contains(band) { continue }
            return id
        }
    }
}
