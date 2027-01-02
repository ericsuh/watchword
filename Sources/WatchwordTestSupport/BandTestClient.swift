import Foundation
import WatchwordEnvelope
import WatchwordKit
import WatchwordModel
import WatchwordStore
import WatchwordSync

/// One simulated device of an account under the band engine (ADR 0011, "Prototype plan": "a state-sync test client"):
/// its own store and band state, the fake keyring, the production item merger over it (`FakeItemMerger`, so the
/// merge is the real `ItemMerge`), and the engine. `save` does what `VaultSession.save` does to the store, as
/// `SyncTestClient.save` does; `delete` is the engine's own permanent deletion. A client of the later version
/// (`carriesScanStatus`, or after `upgrade()`) also carries `scanStatus` records, joined by `StatusJoinMerger`, and
/// writes them (`observe`); one of the earlier version passes them over (ADR 0011, departure 9). With a `switchboard`,
/// merges of the records it names fail (review Info K: what makes a version be carried beside), and `configure` sets
/// the engine's bounds (a small band or stash).
public actor BandTestClient {
    public static let schemaVersions: [EnvelopeKind: ClosedRange<UInt64>] = [.item: ItemCodec.schemaVersions]

    public nonisolated let deviceID: UUID
    public nonisolated let vaultID: UUID
    public nonisolated let store: InMemoryRecordStore
    public nonisolated let stateStore: InMemoryBandStateStore
    public nonisolated let keyring: FakeSyncKeyring
    public nonisolated let transport: any BandTransport
    public nonisolated let engine: BandSyncEngine
    public nonisolated let bandCount: Int
    private var tick: TimeInterval = 0
    private var generator: SeededGenerator
    /// The engine of the later version, once this client carries `scanStatus`; `engine` until then.
    private var upgradedEngine: BandSyncEngine?
    private nonisolated let switchboard: MergeSwitch?
    private nonisolated let configure: @Sendable (inout BandSyncConfiguration) -> Void

    /// Whether this client carries `scanStatus` records.
    public var carriesScanStatus: Bool { upgradedEngine != nil }

    /// The engine every call goes through: `engine`, or the later version's once upgraded.
    public var activeEngine: BandSyncEngine { upgradedEngine ?? engine }

    public init(
        deviceID: UUID, vaultID: UUID, keys: FakeAccountKeys, transport: any BandTransport, bandCount: Int = 32,
        store: InMemoryRecordStore = InMemoryRecordStore(),
        stateStore: InMemoryBandStateStore = InMemoryBandStateStore(), carriesScanStatus: Bool = false,
        switchboard: MergeSwitch? = nil, configure: @escaping @Sendable (inout BandSyncConfiguration) -> Void = { _ in }
    ) {
        self.deviceID = deviceID
        self.switchboard = switchboard
        self.configure = configure
        self.vaultID = vaultID
        self.store = store
        self.stateStore = stateStore
        self.transport = transport
        self.bandCount = bandCount
        generator = SeededGenerator(seed: deviceID.byteArray.reduce(0xBA4D) { $0 &* 31 &+ UInt64($1) })
        keyring = FakeSyncKeyring(deviceID: deviceID, keys: keys)
        upgradedEngine =
            carriesScanStatus
            ? Self.laterEngine(
                vaultID: vaultID, deviceID: deviceID, store: store, stateStore: stateStore, transport: transport,
                keyring: keyring, bandCount: bandCount, switchboard: switchboard, configure: configure) : nil
        var configuration = BandSyncConfiguration(schemaVersions: Self.schemaVersions, bandCount: bandCount)
        configure(&configuration)
        let base = FakeItemMerger(keyring: keyring)
        engine = BandSyncEngine(
            vaultID: vaultID, deviceID: deviceID, store: store, stateStore: stateStore, transport: transport,
            keyring: keyring,
            merger: switchboard.map { SwitchableBandMerger(base: base, switchboard: $0) as any BandRecordMerger }
                ?? base,
            configuration: configuration)
    }

    /// The later version's engine over the same store, state and transport: it carries `scanStatus` too.
    private static func laterEngine(
        vaultID: UUID, deviceID: UUID, store: InMemoryRecordStore, stateStore: InMemoryBandStateStore,
        transport: any BandTransport, keyring: FakeSyncKeyring, bandCount: Int, switchboard: MergeSwitch?,
        configure: (inout BandSyncConfiguration) -> Void
    ) -> BandSyncEngine {
        var schemas = schemaVersions
        schemas[.scanStatus] = 1...1
        var configuration = BandSyncConfiguration(schemaVersions: schemas, bandCount: bandCount)
        configure(&configuration)
        return BandSyncEngine(
            vaultID: vaultID, deviceID: deviceID, store: store, stateStore: stateStore, transport: transport,
            keyring: keyring,
            merger: SwitchableStatusMerger(base: StatusJoinMerger(keyring: keyring), switchboard: switchboard),
            configuration: configuration)
    }

    /// Upgrades this client to the later version, which carries `scanStatus`: its next sync joins what it kept of the
    /// kind (`joinLearnedKinds`).
    public func upgrade() {
        if upgradedEngine == nil {
            upgradedEngine = Self.laterEngine(
                vaultID: vaultID, deviceID: deviceID, store: store, stateStore: stateStore, transport: transport,
                keyring: keyring, bandCount: bandCount, switchboard: switchboard, configure: configure)
        }
    }

    @discardableResult
    public func sync() async throws -> BandSyncReport {
        try await activeEngine.sync()
    }

    @discardableResult
    public func pull() async throws -> BandSyncReport {
        try await activeEngine.pull()
    }

    @discardableResult
    public func publish() async throws -> BandSyncReport {
        try await activeEngine.publish()
    }

    /// Adds `observation` to this device's scan status of `recordID`, as a device of the later version records a
    /// check: the observations held so far and the new one, at a version above every status row held. Only a client
    /// that carries `scanStatus` writes one.
    @discardableResult
    public func observe(_ observation: UInt8, of recordID: UUID) async throws -> Set<UInt8> {
        precondition(carriesScanStatus, "a client of the earlier version writes no scan status")
        let key = RecordKey(recordID: recordID, kind: .scanStatus)
        let existing = await store.record(key)
        var observations: Set<UInt8> = []
        if let existing { observations = Set(try await keyring.openRecord(existing, schemaVersion: 1)) }
        observations.insert(observation)
        let highest = await store.records(in: vaultID, kind: .scanStatus).map(\.version).max() ?? 0
        let row = try await keyring.sealRecord(
            observations.sorted(), recordID: recordID, kind: .scanStatus, schemaVersion: 1, vaultID: vaultID,
            version: max(highest, existing?.version ?? 0) + 1)
        var change = StoreChange(upserts: [row])
        change.expectations[key] = .asRead(existing)
        try await store.commit(change)
        return observations
    }

    /// Every scan status observation this client holds, by record: in its store, and in the stash it keeps of what
    /// it passes over (every carrier's entries, opened here only to see them: a client of the earlier version never
    /// opens them itself).
    public func heldObservations() async throws -> [UUID: Set<UInt8>] {
        var held: [UUID: Set<UInt8>] = [:]
        for row in await store.records(in: vaultID, kind: .scanStatus) {
            held[row.recordID, default: []].formUnion(try await keyring.openRecord(row, schemaVersion: 1))
        }
        for (key, kept) in try await activeEngine.currentState().stash
        where key.rawKind == EnvelopeKind.scanStatus.rawValue {
            for entry in kept.records {
                guard let row = try BandPayload.record(entry, kind: .scanStatus, vaultID: vaultID).row else { continue }
                held[key.recordID, default: []].formUnion(try await keyring.openRecord(row, schemaVersion: 1))
            }
        }
        return held
    }

    /// Every entry of the ignorable kind `rawKind`, which no client carries, that this client keeps for a band (in its
    /// stash, under any carrier).
    public func heldPassedOver(rawKind: UInt8) async throws -> Set<OpaqueBandRecord> {
        var held: Set<OpaqueBandRecord> = []
        for (key, kept) in try await activeEngine.currentState().stash where key.rawKind == rawKind {
            held.formUnion(kept.records)
        }
        return held
    }

    /// Every version of an item this client keeps beside its store (in its stash, for its own bands or a retired
    /// carrier's): versions it could not join, which its bands carry beside the store's row (ADR 0011, the invariant).
    public func itemsKeptBeside() async throws -> [Item] {
        var kept: [Item] = []
        for (key, entries) in try await activeEngine.currentState().stash
        where key.rawKind == EnvelopeKind.item.rawValue {
            for entry in entries.records {
                guard let row = try BandPayload.record(entry, kind: .item, vaultID: vaultID).row else { continue }
                kept.append(try await keyring.openItem(row))
            }
        }
        return kept
    }

    /// Creates or replaces an item, as `VaultSession.save` does: a version above every one held, history kept,
    /// stamped through `ItemMerge.stamped`, sealed, committed conditionally on the row read.
    @discardableResult
    public func save(_ draft: Item) async throws -> Item {
        let existingRow = await store.record(RecordKey(recordID: draft.id, kind: .item))
        var existing: Item?
        if let existingRow { existing = try await keyring.openItem(existingRow) }
        let highest = await store.records(in: vaultID, kind: .item).map(\.version).max() ?? 0
        let erased = try await activeEngine.currentState().erasures[RecordKey(recordID: draft.id, kind: .item)]
        var item = draft
        item.vaultID = vaultID
        item.version = max(highest, existing?.version ?? 0, erased?.stamp.version ?? 0) + 1
        tick += 1
        item.modifiedAt = Date(timeIntervalSince1970: 1_800_000_000 + tick)
        if let existing {
            item.createdAt = existing.createdAt
            item.history = existing.history
            if existing.fields != item.fields {
                item.history.insert(
                    ItemHistoryEntry(replacedAt: item.modifiedAt, version: existing.version, fields: existing.fields),
                    at: 0)
            }
        } else {
            item.createdAt = item.modifiedAt
            item.history = []
        }
        item = ItemMerge.stamped(
            item, previous: existing,
            previousOrigin: existingRow.map { Revision(version: $0.version, device: $0.deviceID) },
            revision: Revision(version: item.version, device: deviceID), using: &generator)
        let row = try await keyring.sealItem(item)
        var change = StoreChange(upserts: [row])
        change.expectations[row.key] = .asRead(existingRow)
        try await store.commit(change)
        return item
    }

    @discardableResult
    public func edit(_ id: UUID, _ mutate: @Sendable (inout Item) -> Void) async throws -> Item {
        var item = try await item(id)
        mutate(&item)
        return try await save(item)
    }

    /// Permanently deletes an item through the engine (ADR 0011, "Deletions").
    public func delete(_ id: UUID) async throws {
        try await activeEngine.erase(RecordKey(recordID: id, kind: .item))
    }

    public func item(_ id: UUID) async throws -> Item {
        guard let row = await store.record(RecordKey(recordID: id, kind: .item)) else {
            throw RecordStoreError.versionConflict(recordID: id)
        }
        return try await keyring.openItem(row)
    }

    /// Every readable item, by ID.
    public func items() async throws -> [UUID: Item] {
        var items: [UUID: Item] = [:]
        for row in await store.records(in: vaultID, kind: .item) {
            items[row.recordID] = try await keyring.openItem(row)
        }
        return items
    }

    public func state() async throws -> BandSyncState {
        try await activeEngine.currentState()
    }

    /// A validly sealed and signed band of this device at `index`, holding `records` as given, at `counter`: what a
    /// device of the account (a buggy client, or a member planting junk under its own name) could upload. With
    /// `counters` it carries that table instead of one naming only this band, and with `passedOver` those entries of
    /// kinds the band's readers may not carry. With `format` it is a band of that format, as a later build of this
    /// device would name it in its container and in the context it signs (`BandObject`, "What never changes").
    public func signedBand(
        index: Int, counter: UInt64, records: [BandRecord], counters: [UInt64]? = nil,
        passedOver: [OpaqueBandRecord] = [], format: UInt8 = BandFormat.version
    ) async throws -> [UInt8] {
        let location = BandLocation(vaultID: vaultID, device: deviceID, index: index)
        var table = counters ?? Array(repeating: 0, count: bandCount)
        table[index] = counter
        let payload = BandPayload(
            vaultID: vaultID, device: deviceID, index: index, bandCount: bandCount, counter: counter, counters: table,
            records: records, passedOverRecords: passedOver)
        let keyID = try await keyring.currentKeyID(vaultID: vaultID)
        let envelope = try await keyring.sealBand(
            payload.encoded(),
            context: location.envelopeContext(
                keyID: keyID, format: format, bandCount: bandCount, counter: counter))
        let signature = try await keyring.signBand(
            BandObject.signedMessage(name: location.name, envelope: envelope), author: deviceID)
        return BandObject(
            format: format, bandCount: bandCount, counter: counter, signature: signature, envelope: envelope
        ).serialized()
    }

    /// The band `recordID` is in on every device of the vault.
    public func band(of recordID: UUID) async throws -> Int {
        BandFormat.band(of: recordID, vaultID: vaultID, bandCount: bandCount)
    }
}
