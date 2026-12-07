import Foundation
import WatchwordEnvelope
import WatchwordKit
import WatchwordModel
import WatchwordStore
import WatchwordSync

/// One simulated device of an account under the band engine (ADR 0011, "Prototype plan": "a state-sync test client"):
/// its own store and band state, the fake keyring, the production item merger over it (`FakeItemMerger`, so the
/// merge is the real `ItemMerge`), and the engine. `save` does what `VaultSession.save` does to the store, as
/// `SyncTestClient.save` does; `delete` is the engine's own permanent deletion.
public actor BandTestClient {
    public static let schemaVersions: [EnvelopeKind: UInt64] = [.item: ItemCodec.schemaVersion]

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

    public init(
        deviceID: UUID, vaultID: UUID, keys: FakeAccountKeys, transport: any BandTransport, bandCount: Int = 32,
        store: InMemoryRecordStore = InMemoryRecordStore(),
        stateStore: InMemoryBandStateStore = InMemoryBandStateStore()
    ) {
        self.deviceID = deviceID
        self.vaultID = vaultID
        self.store = store
        self.stateStore = stateStore
        self.transport = transport
        self.bandCount = bandCount
        generator = SeededGenerator(seed: deviceID.byteArray.reduce(0xBA4D) { $0 &* 31 &+ UInt64($1) })
        keyring = FakeSyncKeyring(deviceID: deviceID, keys: keys)
        engine = BandSyncEngine(
            vaultID: vaultID, deviceID: deviceID, store: store, stateStore: stateStore, transport: transport,
            keyring: keyring, merger: FakeItemMerger(keyring: keyring),
            configuration: BandSyncConfiguration(schemaVersions: Self.schemaVersions, bandCount: bandCount))
    }

    @discardableResult
    public func sync() async throws -> BandSyncReport {
        try await engine.sync()
    }

    @discardableResult
    public func pull() async throws -> BandSyncReport {
        try await engine.pull()
    }

    @discardableResult
    public func publish() async throws -> BandSyncReport {
        try await engine.publish()
    }

    /// Creates or replaces an item, as `VaultSession.save` does: a version above every one held, history kept,
    /// stamped through `ItemMerge.stamped`, sealed, committed conditionally on the row read.
    @discardableResult
    public func save(_ draft: Item) async throws -> Item {
        let existingRow = await store.record(RecordKey(recordID: draft.id, kind: .item))
        var existing: Item?
        if let existingRow { existing = try await keyring.openItem(existingRow) }
        let highest = await store.records(in: vaultID, kind: .item).map(\.version).max() ?? 0
        let erased = try await engine.currentState().erasures[RecordKey(recordID: draft.id, kind: .item)]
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
        change.expectations[row.key] = existingRow.map { .version($0.version) } ?? .absent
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
        try await engine.erase(RecordKey(recordID: id, kind: .item))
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
        try await engine.currentState()
    }

    /// A validly sealed and signed band of this device at `index`, holding `records` as given, at `counter`: what a
    /// device of the account (a buggy client, or a member planting junk under its own name) could upload. With
    /// `counters` it carries that table instead of one naming only this band.
    public func signedBand(
        index: Int, counter: UInt64, records: [BandRecord], counters: [UInt64]? = nil
    ) async throws -> [UInt8] {
        let location = BandLocation(vaultID: vaultID, device: deviceID, index: index)
        var table = counters ?? Array(repeating: 0, count: bandCount)
        table[index] = counter
        let payload = BandPayload(
            vaultID: vaultID, device: deviceID, index: index, bandCount: bandCount, counter: counter, counters: table,
            records: records)
        let keyID = try await keyring.currentKeyID(vaultID: vaultID)
        let envelope = try await keyring.sealBand(
            try payload.encoded(),
            context: location.envelopeContext(keyID: keyID, bandCount: bandCount, counter: counter))
        let signature = try await keyring.signBand(
            BandObject.signedMessage(name: location.name, envelope: envelope), author: deviceID)
        return BandObject(bandCount: bandCount, counter: counter, signature: signature, envelope: envelope)
            .serialized()
    }

    /// The band `recordID` falls in under the vault's current key.
    public func band(of recordID: UUID) async throws -> Int {
        let keyID = try await keyring.currentKeyID(vaultID: vaultID)
        return BandFormat.band(
            ofDigest: try await keyring.bandDigest(of: recordID, vaultID: vaultID, keyID: keyID), bandCount: bandCount)
    }
}
