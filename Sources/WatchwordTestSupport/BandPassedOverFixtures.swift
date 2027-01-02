import Foundation
import WatchwordEnvelope
import WatchwordStore
import WatchwordSync

/// What the passed-over entry suites share (docs/adr/0011-state-based-sync.md, departure 9; the band suites and the
/// adversarial suite alike): `scanStatus` records, which devices of the earlier version (`BandTestClient`) pass over
/// and devices of the later version (`BandHousehold.statusDevice`) carry and join with `StatusJoinMerger`.
extension BandHousehold {
    /// A device of the later version, as `statusDevice` makes it.
    public typealias StatusDevice = (engine: BandSyncEngine, store: InMemoryRecordStore, keyring: FakeSyncKeyring)

    public static func statusKey(_ recordID: UUID) -> RecordKey {
        RecordKey(recordID: recordID, kind: .scanStatus)
    }

    /// The observations a device of the later version holds for `recordID`, or `nil` where it holds no row.
    public static func observations(_ recordID: UUID, in device: StatusDevice) async throws -> [UInt8]? {
        guard let row = await device.store.record(statusKey(recordID)) else { return nil }
        return try await device.keyring.openRecord(row, schemaVersion: 1)
    }

    /// A scan status row of `recordID` at `version`, sealed by `device`.
    public static func status(
        _ observations: [UInt8], _ recordID: UUID, version: UInt64, by device: BandTestClient
    ) async throws -> StoredRecord {
        try await device.keyring.sealRecord(
            observations, recordID: recordID, kind: .scanStatus, schemaVersion: 1, vaultID: vault, version: version)
    }

    /// A device of the later version saves `observations` of `recordID` at `version`, and publishes.
    public static func publishStatus(
        _ observations: [UInt8], _ recordID: UUID, version: UInt64, by device: StatusDevice
    ) async throws {
        try await device.store.commit(
            StoreChange(upserts: [
                try await device.keyring.sealRecord(
                    observations, recordID: recordID, kind: .scanStatus, schemaVersion: 1, vaultID: vault,
                    version: version)
            ]))
        try await device.engine.publish()
    }

    /// Writes `device`'s band holding `rows` (all of one band) at `counter`, as that device would write it: a later
    /// band, one of this installation's own from before its rows were put back, or a copy A1 serves again. `device`'s
    /// state names it as its own write (`wroteItself`), or it would stop at it.
    @discardableResult
    public func writeStatusBand(_ rows: [StoredRecord], by device: BandTestClient, counter: UInt64) async throws
        -> BandLocation
    {
        let index = try await device.band(of: rows[0].recordID)
        let location = BandLocation(vaultID: Self.vault, device: device.deviceID, index: index)
        await base.tamper(
            location.name,
            contents: try await device.signedBand(
                index: index, counter: counter,
                records: rows.map { BandRecord(key: Self.statusKey($0.recordID), row: $0, erasure: nil) }))
        await wroteItself(device.deviceID, in: device.stateStore)
        return location
    }

    /// What `client`'s band `index` holds on the transport now, opened as any reader would open it, with `kinds` as the
    /// record kinds read (the rest are passed over): `nil` where nothing is there, or, with `keyID`, where it is under
    /// another key.
    public func publishedBand(
        of client: BandTestClient, index: Int, under keyID: UUID? = nil,
        kinds: Set<EnvelopeKind> = [.item, .scanStatus]
    ) async throws -> BandPayload? {
        let location = BandLocation(vaultID: Self.vault, device: client.deviceID, index: index)
        guard let bytes = await base.allObjects[location.name] else { return nil }
        let object = try BandObject.parse(bytes)
        let header = try EnvelopeHeader.parse(object.envelope, expecting: .syncBand).header
        guard keyID == nil || header.keyID == keyID else { return nil }
        let plaintext = try await client.keyring.openBand(
            object.envelope,
            context: location.envelopeContext(keyID: header.keyID, bandCount: object.bandCount, counter: object.counter)
        )
        return try BandPayload.parse(plaintext, allowedKinds: kinds)
    }

    /// The entries a stash keeps of `recordID` of `kind` from `carrier`, by version. The kind is named at every call:
    /// a stash is keyed by kind, and a lookup under the wrong one finds nothing, so an emptiness check made through it
    /// passes whatever the stash holds.
    public static func stashed(
        _ recordID: UUID, kind: EnvelopeKind, from carrier: UUID, in state: BandSyncState
    ) -> [UInt64] {
        let slot = StashKey(recordID: recordID, rawKind: kind.rawValue, carriedBy: carrier)
        return (state.stash[slot]?.records.map(\.version) ?? []).sorted()
    }

    /// A device of the earlier version that holds one item, so that U5's jump bound has something to measure from.
    public static func passingReader(seed: UInt64) async throws -> (BandHousehold, BandTestClient, SeededGenerator) {
        let household = await make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: seed)
        try await a.save(login(randomID(using: &generator)))
        try await a.sync()
        return (household, a, generator)
    }

    /// `client`'s engine configured otherwise, over the same store and state: what an upgrade (`carrying`, the later
    /// version that carries `scanStatus`), a restore that lost the band state (`stateStore`), or a test's smaller limit
    /// (`configure`) looks like. A device that carries `scanStatus` joins it with `StatusJoinMerger`, whose merges of
    /// the records `switchboard` names fail.
    public static func engine(
        of client: BandTestClient, transport: any BandTransport, carrying: Bool = false,
        stateStore: InMemoryBandStateStore? = nil, switchboard: MergeSwitch? = nil,
        configure: (inout BandSyncConfiguration) -> Void = { _ in }
    ) -> BandSyncEngine {
        var schemas = BandTestClient.schemaVersions
        if carrying { schemas[.scanStatus] = 1...1 }
        var configuration = BandSyncConfiguration(schemaVersions: schemas, bandCount: client.bandCount)
        configure(&configuration)
        let merger: any BandRecordMerger =
            carrying
            ? SwitchableStatusMerger(base: StatusJoinMerger(keyring: client.keyring), switchboard: switchboard)
            : SwitchableBandMerger(
                base: FakeItemMerger(keyring: client.keyring), switchboard: switchboard ?? MergeSwitch(failing: []))
        return BandSyncEngine(
            vaultID: vault, deviceID: client.deviceID, store: client.store, stateStore: stateStore ?? client.stateStore,
            transport: transport, keyring: client.keyring, merger: merger, configuration: configuration)
    }
}

/// `StatusJoinMerger` whose merges of the records a `MergeSwitch` names fail, as a join over the payload limit does
/// (`ItemMergeError.resultNotSealable`): the reader's own refusal (`mergeFailed`; review finding R5-1).
public struct SwitchableStatusMerger: BandRecordMerger {
    public let base: StatusJoinMerger
    public let switchboard: MergeSwitch?

    public init(base: StatusJoinMerger, switchboard: MergeSwitch?) {
        self.base = base
        self.switchboard = switchboard
    }

    public func merge(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
        if let switchboard, await switchboard.fails(local.recordID) {
            throw ItemMergeError.resultNotSealable(local.recordID)
        }
        return try await base.merge(local: local, remote: remote)
    }

    public var admissionEpoch: [UInt8] { get async { await base.admissionEpoch } }

    public func admit(_ record: StoredRecord) async throws {
        try await base.admit(record)
    }

    public func known(of device: UUID, in record: StoredRecord) async throws -> UInt64 {
        try await base.known(of: device, in: record)
    }

    public func known(of device: UUID, inErasure summary: [UInt8], kind: EnvelopeKind) async throws -> UInt64 {
        try await base.known(of: device, inErasure: summary, kind: kind)
    }

    public func deleters(inErasure summary: [UInt8], kind: EnvelopeKind) async throws -> Set<UUID> {
        try await base.deleters(inErasure: summary, kind: kind)
    }

    public func erasureSummary(of record: StoredRecord) async throws -> [UInt8] {
        try await base.erasureSummary(of: record)
    }

    public func resolveErasure(_ summary: [UInt8], of record: StoredRecord, above version: UInt64) async throws
        -> ErasureDecision
    {
        try await base.resolveErasure(summary, of: record, above: version)
    }

    public func joinErasureSummaries(_ first: [UInt8], _ second: [UInt8], kind: EnvelopeKind) async throws -> [UInt8] {
        try await base.joinErasureSummaries(first, second, kind: kind)
    }
}
