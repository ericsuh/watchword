import Foundation
import WatchwordModel
import WatchwordStore
import WatchwordSync

/// What a device of the band engine keeps of a vault, as a backup of the whole device holds it: its rows and its band
/// state, from one moment.
public struct BandDeviceBackup: Sendable {
    public var rows: [StoredRecord]
    public var state: BandSyncState
}

extension BandTestClient {
    public func backup() async throws -> BandDeviceBackup {
        BandDeviceBackup(rows: await store.records(in: vaultID, kind: .item), state: try await state())
    }

    /// Puts this device back to `backup`, as restoring the whole device does: nothing here remembers what came after.
    public func restore(_ backup: BandDeviceBackup) async throws {
        let held = await store.records(in: vaultID, kind: .item).map(\.key)
        try await store.commit(StoreChange(deletions: held))
        try await store.commit(StoreChange(upserts: backup.rows))
        await stateStore.tamper(vaultID: vaultID, backup.state)
    }
}

extension BandSyncReport {
    /// The own bands that were marked and are as they should be on the store now: written, or found to be there.
    public var bandsSettled: [Int] { (bandsWritten + bandsAlreadyThere).sorted() }
}

extension InMemoryBandStateStore {
    /// `BandHousehold.wroteItself`, for a vault and a transport outside a household.
    public func nameAsWritten(
        vaultID: UUID, by device: UUID, on transport: InMemoryBandTransport,
        bandCount: Int = BandFormat.defaultBandCount
    ) async {
        var state =
            loadBandState(vaultID: vaultID, set: .items) ?? BandSyncState(vaultID: vaultID, bandCount: bandCount)
        // A state that names no device is taken for an earlier ID's, and its own files are forgotten.
        if state.device == nil { state.device = device }
        for (name, bytes) in await transport.allObjects {
            guard let location = BandLocation(name: name), location.vaultID == vaultID, location.device == device,
                location.set == state.set
            else { continue }
            let files = ([bytes] + (await transport.copies(of: name))).compactMap { copy -> OwnBandFile? in
                guard let object = try? BandObject.parse(copy) else { return nil }
                return OwnBandFile(counter: object.counter, signature: object.signature)
            }
            state.ownFiles[location.index] = files.max { $0.counter < $1.counter }
            state.tried[location.index] = files.count > 1 ? files : nil
        }
        tamper(vaultID: vaultID, state)
    }
}

extension BandHousehold {
    /// The least band limit that a band of one padding step fits in with its seal and container: below it a device
    /// would pad to its own limit, and another's padded band would be too large for it.
    public static var oneStepLimit: Int { BandPayload.paddingUnit + (1 << 10) }

    /// Has `states` say that `device` wrote every band, and every copy of one, that the store holds under its name. So
    /// it stands where the installation did write them and its rows alone were put back (A8, or a record store restored
    /// without its band state): its own bands then hold what its store lacks, and it joins them. With a state that
    /// knows nothing of them they are another life's, and nothing is joined (docs/02-architecture.md §7.11, rule 7).
    public func wroteItself(
        _ device: UUID, in states: InMemoryBandStateStore, bandCount: Int = BandFormat.defaultBandCount
    ) async {
        await states.nameAsWritten(vaultID: Self.vault, by: device, on: base, bandCount: bandCount)
    }

    /// Syncs `earlier`, a client of `device`'s own ID that plays what this installation did before its rows alone were
    /// put back (`wroteItself`): each then knows the other's writes for its own. Without that, the second of them to
    /// sync stops (`BandSyncError.olderCopy`).
    @discardableResult
    public func syncAsItself(_ earlier: BandTestClient, of device: BandTestClient) async throws -> BandSyncReport {
        await wroteItself(earlier.deviceID, in: earlier.stateStore)
        let report = try await earlier.sync()
        await wroteItself(device.deviceID, in: device.stateStore)
        return report
    }

    /// `syncAsItself`, reading only.
    @discardableResult
    public func pullAsItself(_ earlier: BandTestClient) async throws -> BandSyncReport {
        await wroteItself(earlier.deviceID, in: earlier.stateStore)
        return try await earlier.pull()
    }

    /// The device `id` over the rows of `device`, which found that it is an older copy (`BandSyncError.olderCopy`):
    /// what the session does then (docs/adr/0011-state-based-sync.md, decision 2), as far as items go. What the old ID
    /// had not sent is written again as the new one's, in rows and in deletions, and everything else keeps its writer.
    public func takeOver(_ device: BandTestClient, as id: UUID) async throws -> BandTestClient {
        let old = try await device.state()
        await keys.trust(device: id)
        let states = InMemoryBandStateStore()
        let new = BandTestClient(
            deviceID: id, vaultID: Self.vault, keys: keys, transport: device.transport, bandCount: device.bandCount,
            store: device.store, stateStore: states)
        func sent(_ key: RecordKey) -> UInt64 {
            max(old.published[key]?.stamp.version ?? 0, old.ownErasures[key]?.sent ?? 0)
        }
        for row in await device.store.records(in: Self.vault, kind: .item) {
            let item = try await device.keyring.openItem(row)
            let origin = Revision(version: row.version, device: row.deviceID)
            let renamed = ItemMerge.reattributed(
                item, origin: origin, from: device.deviceID, above: sent(row.key), to: id)
            guard renamed != ItemMerge.canonical(item, origin: origin) else { continue }
            let written = ItemMerge.written(renamed, as: Revision(version: row.version + 1, device: id))
            try await device.store.commit(StoreChange(upserts: [try await new.keyring.sealItem(written)]))
        }
        var state = try await new.state()
        state.erasures = old.erasures
        for (key, erasure) in old.erasures {
            let bound = sent(key)
            let deletions = ItemErasures(summary: erasure.summary).elements.map { deletion -> ItemErasure in
                guard let count = deletion.seen.entries[device.deviceID], count > bound else { return deletion }
                var deletion = deletion
                var entries = deletion.seen.entries
                entries[device.deviceID] = bound
                entries[id] = count
                deletion.seen = VersionVector(entries)
                return deletion
            }
            state.erasures[key]?.summary = try ItemErasures(deletions).summary()
        }
        await states.tamper(vaultID: Self.vault, state)
        return new
    }
}
