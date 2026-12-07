import Foundation
import WatchwordEnvelope
import WatchwordStore

/// The band engine's settings (docs/adr/0011-state-based-sync.md). Prototype phase 1.
public struct BandSyncConfiguration: Sendable {
    /// The record kinds this device carries, with each one's schema version (bound into every record envelope's
    /// context). A device joins only these kinds; its own bands carry others on unread (`BandSyncState.stash`).
    public var schemaVersions: [EnvelopeKind: UInt64]
    /// N: how many bands each device keeps per vault (ADR 0011, "Band count"). A power of two.
    public var bandCount: Int
    /// Copies of one band name fetched and checked; more are counted, not read.
    public var maximumCopiesPerBand = 16
    /// Conditional writes of one band that lose the compare-and-swap before the publish gives up for this sync.
    public var maximumPutAttempts = 4
    /// Record versions and erasure stamps above this are kept aside, never stored (review finding U5, as
    /// `SyncConfiguration.maximumVersion`): far from `UInt64.max`, so no record can be frozen by a version with no room
    /// above it.
    public var maximumVersion: UInt64 = 1 << 62
    /// Versions more than this far above the highest this device holds in the vault are kept aside rather than stored
    /// (U5's implausible jumps, as `SyncConfiguration.maximumVersionJump`), and tried again, lowest first, once the rest
    /// of the pull is joined. A device that holds nothing of the vault takes what it reads as its baseline (Z25).
    public var maximumVersionJump: UInt64 = 1 << 20
    /// Records kept aside per writing device (`BandSyncState.quarantine`); past it a record is not kept on this device,
    /// and the report counts it (`quarantineFull`).
    public var maximumQuarantinedPerDevice = 256
    /// Records of a kind this device does not carry kept per carrying device (`BandSyncState.stash`); past it a record
    /// is not kept, the report counts it (`stashFull`), and no clean-up of that device by this one deletes anything.
    public var maximumStashedPerDevice = 4096

    public init(schemaVersions: [EnvelopeKind: UInt64], bandCount: Int = BandFormat.defaultBandCount) {
        precondition(BandFormat.bandCounts.contains(bandCount), "a band count must be a power of two up to 256")
        self.schemaVersions = schemaVersions
        self.bandCount = bandCount
    }

    /// The most one band object may be: by default a full envelope, a signature and the container (SEC9: an envelope is
    /// at most `Envelope.maximumLength`). A device never writes a band above it (`BandSyncReport.ownBandsTooLarge`), so
    /// a copy of an own band above it is not this device's and may be replaced unread (review finding N3). Open question
    /// 2 is what a device does when its join of a band would pass it. Settable for tests; every device of a vault must
    /// use the same value.
    public var maximumBandLength = Envelope.maximumLength + BandObject.maximumSignatureLength + 17
}

public enum BandSyncError: Error, Equatable, Sendable {
    /// `sync`, `pull`, `publish`, `erase` or `cleanUp` was called while another of them was running.
    case syncInProgress
    /// The stored state is for another band count: a different N is a later format (ADR 0011, decision 1).
    case bandCountChanged(stored: Int, configured: Int)
    /// A clean-up of a device the registry does not show revoked: a device that is merely silent is never cleaned up
    /// (ADR 0011, "Cleaning up a retired ID").
    case notRevoked(UUID)
    /// The cleaning device could not confirm that all its own bands are on the transport, so it deletes nothing.
    case ownBandsNotConfirmed
    /// The cleaning device cannot show that everything it took from the retired ID is in its own bands (review finding
    /// N1): it holds some of it only aside (the quarantine), or a band of that ID is listed at a token it did not accept
    /// (refused for a reason of its own, deferred, or never read before the revocation). It deletes nothing; a device
    /// that accepted every band of the ID can clean it up.
    case retiredBandsNotJoined(UUID)
    /// No counter above the last one exists.
    case counterExhausted
    /// The store lists none of this device's bands although it enrolled: a reset (§7.10). Nothing is uploaded unasked;
    /// phase 2 wires the person's answer (open question 4).
    case resetSuspected
}

/// Why a band or retirement record was ignored whole (ADR 0011, "Band contents and integrity").
public enum BandRejectionReason: Sendable, Equatable {
    case format(BandFormatError)
    case envelope(EnvelopeError)
    case keyring(SyncKeyringError)
    /// The payload names another vault, device, index, count or counter than where it was found and what its container
    /// and context say.
    case locationMismatch
    /// A record's envelope claims another record, vault, kind, key or version than its entry: a swap inside a validly
    /// signed band. The record alone is kept aside.
    case recordContextMismatch(UUID)
    /// A record whose keyed digest maps to another band than the one it was found in. The record alone is kept aside.
    case wrongBand(UUID)
    /// A record version that does not open, does not decode, or decodes to another record (`BandRecordMerger.admit`).
    /// The record alone is kept aside.
    case recordDoesNotOpen(UUID)
    /// A record version or erasure stamp above `maximumVersion` (U5). The record alone is kept aside.
    case versionAboveCeiling(UUID)
    /// A record version or erasure stamp more than `maximumVersionJump` above what this device holds (U5), after the
    /// rest of the pull was joined. The record alone is kept aside, and its band is fetched again next sync.
    case versionOutOfReach(UUID)
    /// The merger could not join a record that opens (its join does not fit in one record, or the merge failed). The
    /// record alone is kept aside, and its band is fetched again next sync.
    case mergeFailed(UUID)
    /// The merger returned a result the engine must not store. The record alone is kept aside, and its band is fetched
    /// again next sync.
    case invalidMergeResult(UUID)
}

public struct BandRejection: Sendable, Equatable {
    public var name: String
    public var reason: BandRejectionReason

    public init(name: String, reason: BandRejectionReason) {
        self.name = name
        self.reason = reason
    }
}

/// What one pull, publish or clean-up did.
public struct BandSyncReport: Sendable {
    /// Listing entries returned, duplicates included.
    public var listed = 0
    /// Names fetched (each counts once, whatever its copies).
    public var fetched = 0
    /// Copies whose signature was checked.
    public var verified = 0
    /// Copies decrypted.
    public var opened = 0
    /// Copies joined whole.
    public var joined = 0
    /// Records whose stored row or erasure changed.
    public var applied = 0
    /// Copies ignored whole for failing a check of the band itself (P6).
    public var rejected: [BandRejection] = []
    /// Records of copies that passed every check of the band and failed one of their own (their context, their band,
    /// opening, U5's ceiling and jump, the merge), each kept aside alone while the rest of the copy was joined (review
    /// finding 3).
    public var recordsRefused: [BandRejection] = []
    /// Records refused that the quarantine had no room for (`maximumQuarantinedPerDevice`): not kept on this device.
    public var quarantineFull = 0
    /// Bands joined although below the high-water mark for their device and band: a rollback, reported.
    public var rollbacks: [BandLocation] = []
    /// Bands held below the counter a later band of their device says they reached: frozen, reported.
    public var frozen: [BandLocation] = []
    /// Bands of a device this reader expects (it enrolled, and is not retired or cleaned up) that the listing lacks:
    /// withheld or deleted, reported.
    public var missing: [BandLocation] = []
    /// A band or record of a later format or an unknown critical kind was refused alone.
    public var requiresNewerVersion = false
    /// Records of an ignorable kind this version does not carry, passed over unread (ADR 0009) and kept byte for byte
    /// (`BandSyncState.stash`, review finding N5). Phase 2 has a version that learns the kind fetch every band once
    /// again, whatever its token, and join what it kept.
    public var passedOver = 0
    /// Passed-over records the stash had no room for (`maximumStashedPerDevice`): not kept on this device.
    public var stashFull = 0
    /// Bands this sync left for later: a key this device does not hold yet, or the vault locked.
    public var deferred: [String] = []
    /// The vault locked part-way: what was joined so far is kept, nothing more is opened or written.
    public var locked = false
    /// The store changed under a band's join (the person saved meanwhile): nothing of that band was applied, and the
    /// next sync fetches it again. Each band's join is committed alone, so the other bands stand (review finding 15).
    public var storeChanged = false
    /// Retirement records acted on, by retired device.
    public var retired: [UUID] = []
    /// Retirement records held until this device's registry shows the device revoked.
    public var retirementsHeld: [UUID] = []
    /// Own bands written, by index.
    public var bandsWritten: [Int] = []
    /// Own bands left dirty because this sync could not join every copy the transport holds under the name (copies past
    /// `maximumCopiesPerBand`, a copy deferred, a fetch that failed or was withheld): never written over what was not
    /// read (P3; review findings 5 and 6).
    public var ownBandsNotJoined: [BandLocation] = []
    /// Own bands with copies over `maximumBandLength`: never this device's, which writes nothing that large, so not
    /// genuine, and replaced unread by the band's next write (review finding N3).
    public var ownCopiesOversized: [BandLocation] = []
    /// Own bands left dirty because their join is over `maximumBandLength`: not written, since no reader could read
    /// them (open question 2).
    public var ownBandsTooLarge: [BandLocation] = []
    /// Own bands left dirty because their contents would hold two entries for one record and kind, which every reader
    /// refuses whole (review finding NEW-2): never written. A defect if it is ever reported.
    public var ownBandsNotCanonical: [BandLocation] = []
    /// This device's own rows whose band carried on, in their place, a version this device could not join with them (a
    /// merge that failed, an invalid merge result, a version out of reach): the row stays here, unwritten, until a read
    /// of that band no longer carries the other version, and the band is then written (review findings N2 and NEW-5).
    /// Another device's row held back that way is not listed (note D): it is in that device's bands.
    public var ownWritesHeldBack: [RecordKey] = []
    /// Bytes uploaded in bands and retirement records.
    public var uploadedBytes = 0
    /// Conditional writes that lost the compare-and-swap and were joined and written again.
    public var lostCompareAndSwap = 0
    /// Band names deleted by a clean-up.
    public var deleted: [String] = []
    /// Retired devices whose versions this device holds only aside, in its quarantine: their bands are fetched no more
    /// (decision 3), so nothing but the person brings those versions back, and no clean-up of them by this device
    /// deletes anything (review finding N1).
    public var retiredHeldAside: [UUID] = []

    public init() {}

    mutating func absorb(_ other: BandSyncReport) {
        listed += other.listed
        fetched += other.fetched
        verified += other.verified
        opened += other.opened
        joined += other.joined
        applied += other.applied
        rejected += other.rejected
        recordsRefused += other.recordsRefused
        quarantineFull += other.quarantineFull
        rollbacks += other.rollbacks
        frozen += other.frozen
        missing += other.missing
        requiresNewerVersion = requiresNewerVersion || other.requiresNewerVersion
        passedOver += other.passedOver
        stashFull += other.stashFull
        deferred += other.deferred
        locked = locked || other.locked
        storeChanged = storeChanged || other.storeChanged
        retired += other.retired
        retirementsHeld += other.retirementsHeld
        bandsWritten += other.bandsWritten
        ownBandsNotJoined += other.ownBandsNotJoined
        ownCopiesOversized += other.ownCopiesOversized
        ownBandsTooLarge += other.ownBandsTooLarge
        ownBandsNotCanonical += other.ownBandsNotCanonical
        ownWritesHeldBack += other.ownWritesHeldBack
        uploadedBytes += other.uploadedBytes
        lostCompareAndSwap += other.lostCompareAndSwap
        deleted += other.deleted
        retiredHeldAside = Array(Set(retiredHeldAside).union(other.retiredHeldAside)).sorted { $0.precedes($1) }
    }
}

/// State-based sync over banded files (docs/adr/0011-state-based-sync.md, decision 1), beside `SyncEngine`, which it
/// does not touch. Prototype phase 1: no `VaultSession` integration, no persistence, no staging while locked.
///
/// Each device keeps N bands per vault on a `BandTransport`, each holding the device's joined state of the records
/// whose keyed digest falls in it. Nothing is a log: there is no sequence to keep, no gap to stop at, no snapshot.
///
/// - `publish` writes the bands an own write changed (lazily: merging alone is no reason to write), all N at
///   enrolment, each with a new counter and the table of the device's band counters, through a conditional
///   replacement that, if it loses, fetches what is there, joins it and writes again.
/// - `pull` lists; skips every band whose token has not moved since it was last accepted; checks the container, the
///   kind and the context before decryption, the signature, then the AEAD, the payload, and each record's own context
///   and band, in that order; ignores whole any copy that fails a check; joins every record of every copy that passes
///   through the `RecordMerger`; joins a band below the high-water mark and reports it; and commits the join to the
///   store conditionally on the rows it read.
/// - A retired device's bands are listed and never fetched; a retirement record is acted on once the registry shows
///   the device revoked. `cleanUp` is the administrator's clean-up.
///
/// Erasures are part of the joined state (ADR 0011, "Deletions"). `erase` is this device's own permanent deletion.
public actor BandSyncEngine {
    public let vaultID: UUID
    public let deviceID: UUID
    public let store: any RecordStore
    public let stateStore: any BandStateStore
    public let transport: any BandTransport
    public let keyring: any BandKeyring
    public let merger: any BandRecordMerger
    public let configuration: BandSyncConfiguration

    private var running = false
    private struct DigestKey: Hashable {
        var recordID: UUID
        var keyID: UUID
    }
    private var digests: [DigestKey: UInt64] = [:]

    public init(
        vaultID: UUID, deviceID: UUID, store: any RecordStore, stateStore: any BandStateStore,
        transport: any BandTransport, keyring: any BandKeyring, merger: any BandRecordMerger,
        configuration: BandSyncConfiguration
    ) {
        self.vaultID = vaultID
        self.deviceID = deviceID
        self.store = store
        self.stateStore = stateStore
        self.transport = transport
        self.keyring = keyring
        self.merger = merger
        self.configuration = configuration
    }

    // MARK: - Entry points

    /// A pull, then a publish of whatever own writes changed.
    @discardableResult
    public func sync() async throws -> BandSyncReport {
        try await exclusively {
            var state = try await self.loadSettledState()
            var report = try await self.pull(state: &state)
            // A band whose join met a save is fetched again next time; it holds nothing back from publishing, which
            // joins each own band again before writing it.
            if !report.locked {
                report.absorb(try await self.publish(state: &state))
            }
            return report
        }
    }

    @discardableResult
    public func pull() async throws -> BandSyncReport {
        try await exclusively {
            var state = try await self.loadSettledState()
            return try await self.pull(state: &state)
        }
    }

    @discardableResult
    public func publish() async throws -> BandSyncReport {
        try await exclusively {
            var state = try await self.loadSettledState()
            return try await self.publish(state: &state)
        }
    }

    /// This device's own permanent deletion of a record (PRD F7.6): what it had seen of the record becomes an erasure,
    /// joined with any it knows, the row is deleted conditionally on the version read, and the record's band is
    /// written at the next publish. In Z28's order (review finding 11): the erasure and the dirty band are recorded
    /// first, with the deletion pending, then the deletion commits, then the pending mark goes. A stop in between
    /// leaves the erasure recorded and the deletion applied again at the next load (`settlePendingErasures`); a save
    /// that landed meanwhile withdraws it. Phase 2 decides whether `VaultSession`'s deletions keep going through a
    /// recording store instead, and signs the recorded erasure as the log signs its prepared tombstone.
    public func erase(_ key: RecordKey) async throws {
        try await exclusively {
            var state = try await self.loadSettledState()
            guard let row = try await self.store.record(key), row.vaultID == self.vaultID else { return }
            // An erasure stamped above U5's ceiling would be refused by every reader for good (review note I4).
            let (next, overflow) = row.version.addingReportingOverflow(1)
            guard !overflow, next <= self.configuration.maximumVersion else { throw ItemMergeError.versionOverflow }
            let summary = try await self.merger.erasureSummary(of: row)
            let previous = state.erasures[key]
            let erasure = try await self.joined(
                previous,
                Erasure(stamp: RecordStamp(version: next, device: self.deviceID, deleted: true), summary: summary),
                kind: key.kind)
            let band = try await self.band(
                of: key.recordID, keyID: try await self.keyring.currentKeyID(vaultID: self.vaultID))
            let wasDirty = state.dirtyBands.contains(band)
            state.pendingErasures[key] = PendingErasure(rowVersion: row.version, previous: previous)
            state.erasures[key] = erasure
            state.dirtyBands.insert(band)
            try await self.stateStore.saveBandState(state)
            do {
                try await self.store.commit(StoreChange(conditionalDeletions: [key: row.version]))
            } catch RecordStoreError.versionConflict(let recordID) {
                // The person saved meanwhile: nothing was deleted, so nothing is recorded.
                state.erasures[key] = previous
                state.pendingErasures[key] = nil
                if !wasDirty { state.dirtyBands.remove(band) }
                try await self.stateStore.saveBandState(state)
                throw RecordStoreError.versionConflict(recordID: recordID)
            }
            state.pendingErasures[key] = nil
            try await self.stateStore.saveBandState(state)
        }
    }

    /// The administrator's clean-up of a retired device ID (ADR 0011, "Cleaning up a retired ID"), in the ADR's order:
    /// join what this device accepts of it (a pull: after the revocation, nothing new is accepted, decision 3), write
    /// all N of its own bands and confirm they are listed, write the retirement record, and only then delete that ID's
    /// bands. Who may clean up (an administrator on the head held, in a shared vault) is phase 2's; here any device of
    /// the account may, as in a private vault.
    @discardableResult
    public func cleanUp(retired: UUID) async throws -> BandSyncReport {
        try await exclusively {
            guard await self.keyring.retiredAuthors(vaultID: self.vaultID).contains(retired) else {
                throw BandSyncError.notRevoked(retired)
            }
            var state = try await self.loadSettledState()
            var report = try await self.pull(state: &state)
            // A pull that locked or met a save has not joined everything: nothing is deleted, and the caller hears so as
            // it would after the publish (review note I2).
            guard !report.locked, !report.storeChanged else { throw BandSyncError.ownBandsNotConfirmed }
            // Never-lose-data before clean-up progress (P7, review finding N1): what this device took from the retired
            // ID must be in what it writes, so nothing of it may be held only aside, and every band of it listed must
            // be one this device accepted at the token listed now. A band it refused for a reason of its own (a merge
            // that failed, a version out of reach, the quarantine full), deferred, or never read before the revocation
            // is fetched no more, so it would be gone.
            guard !state.quarantine.contains(where: { $0.carriedBy == retired }), !state.stashDropped.contains(retired)
            else { throw BandSyncError.retiredBandsNotJoined(retired) }
            // A band listed at a token this device did not accept (its token moved after the revocation, by the
            // provider, A1 or a revoked installation still writing, or it was never read) is fetched once more and
            // deleted only if it adds nothing to what this device holds (review finding NEW-4). Nothing of it is
            // accepted: decision 3 holds.
            let checked = try await self.retiredTokens(retired)
            for (name, tokens) in checked.sorted(by: { $0.key < $1.key })
            where !(tokens.count == 1 && state.accepted[name] == tokens.first) {
                guard try await self.addsNothing(name, state: state) else {
                    throw BandSyncError.retiredBandsNotJoined(retired)
                }
            }
            let counterBefore = state.counter
            state.dirtyBands = Set(0..<state.bandCount)
            try await self.stateStore.saveBandState(state)
            var written: [RecordKey: BandRecord] = [:]
            var writtenOpaque: [StashSlot: OpaqueBandRecord] = [:]
            let published = try await self.publish(state: &state, written: &written, writtenOpaque: &writtenOpaque)
            report.absorb(published)
            // Confirmed only if this clean-up wrote every own band, after its join (a counter above every one used
            // before it), each holding what the store held after the join, and every own band is listed with the token
            // this device wrote. A publish that stopped early (a save meanwhile, the vault locked, a compare-and-swap
            // lost too often, a band not joined whole) deletes nothing (review finding 1).
            guard !published.locked, !published.storeChanged, state.dirtyBands.isEmpty,
                state.ownCounters.allSatisfy({ $0 > counterBefore })
            else { throw BandSyncError.ownBandsNotConfirmed }
            // Everything joined from the retired ID is in the store now (its bands are fetched no more, decision 3), so
            // what was written must be the store and the erasures as they stand after the publish, byte for byte (review
            // finding NEW-1): a band that carried another version in a record's place, or held a row back, does not
            // hold what was joined, and nothing is deleted.
            guard Self.holds(written, everything: try await self.joinedState(state)) else {
                throw BandSyncError.ownBandsNotConfirmed
            }
            // Every record of a kind this device does not carry that the retired ID's bands held must be in what it
            // wrote, byte for byte: it cannot tell whether another version holds it (review finding N5).
            for (key, kept) in state.stash where key.carriedBy == retired {
                guard writtenOpaque[StashSlot(recordID: key.recordID, rawKind: key.rawKind)] == kept else {
                    throw BandSyncError.retiredBandsNotJoined(retired)
                }
            }
            let own = try await self.transport.list(prefix: BandLocation.prefix(self.vaultID, device: self.deviceID))
            var listed: [String: Set<BandChangeToken>] = [:]
            for entry in own { listed[entry.name, default: []].insert(entry.token) }
            for index in 0..<state.bandCount {
                let name = BandLocation(vaultID: self.vaultID, device: self.deviceID, index: index).name
                guard let token = state.ownTokens[index], listed[name] == [token] else {
                    throw BandSyncError.ownBandsNotConfirmed
                }
            }
            let location = RetirementLocation(vaultID: self.vaultID, retired: retired, cleaner: self.deviceID)
            let payload = RetirementPayload(
                vaultID: self.vaultID, retired: retired, cleaner: self.deviceID, bandCount: state.bandCount,
                counters: (0..<state.bandCount).map { state.highWater[BandKey(device: retired, index: $0)] ?? 0 })
            let keyID = try await self.keyring.currentKeyID(vaultID: self.vaultID)
            let envelope = try await self.keyring.sealBand(
                payload.encoded(), context: location.envelopeContext(keyID: keyID))
            let signature = try await self.keyring.signBand(
                BandObject.signedMessage(name: location.name, envelope: envelope), author: self.deviceID)
            let bytes = BandObject(bandCount: state.bandCount, counter: 0, signature: signature, envelope: envelope)
                .serialized()
            do {
                try await self.transport.create(location.name, contents: bytes)
                report.uploadedBytes += bytes.count
            } catch BandTransportError.objectExists {
                // Written by an earlier clean-up of this device that stopped before deleting: it stands.
            }
            // Only what was checked: a band of the ID changed since (a revoked installation still writing, or A1) is
            // not deleted unread.
            let theirs = try await self.retiredTokens(retired)
            guard theirs == checked else { throw BandSyncError.retiredBandsNotJoined(retired) }
            for name in theirs.keys.sorted() {
                try await self.transport.delete(name)
                report.deleted.append(name)
            }
            self.forget(retired, in: &state)
            state.cleanedUp.insert(retired)
            try await self.stateStore.saveBandState(state)
            return report
        }
    }

    /// Every name listed under the retired ID's bands, with every token it is listed under.
    private func retiredTokens(_ retired: UUID) async throws -> [String: Set<BandChangeToken>] {
        var tokens: [String: Set<BandChangeToken>] = [:]
        for entry in try await transport.list(prefix: BandLocation.prefix(vaultID, device: retired))
        where BandLocation(name: entry.name)?.device == retired {
            tokens[entry.name, default: []].insert(entry.token)
        }
        return tokens
    }

    /// Every carried record the store holds, and every erasure this device knows: what a clean-up's bands must hold.
    private func joinedState(_ state: BandSyncState) async throws -> (
        rows: [RecordKey: StoredRecord], erasures: [RecordKey: Erasure]
    ) {
        var rows: [RecordKey: StoredRecord] = [:]
        for kind in configuration.schemaVersions.keys {
            for row in try await store.records(in: vaultID, kind: kind) { rows[row.key] = row }
        }
        return (rows, state.erasures.filter { configuration.schemaVersions[$0.key.kind] != nil })
    }

    /// Whether the bands written hold everything joined, byte for byte: every row the store holds, and every erasure
    /// this device knows (review finding NEW-1). Neither a later version nor an erasure is taken for a row: a version
    /// carried on in its place (review finding N2) was written because the two could not be joined, so it need not
    /// hold it.
    static func holds(
        _ written: [RecordKey: BandRecord],
        everything joined: (rows: [RecordKey: StoredRecord], erasures: [RecordKey: Erasure])
    ) -> Bool {
        joined.rows.allSatisfy { written[$0.key]?.row == $0.value }
            && joined.erasures.allSatisfy { written[$0.key]?.erasure == $0.value }
    }

    /// Whether a retired band listed at a token this device did not accept adds nothing to what it holds (review
    /// finding NEW-4): every copy under the name, read whole, passes the band's checks that need no author (container,
    /// kind and context, the AEAD, the payload's location), and joining it would change no row and no erasure, and every
    /// record it passes over is kept here, byte for byte, as that device's. Nothing is joined or kept: decision 3 accepts
    /// nothing new of a revoked ID. Its signature is not asked for, since a revoked device's never verifies, and is not
    /// needed: a band that adds nothing loses nothing when deleted, whoever wrote it. Anything else, a copy that does not
    /// open included, keeps the clean-up waiting.
    private func addsNothing(_ name: String, state: BandSyncState) async throws -> Bool {
        guard let location = BandLocation(name: name), location.vaultID == vaultID, location.index < state.bandCount
        else { return false }
        let fetched: BandFetch?
        do {
            fetched = try await transport.fetch(
                name, maximumLength: configuration.maximumBandLength, maximumCopies: configuration.maximumCopiesPerBand)
        } catch let error as SyncTransportError where !error.stopsSync {
            return false
        }
        // Every copy, or none: a copy left unread could hold anything. The token it was read at need not be checked
        // here: deletion lists the names again and goes ahead only at the tokens of the first listing.
        guard let fetched, fetched.omitted == 0 else { return false }
        var working = Working(erasures: state.erasures)
        for copy in Self.distinct(fetched.copies) {
            do {
                let object = try BandObject.parse(copy)
                let header = try EnvelopeHeader.parse(object.envelope, expecting: .syncBand).header
                guard object.bandCount == state.bandCount else { return false }
                let context = location.envelopeContext(
                    keyID: header.keyID, bandCount: object.bandCount, counter: object.counter)
                _ = try Envelope.parse(object.envelope, expecting: context)
                let opened = try await open(object, context: context, at: location, state: state)
                // A record's own checks (its context, band and ceiling) are not asked for either: they decide what is
                // accepted, and nothing here is; a record that fails them and would change nothing loses nothing.
                for record in opened.payload.records { try await join(record, into: &working, state: state) }
                for record in opened.payload.passedOverRecords {
                    let key = StashKey(recordID: record.recordID, rawKind: record.rawKind, carriedBy: location.device)
                    guard state.stash[key] == record else { return false }
                }
            } catch let error where Self.isFatal(error) {
                throw error
            } catch {
                return false
            }
        }
        return working.joinsThatChanged == 0
    }

    /// The state this engine holds now, for tests and phase 2's screens.
    public func currentState() async throws -> BandSyncState {
        try await loadState()
    }

    private func exclusively<T: Sendable>(_ body: () async throws -> T) async throws -> T {
        guard !running else { throw BandSyncError.syncInProgress }
        running = true
        defer { running = false }
        return try await body()
    }

    /// The stored state, with any deletion recorded and not known to be committed applied again (review finding 11):
    /// committed if the row is still the one read, done if the row is gone; a row written since keeps the erasure,
    /// which removes only what this device had seen.
    private func loadSettledState() async throws -> BandSyncState {
        var state = try await loadState()
        guard !state.pendingErasures.isEmpty else { return state }
        for (key, pending) in state.pendingErasures.sorted(by: { $0.key.recordID.precedes($1.key.recordID) }) {
            if let row = try await store.record(key), row.vaultID == vaultID, row.version == pending.rowVersion {
                do {
                    try await store.commit(StoreChange(conditionalDeletions: [key: row.version]))
                } catch RecordStoreError.versionConflict {
                    // Saved over between the read and the commit: as a save after the deletion, the erasure stays.
                }
            }
            state.pendingErasures[key] = nil
        }
        try await stateStore.saveBandState(state)
        return state
    }

    private func loadState() async throws -> BandSyncState {
        guard let state = try await stateStore.loadBandState(vaultID: vaultID) else {
            return BandSyncState(vaultID: vaultID, bandCount: configuration.bandCount)
        }
        guard state.bandCount == configuration.bandCount else {
            throw BandSyncError.bandCountChanged(stored: state.bandCount, configured: configuration.bandCount)
        }
        return state
    }

    // MARK: - Assignment

    /// A record's band under `keyID` (ADR 0011, "Bands"), through the keyring, which alone holds the band key.
    func band(of recordID: UUID, keyID: UUID) async throws -> Int {
        let key = DigestKey(recordID: recordID, keyID: keyID)
        if let digest = digests[key] { return BandFormat.band(ofDigest: digest, bandCount: configuration.bandCount) }
        let digest = try await keyring.bandDigest(of: recordID, vaultID: vaultID, keyID: keyID)
        digests[key] = digest
        return BandFormat.band(ofDigest: digest, bandCount: configuration.bandCount)
    }

    // MARK: - Pull

    private func pull(state: inout BandSyncState) async throws -> BandSyncReport {
        var report = BandSyncReport()
        let retired = await keyring.retiredAuthors(vaultID: vaultID)
        // What was refused for its bytes is looked at again once what it was checked against has changed.
        let epoch = await verificationEpoch()
        if state.refusalEpoch != epoch {
            state.refused = [:]
            state.refusalEpoch = epoch
        }
        let listing = try await transport.list(prefix: SyncObjectLocation.vaultPrefix(vaultID))
        report.listed = listing.count
        // A name listed twice with different tokens is fetched: the token cannot be trusted to say it has not moved.
        var tokens: [String: BandChangeToken?] = [:]
        for entry in listing {
            if let existing = tokens[entry.name], existing != entry.token {
                tokens[entry.name] = .some(nil)
            } else if tokens[entry.name] == nil {
                tokens[entry.name] = .some(entry.token)
            }
        }
        var bands: [(BandLocation, BandChangeToken?)] = []
        var retirements: [(RetirementLocation, BandChangeToken?)] = []
        for (name, token) in tokens {
            if let location = BandLocation(name: name), location.vaultID == vaultID {
                bands.append((location, token))
            } else if let location = RetirementLocation(name: name), location.vaultID == vaultID {
                retirements.append((location, token))
            }
        }
        bands.sort { $0.0.name < $1.0.name }
        retirements.sort { $0.0.name < $1.0.name }

        // The hand-on (ADR 0011, decision 3): a device that has stopped being accepted had its content joined here;
        // this device writes again each own band that holds what it brought, so a device joining later finds it. Before
        // any retirement record is acted on, whatever its counters say: they are the cleaner's word, and an equal
        // counter need not mean equal content (review finding 10).
        for device in retired.subtracting(state.handedOn) where device != deviceID {
            for index in 0..<state.bandCount where state.carrying.contains(BandKey(device: device, index: index)) {
                state.dirtyBands.insert(index)
            }
            state.handedOn.insert(device)
        }

        try await joinLearnedKinds(state: &state, report: &report)
        try await processRetirements(retirements, retired: retired, state: &state, report: &report)

        let candidates = bands.filter { location, token in
            guard location.index < state.bandCount else { return false }
            if state.cleanedUp.contains(location.device) || retired.contains(location.device) { return false }
            if let token, state.accepted[location.name] == token || state.refused[location.name] == token {
                return false
            }
            return true
        }
        try await fetchAndJoin(candidates, state: &state, report: &report)
        noteWithholding(bands.map(\.0), retired: retired, state: &state, report: &report)
        report.retiredHeldAside = Set(state.quarantine.map(\.carriedBy)).intersection(retired).sorted {
            $0.precedes($1)
        }
        try await stateStore.saveBandState(state)
        return report
    }

    /// Joins what the stash kept of a kind this device now carries (review finding NEW-2: a version that learns the kind
    /// keeps the stash of the version before), through the path every record of a band takes: its own context and
    /// U5's bounds, opening, the merge, one commit conditional on the rows read. A record joined, or refused for its
    /// bytes and kept aside in the quarantine with its carrier, leaves the stash; one refused for a reason of this
    /// device's own (a merge that failed, a version out of reach, the vault locked) stays there and is tried again at
    /// the next pull. So a kind is never both in the store and in the stash for long, and the stash's entries of
    /// a kind this device carries are never written on (`opaqueContents`). Every carrier's entries are joined, a live
    /// device's included, which stands in for fetching its bands again: what the stash dropped when it was full is
    /// not (`stashDropped`).
    private func joinLearnedKinds(state: inout BandSyncState, report: inout BandSyncReport) async throws {
        let learned = state.stash.filter { key, _ in carriedKind(key.rawKind) != nil }.sorted {
            ($0.key.recordID.uuidString, $0.key.rawKind, $0.key.carriedBy.uuidString)
                < ($1.key.recordID.uuidString, $1.key.rawKind, $1.key.carriedBy.uuidString)
        }
        guard !learned.isEmpty else { return }
        let currentKey = try? await keyring.currentKeyID(vaultID: vaultID)
        let highWater = try await vaultHighWater(state)
        var next = state
        var working = Working(erasures: state.erasures)
        for (key, kept) in learned {
            let name = "stash/" + key.carriedBy.uuidString
            guard let kind = carriedKind(key.rawKind),
                let record = try? BandPayload.record(kept, kind: kind, vaultID: vaultID)
            else { continue }
            let before = working
            do {
                let version = try checkRecord(record)
                let (ceiling, overflow) = highWater.addingReportingOverflow(configuration.maximumVersionJump)
                guard highWater == 0 || overflow || version <= ceiling else {
                    throw BandRejectionReason.versionOutOfReach(key.recordID)
                }
                try await join(record, into: &working, state: next)
                next.stash[key] = nil
            } catch let error where Self.defers(error) {
                working = before
                if case SyncKeyringError.locked = error {
                    report.locked = true
                    break
                }
            } catch let error where Self.isFatal(error) {
                throw error
            } catch {
                working = before
                report.recordsRefused.append(BandRejection(name: name, reason: Self.reason(error)))
                if Self.isIntrinsic(error) {
                    keepAside(record, carriedBy: key.carriedBy, state: &next, report: &report)
                    next.stash[key] = nil
                }
            }
        }
        guard try await commit(working, report: &report) else { return }
        try await settle(working, into: &next, currentKey: currentKey)
        state = next
        try await stateStore.saveBandState(state)
    }

    /// The kind of `rawKind` if this device carries it.
    private func carriedKind(_ rawKind: UInt8) -> EnvelopeKind? {
        EnvelopeKind(rawValue: rawKind).flatMap { configuration.schemaVersions[$0] != nil ? $0 : nil }
    }

    /// Reports what the listing lacks (ADR 0011, "Withholding"): every band of a device this reader has accepted a
    /// band of is expected, since an enrolled device always has all N; a band below the floor its device's later bands
    /// set is frozen. Missing own bands are written again (A1 deleted them, open question 4), unless none is listed,
    /// which looks like a reset and is left to the person.
    private func noteWithholding(
        _ listed: [BandLocation], retired: Set<UUID>, state: inout BandSyncState, report: inout BandSyncReport
    ) {
        let present = Set(listed.map { BandKey(device: $0.device, index: $0.index) })
        // Only a device this reader has accepted a band of, and itself once enrolled: a name in the listing alone is
        // anyone's to create, so it makes no device expected (review finding 13).
        var devices = Set(state.highWater.keys.map(\.device))
        if state.enrolled { devices.insert(deviceID) }
        for device in devices.sorted(by: { $0.precedes($1) }) {
            guard !retired.contains(device), !state.cleanedUp.contains(device) else { continue }
            if device == deviceID, !state.enrolled { continue }
            let mine = (0..<state.bandCount).map { BandKey(device: device, index: $0) }
            let absent = mine.filter { !present.contains($0) }
            if device == deviceID, absent.count < state.bandCount {
                state.dirtyBands.formUnion(absent.map(\.index))
            }
            report.missing += absent.map { BandLocation(vaultID: vaultID, device: device, index: $0.index) }
            for key in mine where present.contains(key) {
                if let floor = state.floors[key], floor > (state.highWater[key] ?? 0) {
                    report.frozen.append(BandLocation(vaultID: vaultID, device: device, index: key.index))
                }
            }
        }
    }

    private func forget(_ device: UUID, in state: inout BandSyncState) {
        for index in 0..<state.bandCount {
            let key = BandKey(device: device, index: index)
            state.highWater[key] = nil
            state.floors[key] = nil
            state.carrying.remove(key)
            let name = BandLocation(vaultID: vaultID, device: device, index: index).name
            state.accepted[name] = nil
            state.refused[name] = nil
        }
    }

    /// What a band is checked against (`BandSyncState.refusalEpoch`): the keyring's verification epoch, the band
    /// format, and each kind this device carries with its schema version.
    private func verificationEpoch() async -> [UInt8] {
        var epoch = await keyring.verificationEpoch(vaultID: vaultID)
        epoch += [0xFE, BandFormat.version]
        for (kind, version) in configuration.schemaVersions.sorted(by: { $0.key.rawValue < $1.key.rawValue }) {
            epoch += [kind.rawValue] + SyncPayload.littleEndian(version)
        }
        return epoch
    }

    /// Remembers what became of a name whose bytes were all read: accepted, refused for its bytes (kept until its
    /// token or the epoch moves), or neither, where a refusal was the reader's own and the next sync looks again.
    private func remember(
        _ name: String, token: BandChangeToken, outcome: Outcome, state: inout BandSyncState
    ) {
        switch outcome {
        case .accepted:
            state.accepted[name] = token
            state.refused[name] = nil
        case .refusedForItsBytes:
            state.accepted[name] = nil
            state.refused[name] = token
        case .retry:
            state.accepted[name] = nil
            state.refused[name] = nil
        }
    }

    /// What became of a name this sync read (review finding 2).
    private enum Outcome {
        case accepted
        case refusedForItsBytes
        case retry

        /// The outcome of a name after a failure: a failure of the reader's own outweighs one of the bytes.
        mutating func note(_ error: any Error) {
            if BandSyncEngine.isIntrinsic(error) {
                if self == .accepted { self = .refusedForItsBytes }
            } else {
                self = .retry
            }
        }
    }

    private func processRetirements(
        _ retirements: [(RetirementLocation, BandChangeToken?)], retired: Set<UUID>, state: inout BandSyncState,
        report: inout BandSyncReport
    ) async throws {
        for (location, token) in retirements where !state.cleanedUp.contains(location.retired) {
            if let token, state.accepted[location.name] == token || state.refused[location.name] == token { continue }
            // One object the transport cannot serve costs that object alone, as a band's does (`fetchAndJoin`) and as
            // an object's does in the log engine: anyone who can create a file under `retired/` could otherwise stop
            // every sync of the vault, own publishing included (review finding 4).
            let fetched: BandFetch?
            do {
                fetched = try await transport.fetch(
                    location.name, maximumLength: 1 << 20, maximumCopies: configuration.maximumCopiesPerBand)
            } catch let error as SyncTransportError where !error.stopsSync {
                report.deferred.append(location.name)
                continue
            }
            guard let fetched else { continue }
            report.fetched += 1
            var payload: RetirementPayload?
            var outcome = Outcome.accepted
            for copy in Self.distinct(fetched.copies) {
                do {
                    let object = try BandObject.parse(copy)
                    let header = try EnvelopeHeader.parse(object.envelope, expecting: .syncRetirement).header
                    let context = location.envelopeContext(keyID: header.keyID)
                    _ = try Envelope.parse(object.envelope, expecting: context)
                    report.verified += 1
                    try await keyring.verifyBand(
                        object.signature,
                        over: BandObject.signedMessage(name: location.name, envelope: object.envelope),
                        author: location.cleaner, vaultID: vaultID)
                    let plaintext = try await keyring.openBand(object.envelope, context: context)
                    report.opened += 1
                    let parsed = try RetirementPayload.parse(plaintext)
                    // The container's counter is outside the signature; a retirement record's is fixed at 0, so the
                    // record has one encoding (review finding 17).
                    guard parsed.location == location, parsed.bandCount == state.bandCount,
                        object.bandCount == state.bandCount, object.counter == 0
                    else { throw BandRejectionReason.locationMismatch }
                    payload = parsed
                    break
                } catch let error where Self.defers(error) {
                    if case SyncKeyringError.locked = error { report.locked = true }
                    report.deferred.append(location.name)
                    break
                } catch {
                    outcome.note(error)
                    report.rejected.append(BandRejection(name: location.name, reason: Self.reason(error)))
                    if Self.isLaterFormat(error) { report.requiresNewerVersion = true }
                }
            }
            guard let payload else {
                if !report.deferred.contains(location.name) {
                    remember(location.name, token: fetched.token, outcome: outcome, state: &state)
                }
                continue
            }
            // Acted on only once this device's own registry shows the ID revoked; held until then, and looked at again
            // only when its token or the registry moves (the epoch covers the revoked devices, review finding 14).
            guard retired.contains(payload.retired) else {
                report.retirementsHeld.append(payload.retired)
                remember(location.name, token: fetched.token, outcome: .refusedForItsBytes, state: &state)
                continue
            }
            // What this device accepted of the retired ID was handed on above, in this pull or an earlier one (a revoked
            // device's bands are fetched no more), so it may forget it now. The record's counters decide nothing.
            forget(payload.retired, in: &state)
            state.cleanedUp.insert(payload.retired)
            remember(location.name, token: fetched.token, outcome: .accepted, state: &state)
            report.retired.append(payload.retired)
        }
    }

    // MARK: - Checking and joining bands

    /// One verified copy of a band, opened and parsed.
    private struct OpenedBand {
        var location: BandLocation
        var keyID: UUID
        var payload: BandPayload
    }

    /// The join in progress: rows and erasures as the bands make them, applied to the store in one commit.
    private struct Working {
        var original: [RecordKey: StoredRecord?] = [:]
        var rows: [RecordKey: StoredRecord?] = [:]
        var erasures: [RecordKey: Erasure]
        var ownWrites: Set<RecordKey> = []
        var mergeWrites: Set<RecordKey> = []
        var changed: Set<RecordKey> = []
        /// How many joins changed a row or an erasure: what tells a copy that added something from one that did not.
        var joinsThatChanged = 0
    }

    /// A record kept aside for now as beyond the jump bound, tried again once the rest of the pull is joined.
    private struct OutOfReach {
        var name: String
        var carriedBy: UUID
        var record: BandRecord
        var version: UInt64
    }

    /// A band whose token waits on its out-of-reach records: remembered once they are all joined, or refused for
    /// their bytes.
    private struct AwaitingRetry {
        var token: BandChangeToken
        var outcome: Outcome
    }

    /// Fetches, checks and joins `bands`, committing each band's join alone, conditionally on the rows it read (review
    /// finding 15): a save that lands meanwhile costs the band whose join it touched, which is fetched again next time,
    /// and nothing else. Every copy of a name is checked alone; one that fails a check of the band itself is ignored
    /// whole and changes nothing (P6). A record that fails one of its own (its context, its band, opening, U5's
    /// ceiling and jump, the merge) is kept aside alone and the rest of its copy is joined, since the copy's signature
    /// and AEAD vouch for every other record in it (review finding 3). A name is looked at again when its token moves,
    /// when what it was checked against changes, or, after a refusal of the reader's own, at the next sync.
    ///
    /// Returns, for each own band it joined whole, the token of what it read (`nil` where the transport had nothing
    /// under the name): every copy read, none deferred, the join committed, and every record of it either joined or
    /// to be carried on as it was (`OwnBandRead`). That token is the only one a `put` of that band may name (P3; review
    /// findings 5, 6 and N2).
    @discardableResult
    private func fetchAndJoin(
        _ bands: [(BandLocation, BandChangeToken?)], state: inout BandSyncState, report: inout BandSyncReport
    ) async throws -> [Int: OwnBandRead] {
        var joinedWhole: [Int: OwnBandRead] = [:]
        var ownJoined: [Int: [BandRecord]] = [:]
        guard !bands.isEmpty else { return joinedWhole }
        let currentKey = try? await keyring.currentKeyID(vaultID: vaultID)
        // U5: what this device holds bounds how far a version may jump; a device that holds nothing of the vault takes
        // what it reads as its baseline (Z25), held to the ceiling alone.
        var highWater = try await vaultHighWater(state)
        let baseline = highWater == 0
        var outOfReach: [OutOfReach] = []
        var awaitingRetry: [String: AwaitingRetry] = [:]
        for (location, _) in bands {
            if report.locked { break }
            let fetched: BandFetch?
            do {
                fetched = try await transport.fetch(
                    location.name, maximumLength: configuration.maximumBandLength,
                    maximumCopies: configuration.maximumCopiesPerBand)
            } catch let error as SyncTransportError where !error.stopsSync {
                report.deferred.append(location.name)
                continue
            }
            guard let fetched else {
                // Nothing there to join: a write may name no token, and fails if something is there after all.
                if location.device == deviceID { joinedWhole[location.index] = OwnBandRead(token: nil) }
                continue
            }
            report.fetched += 1
            var next = state
            var working = Working(erasures: state.erasures)
            var deferred = false
            var outcome = Outcome.accepted
            var joinedCopies = 0
            var joinedRecords: [BandRecord] = []
            var bandHighest: UInt64 = 0
            var bandOutOfReach: [OutOfReach] = []
            var verified: [(BandObject, EnvelopeContext)] = []
            // An own band's records this device refused for a reason of its own, to be carried on as they are (N2).
            var carried: [RecordKey: BandRecord] = [:]
            var ownConflict = false
            // Signatures and everything that needs no key first, for every copy (§7.4).
            for copy in Self.distinct(fetched.copies) {
                do {
                    let object = try BandObject.parse(copy)
                    let header = try EnvelopeHeader.parse(object.envelope, expecting: .syncBand).header
                    guard object.bandCount == next.bandCount else {
                        throw BandFormatError.unsupportedBandCount(object.bandCount)
                    }
                    let context = location.envelopeContext(
                        keyID: header.keyID, bandCount: object.bandCount, counter: object.counter)
                    _ = try Envelope.parse(object.envelope, expecting: context)
                    report.verified += 1
                    try await keyring.verifyBand(
                        object.signature,
                        over: BandObject.signedMessage(name: location.name, envelope: object.envelope),
                        author: location.device, vaultID: vaultID)
                    verified.append((object, context))
                } catch let error where Self.defers(error) {
                    deferred = true
                    report.deferred.append(location.name)
                } catch {
                    outcome.note(error)
                    report.rejected.append(BandRejection(name: location.name, reason: Self.reason(error)))
                    if Self.isLaterFormat(error) { report.requiresNewerVersion = true }
                }
            }
            // Then, with the vault key, the AEAD and the payload, a copy at a time; then each record alone.
            copyLoop: for (object, context) in verified {
                let opened: OpenedBand
                do {
                    opened = try await open(object, context: context, at: location, state: next)
                } catch let error where Self.defers(error) {
                    deferred = true
                    report.deferred.append(location.name)
                    if case SyncKeyringError.locked = error {
                        report.locked = true
                        break copyLoop
                    }
                    continue copyLoop
                } catch let error where Self.isFatal(error) {
                    throw error
                } catch {
                    outcome.note(error)
                    report.rejected.append(BandRejection(name: location.name, reason: Self.reason(error)))
                    if Self.isLaterFormat(error) { report.requiresNewerVersion = true }
                    continue copyLoop
                }
                report.opened += 1
                let key = BandKey(device: location.device, index: location.index)
                if let mark = next.highWater[key], opened.payload.counter < mark {
                    report.rollbacks.append(location)
                }
                let changesBefore = working.joinsThatChanged
                for record in opened.payload.records {
                    let before = working
                    do {
                        let version = try checkRecord(record)
                        try await checkBand(of: record, at: location, keyID: opened.keyID)
                        let (ceiling, overflow) = highWater.addingReportingOverflow(configuration.maximumVersionJump)
                        guard baseline || overflow || version <= ceiling else {
                            // Kept aside now, so that a lock or a crash before the retry loses nothing of it.
                            bandOutOfReach.append(
                                OutOfReach(
                                    name: location.name, carriedBy: location.device, record: record, version: version))
                            keepAside(record, carriedBy: location.device, state: &next, report: &report)
                            continue
                        }
                        try await join(record, into: &working, state: next)
                        joinedRecords.append(record)
                        bandHighest = max(bandHighest, version)
                    } catch let error where Self.defers(error) {
                        working = before
                        deferred = true
                        report.deferred.append(location.name)
                        if case SyncKeyringError.locked = error {
                            report.locked = true
                            break copyLoop
                        }
                    } catch let error where Self.isFatal(error) {
                        throw error
                    } catch {
                        working = before
                        outcome.note(error)
                        refuse(
                            record, carriedBy: location.device, name: location.name, error, state: &next,
                            report: &report)
                        if location.device == deviceID, !Self.isIntrinsic(error) {
                            Self.carry(record, in: &carried, conflict: &ownConflict)
                        }
                    }
                }
                report.passedOver += opened.payload.passedOver
                var stashed = next.stash.keys.count(where: { $0.carriedBy == location.device })
                for record in opened.payload.passedOverRecords {
                    do {
                        try await keep(
                            record, from: location, keyID: opened.keyID, stashed: &stashed, state: &next,
                            report: &report)
                    } catch let error where Self.defers(error) {
                        deferred = true
                        report.deferred.append(location.name)
                        if case SyncKeyringError.locked = error {
                            report.locked = true
                            break copyLoop
                        }
                    } catch let error where Self.isFatal(error) {
                        throw error
                    } catch {
                        outcome.note(error)
                        report.recordsRefused.append(BandRejection(name: location.name, reason: Self.reason(error)))
                    }
                }
                joinedCopies += 1
                next.highWater[key] = max(next.highWater[key] ?? 0, opened.payload.counter)
                if !opened.payload.records.isEmpty || !opened.payload.passedOverRecords.isEmpty {
                    next.carrying.insert(key)
                }
                for (index, value) in opened.payload.counters.enumerated() where value > 0 {
                    let other = BandKey(device: location.device, index: index)
                    next.floors[other] = max(next.floors[other] ?? 0, value)
                }
                if location.device == deviceID {
                    // A copy of an own band: never reuse a counter. The band is written again only for what this
                    // device must carry on: a copy above the counter it last wrote there (a restore, or a write racing
                    // its own), or one whose join changed what it holds. A stale or replayed copy that adds nothing is
                    // A1's to serve, and costs no upload (review finding 16).
                    next.counter = max(next.counter, opened.payload.counter)
                    if opened.payload.counter > next.ownCounters[location.index]
                        || working.joinsThatChanged > changesBefore
                    {
                        next.dirtyBands.insert(location.index)
                    }
                }
            }
            // Commit this band's join, conditionally on every row it read; a save meanwhile costs this band alone.
            guard try await commit(working, report: &report) else { continue }
            report.joined += joinedCopies
            highWater = max(highWater, bandHighest)
            try await settle(working, into: &next, currentKey: currentKey)
            for record in joinedRecords {
                Self.release(supersededBy: record, carriedBy: location.device, in: &next)
            }
            if location.device == deviceID {
                // Own band: the next write replaces exactly what was read. A copy that failed is junk the next write
                // removes, but is no reason for one: A1 could plant junk at every sync (review finding 16). So is a copy
                // over the size limit, which this device never writes, though nobody can read it (review finding N3):
                // anything else left unread holds the write back. A record refused for a reason of this device's own is
                // carried on as it was, unless another copy's version of it was joined that neither holds the other:
                // two versions cannot share a slot, so the band waits (N2).
                if !deferred { next.ownTokens[location.index] = fetched.token }
                if fetched.oversized > 0 { report.ownCopiesOversized.append(location) }
                Self.settleCarried(&carried, against: joinedRecords, conflict: &ownConflict)
                if !deferred, fetched.omitted <= fetched.oversized, !ownConflict {
                    joinedWhole[location.index] = OwnBandRead(token: fetched.token, carried: carried)
                    ownJoined[location.index] = joinedRecords
                }
            }
            if !deferred {
                if bandOutOfReach.isEmpty {
                    remember(location.name, token: fetched.token, outcome: outcome, state: &next)
                } else {
                    remember(location.name, token: fetched.token, outcome: .retry, state: &next)
                    awaitingRetry[location.name] = AwaitingRetry(token: fetched.token, outcome: outcome)
                }
            }
            outOfReach += bandOutOfReach
            state = next
            try await stateStore.saveBandState(state)
        }
        let notJoined = try await retryOutOfReach(
            outOfReach, awaitingRetry: awaitingRetry, highWater: highWater, currentKey: currentKey, state: &state,
            report: &report)
        // What an own band held that stays out of reach, or that its retry refused for a reason of this device's own,
        // is carried on too, once it opens (decision 7: a version that does not open is never carried on).
        for (entry, intrinsic) in notJoined {
            guard !intrinsic, let location = BandLocation(name: entry.name), location.device == deviceID,
                var read = joinedWhole[location.index]
            else { continue }
            if let row = entry.record.row {
                do {
                    try await merger.admit(row)
                } catch let error where Self.isFatal(error) {
                    throw error
                } catch let error where Self.defers(error) {
                    joinedWhole[location.index] = nil
                    report.deferred.append(location.name)
                    continue
                } catch {
                    continue
                }
            }
            var conflict = false
            Self.carry(entry.record, in: &read.carried, conflict: &conflict)
            Self.settleCarried(&read.carried, against: ownJoined[location.index] ?? [], conflict: &conflict)
            joinedWhole[location.index] = conflict ? nil : read
        }
        // A row is held back only while a read of its band carries another version in its place (review finding
        // NEW-5): once a whole read carries none, the join that settled it may have kept the row as it was, which
        // dirties nothing, so the band is marked here and the row is written.
        if let currentKey, !state.heldBack.isEmpty {
            for key in state.heldBack.keys.sorted(by: BandPayload.order) {
                let index = try await band(of: key.recordID, keyID: currentKey)
                guard let read = joinedWhole[index], read.carried[key] == nil else { continue }
                state.heldBack[key] = nil
                state.dirtyBands.insert(index)
            }
            try await stateStore.saveBandState(state)
        }
        return joinedWhole
    }

    /// An own band as one attempt read it whole: the token a `put` may name, and the records it held that this device
    /// refused for a reason of its own (a merge that failed, an invalid merge result, a version out of reach), which
    /// the write carries on as they were so that no version the band held disappears from it (review finding N2).
    /// A record of a kind this device does not carry, by record and kind: one slot in a band.
    struct StashSlot: Hashable {
        var recordID: UUID
        var rawKind: UInt8
    }

    struct OwnBandRead {
        var token: BandChangeToken?
        var carried: [RecordKey: BandRecord] = [:]
    }

    /// Adds `record` to what an own band's write carries on; a second, different version of the same record cannot
    /// share its slot.
    static func carry(_ record: BandRecord, in carried: inout [RecordKey: BandRecord], conflict: inout Bool) {
        if let existing = carried[record.key], existing != record {
            if covers(record, existing) {
                carried[record.key] = record
            } else if !covers(existing, record) {
                conflict = true
            }
        } else {
            carried[record.key] = record
        }
    }

    /// Drops from `carried` what a version joined from another copy of the same band holds already (the owner's later
    /// band contains its earlier one), and finds a conflict where neither holds the other.
    static func settleCarried(
        _ carried: inout [RecordKey: BandRecord], against joined: [BandRecord], conflict: inout Bool
    ) {
        for record in joined {
            guard let kept = carried[record.key], kept != record else { continue }
            if covers(record, kept) {
                carried[record.key] = nil
            } else if !covers(kept, record) {
                conflict = true
            }
        }
    }

    /// Tries again, lowest version first, what this pull kept aside as beyond the jump bound, now that the rest is
    /// joined (U5, as the log engine's `retryOutOfReach`, Z25): bands are read in name order and a band in record-ID
    /// order, so a version can be met before the ones that bring this device within reach of it. One still out of reach
    /// stays aside, reported, and its band is fetched again at the next sync; a band whose every such record is joined
    /// now is remembered as it would have been.
    ///
    /// Returns what it did not join, each with whether the refusal was the bytes' own (`isIntrinsic`).
    @discardableResult
    private func retryOutOfReach(
        _ waiting: [OutOfReach], awaitingRetry: [String: AwaitingRetry], highWater initial: UInt64, currentKey: UUID?,
        state: inout BandSyncState, report: inout BandSyncReport
    ) async throws -> [(OutOfReach, intrinsic: Bool)] {
        guard !waiting.isEmpty, !report.locked else { return waiting.map { ($0, intrinsic: false) } }
        var notJoined: [(OutOfReach, intrinsic: Bool)] = []
        var highWater = initial
        var next = state
        var working = Working(erasures: state.erasures)
        var joined: [OutOfReach] = []
        var unresolved: Set<String> = []
        var outcomes = awaitingRetry.mapValues(\.outcome)
        let sorted = waiting.sorted {
            ($0.version, $0.name, $0.record.key.recordID.uuidString, $0.record.key.kind.rawValue)
                < ($1.version, $1.name, $1.record.key.recordID.uuidString, $1.record.key.kind.rawValue)
        }
        for (offset, entry) in sorted.enumerated() {
            let (ceiling, overflow) = highWater.addingReportingOverflow(configuration.maximumVersionJump)
            guard overflow || entry.version <= ceiling else {
                // Ascending: once one is out of reach, so is every one after it.
                for rest in sorted[offset...] {
                    unresolved.insert(rest.name)
                    notJoined.append((rest, intrinsic: false))
                    report.recordsRefused.append(
                        BandRejection(name: rest.name, reason: .versionOutOfReach(rest.record.key.recordID)))
                }
                break
            }
            let before = working
            do {
                try await join(entry.record, into: &working, state: next)
                highWater = max(highWater, entry.version)
                joined.append(entry)
            } catch let error where Self.defers(error) {
                working = before
                unresolved.insert(entry.name)
                notJoined.append((entry, intrinsic: false))
                if case SyncKeyringError.locked = error {
                    report.locked = true
                    for rest in sorted[(offset + 1)...] {
                        unresolved.insert(rest.name)
                        notJoined.append((rest, intrinsic: false))
                    }
                    break
                }
            } catch let error where Self.isFatal(error) {
                throw error
            } catch {
                working = before
                outcomes[entry.name, default: .accepted].note(error)
                refuse(entry.record, carriedBy: entry.carriedBy, name: entry.name, error, state: &next, report: &report)
                notJoined.append((entry, intrinsic: Self.isIntrinsic(error)))
            }
        }
        guard try await commit(working, report: &report) else { return waiting.map { ($0, intrinsic: false) } }
        try await settle(working, into: &next, currentKey: currentKey)
        for entry in joined {
            Self.release(supersededBy: entry.record, carriedBy: entry.carriedBy, in: &next)
        }
        for (name, awaiting) in awaitingRetry where !unresolved.contains(name) {
            remember(name, token: awaiting.token, outcome: outcomes[name] ?? .retry, state: &next)
        }
        state = next
        try await stateStore.saveBandState(state)
        return notJoined
    }

    /// The highest version this device holds in the vault, of a row or an erasure: what U5's jump is measured from.
    private func vaultHighWater(_ state: BandSyncState) async throws -> UInt64 {
        var highest = state.erasures.values.map(\.stamp.version).max() ?? 0
        for kind in configuration.schemaVersions.keys {
            highest = max(highest, try await store.records(in: vaultID, kind: kind).map(\.version).max() ?? 0)
        }
        return highest
    }

    /// Takes out of the quarantine every version of a record that one joined from the same carrier supersedes (review
    /// note I1): the same bytes, or a later version and erasure of the carrier's. A carrier's band is its joined state
    /// and contains the band it last wrote (P3: an owner joins its own band before writing it, carrying on even what
    /// it could not join, finding N2), so what it carried before is in what it carries now, and joined here. Without
    /// this a refused version stayed after the record moved on, and filled the carrier's share of the quarantine.
    static func release(supersededBy record: BandRecord, carriedBy carrier: UUID, in state: inout BandSyncState) {
        guard !state.quarantine.isEmpty else { return }
        state.quarantine = state.quarantine.filter {
            !($0.carriedBy == carrier && $0.record.key == record.key && covers(record, $0.record))
        }
    }

    /// Whether `newer`, from the carrier of `older`, holds everything `older` did by the carrier's word.
    static func covers(_ newer: BandRecord, _ older: BandRecord) -> Bool {
        if newer == older { return true }
        if let old = older.row {
            guard let new = newer.row, new == old || new.version > old.version else { return false }
        }
        if let old = older.erasure {
            guard let new = newer.erasure, new.stamp >= old.stamp else { return false }
        }
        return true
    }

    /// Keeps a passed-over record with the device whose band carried it (review finding N5), after the checks it can
    /// have without being read: U5's ceiling and its band. A carrier's later entry replaces its earlier one (its band is
    /// its joined state); between two copies of one version the order of their bytes decides, so every reader keeps the
    /// same one.
    private func keep(
        _ record: OpaqueBandRecord, from location: BandLocation, keyID: UUID, stashed: inout Int,
        state: inout BandSyncState, report: inout BandSyncReport
    ) async throws {
        guard record.version <= configuration.maximumVersion else {
            throw BandRejectionReason.versionAboveCeiling(record.recordID)
        }
        guard try await band(of: record.recordID, keyID: keyID) == location.index else {
            throw BandRejectionReason.wrongBand(record.recordID)
        }
        let key = StashKey(recordID: record.recordID, rawKind: record.rawKind, carriedBy: location.device)
        if let kept = state.stash[key] {
            if Self.later(record, than: kept) { state.stash[key] = record }
            return
        }
        guard stashed < configuration.maximumStashedPerDevice else {
            report.stashFull += 1
            state.stashDropped.insert(location.device)
            return
        }
        state.stash[key] = record
        stashed += 1
    }

    /// Whether `record` is a later entry than `kept`: a higher version, or the same version with greater bytes.
    static func later(_ record: OpaqueBandRecord, than kept: OpaqueBandRecord) -> Bool {
        if record.version != kept.version { return record.version > kept.version }
        return record.entry.lexicographicallyPrecedes(kept.entry) ? false : record.entry != kept.entry
    }

    /// What an own band writes on of the records it does not carry, by record and kind (review finding N5): the latest
    /// entry (`later`: the higher version, then the greater bytes) that this device's own band, or a device retired
    /// here or whose bands this device handed on or cleaned up, carried, so that the hand-on never writes on an earlier
    /// version over a retired device's later one (review finding NEW-3). A version of a kind this reader cannot open
    /// is taken to cover a lower one, as a write contains the version its writer read; one at the same version with
    /// other bytes is not, and the other entry stays in the stash, so a clean-up of its carrier refuses (it checks
    /// that what it wrote is exactly what the retired ID carried). A live device's records stay in its own bands (lazy
    /// writing). A kind this device carries is never written from the stash (review finding NEW-2): its records are in
    /// the store, and are written from there.
    func opaqueContents(of index: Int, keyID: UUID, state: BandSyncState) async throws -> [StashSlot: OpaqueBandRecord]
    {
        let retired = await keyring.retiredAuthors(vaultID: vaultID)
        var latest: [StashSlot: OpaqueBandRecord] = [:]
        for (key, record) in state.stash where carriedKind(key.rawKind) == nil {
            guard
                key.carriedBy == deviceID || retired.contains(key.carriedBy) || state.handedOn.contains(key.carriedBy)
                    || state.cleanedUp.contains(key.carriedBy)
            else { continue }
            let slot = StashSlot(recordID: key.recordID, rawKind: key.rawKind)
            if let other = latest[slot], !Self.later(record, than: other) { continue }
            latest[slot] = record
        }
        var contents: [StashSlot: OpaqueBandRecord] = [:]
        for (slot, record) in latest where try await band(of: slot.recordID, keyID: keyID) == index {
            contents[slot] = record
        }
        return contents
    }

    /// Keeps a record aside, with the device whose band carried it, unless the quarantine has no room for that device.
    private func keepAside(
        _ record: BandRecord, carriedBy device: UUID, state: inout BandSyncState, report: inout BandSyncReport
    ) {
        let entry = QuarantinedRecord(record: record, carriedBy: device)
        guard !state.quarantine.contains(entry) else { return }
        guard state.quarantine.filter({ $0.carriedBy == device }).count < configuration.maximumQuarantinedPerDevice
        else {
            report.quarantineFull += 1
            return
        }
        state.quarantine.insert(entry)
    }

    /// Refuses one record alone: reported, and kept aside.
    private func refuse(
        _ record: BandRecord, carriedBy device: UUID, name: String, _ error: any Error, state: inout BandSyncState,
        report: inout BandSyncReport
    ) {
        report.recordsRefused.append(BandRejection(name: name, reason: Self.reason(error)))
        keepAside(record, carriedBy: device, state: &state, report: &report)
    }

    /// Commits one band's join conditionally on every row it read. `false`, with `storeChanged` reported, when a row
    /// changed meanwhile (the person saved): nothing of the band is applied, and it is fetched again next time.
    private func commit(_ working: Working, report: inout BandSyncReport) async throws -> Bool {
        var change = StoreChange()
        for key in working.changed {
            let original = working.original[key] ?? nil
            let result = working.rows[key] ?? nil
            change.expectations[key] = original.map { .version($0.version) } ?? .absent
            if let result {
                if result != original { change.upserts.append(result) }
            } else if original != nil {
                change.deletions.append(key)
            }
        }
        if !change.upserts.isEmpty || !change.deletions.isEmpty {
            do {
                try await store.commit(change)
            } catch RecordStoreError.versionConflict {
                report.storeChanged = true
                return false
            }
        }
        report.applied += working.changed.count
        return true
    }

    /// What a committed join leaves in the state: its erasures, the bands its own writes mark, and the merge results
    /// it stored, which alone are no reason to write.
    private func settle(_ working: Working, into next: inout BandSyncState, currentKey: UUID?) async throws {
        next.erasures = working.erasures
        for key in working.ownWrites {
            if let currentKey {
                next.dirtyBands.insert(try await band(of: key.recordID, keyID: currentKey))
            } else {
                // No key to place it with: every band is written once one is resident.
                next.dirtyBands.formUnion(0..<next.bandCount)
            }
        }
        for key in working.mergeWrites.subtracting(working.ownWrites) {
            if let row = working.rows[key] ?? nil, row.deviceID == deviceID {
                next.mergeWritten[key] = RecordSeal(row)
            }
        }
    }

    /// Opens one verified copy: the AEAD, and the payload, which must say where it was found. Each record's own checks
    /// follow, one record at a time (`checkRecord`, `checkBand`).
    private func open(
        _ object: BandObject, context: EnvelopeContext, at location: BandLocation, state: BandSyncState
    ) async throws -> OpenedBand {
        let plaintext = try await keyring.openBand(object.envelope, context: context)
        let payload = try BandPayload.parse(plaintext, allowedKinds: Set(configuration.schemaVersions.keys))
        guard payload.location == location, payload.bandCount == object.bandCount, payload.counter == object.counter,
            payload.counters.count == payload.bandCount, payload.counters[location.index] == payload.counter
        else { throw BandRejectionReason.locationMismatch }
        return OpenedBand(location: location, keyID: context.keyID, payload: payload)
    }

    /// A record's own checks that need no key: its envelope's context against its entry (a swap inside a signed band),
    /// and U5's ceiling on its version and its erasure's stamp. Returns the highest version it names.
    private func checkRecord(_ record: BandRecord) throws -> UInt64 {
        if let row = record.row {
            let recordContext = EnvelopeContext(
                recordID: row.recordID, vaultID: vaultID, schemaVersion: configuration.schemaVersions[row.kind]!,
                kind: row.kind, keyID: row.keyID, recordVersion: row.version)
            do {
                _ = try Envelope.parse(
                    row.envelope, expecting: recordContext, maximumLength: SyncPayload.maximumEntryEnvelopeLength)
            } catch {
                throw BandRejectionReason.recordContextMismatch(row.recordID)
            }
        }
        let version = max(record.row?.version ?? 0, record.erasure?.stamp.version ?? 0)
        guard version <= configuration.maximumVersion else {
            throw BandRejectionReason.versionAboveCeiling(record.key.recordID)
        }
        return version
    }

    /// A record must fall in the band it was found in, under the key that seals the band.
    private func checkBand(of record: BandRecord, at location: BandLocation, keyID: UUID) async throws {
        guard try await band(of: record.key.recordID, keyID: keyID) == location.index else {
            throw BandRejectionReason.wrongBand(record.key.recordID)
        }
    }

    /// Joins one record's state from a band into the join in progress (ADR 0011, "Deletions"; docs/10 §5): the
    /// erasures join first; the band's version is settled against them; the local version is settled again if they
    /// grew; then the two versions merge.
    private func join(_ record: BandRecord, into working: inout Working, state: BandSyncState) async throws {
        let key = record.key
        if working.rows[key] == nil {
            let row = try await store.record(key)
            let local = row.flatMap { $0.vaultID == vaultID ? $0 : nil }
            working.original[key] = .some(local)
            working.rows[key] = .some(local)
            // An own write not yet published, read now: its band is written whatever the merge makes of the row.
            if let local, isUnpublishedOwnWrite(local, state: state) {
                working.ownWrites.insert(key)
            }
        }
        let local = working.rows[key] ?? nil
        // Every version is opened on arrival unless this device holds exactly those bytes, so that one which does not
        // open is never stored and never carried on in a band of this device's (review finding 3).
        if let row = record.row, row != local {
            do {
                try await merger.admit(row)
            } catch let error where Self.isFatal(error) || Self.defers(error) {
                throw error
            } catch {
                throw BandRejectionReason.recordDoesNotOpen(key.recordID)
            }
        }
        var erasure = working.erasures[key]
        var erasureGrew = false
        if let remote = record.erasure {
            let joined = try await joined(erasure, remote, kind: key.kind)
            if joined != erasure {
                erasure = joined
                erasureGrew = true
            }
        }
        var remoteRow = record.row
        if let erasure, let row = remoteRow {
            switch try await resolve(erasure, of: row) {
            case .erase: remoteRow = nil
            case .keep: break
            case .replace(let kept):
                try check(kept, replacing: [row], erasure: erasure)
                remoteRow = kept
                working.ownWrites.insert(key)
            }
        }
        var localRow = local
        if erasureGrew, let erasure, let row = localRow {
            switch try await resolve(erasure, of: row) {
            case .erase: localRow = nil
            case .keep: break
            case .replace(let kept):
                try check(kept, replacing: [row], erasure: erasure)
                localRow = kept
                working.ownWrites.insert(key)
            }
        }
        var result: StoredRecord?
        switch (localRow, remoteRow) {
        case (nil, nil):
            result = nil
        case (nil, let remote?):
            result = remote
        case (let mine?, nil):
            result = mine
        case (let mine?, let remote?):
            if mine == remote {
                result = mine
            } else {
                switch try await mergeOrFail(local: mine, remote: remote) {
                case .keepLocal:
                    result = mine
                case .adoptRemote:
                    guard remote.version > mine.version else {
                        throw BandRejectionReason.invalidMergeResult(key.recordID)
                    }
                    result = remote
                case .replace(let merged):
                    try check(merged, replacing: [mine, remote], erasure: nil)
                    result = merged
                    working.mergeWrites.insert(key)
                }
            }
        }
        if result != local || erasure != working.erasures[key] {
            working.changed.insert(key)
            working.joinsThatChanged += 1
        }
        working.rows[key] = .some(result)
        working.erasures[key] = erasure
    }

    /// The merger's judgement of a version against an erasure; a failure that is not storage or the keys is the
    /// merger's, the reader's own (`mergeFailed`).
    private func resolve(_ erasure: Erasure, of row: StoredRecord) async throws -> ErasureDecision {
        do {
            return try await merger.resolveErasure(erasure.summary, of: row, above: erasure.stamp.version)
        } catch let error where Self.isFatal(error) || Self.defers(error) {
            throw error
        } catch {
            throw BandRejectionReason.mergeFailed(row.recordID)
        }
    }

    private func mergeOrFail(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
        do {
            return try await merger.merge(local: local, remote: remote)
        } catch let error where Self.isFatal(error) || Self.defers(error) {
            throw error
        } catch {
            throw BandRejectionReason.mergeFailed(remote.recordID)
        }
    }

    /// A version the merger wrote must be of the same record and vault, by this device, above what it replaces, and
    /// within U5's ceiling.
    private func check(_ row: StoredRecord, replacing: [StoredRecord], erasure: Erasure?) throws {
        let first = replacing[0]
        let floor = max(replacing.map(\.version).max() ?? 0, erasure?.stamp.version ?? 0)
        guard row.recordID == first.recordID, row.kind == first.kind, row.vaultID == vaultID,
            row.deviceID == deviceID, row.version > floor, row.version <= configuration.maximumVersion
        else { throw BandRejectionReason.invalidMergeResult(first.recordID) }
    }

    /// The join of two erasures of one record (`RecordMerger.joinErasureSummaries`), stamped with the later stamp; a
    /// join too large for a band keeps the later erasure, which erases no more than the join would.
    private func joined(_ first: Erasure?, _ second: Erasure, kind: EnvelopeKind) async throws -> Erasure {
        guard let first else { return second }
        if first == second { return first }
        let stamp = max(first.stamp, second.stamp)
        do {
            return Erasure(
                stamp: stamp, summary: try await merger.joinErasureSummaries(first.summary, second.summary, kind: kind))
        } catch let error where Self.isFatal(error) || Self.defers(error) {
            throw error
        } catch {
            return first.stamp >= second.stamp ? first : second
        }
    }

    /// A row this device wrote that its bands do not carry yet, and that is not a merge result it merely stored, nor a
    /// write held back behind a version its band carries on (`BandSyncState.heldBack`).
    private func isUnpublishedOwnWrite(_ row: StoredRecord, state: BandSyncState) -> Bool {
        guard row.deviceID == deviceID else { return false }
        let seal = RecordSeal(row)
        return state.published[row.key] != seal && state.mergeWritten[row.key] != seal
            && state.heldBack[row.key] != seal
    }

    // MARK: - Publish

    private func publish(state: inout BandSyncState) async throws -> BandSyncReport {
        var written: [RecordKey: BandRecord] = [:]
        var writtenOpaque: [StashSlot: OpaqueBandRecord] = [:]
        return try await publish(state: &state, written: &written, writtenOpaque: &writtenOpaque)
    }

    /// Publishes, and adds to `written` and `writtenOpaque` every record of every band it wrote, as written.
    private func publish(
        state: inout BandSyncState, written: inout [RecordKey: BandRecord],
        writtenOpaque: inout [StashSlot: OpaqueBandRecord]
    ) async throws -> BandSyncReport {
        var report = BandSyncReport()
        if state.enrolled {
            let own = try await transport.list(prefix: BandLocation.prefix(vaultID, device: deviceID))
            if !own.contains(where: { BandLocation(name: $0.name)?.device == deviceID }) {
                throw BandSyncError.resetSuspected
            }
        }
        let keyID: UUID
        do {
            keyID = try await keyring.currentKeyID(vaultID: vaultID)
        } catch SyncKeyringError.locked {
            report.locked = true
            return report
        }
        // An own write not yet published marks its band.
        for kind in configuration.schemaVersions.keys {
            for row in try await store.records(in: vaultID, kind: kind) where isUnpublishedOwnWrite(row, state: state) {
                state.dirtyBands.insert(try await band(of: row.recordID, keyID: keyID))
            }
        }
        if !state.enrolled { state.dirtyBands = Set(0..<state.bandCount) }

        for index in state.dirtyBands.sorted() {
            let location = BandLocation(vaultID: vaultID, device: deviceID, index: index)
            var attempts = 0
            while attempts < configuration.maximumPutAttempts {
                attempts += 1
                // Before rewriting a band, join every copy of it on the transport: this device may hold less than its
                // band does (a rolled-back store, a restore over itself), and the new band must contain the old one.
                var joinReport = BandSyncReport()
                let joined = try await fetchAndJoin([(location, nil)], state: &state, report: &joinReport)
                report.absorb(joinReport)
                if joinReport.locked || joinReport.storeChanged { return report }
                // Only over what this attempt read and joined whole: a band with copies left unread, deferred, or
                // whose fetch failed or was withheld waits, dirty and reported, for a sync that can (P3).
                guard let read = joined[index] else {
                    report.ownBandsNotJoined.append(location)
                    break
                }
                // What the band held that this device could not join is carried on as it was (review finding N2): the
                // store's version of such a record waits, held back, for a join that succeeds.
                var byKey = try await contents(of: index, keyID: keyID, state: state)
                var heldBack: [RecordKey: StoredRecord] = [:]
                for (key, kept) in read.carried.sorted(by: { BandPayload.order($0.key, $1.key) }) {
                    let current = byKey[key]
                    var erasure = current?.erasure
                    if let theirs = kept.erasure { erasure = try await self.joined(erasure, theirs, kind: key.kind) }
                    byKey[key] = BandRecord(key: key, row: kept.row, erasure: erasure)
                    if let row = current?.row, row != kept.row { heldBack[key] = row }
                }
                let records = Array(byKey.values)
                let opaque = try await opaqueContents(of: index, keyID: keyID, state: state)
                let (counter, overflow) = state.counter.addingReportingOverflow(1)
                guard !overflow else { throw BandSyncError.counterExhausted }
                // The counter is reserved before the upload, so a crash never reuses it.
                state.counter = counter
                try await stateStore.saveBandState(state)
                var counters = state.ownCounters
                counters[index] = counter
                let payload = BandPayload(
                    vaultID: vaultID, device: deviceID, index: index, bandCount: state.bandCount, counter: counter,
                    counters: counters, records: records,
                    passedOverRecords: Array(opaque.values))
                let context = location.envelopeContext(keyID: keyID, bandCount: state.bandCount, counter: counter)
                // Never a band with two entries for one record and kind, which every reader refuses whole (review
                // finding NEW-2): left dirty and reported. The counter reserved stays used.
                let plaintext: [UInt8]
                do {
                    plaintext = try payload.encoded()
                } catch {
                    report.ownBandsNotCanonical.append(location)
                    break
                }
                let envelope: [UInt8]
                let signature: [UInt8]
                do {
                    envelope = try await keyring.sealBand(plaintext, context: context)
                    signature = try await keyring.signBand(
                        BandObject.signedMessage(name: location.name, envelope: envelope), author: deviceID)
                } catch SyncKeyringError.locked {
                    report.locked = true
                    return report
                }
                let bytes = BandObject(
                    bandCount: state.bandCount, counter: counter, signature: signature, envelope: envelope
                ).serialized()
                // Never above the limit, so that a copy of an own band above it is provably not this device's (review
                // finding N3). The counter reserved stays used.
                guard bytes.count <= configuration.maximumBandLength else {
                    report.ownBandsTooLarge.append(location)
                    break
                }
                do {
                    let token = try await transport.put(location.name, contents: bytes, expecting: read.token)
                    state.ownTokens[index] = token
                    state.ownCounters[index] = counter
                    // A band that carries on what this device could not join is fetched again at the next sync, as a
                    // band refused for a reason of the reader's own is, so that a join that succeeds later ends the wait.
                    state.accepted[location.name] = read.carried.isEmpty ? token : nil
                    let key = BandKey(device: deviceID, index: index)
                    state.highWater[key] = max(state.highWater[key] ?? 0, counter)
                    for record in records {
                        if let row = record.row { state.published[record.key] = RecordSeal(row) }
                        state.heldBack[record.key] = heldBack[record.key].map(RecordSeal.init)
                        written[record.key] = record
                    }
                    writtenOpaque.merge(opaque) { _, new in new }
                    report.ownWritesHeldBack += heldBack.filter { $0.value.deviceID == deviceID }.keys.sorted(
                        by: BandPayload.order)
                    state.dirtyBands.remove(index)
                    report.bandsWritten.append(index)
                    report.uploadedBytes += bytes.count
                    try await stateStore.saveBandState(state)
                    break
                } catch BandTransportError.changedSinceLastRead {
                    // Not an error to recover from: fetch what is there, join it, and write again (ADR 0011,
                    // "Transports", CloudKit). Every save is a join, so any order of them gives the same state.
                    report.lostCompareAndSwap += 1
                    state.ownTokens[index] = nil
                }
            }
        }
        if !state.enrolled, state.ownCounters.allSatisfy({ $0 > 0 }) {
            state.enrolled = true
            try await stateStore.saveBandState(state)
        }
        return report
    }

    /// Band `index` as this device holds it now: every row and erasure of a carried kind whose record falls in it.
    private func contents(of index: Int, keyID: UUID, state: BandSyncState) async throws -> [RecordKey: BandRecord] {
        var records: [RecordKey: BandRecord] = [:]
        for kind in configuration.schemaVersions.keys {
            for row in try await store.records(in: vaultID, kind: kind)
            where try await band(of: row.recordID, keyID: keyID) == index {
                records[row.key] = BandRecord(key: row.key, row: row, erasure: nil)
            }
        }
        for (key, erasure) in state.erasures where configuration.schemaVersions[key.kind] != nil {
            if try await band(of: key.recordID, keyID: keyID) == index {
                records[key, default: BandRecord(key: key, row: nil, erasure: nil)].erasure = erasure
            }
        }
        return records
    }

    // MARK: - Errors

    /// Errors that end the sync where it stands: local storage, and a transport that cannot be used now.
    static func isFatal(_ error: any Error) -> Bool {
        if error is RecordStoreError { return true }
        if let error = error as? SyncTransportError { return error.stopsSync }
        if error is BandSyncError { return true }
        return false
    }

    /// Errors that leave a band for a later sync rather than failing it: the vault locked, or a key not held yet.
    static func defers(_ error: any Error) -> Bool {
        switch error as? SyncKeyringError {
        case .locked?, .unknownKey?, .trustedKeyUnavailable?: return true
        default: return false
        }
    }

    /// Failures that are the same for this reader at every sync until its registry, keys or format change (review
    /// findings 2 and N4), so that the name is remembered under the verification epoch: the container, kind, context
    /// and payload, a bad signature by an author the registry lists, a signature by an author the registry does not list
    /// (`untrustedAuthor`: the epoch moves with the registry, `BandKeyring.verificationEpoch`, so a registry that lagged
    /// is looked at again once it catches up, while a name under a device ID anyone made up costs one fetch per change
    /// of registry, not one per sync), a failed AEAD, and what the payload says against where it was found. Anything
    /// else (a merge that failed, a version out of reach) is the reader's, and the name is fetched again next sync.
    static func isIntrinsic(_ error: any Error) -> Bool {
        if error is BandFormatError || error is EnvelopeError { return true }
        switch error as? SyncKeyringError {
        case .authenticationFailed?, .untrustedAuthor?: return true
        default: break
        }
        switch error as? BandRejectionReason {
        case .locationMismatch?, .recordContextMismatch?, .wrongBand?, .recordDoesNotOpen?, .versionAboveCeiling?:
            return true
        default: return false
        }
    }

    static func isLaterFormat(_ error: any Error) -> Bool {
        switch error as? BandFormatError {
        case .laterFormat?, .unsupportedRecordKind?: return true
        default: return false
        }
    }

    static func reason(_ error: any Error) -> BandRejectionReason {
        if let reason = error as? BandRejectionReason { return reason }
        if let error = error as? BandFormatError { return .format(error) }
        if let error = error as? EnvelopeError { return .envelope(error) }
        if let error = error as? SyncKeyringError { return .keyring(error) }
        return .format(.malformedEntry)
    }

    static func distinct(_ copies: [[UInt8]]) -> [[UInt8]] {
        var seen: Set<[UInt8]> = []
        return copies.filter { seen.insert($0).inserted }
    }
}

extension BandRejectionReason: Error {}
