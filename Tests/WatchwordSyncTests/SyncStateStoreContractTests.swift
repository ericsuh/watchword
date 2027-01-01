import Foundation
import Testing
import WatchwordCommonServices
import WatchwordCommonServicesTestSupport
import WatchwordLinuxServices
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

/// One contract, every `SyncStateStore` (docs/02-architecture.md §7.5, §7.6): the in-memory one the simulations use, and
/// the SQLite one the app uses.
@Suite("Sync state store contract")
struct SyncStateStoreContractTests {
    @Test("the in-memory store meets the contract")
    func inMemory() async throws {
        let found = try await SyncStateStoreContract.violations {
            let store = InMemorySyncStateStore()
            return .init(store: store, second: store, maximumPerDigest: nil, files: .inMemory)
        }
        #expect(found == [])
    }

    @Test("the database meets the contract, across connections")
    func sqlite() async throws {
        let found = try await SyncStateStoreContract.violations {
            let directory = try AuditedDirectory(for: .vault, over: NoFileAttributePolicy(), database: "sync.sqlite")
            let url = directory.root.appendingPathComponent("Library/Watchword/sync.sqlite")
            return .init(
                store: try SQLiteSyncStateStore(url: url, attributes: directory.policy),
                second: try SQLiteSyncStateStore(url: url, attributes: directory.policy),
                maximumPerDigest: 16, files: directory.files)
        }
        #expect(found == [])
    }

    @Test("a store that breaks one obligation is found by it", arguments: BrokenSyncStateStore.Flaw.allCases)
    func brokenImplementations(_ flaw: BrokenSyncStateStore.Flaw) async throws {
        let sound = try await findings(of: nil)
        #expect(sound == [])
        let found = try await findings(of: flaw)
        #expect(found.contains { $0.contains(flaw.rawValue) }, "\(found)")
    }

    private func findings(of flaw: BrokenSyncStateStore.Flaw?) async throws -> [String] {
        try await SyncStateStoreContract.findings {
            let base = InMemorySyncStateStore()
            return .init(
                store: BrokenSyncStateStore(flaw: flaw, base: base),
                second: BrokenSyncStateStore(flaw: flaw, base: base), maximumPerDigest: 16,
                files: flaw == .createsUnannounced ? try .unannounced() : .inMemory)
        }
    }
}

/// The decisions themselves, on values. A store's contract run shows that it asks them where it writes.
@Suite("Sync state decisions")
struct SyncStateDecisionTests {
    static let stamps = [UInt64(1), 2, .max].flatMap { version in
        [SyncFixtures.deviceA, SyncFixtures.deviceB].flatMap { device in
            [false, true].map { RecordStamp(version: version, device: device, deleted: $0) }
        }
    }

    /// In the order of `RecordStamp`: version, device, then whether it is a deletion.
    @Test("a pending deletion replaces none or an earlier one, and is removed by its own stamp alone")
    func pendingDeletions() {
        for (index, stamp) in Self.stamps.enumerated() {
            #expect(stamp.replacesPending(nil))
            #expect(!stamp.removesPending(nil))
            for (other, recorded) in Self.stamps.enumerated() {
                #expect(stamp.replacesPending(recorded) == (index > other), "\(stamp) over \(recorded)")
                #expect(stamp.removesPending(recorded) == (index == other), "\(stamp) of \(recorded)")
            }
        }
    }

    @Test("an entry is added unless it is held, or its digest is crowded and the log can offer it again")
    func admission() throws {
        #expect(QuarantineAdmission.maximumEntriesPerDigest == 16)
        for sharing in [0, 1, 15, 16, 17, .max] {
            #expect(QuarantineAdmission.setAside.adds(held: false, sharingItsDigest: sharing) == (sharing < 16))
            #expect(QuarantineAdmission.takenOut.adds(held: false, sharingItsDigest: sharing))
            #expect(!QuarantineAdmission.setAside.adds(held: true, sharingItsDigest: sharing))
            #expect(!QuarantineAdmission.takenOut.adds(held: true, sharingItsDigest: sharing))
        }
    }

    /// Counting the entries of a digest is a query: not made for an entry held, nor for one no cap refuses.
    @Test("a digest is counted only where the count decides")
    func countedOnlyWhereItDecides() throws {
        struct Asked: Error {}
        func count() throws -> Int { throw Asked() }
        #expect(try !QuarantineAdmission.setAside.adds(held: true, sharingItsDigest: count()))
        #expect(try QuarantineAdmission.takenOut.adds(held: false, sharingItsDigest: count()))
        #expect(throws: Asked.self) { try QuarantineAdmission.setAside.adds(held: false, sharingItsDigest: count()) }
    }

    @Test("stored sizes are summed by device, and one that no entry can have fills its device's share")
    func usage() {
        let full = QuarantineUsage.maximumCountedBytes
        #expect(full == 1 << 40)
        func bytes(_ sizes: [Int64?]) -> QuarantineUsage.Share? {
            let entries = sizes.map { (device: SyncFixtures.deviceA, size: $0) }
            return QuarantineUsage(held: entries + [(SyncFixtures.deviceB, 5)]).devices[SyncFixtures.deviceA]
        }
        #expect(bytes([]) == nil)
        for (sizes, sum) in [
            ([0], 0), ([3, 4], 7), ([Int64(full), 0], full), ([Int64(full) - 1, 1], full),
            ([Int64(full) - 1, 2], full), ([Int64(full) + 1], full), ([-1], full), ([.min, 4], full), ([nil], full),
            ([.max, .max, .max], full), ([nil, -1, 7], full),
        ] as [([Int64?], Int)] {
            #expect(bytes(sizes) == .init(entries: sizes.count, bytes: sum), "\(sizes)")
        }
        #expect(QuarantineUsage(held: []) == QuarantineUsage())
    }

    /// What `QuarantineUsage.init(held:)` counts of an entry is what the engine adds for one it has just kept.
    @Test("a store's sum and the engine's addition agree")
    func usageAgrees() {
        let entries = (1...6).map { SyncFixtures.entry($0, deleted: $0 == 3) }
        var added = QuarantineUsage()
        for entry in entries { added.add(entry) }
        #expect(QuarantineUsage(held: entries.map { ($0.device, Int64($0.storedLength)) }) == added)
    }

    /// The contract tells entries apart field by field; a field added to one needs its line there.
    @Test("an entry has the fields the contract tells entries apart by")
    func entryFields() {
        #expect(
            Mirror(reflecting: SyncFixtures.entry(1)).children.map(\.label) == [
                "recordID", "kind", "keyID", "version", "device", "envelope", "erasure",
            ])
    }
}

/// The store the session writes through when sync is on (docs/02-architecture.md §7.1).
@Suite("Deletion-recording store")
struct DeletionRecordingStoreTests {
    @Test("it meets the record store's contract")
    func contract() async throws {
        let found = try await RecordStoreContract.violations {
            let (base, state) = (InMemoryRecordStore(), InMemorySyncStateStore())
            func store() -> DeletionRecordingStore {
                DeletionRecordingStore(base: base, syncState: state, deviceID: SyncFixtures.deviceA)
            }
            return .init(store: store(), second: store(), reader: ReadOnlyRecordStore(base), files: .inMemory)
        }
        #expect(found == [])
    }

    @Test("a deletion that is refused is not recorded, and one that commits is")
    func refusedDeletion() async throws {
        let (base, state) = (InMemoryRecordStore(), InMemorySyncStateStore())
        let store = DeletionRecordingStore(base: base, syncState: state, deviceID: SyncFixtures.deviceA)
        let row = StateStoreFixtures.record(1)
        let kept = StateStoreFixtures.record(2)
        try await store.commit(StoreChange(upserts: [row, kept]))
        await #expect(throws: RecordStoreError.versionConflict(recordID: kept.recordID)) {
            try await store.commit(StoreChange(deletions: [row.key], expectations: [kept.key: .absent]))
        }
        #expect(await state.pendingDeletions(vaultID: SyncFixtures.vault).isEmpty)
        try await store.commit(StoreChange(deletions: [row.key]))
        #expect(
            await state.pendingDeletions(vaultID: SyncFixtures.vault) == [
                row.key: PendingDeletion(
                    stamp: RecordStamp(version: row.version + 1, device: SyncFixtures.deviceA, deleted: true),
                    record: row)
            ])
    }
}

/// A store that is right but for one thing. Each value is a handle on `base`; the cap on a digest, which the in-memory
/// store has not, is this one's own.
actor BrokenSyncStateStore: SyncStateStore {
    /// Each with a finding that flaw leads to.
    enum Flaw: String, CaseIterable, Sendable {
        case sharesTheState = "a state was found for another vault"
        case dropsAField = "a state does not read back as it was saved"
        case appendsToTheStash = "a stash does not read back as it was saved"
        case keepsTheFirstStaged = "the staged objects are not the ones staged last"
        case losesWhatAnotherVaultStaged = "an object staged in another vault is not there"
        case unstagesOneVaultOnly = "unstaging left an object of another vault"
        case unstagesTheAuthor = "unstaging took more or less than it was given"
        case forgetsTheProof = "the pending deletions do not read back as they were given"
        case recordsTheLastDeletion = "an earlier deletion replaced the one recorded"
        case replacesTheSameStamp = "a deletion of the same stamp replaced the one recorded"
        case comparesVersionsOnly = "a deletion of a later device was not recorded"
        case removesByKey = "a removal naming a later version removed the deletion"
        case removesByVersion = "a removal naming another device removed the deletion"
        case removesByRevision = "a removal naming a version that is no deletion removed the deletion"
        case findsByStamp = "an entry was held that differs in a byte of its envelope"
        case addsAgain = "an entry held already was added again"
        case keepsSeventeen = "entry 17 of one digest was added"
        case keepsFifteen = "entry 16 of one digest was refused"
        case crowdsEveryVault = "a crowded digest refused an entry of another, or of another vault"
        case capsTakeOuts = "an entry taken out is not held"
        case keepsTakeOutsTwice = "the entries taken out are not held once each"
        case countsEnvelopesOnly = "the entries held are not counted as they are"
        case discardsByKey = "a discard took more or less than the entry given"
        case discardsEverywhere = "a discard reached another vault"
        case keepsWhatItDoesNotRemember = "2 of two that kept one entry were told that they added it"
        case recordsOverWhatItRemembers = "a deletion replaced a later one that another handle recorded"
        case removesWhatItRemembers = "a removal took a later deletion that another handle recorded"
        case leavesTheStash = "an erase left the stash"
        case createsUnannounced = "file existed before it was announced for vault"
    }

    private let flaw: Flaw?
    private let base: InMemorySyncStateStore
    /// What this handle wrote. A flaw that shows between two handles decides on it, and not on who comes first, so that
    /// each run finds it.
    private var recorded: [RecordKey: RecordStamp] = [:]
    private var kept: Set<SyncEntry> = []

    init(flaw: Flaw?, base: InMemorySyncStateStore) {
        self.flaw = flaw
        self.base = base
    }

    func loadState(vaultID: UUID) async -> SyncState? {
        let state = await base.loadState(vaultID: vaultID)
        guard flaw == .sharesTheState, state == nil else { return state }
        return await base.loadState(vaultID: SyncFixtures.vault)
    }

    func saveState(_ state: SyncState) async {
        var state = state
        if flaw == .dropsAField { state.quarantineCrowded = nil }
        await base.saveState(state)
    }

    func stage(_ object: StagedObject) async {
        if flaw == .keepsTheFirstStaged {
            let staged = await base.staged(vaultID: object.location.vaultID)
            if staged.contains(where: { $0.location == object.location }) { return }
        }
        await base.stage(object)
    }

    func staged(vaultID: UUID) async -> [StagedObject] {
        if flaw == .losesWhatAnotherVaultStaged, vaultID == SyncFixtures.otherVault { return [] }
        return await base.staged(vaultID: vaultID)
    }

    func unstage(_ locations: [SyncObjectLocation]) async {
        var locations = locations
        if flaw == .unstagesTheAuthor {
            for each in locations {
                locations += await base.staged(vaultID: each.vaultID).map(\.location).filter {
                    $0.author == each.author
                }
            }
        }
        if flaw == .unstagesOneVaultOnly { locations.removeAll { $0.vaultID == SyncFixtures.otherVault } }
        await base.unstage(locations)
    }

    func addPendingDeletion(_ deletion: PendingDeletion) async {
        var deletion = deletion
        if flaw == .forgetsTheProof { deletion.authenticator = [] }
        let (key, vaultID) = (deletion.record.key, deletion.record.vaultID)
        defer { recorded[key] = deletion.stamp }
        guard let recorded = await base.pendingDeletions(vaultID: vaultID)[key]?.stamp else {
            return await base.addPendingDeletion(deletion)
        }
        switch flaw {
        case .recordsTheLastDeletion: await replace(with: deletion)
        case .replacesTheSameStamp where deletion.stamp == recorded: await replace(with: deletion)
        case .comparesVersionsOnly where deletion.stamp.version == recorded.version: break
        case .recordsOverWhatItRemembers where deletion.stamp.replacesPending(self.recorded[key]):
            await replace(with: deletion)
        default: await base.addPendingDeletion(deletion)
        }
    }

    /// Whatever is recorded.
    private func replace(with deletion: PendingDeletion) async {
        let (key, vaultID) = (deletion.record.key, deletion.record.vaultID)
        if let recorded = await base.pendingDeletions(vaultID: vaultID)[key] {
            await base.removePendingDeletions([key: recorded.stamp], vaultID: vaultID)
        }
        await base.addPendingDeletion(deletion)
    }

    func pendingDeletions(vaultID: UUID) async -> [RecordKey: PendingDeletion] {
        await base.pendingDeletions(vaultID: vaultID)
    }

    func removePendingDeletions(_ deletions: [RecordKey: RecordStamp], vaultID: UUID) async {
        var deletions = deletions
        for (key, recorded) in await base.pendingDeletions(vaultID: vaultID) {
            guard let given = deletions[key] else { continue }
            let taken =
                switch flaw {
                case .removesByKey: true
                case .removesByVersion: given.version == recorded.stamp.version
                case .removesByRevision: given.revision == recorded.stamp.revision
                case .removesWhatItRemembers: given == self.recorded[key]
                default: false
                }
            if taken { deletions[key] = recorded.stamp }
        }
        await base.removePendingDeletions(deletions, vaultID: vaultID)
    }

    func quarantine(_ entry: SyncEntry, vaultID: UUID) async -> Bool {
        let held = await base.quarantined(vaultID: vaultID)
        var sharing = held.count { $0.quarantineDigest == entry.quarantineDigest }
        switch flaw {
        case .keepsSeventeen: sharing -= 1
        case .keepsFifteen: sharing += 1
        case .crowdsEveryVault:
            for other in [SyncFixtures.vault, SyncFixtures.otherVault] where other != vaultID {
                sharing += await base.quarantined(vaultID: other).count {
                    $0.quarantineDigest == entry.quarantineDigest
                }
            }
        case .keepsWhatItDoesNotRemember:
            guard kept.insert(entry).inserted else { return false }
            await base.quarantineTakenOut(entry, vaultID: vaultID)
            return true
        default: break
        }
        guard QuarantineAdmission.setAside.adds(held: held.contains(entry), sharingItsDigest: sharing) else {
            return flaw == .addsAgain && held.contains(entry)
        }
        return await base.quarantine(entry, vaultID: vaultID)
    }

    func quarantineTakenOut(_ entry: SyncEntry, vaultID: UUID) async {
        switch flaw {
        case .capsTakeOuts: _ = await quarantine(entry, vaultID: vaultID)
        case .keepsTakeOutsTwice:
            // Held again at the end, as a second row would be.
            await base.discardQuarantined([entry], vaultID: vaultID)
            await base.quarantineTakenOut(entry, vaultID: vaultID)
        default: await base.quarantineTakenOut(entry, vaultID: vaultID)
        }
    }

    func quarantined(vaultID: UUID) async -> [SyncEntry] { await base.quarantined(vaultID: vaultID) }

    func discardQuarantined(_ entries: [SyncEntry], vaultID: UUID) async {
        var entries = entries
        if flaw == .discardsByKey {
            let keys = Set(entries.map(\.key))
            entries = await base.quarantined(vaultID: vaultID).filter { keys.contains($0.key) }
        }
        await base.discardQuarantined(entries, vaultID: vaultID)
        guard flaw == .discardsEverywhere else { return }
        await base.discardQuarantined(entries, vaultID: SyncFixtures.otherVault)
    }

    func holdsQuarantined(_ entry: SyncEntry, vaultID: UUID) async -> Bool {
        if flaw == .findsByStamp {
            return await base.quarantined(vaultID: vaultID).contains {
                $0.key == entry.key && $0.stamp == entry.stamp && $0.keyID == entry.keyID
            }
        }
        return await base.holdsQuarantined(entry, vaultID: vaultID)
    }

    func quarantineUsage(vaultID: UUID) async -> QuarantineUsage {
        guard flaw == .countsEnvelopesOnly else { return await base.quarantineUsage(vaultID: vaultID) }
        return QuarantineUsage(
            held: await base.quarantined(vaultID: vaultID).map { ($0.device, Int64($0.envelope?.count ?? 0)) })
    }

    func stash(vaultID: UUID) async -> [UInt8]? { await base.stash(vaultID: vaultID) }

    func saveStash(_ bytes: [UInt8], vaultID: UUID) async {
        let before = flaw == .appendsToTheStash ? await base.stash(vaultID: vaultID) ?? [] : []
        await base.saveStash(before + bytes, vaultID: vaultID)
    }

    func eraseAll() async {
        let stash = await base.stash(vaultID: SyncFixtures.vault)
        await base.eraseAll()
        if flaw == .leavesTheStash, let stash { await base.saveStash(stash, vaultID: SyncFixtures.vault) }
    }
}
