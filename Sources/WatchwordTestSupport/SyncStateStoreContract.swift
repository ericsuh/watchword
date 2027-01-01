import Foundation
import WatchwordEnvelope
import WatchwordStore
import WatchwordSync

/// The `SyncStateStore` contract (docs/02-architecture.md §7.5, §7.6; ADR 0012, D2 and D8.5): a store keeps what it was
/// given, and where a write meets something there already it does what the core's function says, on what it reads in the
/// step that writes. Each check returns what it found wrong. `mise-tasks/test/contract-runs.txt` lists every
/// implementation and where it runs.
package enum SyncStateStoreContract {
    package static let port = "SyncStateStore"

    /// One empty storage and two handles on it: for a database, two connections to its file.
    package struct Subject<Store: SyncStateStore> {
        package let store: Store
        package let second: any SyncStateStore
        /// The most entries of one digest the store adds, where it finds an entry by its digest.
        package let maximumPerDigest: Int?
        package let files: CreatedFiles

        package init(store: Store, second: any SyncStateStore, maximumPerDigest: Int?, files: CreatedFiles) {
            self.store = store
            self.second = second
            self.maximumPerDigest = maximumPerDigest
            self.files = files
        }
    }

    package typealias Factory<Store: SyncStateStore> = () async throws -> Subject<Store>

    /// The run of the contract over one implementation, with the line that says it ran.
    package static func violations<Store: SyncStateStore>(_ make: Factory<Store>) async throws -> [String] {
        try ContractRun.began(port, by: Store.self)
        return try await findings(make)
    }

    /// `violations` without the line, for a test of the contract itself.
    package static func findings<Store: SyncStateStore>(_ make: Factory<Store>) async throws -> [String] {
        var found: [String] = []
        found += try await keepsTheState(try await make())
        found += try await keepsTheStash(try await make())
        found += try await keepsStagedObjects(try await make())
        found += try await keepsPendingDeletionsAsGiven(try await make())
        found += try await replacesADeletionByALaterOneOnly(try await make())
        found += try await removesOnlyTheDeletionGiven(try await make())
        found += try await keepsAnEntryOnce(try await make())
        found += try await keepsToItsCapOnADigest(try await make())
        found += try await holdsWhatATakeOutKeeps(try await make())
        found += try await countsWhatItHolds(try await make())
        found += try await discardsOnlyTheEntriesGiven(try await make())
        found += try await decidesInTheStepThatWrites(try await make())
        found += try await removesNothingRecordedMeanwhile(try await make())
        found += try await erasesEverything(try await make())
        found += try await asksBeforeCreating(try await make())
        return found
    }

    /// Every file and directory was named to the file-attribute policy before it existed (ADR 0012, D1).
    package static func asksBeforeCreating<Store: SyncStateStore>(_ subject: Subject<Store>) async throws -> [String] {
        try await subject.store.saveState(StateStoreFixtures.state())
        return try subject.files.violations()
    }

    /// The state of a vault reads back with every field, and is replaced whole.
    package static func keepsTheState<Store: SyncStateStore>(_ subject: Subject<Store>) async throws -> [String] {
        var found: [String] = []
        if try await subject.store.loadState(vaultID: vault) != nil { found.append("a new store has a state") }
        var state = StateStoreFixtures.state()
        for sequence: UInt64 in [9, 10] {
            state.nextSequence = sequence
            try await subject.store.saveState(state)
            for handle in [subject.store, subject.second] as [any SyncStateStore]
            where try await handle.loadState(vaultID: vault) != state {
                found.append("a state does not read back as it was saved")
            }
        }
        if try await subject.store.loadState(vaultID: otherVault) != nil {
            found.append("a state was found for another vault")
        }
        return found
    }

    /// The stash of a vault is a row of its own, replaced whole.
    package static func keepsTheStash<Store: SyncStateStore>(_ subject: Subject<Store>) async throws -> [String] {
        var found: [String] = []
        if try await subject.store.stash(vaultID: vault) != nil { found.append("a new store has a stash") }
        for bytes in [StashFixtures.stash().encoded(), SyncStash().encoded(), []] {
            try await subject.store.saveStash(bytes, vaultID: vault)
            try await subject.store.saveState(StateStoreFixtures.state())
            for handle in [subject.store, subject.second] as [any SyncStateStore]
            where try await handle.stash(vaultID: vault) != bytes {
                found.append("a stash does not read back as it was saved")
            }
        }
        if try await subject.store.stash(vaultID: otherVault) != nil {
            found.append("a stash was found for another vault")
        }
        return found
    }

    /// A staged object is named by its location: one staged again is replaced, copies included, and one unstaged takes
    /// no other with it.
    package static func keepsStagedObjects<Store: SyncStateStore>(_ subject: Subject<Store>) async throws -> [String] {
        let first = StagedObject(
            location: .segment(vaultID: vault, author: SyncFixtures.deviceB, sequence: 1),
            object: SignedObject(signature: [9, 9], envelope: [1, 2, 3]))
        let again = StagedObject(
            location: first.location, object: SignedObject(signature: [7], envelope: [6]),
            alternates: [first.object], copies: 3)
        let snapshot = StagedObject(
            location: .snapshot(vaultID: vault, author: SyncFixtures.deviceB, lamport: 4),
            object: SignedObject(signature: [8], envelope: [4, 5]))
        let elsewhere = StagedObject(
            location: .segment(vaultID: otherVault, author: SyncFixtures.deviceB, sequence: 1), object: first.object)
        var found: [String] = []
        for object in [first, snapshot, elsewhere, again] { try await subject.store.stage(object) }
        let staged = try await subject.second.staged(vaultID: vault)
        if staged.count != 2 || Set(staged) != [again, snapshot] {
            found.append("the staged objects are not the ones staged last")
        }
        if try await subject.second.staged(vaultID: otherVault) != [elsewhere] {
            found.append("an object staged in another vault is not there")
        }
        try await subject.store.unstage([first.location, elsewhere.location])
        if try await subject.second.staged(vaultID: vault) != [snapshot] {
            found.append("unstaging took more or less than it was given")
        }
        if try await !subject.second.staged(vaultID: otherVault).isEmpty {
            found.append("unstaging left an object of another vault")
        }
        return found
    }

    /// A pending deletion reads back with the row it deleted and its proof, under its record's vault and key.
    package static func keepsPendingDeletionsAsGiven<Store: SyncStateStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        let item = deletion(4, authenticator: [1, 2, 3])
        var other = deletion(9, device: SyncFixtures.deviceB)
        other.record.kind = .scanStatus
        other.record.version = .max - 1
        other.record.envelope = []
        for each in [item, other] { try await subject.store.addPendingDeletion(each) }
        var found: [String] = []
        if try await subject.second.pendingDeletions(vaultID: vault)
            != [item.record.key: item, other.record.key: other]
        {
            found.append("the pending deletions do not read back as they were given")
        }
        if try await !subject.store.pendingDeletions(vaultID: otherVault).isEmpty {
            found.append("a pending deletion was found in another vault")
        }
        return found
    }

    /// Of two deletions of one record the one with the later stamp is kept, whichever came first, and of two with one
    /// stamp the first (`RecordStamp.replacesPending`).
    package static func replacesADeletionByALaterOneOnly<Store: SyncStateStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        let steps: [(PendingDeletion, kept: Bool, String)] = [
            (deletion(6), true, "a first deletion"),
            (deletion(4), false, "an earlier deletion"),
            (deletion(6, authenticator: [5]), false, "a deletion of the same stamp"),
            (deletion(6, device: SyncFixtures.deviceB), true, "a deletion of a later device"),
            (deletion(6, device: SyncFixtures.deviceA), false, "a deletion of an earlier device"),
            (deletion(7), true, "a later deletion"),
        ]
        var found: [String] = []
        var expected: PendingDeletion?
        for (each, kept, what) in steps {
            try await subject.store.addPendingDeletion(each)
            if kept { expected = each }
            if try await subject.second.pendingDeletions(vaultID: vault)[each.record.key] != expected {
                found.append(kept ? "\(what) was not recorded" : "\(what) replaced the one recorded")
            }
        }
        return found
    }

    /// A removal names the deletion it is about by the whole of its stamp (`RecordStamp.removesPending`); one that has
    /// been replaced meanwhile stays, and so does that of any other record.
    package static func removesOnlyTheDeletionGiven<Store: SyncStateStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        let pending = deletion(6)
        var beside = deletion(6)
        beside.record.kind = .scanStatus
        for each in [pending, beside] { try await subject.store.addPendingDeletion(each) }
        var found: [String] = []
        let others: [(RecordStamp, String)] = [
            (RecordStamp(version: 5, device: SyncFixtures.deviceA, deleted: true), "an earlier version"),
            (RecordStamp(version: 7, device: SyncFixtures.deviceA, deleted: true), "a later version"),
            (RecordStamp(version: 6, device: SyncFixtures.deviceB, deleted: true), "another device"),
            (RecordStamp(version: 6, device: SyncFixtures.deviceA, deleted: false), "a version that is no deletion"),
        ]
        for (stamp, what) in others {
            try await subject.store.removePendingDeletions([pending.record.key: stamp], vaultID: vault)
            if try await subject.second.pendingDeletions(vaultID: vault).count != 2 {
                found.append("a removal naming \(what) removed the deletion")
                try await subject.store.addPendingDeletion(pending)
            }
        }
        try await subject.store.removePendingDeletions([pending.record.key: pending.stamp], vaultID: otherVault)
        if try await subject.second.pendingDeletions(vaultID: vault).count != 2 {
            found.append("a removal in another vault removed the deletion")
        }
        try await subject.store.removePendingDeletions([pending.record.key: pending.stamp], vaultID: vault)
        if try await subject.second.pendingDeletions(vaultID: vault) != [beside.record.key: beside] {
            found.append("a removal did not remove the deletion it named, and no other")
        }
        return found
    }

    /// An entry is kept once, by a caller who is told whether it was added, and one that differs in any field is another
    /// entry (F7.7, review finding Z27). They are listed in the order they were kept.
    package static func keepsAnEntryOnce<Store: SyncStateStore>(_ subject: Subject<Store>) async throws -> [String] {
        let entries = variants(of: SyncFixtures.entry(4, version: 9))
        var found: [String] = []
        for (index, (entry, what)) in entries.enumerated() {
            if try await subject.store.holdsQuarantined(entry, vaultID: vault) {
                found.append("an entry was held that differs in \(what)")
            }
            if try await !subject.store.quarantine(entry, vaultID: vault) {
                found.append("an entry was not added that differs in \(what)")
            }
            if try await !subject.second.holdsQuarantined(entry, vaultID: vault) {
                found.append("an entry that was added is not held")
            }
            if try await subject.second.quarantined(vaultID: vault) != entries[...index].map(\.0) {
                found.append("the entries held are not those added, in order")
            }
        }
        for (entry, _) in entries {
            if try await subject.second.quarantine(entry, vaultID: vault) {
                found.append("an entry held already was added again")
            }
            if try await subject.store.holdsQuarantined(entry, vaultID: otherVault) {
                found.append("an entry was held in another vault")
            }
        }
        if try await subject.store.quarantined(vaultID: vault).count != entries.count {
            found.append("the entries held are not those added, in order")
        }
        return found
    }

    /// Entries that share a digest are as many entries, up to the store's cap on one digest if it has one; past it one
    /// is neither added nor held, which is what tells the engine that it is kept nowhere (review findings Z39 and Z141).
    /// Another digest, or the same one in another vault, is not crowded by it, and a discard makes room for one.
    package static func keepsToItsCapOnADigest<Store: SyncStateStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        let store = subject.store
        let crafted = try sharingADigest(18)
        let cap = min(subject.maximumPerDigest ?? .max, crafted.count)
        var found: [String] = []
        for (index, entry) in crafted.enumerated() {
            let added = try await store.quarantine(entry, vaultID: vault)
            let held = try await store.holdsQuarantined(entry, vaultID: vault)
            if added != (index < cap) || held != added {
                found.append("entry \(index + 1) of one digest was \(added ? "added" : "refused")")
            }
        }
        if try await store.quarantined(vaultID: vault) != Array(crafted.prefix(cap)) {
            found.append("the entries held of one digest are not those added")
        }
        let besides = [
            try await store.quarantine(SyncFixtures.entry(5), vaultID: vault),
            try await store.quarantine(crafted[0], vaultID: otherVault),
        ]
        if besides.contains(false) {
            found.append("a crowded digest refused an entry of another, or of another vault")
        }
        guard cap < crafted.count else { return found }
        try await store.discardQuarantined([crafted[3]], vaultID: vault)
        if try await !store.quarantine(crafted[cap], vaultID: vault) {
            found.append("there was no room under a digest after a discard")
        }
        return found
    }

    /// What a take-out keeps is refused by no cap, and is kept once (review finding Z299).
    package static func holdsWhatATakeOutKeeps<Store: SyncStateStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        let crafted = try sharingADigest(18)
        for entry in crafted.prefix(16) { try await subject.store.quarantine(entry, vaultID: vault) }
        var found: [String] = []
        for entry in crafted[16...] + [crafted[0], crafted[17]] {
            try await subject.store.quarantineTakenOut(entry, vaultID: vault)
            if try await !subject.second.holdsQuarantined(entry, vaultID: vault) {
                found.append("an entry taken out is not held")
            }
        }
        if try await subject.second.quarantined(vaultID: vault) != crafted {
            found.append("the entries taken out are not held once each")
        }
        return found
    }

    /// What a vault holds, by the device each entry names as its writer: how many, and the bytes of their envelopes and
    /// erasure summaries (`QuarantineUsage`, review finding Z27).
    package static func countsWhatItHolds<Store: SyncStateStore>(_ subject: Subject<Store>) async throws -> [String] {
        var found: [String] = []
        if try await subject.store.quarantineUsage(vaultID: vault) != QuarantineUsage() {
            found.append("a new store counts entries")
        }
        let entries = [
            SyncFixtures.entry(4), SyncFixtures.entry(5), SyncFixtures.entry(6, device: SyncFixtures.deviceB),
        ]
        let tombstone = tombstone(erasure: [7, 7, 7], device: SyncFixtures.deviceB)
        for entry in entries + [tombstone, tombstone] { try await subject.store.quarantine(entry, vaultID: vault) }
        let usage = try await subject.second.quarantineUsage(vaultID: vault).devices
        if usage != [
            SyncFixtures.deviceA: .init(entries: 2, bytes: 11), SyncFixtures.deviceB: .init(entries: 2, bytes: 10),
        ] {
            found.append("the entries held are not counted as they are: \(usage.values.map { ($0.entries, $0.bytes) })")
        }
        if try await subject.store.quarantineUsage(vaultID: otherVault) != QuarantineUsage() {
            found.append("another vault's entries were counted")
        }
        try await subject.store.discardQuarantined([entries[2], tombstone], vaultID: vault)
        if try await subject.second.quarantineUsage(vaultID: vault).devices
            != [SyncFixtures.deviceA: .init(entries: 2, bytes: 11)]
        {
            found.append("entries discarded are still counted")
        }
        return found
    }

    /// A discard takes the entries named and no other, whatever they have in common, in this vault alone.
    package static func discardsOnlyTheEntriesGiven<Store: SyncStateStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        let entries = variants(of: SyncFixtures.entry(4, version: 9)).map(\.0) + (try sharingADigest(3))
        for entry in entries { try await subject.store.quarantine(entry, vaultID: vault) }
        try await subject.store.quarantine(entries[0], vaultID: otherVault)
        var found: [String] = []
        var left = entries
        while let entry = left.first {
            left.removeFirst()
            try await subject.store.discardQuarantined([entry], vaultID: vault)
            if try await subject.second.quarantined(vaultID: vault) != left {
                found.append("a discard took more or less than the entry given")
                break
            }
        }
        if try await subject.second.quarantined(vaultID: otherVault) != [entries[0]] {
            found.append("a discard reached another vault")
        }
        return found
    }

    /// Two handles that write at once: of one entry one adds it, and of two deletions the later is left, however the two
    /// interleave. It is the reading inside the step that writes that makes it so.
    package static func decidesInTheStepThatWrites<Store: SyncStateStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        let handles = [subject.store, subject.second] as [any SyncStateStore]
        for round in 1...60 as ClosedRange<UInt64> {
            let entry = SyncFixtures.entry(1, version: round)
            let added = try await withThrowingTaskGroup(of: Bool.self) { group in
                for handle in handles {
                    group.addTask { try await handle.quarantine(entry, vaultID: vault) }
                }
                return try await group.reduce(0) { $0 + ($1 ? 1 : 0) }
            }
            if added != 1 { return ["\(added) of two that kept one entry were told that they added it"] }
            if try await UInt64(subject.store.quarantined(vaultID: vault).count) != round {
                return ["an entry two kept at once is not held once"]
            }
            let deletions = [deletion(5 * round), deletion(5 * round + 1)]
            try await withThrowingTaskGroup(of: Void.self) { group in
                for (handle, each) in zip(round.isMultiple(of: 2) ? handles : handles.reversed(), deletions) {
                    group.addTask { try await handle.addPendingDeletion(each) }
                }
                try await group.waitForAll()
            }
            if try await subject.store.pendingDeletions(vaultID: vault)[deletions[1].record.key] != deletions[1] {
                return ["of two deletions recorded at once the later was not left"]
            }
            // One after the other, so that a handle which goes by what it wrote itself is found whichever comes first.
            let steps = [(0, 5 * round + 2), (1, 5 * round + 4), (0, 5 * round + 3)]
            for (handle, version) in steps { try await handles[handle].addPendingDeletion(deletion(version)) }
            if try await subject.store.pendingDeletions(vaultID: vault).values.map(\.stamp.version) != [5 * round + 4] {
                return ["a deletion replaced a later one that another handle recorded"]
            }
        }
        return []
    }

    /// A removal on one handle while the other replaces the deletion it names: the later one is left, however the two
    /// interleave, since removing it unpublished would leave the item gone here and alive elsewhere (review finding
    /// Z28).
    package static func removesNothingRecordedMeanwhile<Store: SyncStateStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        let taken = "a removal took a later deletion that another handle recorded"
        let (store, second, key) = (subject.store, subject.second, deletion(1).record.key)
        // One after the other first, so that a handle which goes by what it wrote itself is found every time.
        try await store.addPendingDeletion(deletion(1))
        try await second.addPendingDeletion(deletion(2))
        try await store.removePendingDeletions([key: deletion(1).stamp], vaultID: vault)
        if try await store.pendingDeletions(vaultID: vault) != [key: deletion(2)] { return [taken] }

        for round in 2...100 as ClosedRange<UInt64> {
            let (named, later) = (deletion(2 * round - 1), deletion(2 * round))
            try await second.addPendingDeletion(named)
            async let removal: Void = store.removePendingDeletions([key: named.stamp], vaultID: vault)
            async let recording: Void = second.addPendingDeletion(later)
            _ = try await (removal, recording)
            if try await store.pendingDeletions(vaultID: vault) != [key: later] { return [taken] }
        }
        return []
    }

    /// Nothing is left of any vault (PRD F10.3).
    package static func erasesEverything<Store: SyncStateStore>(_ subject: Subject<Store>) async throws -> [String] {
        let (store, second) = (subject.store, subject.second)
        try await store.saveState(StateStoreFixtures.state())
        try await store.saveStash([1], vaultID: vault)
        try await store.stage(
            StagedObject(
                location: .segment(vaultID: vault, author: SyncFixtures.deviceB, sequence: 1),
                object: SignedObject(signature: [9], envelope: [1])))
        try await store.addPendingDeletion(deletion(4))
        for each in [vault, otherVault] { try await store.quarantine(SyncFixtures.entry(1), vaultID: each) }
        try await store.eraseAll()
        var left: [String] = []
        if try await second.loadState(vaultID: vault) != nil { left.append("the state") }
        if try await second.stash(vaultID: vault) != nil { left.append("the stash") }
        if try await !second.staged(vaultID: vault).isEmpty { left.append("a staged object") }
        if try await !second.pendingDeletions(vaultID: vault).isEmpty { left.append("a pending deletion") }
        for each in [vault, otherVault] {
            let listed = try await second.quarantined(vaultID: each).count
            let counted = try await second.quarantineUsage(vaultID: each).devices.count
            let held = try await second.holdsQuarantined(SyncFixtures.entry(1), vaultID: each)
            if listed != 0 || counted != 0 || held { left.append("an entry kept aside") }
        }
        return left.map { "an erase left \($0)" }
    }

    // MARK: - What is stored

    private static let vault = SyncFixtures.vault
    private static let otherVault = SyncFixtures.otherVault

    private static func deletion(
        _ version: UInt64, device: UUID = SyncFixtures.deviceA, authenticator: [UInt8] = []
    ) -> PendingDeletion {
        PendingDeletion(
            stamp: RecordStamp(version: version, device: device, deleted: true), record: StateStoreFixtures.record(1),
            authenticator: authenticator)
    }

    private static func tombstone(erasure: [UInt8], device: UUID) -> SyncEntry {
        .tombstone(
            StateStoreFixtures.record(2).key, stamp: RecordStamp(version: 12, device: device, deleted: true),
            erasure: erasure)
    }

    /// The entry, and others each of which differs from every one before it, from the first in one field alone. An entry
    /// with an envelope has no erasure summary, so the last is compared with the one before it.
    private static func variants(of entry: SyncEntry) -> [(SyncEntry, String)] {
        func changed(_ what: String, _ change: (inout SyncEntry) -> Void) -> (SyncEntry, String) {
            var other = entry
            change(&other)
            return (other, what)
        }
        return [
            (entry, "nothing"),
            changed("its record") { $0.recordID = SyncFixtures.entry(5).recordID },
            changed("its kind") { $0.kind = .vaultMetadata },
            changed("its key") { $0.keyID = SyncFixtures.deviceC },
            changed("its version") { $0.version += 1 },
            changed("its device") { $0.device = SyncFixtures.deviceB },
            changed("a byte of its envelope") { $0.envelope?[0] ^= 1 },
            changed("the length of its envelope") { $0.envelope = [] },
            changed("having no envelope") { $0.envelope = nil },
            changed("what a deletion had seen") {
                $0.envelope = nil
                $0.erasure = [7]
            },
        ]
    }

    /// `count` entries that share one digest, crafted as any writer can.
    private static func sharingADigest(_ count: Int) throws -> [SyncEntry] {
        let crafted = CrowdedDigestFixtures.entries(SyncFixtures.entry(4), count: count)
        guard Set(crafted).count == count, Set(crafted.map(\.quarantineDigest)).count == 1 else {
            throw FixtureError.noCollision
        }
        return crafted
    }

    private enum FixtureError: Error { case noCollision }
}
