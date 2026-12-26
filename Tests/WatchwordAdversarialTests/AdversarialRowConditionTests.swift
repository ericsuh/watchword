import Foundation
import Testing
import WatchwordEnvelope
import WatchwordHygiene
import WatchwordModel
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordKit

/// A commit names the row it was decided on (docs/02-architecture.md §7.6), in the writes nobody asks for: the second
/// half of a move, what the engine makes of a deletion, a shared vault's records sealed again, and a restore's carry.
extension AdversarialAccountScreenTests {
    /// Threat: none is needed; a sync that runs beside a move. The move has committed the copy and put the original in
    /// the trash; before the original is deleted, a merge puts another version in its place, with an edit the copy does
    /// not have. Deleting by name alone took that edit from every device.
    @Test("the end of a move deletes the original it trashed, and never a version that arrived since")
    func moveEndsOnTheRowItTrashed() async throws {
        let f = try await Unseen.make()
        for session in [f.a.session, f.b.session, f.a.session] { try await session.sync() }
        try await f.a.session.restore(id: f.itemID)
        for session in [f.a.session, f.b.session] { try await session.sync() }
        var draft = try await f.b.session.item(id: f.itemID)
        draft.tags = ["typed there"]
        try await f.b.session.save(draft)
        let key = RecordKey(recordID: f.itemID, kind: .item)
        let other = try #require(try await f.b.store.record(key))
        let work = try await f.a.session.createVault(name: "Work").id
        let store = f.store
        // The first commit is the copy's and the original's trash; the second is the deletion.
        await store.arm(f.itemID, at: .commit) {
            await store.arm(f.itemID, at: .commit) { try await store.replace(with: other) }
        }
        let moved = try await f.a.session.move(itemID: f.itemID, to: work)
        #expect(await store.ran)
        #expect(await store.failure == nil)
        #expect(try await f.a.session.items(in: work).items.map(\.id) == [moved.id])
        #expect(try await store.record(key) == other)
    }

    /// Threat: none is needed. The version this device holds has an edit the deletion had not seen, so it is kept, as a
    /// version of its own; the person saves another edit before that is written. The kept version has the higher number
    /// and does not have that edit.
    @Test("a version kept after another device's deletion is never written over an edit saved meanwhile")
    func saveWhileAVersionIsKept() async throws {
        let f = try await Unseen.make()
        try await f.a.session.restore(id: f.itemID)
        for session in [f.a.session, f.b.session, f.a.session] { try await session.sync() }
        try await f.b.session.trash(id: f.itemID)
        try await f.b.session.deletePermanently(id: f.itemID)
        try await f.b.session.sync()
        let session = f.a.session
        var draft = try await session.item(id: f.itemID)
        draft.tags = ["before"]
        try await session.save(draft)
        await f.store.arm(f.itemID, at: .commit) {
            var draft = try await session.item(id: f.itemID)
            draft.title = "typed meanwhile"
            try await session.save(draft)
        }
        try await session.sync()
        #expect(await f.store.ran)
        #expect(await f.store.failure == nil)
        for session in [f.a.session, f.b.session, f.a.session] { try await session.sync() }
        for device in [f.a, f.b] {
            let kept = try await device.session.item(id: f.itemID)
            #expect(kept.title == "typed meanwhile" && kept.tags == ["before"])
        }
    }

    /// Threat: none is needed; a merge that began before the person's deletion puts the row back, and the next sync
    /// settles it by the deletion. Another version, with an edit the deletion had not seen, takes its place before the
    /// engine commits: over a row the deletion erases (`covered`), or one it keeps.
    @Test("a deletion still to be published settles the row it was judged on, and no other", arguments: [true, false])
    func pendingDeletionOfAnotherRow(covered: Bool) async throws {
        let f = try await Unseen.make()
        for session in [f.a.session, f.b.session, f.a.session] { try await session.sync() }
        let key = RecordKey(recordID: f.itemID, kind: .item)
        // Two versions of the second device's that the first has not seen, and one the first deletes.
        var rows: [StoredRecord] = []
        for note in ["first", "second"] {
            var draft = try await f.b.session.item(id: f.itemID)
            draft.notes = note
            try await f.b.session.save(draft)
            rows.append(try #require(try await f.b.store.record(key)))
        }
        let deleted = try #require(try await f.store.record(key))
        try await f.a.session.deletePermanently(id: f.itemID)
        // The one kept is written above both the deletion and the row it was made from. The row that takes its place has
        // a lower number, as after a replay: with a higher one the store would refuse the kept version for that alone.
        let back = covered ? deleted : rows[1]
        let other = covered ? rows[1] : rows[0]
        try await f.store.base.commit(StoreChange(upserts: [back]))
        let (store, base) = (f.store, f.store.base)
        await store.arm(f.itemID, at: .commit) { try await store.replace(with: other) }
        try? await f.a.session.sync()
        #expect(await store.ran)
        #expect(await store.failure == nil)
        #expect(await base.record(key) == other)
        for session in [f.a.session, f.b.session, f.a.session, f.b.session] { try await session.sync() }
        for device in [f.a, f.b] {
            #expect(try await device.session.item(id: f.itemID).notes == "second")
        }
    }
}

extension AdversarialSharedVaultTests {
    /// Threat: A4's vault, whose key is replaced: everything in it is sealed again under the new one. A row that is not
    /// the one that was opened, put there by a merge meanwhile, is left for the next sync: written over, the name or the
    /// result in it was gone from this device.
    @Test(
        "a record sealed again under a new key never replaces another that took its place",
        arguments: [EnvelopeKind.vaultMetadata, .scanStatus])
    func resealOfAnotherRow(kind: EnvelopeKind) async throws {
        let store = ItemReadHookStore()
        let (hygiene, _) = await HygieneSessionFixture.settings(breached: [:])
        let owner = try await SharedVaultHousehold().account(seed: 1_701, hygiene: hygiene, store: store)
        let (session, clock) = (owner.session, owner.vault.clock)
        let vaultID = try await session.createVault(name: "Household").id
        try await session.shareVault(vaultID)
        let item = try await session.save(
            HygieneSessionFixture.login(vaultID, title: "Forum", host: "forum.example", password: "hunter2"))
        try await session.sync()
        let key = RecordKey(recordID: kind == .scanStatus ? item.id : vaultID, kind: kind)
        var rows: [StoredRecord] = []
        for name in ["Home", "House"] {
            if kind == .scanStatus {
                await clock.advance(by: 86_400 * 8)
                _ = try await HygieneSessionFixture.scanUntilIdle(session, clock: clock)
            } else {
                try await session.renameVault(id: vaultID, to: name)
            }
            try await session.sync()
            rows.append(try #require(await store.base.record(key)))
        }
        try #require(rows[0] != rows[1])
        let other = rows[0]
        await store.arm(key.recordID, kind: kind, at: .commit) { try await store.replace(with: other) }
        _ = try? await session.rotateVaultKey(vaultID)
        #expect(await store.ran)
        #expect(await store.failure == nil)
        #expect(await store.base.record(key) == other)
    }

    /// Threat: a restore onto other hardware. The earlier ID's unpublished edit is written again as the new ID's; the row
    /// it was read from gives way before the commit, and the one there now is carried at the next sync, not written over.
    @Test("a restore's carry never replaces a row other than the one it carried")
    func carryOverAnotherRow() async throws {
        let household = SharedVaultHousehold()
        let store = ItemReadHookStore()
        let owner = try await household.account(seed: 1_711)
        let member = try await household.account(seed: 1_712, store: store)
        let vaultID = try await owner.session.createVault(name: "Household").id
        try await owner.session.shareVault(vaultID)
        try await owner.invite(member, to: vaultID, as: .readWrite, owner: owner)
        let bank = try await member.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([member, owner], rounds: 2)
        let key = RecordKey(recordID: bank.id, kind: .item)
        var rows: [StoredRecord] = []
        for title in ["Bank, first", "Bank, second"] {
            var draft = try await member.session.item(id: bank.id)
            draft.title = title
            try await member.session.save(draft)
            rows.append(try #require(await store.base.record(key)))
        }
        let restored = try await Self.restoredOntoOtherHardware(member, household: household, seed: 1_713)
        let other = rows[0]
        await store.arm(bank.id, at: .commit) { try await store.replace(with: other) }
        _ = try? await restored.session.syncAll()
        #expect(await store.ran)
        #expect(await store.failure == nil)
        #expect(await store.base.record(key) == other)
    }
}
