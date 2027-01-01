import Foundation
import Testing
import WatchwordEnvelope
import WatchwordKit
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordPresentation

/// The Trash screen over real sessions (`TrashModel`; docs/04-test-plan.md, F1.5): what it lists, what it says becomes
/// of each item, and that an item leaves only by the person's choice there or by the purge.
@Suite("Screen models: the trash")
@MainActor
struct TrashScreenTests {
    static func model(_ vault: TestVault, locks: LockSignal? = nil) -> TrashModel {
        let clock = vault.clock
        return TrashModel(context: ScreenContext(session: vault.session, locks: locks), now: { await clock.now() })
    }

    static func saved(_ vault: TestVault, _ title: String, in vaultID: UUID? = nil) async throws -> Item {
        let personal = try #require(await vault.session.personalVaultID)
        return try await vault.session.save(
            login(vaultID ?? personal, title, host: "citylibrary.org", username: "pat", password: "a secret value"))
    }

    @Test("what was moved to the trash is listed, newest first, with its vault and the day it goes, and no value")
    func lists() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let first = try await Self.saved(vault, "Library")
        let second = try await Self.saved(vault, "")
        _ = try await Self.saved(vault, "Kept")
        try await vault.session.trash(id: first.id)
        let trashedAt = await vault.clock.now()
        await vault.clock.advance(by: 60)
        try await vault.session.trash(id: second.id)

        let model = Self.model(vault)
        #expect(model.rows.isEmpty && !model.hasLoaded, "an empty list says nothing before it was read")
        await model.load()
        #expect(model.hasLoaded && model.errorMessage == nil)
        #expect(model.rows.map(\.title) == ["Untitled", "Library"])
        let row = try #require(model.rows.last)
        #expect(row.id == first.id && row.vaultLabel == "Personal (Your own vault)" && row.trashedAt == trashedAt)
        let date = trashedAt.addingTimeInterval(VaultConfiguration.trashRetention)
        #expect(row.fate == .purged(from: date) && row.explanation.contains("Kept until \(TrashRow.day(date))"))
        #expect(row.mayRestore && row.mayDelete)
        let shown = String(reflecting: model.rows)
        #expect(!shown.contains("a secret value") && !shown.contains("citylibrary.org"))
    }

    @Test("a restored item leaves the trash as it was before; one deleted permanently is gone")
    func restoreAndDelete() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let library = try await Self.saved(vault, "Library")
        let garden = try await Self.saved(vault, "Garden club")
        try await vault.session.trash(id: library.id)
        try await vault.session.trash(id: garden.id)
        let model = Self.model(vault)
        await model.load()

        await model.restore(try #require(model.rows.first { $0.id == library.id }))
        #expect(model.errorMessage == nil && model.rows.map(\.id) == [garden.id])
        let restored = try await vault.session.item(id: library.id)
        #expect(!restored.isTrashed && restored.fields == library.fields && restored.title == "Library")

        await model.deletePermanently(try #require(model.rows.first))
        #expect(model.errorMessage == nil && model.rows.isEmpty && model.hasLoaded)
        #expect(try await vault.session.items().items.map(\.id) == [library.id])
    }

    /// The sentence and the purge are two pieces of code: the day named is the first on which the purge takes the
    /// item, and a password unlock is what makes it run.
    @Test("the item is purged when the screen said, and not before")
    func purgedAsSaid() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let item = try await Self.saved(vault, "Library")
        try await vault.session.trash(id: item.id)
        let model = Self.model(vault)
        await model.load()
        guard case .purged(let date) = model.rows.first?.fate else {
            Issue.record("no date: \(String(describing: model.rows.first?.fate))")
            return
        }
        await vault.clock.set(date.addingTimeInterval(-1))
        await vault.session.lock()
        try await vault.session.unlock(password: TestVault.password)
        await model.load()
        #expect(model.rows.first?.fate == .purged(from: date), "one second early")

        await vault.clock.set(date)
        await model.load()
        let due = try #require(model.rows.first, "it stays until the next unlock with the password")
        #expect(due.fate == .purgedAtNextUnlock && due.mayRestore)
        await vault.session.lock()
        try await vault.session.unlock(password: TestVault.password)
        await model.load()
        #expect(model.rows.isEmpty)
    }

    /// PRD F7.6: sync leaves items in the trash that nobody chose to discard. The purge leaves them alone, so the
    /// screen names no day for them.
    @Test("an item sync kept in the trash is given no date, and stays past the thirty days")
    func notByPerson() async throws {
        let devices = try await TwoDevices.make()
        let kept = try await Self.saved(devices.first, "Kept after a deletion")
        let edited = try await Self.saved(devices.first, "Edited elsewhere")
        try await devices.first.session.sync()
        try await devices.second.session.sync()
        // The second device edits both before it hears that the first deleted one and trashed the other.
        for item in [kept, edited] {
            var draft = try await devices.second.session.item(id: item.id)
            draft.notes = "written on the iPad"
            try await devices.second.session.save(draft)
            try await devices.first.session.trash(id: item.id)
        }
        try await devices.first.session.deletePermanently(id: kept.id)
        try await devices.first.session.sync()
        try await devices.second.session.sync()

        let model = Self.model(devices.second)
        await model.load()
        let fates = Dictionary(uniqueKeysWithValues: model.rows.map { ($0.id, $0.fate) })
        #expect(fates == [kept.id: .keptAfterDeletion, edited.id: .changedElsewhere])
        for row in model.rows {
            #expect(!row.explanation.contains("Kept until") && row.explanation.contains("until you"))
        }

        await devices.second.clock.advance(by: VaultConfiguration.trashRetention * 2)
        await devices.second.session.lock()
        try await devices.second.session.unlock(password: TestVault.password)
        await model.load()
        #expect(Set(model.rows.map(\.id)) == [kept.id, edited.id], "the purge took what the screen said stays")
        await model.restore(try #require(model.rows.first { $0.id == kept.id }))
        #expect(try await devices.second.session.item(id: kept.id).isTrashed == false)
    }

    @Test("what a deleted vault left can be deleted, and is not offered back into it")
    func deletedVault() async throws {
        let devices = try await TwoDevices.make()
        let work = try await devices.first.session.createVault(name: "Work")
        let item = try await Self.saved(devices.first, "Badge", in: work.id)
        try await devices.first.session.syncAll()
        try await devices.second.session.syncAll()
        var draft = try await devices.second.session.item(id: item.id)
        draft.notes = "written on the iPad"
        try await devices.second.session.save(draft)
        try await devices.first.session.deleteVault(id: work.id, confirmingItemCount: 1)
        try await devices.first.session.syncAll()
        try await devices.second.session.syncAll()

        let model = Self.model(devices.second)
        await model.load()
        let row = try #require(model.rows.first)
        #expect(row.fate == .vaultDeleted && !row.mayRestore && row.mayDelete)
        #expect(row.vaultLabel == "Work (deleted vault)")
        // Asked all the same, the session refuses.
        await model.restore(row)
        #expect(model.errorMessage == ErrorWording.message(for: VaultError.vaultDeleted(work.id)))
        #expect(model.rows.count == 1)
        await model.deletePermanently(row)
        #expect(model.errorMessage == nil && model.rows.isEmpty)
    }

    /// A deleted vault may also be one where nothing may be changed: a shared one, whose chain ended with it. A sync
    /// takes what is left of it out; one that stopped before that leaves it in the trash, where the session refuses to
    /// delete it, so the screen must not offer to.
    @Test("what a deleted shared vault left is not offered for deletion, and the screen says why")
    func deletedSharedVault() async throws {
        let household = SharedVaultHousehold()
        let home = try await household.household(roles: [], seed: 905)
        let owner = home.owner
        let item = try await owner.session.save(
            login(home.vaultID, "Router", host: "router.example", username: "admin", password: "hunter2 hunter2"))
        try await owner.session.syncAll()
        let store = try #require(owner.vault.store as? InMemoryRecordStore)
        let row = try #require(await store.record(RecordKey(recordID: item.id, kind: .item)))
        try await owner.session.deleteVault(id: home.vaultID, confirmingItemCount: 1)
        try await owner.session.syncAll()
        await store.tamper(row)

        let refusal = try #require(try await owner.session.writeRefusal(inVault: home.vaultID))
        let model = TrashModel(context: ScreenContext(session: owner.session))
        await model.load()
        let left = try #require(model.rows.first)
        #expect(left.id == item.id && left.vaultLabel.hasSuffix("(deleted vault)"))
        #expect(left.fate == .readOnly(reason: ErrorWording.message(for: refusal)))
        #expect(!left.mayRestore && !left.mayDelete)
        await model.deletePermanently(left)
        #expect(model.errorMessage == ErrorWording.message(for: refusal) && model.rows == [left])
    }

    /// PRD F4.5: a former member sees the trash of the copies still here and may not touch it. The screen says so and
    /// offers nothing; the session refuses whatever is asked.
    @Test("in a shared vault a removed member is told why, and neither restores nor deletes")
    func removedMember() async throws {
        let household = SharedVaultHousehold()
        let home = try await household.household(roles: [.readWrite], seed: 881)
        let reader = try #require(home.members.first)
        let item = try await home.owner.session.save(
            login(home.vaultID, "Router", host: "router.example", username: "admin", password: "hunter2 hunter2"))
        try await home.owner.session.trash(id: item.id)
        try await home.owner.session.syncAll()
        try await reader.session.syncAll()
        try await home.owner.session.removeMember(reader.accountID, from: home.vaultID)
        try await reader.session.syncAll()

        let model = TrashModel(context: ScreenContext(session: reader.session))
        await model.load()
        let row = try #require(model.rows.first)
        let refusal = ErrorWording.readOnly(.notAMember)
        #expect(row.fate == .readOnly(reason: refusal) && row.explanation.hasPrefix(refusal))
        #expect(!row.mayRestore && !row.mayDelete)
        await model.restore(row)
        #expect(model.errorMessage == refusal && model.rows == [row])
        await model.deletePermanently(row)
        #expect(model.errorMessage == refusal && model.rows == [row])
        #expect(try await reader.session.item(id: item.id).isTrashed)
    }

    /// PRD F7.7: the confirmation was about the item on screen. What arrived since is not deleted on its word.
    @Test("an item that changed, or went, since the list was shown is listed again and not deleted")
    func changedSince() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let library = try await Self.saved(vault, "Library")
        let garden = try await Self.saved(vault, "Garden club")
        try await vault.session.trash(id: library.id)
        try await vault.session.trash(id: garden.id)
        let model = Self.model(vault)
        await model.load()
        let shown = Dictionary(uniqueKeysWithValues: model.rows.map { ($0.id, $0) })

        try await vault.session.setArchived(true, id: library.id)
        await model.deletePermanently(try #require(shown[library.id]))
        #expect(model.errorMessage == TrashModel.changedMessage)
        #expect(try await vault.session.item(id: library.id).archived)

        await model.restore(try #require(shown[library.id]))
        #expect(model.errorMessage == TrashModel.changedMessage)
        #expect(try await vault.session.item(id: library.id).isTrashed, "restored on an old answer")

        // Read again, the row is the item as it is now, and the person's next answer counts.
        await model.deletePermanently(try #require(model.rows.first { $0.id == library.id }))
        #expect(model.errorMessage == nil && model.rows.map(\.id) == [garden.id])

        try await vault.session.deletePermanently(id: garden.id)
        await model.restore(try #require(shown[garden.id]))
        #expect(model.errorMessage == TrashModel.changedMessage && model.rows.isEmpty)
    }

    @Test("one restored elsewhere since is said to have changed, and is not written again")
    func restoredSince() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let item = try await Self.saved(vault, "Library")
        try await vault.session.trash(id: item.id)
        let model = Self.model(vault)
        await model.load()
        let row = try #require(model.rows.first)
        try await vault.session.restore(id: item.id)
        let restored = try await vault.session.item(id: item.id)
        await model.restore(row)
        #expect(model.errorMessage == TrashModel.changedMessage && model.rows.isEmpty)
        #expect(try await vault.session.item(id: item.id) == restored)
    }

    /// The commit's own refusal, for a version that lands after the session compared: the store's error, worded alike.
    @Test("a version that lands while the deletion is being committed is said to have changed")
    func changedAtTheCommit() async throws {
        let store = ConflictingStore()
        let vault = TestVault(store: store)
        try await vault.createAccount()
        let item = try await Self.saved(vault, "Library")
        try await vault.session.trash(id: item.id)
        let model = Self.model(vault)
        await model.load()
        await store.refuseNextDeletion()
        await model.deletePermanently(try #require(model.rows.first))
        #expect(model.errorMessage == TrashModel.changedMessage && model.rows.map(\.id) == [item.id])
    }

    /// One at a time: a second answer given while the first is being carried out is not carried out beside it.
    @Test("nothing is restored or deleted while the screen is at work")
    func oneAtATime() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let item = try await Self.saved(vault, "Library")
        try await vault.session.trash(id: item.id)
        let listed = Self.model(vault)
        await listed.load()
        let row = try #require(listed.rows.first)

        let second = SecondAnswer(row: row)
        let model = TrashModel(
            context: ScreenContext(session: vault.session),
            now: {
                await second.give()
                return await vault.clock.now()
            })
        second.model = model
        await model.load()
        #expect(second.given && !model.isWorking)
        #expect(try await vault.session.item(id: item.id).isTrashed, "restored while the list was being read")
        #expect(model.rows == [row])
    }

    @MainActor final class SecondAnswer {
        let row: TrashRow
        weak var model: TrashModel?
        private(set) var given = false

        init(row: TrashRow) { self.row = row }

        func give() async {
            guard !given else { return }
            given = true
            await model?.restore(row)
        }
    }

    /// The person deletes an item here, and another device's edit that this one had not seen brings it back.
    @Test("an item kept after this device's own deletion is not said to have been deleted on another")
    func keptAfterOwnDeletion() async throws {
        let devices = try await TwoDevices.make()
        let kept = try await Self.saved(devices.first, "Kept")
        try await devices.first.session.sync()
        try await devices.second.session.sync()
        var draft = try await devices.second.session.item(id: kept.id)
        draft.notes = "written on the iPad"
        try await devices.second.session.save(draft)
        try await devices.first.session.trash(id: kept.id)
        try await devices.first.session.deletePermanently(id: kept.id)
        for device in [devices.first, devices.second, devices.first] { try await device.session.sync() }
        for device in [devices.first, devices.second] {
            let model = Self.model(device)
            await model.load()
            let row = try #require(model.rows.first)
            #expect(row.fate == .keptAfterDeletion)
            #expect(!row.explanation.lowercased().contains("deleted on another device"))
            #expect(row.explanation.contains("was permanently deleted") && row.explanation.contains("so it was kept"))
        }
    }

    @Test("the Trash is not said to be empty while an item on this device could not be read")
    func unreadableItems() async throws {
        let store = InMemoryRecordStore()
        let vault = TestVault(store: store)
        try await vault.createAccount()
        let model = Self.model(vault)
        #expect(!model.isEmpty && model.unreadableNotice == nil, "not read yet")
        await model.load()
        #expect(model.isEmpty && model.unreadableNotice == nil)
        let item = try await Self.saved(vault, "Library")
        var row = try #require(await store.record(RecordKey(recordID: item.id, kind: .item)))
        row.envelope[row.envelope.count - 1] ^= 1
        await store.tamper(row)
        await model.load()
        #expect(model.rows.isEmpty && !model.isEmpty)
        #expect(model.unreadableNotice?.hasPrefix("1 item could not be read") == true)
        model.dropOnLock()
        #expect(model.unreadableNotice == nil)
    }

    /// Any device that syncs the vault purges it, another member's of a shared vault included.
    @Test("the sentence about the purge does not say whose unlock it is")
    func purgeWording() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let item = try await Self.saved(vault, "Library")
        try await vault.session.trash(id: item.id)
        let model = Self.model(vault)
        for _ in 0..<2 {
            await model.load()
            let said = try #require(model.rows.first?.explanation)
            #expect(said.contains("deleted permanently at the next unlock") && said.contains("any device"))
            #expect(!said.contains("you unlock"))
            await vault.clock.advance(by: VaultConfiguration.trashRetention)
        }
    }

    @Test("the rows go at a lock, and one that lands while they are read leaves none")
    func lock() async throws {
        let store = LockingStore()
        let vault = TestVault(store: store)
        try await vault.createAccount()
        let item = try await Self.saved(vault, "Library")
        try await vault.session.trash(id: item.id)
        let locks = await LockSignal.watching(vault.session)
        let model = Self.model(vault, locks: locks)
        await store.resetCount()
        await model.load()
        #expect(model.rows.count == 1)
        let reads = await store.reads
        locks.fire()
        #expect(model.rows.isEmpty && !model.hasLoaded)

        for read in 1...reads {
            let before = locks.generation
            await store.arm(atRead: read, vault.session, until: { await MainActor.run { locks.generation > before } })
            await model.load()
            #expect(model.rows.isEmpty && !model.hasLoaded, "a lock at read \(read)")
            try await vault.session.unlock(password: TestVault.password)
        }

        // After the session's last check and before the rows are stored: only the model's own count can tell (Z188).
        let late = TrashModel(
            context: ScreenContext(session: vault.session),
            now: {
                await vault.session.lock()
                return await vault.clock.now()
            })
        await late.load()
        #expect(late.rows.isEmpty && !late.hasLoaded)
        locks.stop()
    }

    @Test("the warning before a permanent deletion says it cannot be undone and reaches every device")
    func warning() {
        #expect(TrashModel.deletionWarning.contains("cannot be undone"))
        #expect(TrashModel.deletionWarning.contains("every device"))
    }
}
