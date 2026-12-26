import Foundation
import Testing
import WatchwordEnvelope
import WatchwordHygiene
import WatchwordModel
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordKit

/// A commit names the row it was decided on, bytes included (docs/02-architecture.md §7.6): the calls a person makes
/// that are not of a version they were shown, and the engine's own. In each, another row takes the place of the one
/// that was read, as a sync's merge or a shared vault's take-out and replay do, and what only that row holds must stay.
extension AdversarialAccountScreenTests {
    private static let unseen = "written on the third device, and in no log yet"

    /// Threat: none is needed; the person saves while a sync runs. A deletion made elsewhere is judged against the row
    /// this device holds, which its author had seen all of, and the save commits before the deletion does. The edit is
    /// one no deletion had seen (PRD F7.6): it stays, on every device.
    @Test("an edit saved while another device's deletion is applied is not deleted with the item")
    func saveDuringErasure() async throws {
        let f = try await Unseen.make()
        try await f.a.session.restore(id: f.itemID)
        for session in [f.a.session, f.b.session, f.a.session] { try await session.sync() }
        try await f.b.session.trash(id: f.itemID)
        try await f.b.session.deletePermanently(id: f.itemID)
        try await f.b.session.sync()
        let session = f.a.session
        await f.store.arm(f.itemID, at: .commit) {
            var draft = try await session.item(id: f.itemID)
            draft.tags = ["typed here"]
            try await session.save(draft)
        }
        try await session.sync()
        #expect(await f.store.ran)
        #expect(await f.store.failure == nil)
        #expect(try await session.item(id: f.itemID).tags == ["typed here"])
        for session in [f.a.session, f.b.session, f.a.session] { try await session.sync() }
        for device in [f.a, f.b] {
            #expect(try await device.session.item(id: f.itemID).tags == ["typed here"])
        }
    }

    /// Threat: A4's vault, where a replay puts a member's version in the place of the row a sync has just merged with
    /// (or, `own` false, has just been told to replace by a later one). The engine wrote its result over it, and what
    /// that version held was gone from this device, which never merges it again once its log is past it.
    @Test("a sync never writes its merge over a row it did not merge", arguments: [false, true])
    func mergeOverAnotherRow(own: Bool) async throws {
        let transport = InMemorySyncTransport()
        let store = ItemReadHookStore()
        let a = TestVault(store: store, sync: SyncSettings(state: InMemorySyncStateStore(), transport: transport))
        try await a.createAccount()
        let b = try await a.enrolledDevice(over: transport)
        let c = try await a.enrolledDevice(over: transport)
        for device in [b, c] { try await device.session.unlock(password: TestVault.password) }
        let personal = try #require(await a.session.personalVaultID)
        let item = try await a.session.save(Item(vaultID: personal, title: "Bank", scopes: [], fields: []))
        for session in [a.session, b.session, c.session, a.session] { try await session.sync() }

        var draft = try await c.session.item(id: item.id)
        draft.notes = Self.unseen
        try await c.session.save(draft)
        let key = RecordKey(recordID: item.id, kind: .item)
        let other = try #require(try await c.store.record(key))
        for title in ["First", "Second"] {
            var draft = try await b.session.item(id: item.id)
            draft.title = title
            try await b.session.save(draft)
            try await b.session.sync()
            if title == "First" { try await a.session.sync() }
        }
        if own {
            var draft = try await a.session.item(id: item.id)
            draft.tags = ["own"]
            try await a.session.save(draft)
        }
        await store.arm(item.id, at: .commit) { try await store.replace(with: other) }
        try await a.session.sync()
        #expect(await store.ran)
        #expect(await store.failure == nil)
        let merged = try await a.session.item(id: item.id)
        #expect(merged.notes == Self.unseen, "the row was written over")
        #expect(merged.title == "Second", "and is merged with what the sync brought")
    }

    /// Two devices edited one item, and both hold a row of the same number; the first's store takes the other's at the
    /// moment it is armed for.
    private struct Contested {
        let store: ItemReadHookStore
        let a: TestVault
        let own: Item
        let other: StoredRecord

        @MainActor static func make() async throws -> Contested {
            let f = try await Unseen.make()
            for session in [f.a.session, f.b.session, f.a.session] { try await session.sync() }
            try await f.a.session.restore(id: f.itemID)
            for session in [f.a.session, f.b.session] { try await session.sync() }
            for (device, note) in [(f.a, "written here"), (f.b, AdversarialAccountScreenTests.unseen)] {
                var draft = try await device.session.item(id: f.itemID)
                draft.notes = note
                draft.fields[0].value = note
                try await device.session.save(draft)
            }
            let own = try await f.a.session.item(id: f.itemID)
            let other = try #require(try await f.b.store.record(RecordKey(recordID: f.itemID, kind: .item)))
            try #require(own.version == other.version)
            return Contested(store: f.store, a: f.a, own: own, other: other)
        }

        func arm(at moment: ItemReadHookStore.Moment) async {
            let (store, other) = (store, other)
            await store.arm(own.id, at: moment) { try await store.replace(with: other) }
        }

        func isUntouched() async throws -> Bool {
            guard await store.ran, await store.failure == nil else { return false }
            return try await store.record(other.key) == other
        }
    }

    /// Threat: A4's vault. The version the person was shown is compared, and the row then gives way before the choice is
    /// committed, or between the two: the choice is of the row that was compared (Z282, Z283).
    @Test("a choice between conflicting values is written over the row it was compared with, or not at all")
    func resolutionOverAnotherRow() async throws {
        for moment in [.read(1), .after(1), .commit] as [ItemReadHookStore.Moment] {
            let c = try await Contested.make()
            let group = ItemGroup.field(c.own.fields[0].id)
            await c.arm(at: moment)
            await #expect(throws: (any Error).self) {
                try await c.a.session.resolveConflict(
                    itemID: c.own.id, group: group, choosing: .field(c.own.fields[0]),
                    expecting: ShownItemVersion(c.own))
            }
            #expect(try await c.isUntouched(), "at \(moment)")
        }
    }

    /// Threat: A4's vault, which the person moves an item out of. The copy is made from the row that was read, and the
    /// original deleted: another row in its place by then holds what the copy does not, and was deleted with it.
    @Test("a move deletes the original it copied, and never another row in its place")
    func moveOfAnotherRow() async throws {
        for moment in [.after(1), .commit] as [ItemReadHookStore.Moment] {
            let c = try await Contested.make()
            let work = try await c.a.session.createVault(name: "Work").id
            await c.arm(at: moment)
            await #expect(throws: RecordStoreError.versionConflict(recordID: c.own.id)) {
                try await c.a.session.move(itemID: c.own.id, to: work)
            }
            #expect(try await c.isUntouched(), "at \(moment)")
            #expect(try await c.a.session.items(in: work).items.isEmpty, "nothing was copied either")
            // Asked again, the item goes as it is now.
            let moved = try await c.a.session.move(itemID: c.own.id, to: work)
            #expect(moved.notes == Self.unseen && moved.fields[0].value == Self.unseen)
        }
    }

    /// Threat: none is needed; two devices rename a vault, and one's sync ends while the other's name is being saved. A
    /// vault's names are in no history, and the later one wins everywhere: the name that arrived would have gone from
    /// every device with nobody at this one having seen it. It is shown first, and then replaced if they still want to.
    @Test("a new vault name is never written over one that arrived while it was being saved")
    func renameOverAnotherName() async throws {
        let transport = InMemorySyncTransport()
        let store = ItemReadHookStore()
        let a = TestVault(store: store, sync: SyncSettings(state: InMemorySyncStateStore(), transport: transport))
        try await a.createAccount()
        let b = try await a.enrolledDevice(over: transport)
        try await b.session.unlock(password: TestVault.password)
        let vaultID = try await a.session.createVault(name: "Home").id
        for session in [a.session, b.session, a.session, b.session] { try await session.sync() }
        try await b.session.renameVault(id: vaultID, to: "Family")
        try await b.session.sync()
        // This device's next number is above the other's.
        for title in ["One", "Two", "Three"] {
            try await a.session.save(Item(vaultID: vaultID, title: title, scopes: [], fields: []))
        }
        let session = a.session
        await store.arm(vaultID, kind: .vaultMetadata, at: .commit) { try await session.sync() }
        await #expect(throws: RecordStoreError.versionConflict(recordID: vaultID)) {
            try await session.renameVault(id: vaultID, to: "House")
        }
        #expect(await store.failure == nil)
        #expect(try await session.vaults().first { $0.id == vaultID }?.name == "Family")
        try await session.renameVault(id: vaultID, to: "House")
        for session in [a.session, b.session] { try await session.sync() }
        for device in [a, b] {
            #expect(try await device.session.vaults().first { $0.id == vaultID }?.name == "House")
        }
    }

    /// Threat: none; two devices check one password in the same minute. A device's result written over the other's took
    /// away what the other had found: here, that the password is breached, which this device's service had not said.
    @Test("a breach check's result is never written over another device's that arrived meanwhile")
    func scanResultOverAnother() async throws {
        let transport = InMemorySyncTransport()
        let store = ItemReadHookStore()
        let (settings, _) = await HygieneSessionFixture.settings(breached: [:])
        let (settingsThere, _) = await HygieneSessionFixture.settings(breached: ["hunter2": 17_043])
        let a = TestVault(
            store: store, sync: SyncSettings(state: InMemorySyncStateStore(), transport: transport), hygiene: settings)
        try await a.createAccount()
        let b = try await a.enrolledDevice(over: transport, hygiene: settingsThere)
        try await b.session.unlock(password: TestVault.password)
        let personal = try #require(await a.session.personalVaultID)
        let item = try await a.session.save(
            HygieneSessionFixture.login(personal, title: "Forum", host: "forum.example", password: "hunter2"))
        for session in [a.session, b.session, a.session, b.session] { try await session.sync() }
        _ = try await HygieneSessionFixture.scanUntilIdle(b.session, clock: b.clock)
        let key = RecordKey(recordID: item.id, kind: .scanStatus)
        let there = try #require(try await b.store.record(key))
        for title in ["One", "Two", "Three"] {
            try await a.session.save(Item(vaultID: personal, title: title, scopes: [], fields: []))
        }
        await store.arm(item.id, kind: .scanStatus, at: .commit) {
            try await store.base.commit(StoreChange(upserts: [there]))
        }
        _ = try await HygieneSessionFixture.scanUntilIdle(a.session, clock: a.clock)
        #expect(await store.ran)
        #expect(await store.failure == nil)
        #expect(await store.base.record(key) == there)
    }
}

extension AdversarialSharedVaultTests {
    /// Threat: A4, a demoted member whose late write this device merged. The take-out judges that row, holds it aside
    /// and deletes it; the person's device has meanwhile put another version there, one nobody has published. Deleting
    /// by name alone took that one out, held aside nowhere.
    @Test("a take-out removes the row it judged, and never another in its place")
    func takeOutOfAnotherRow() async throws {
        let setting = try await Self.owedTakeOut(replayOwed: false)
        let (member, vaultID) = (setting.member, setting.vaultID)
        var draft = try await setting.owner.session.item(id: setting.bank)
        draft.notes = "in no log yet"
        try await setting.owner.session.save(draft)
        let key = RecordKey(recordID: setting.bank, kind: .item)
        let other = try #require(try await setting.owner.vault.store.record(key))

        await setting.relaunched.session.lock()
        let store = ItemReadHookStore(base: try #require(member.vault.store as? InMemoryRecordStore))
        let device = TestVault(
            store: store, keychain: member.vault.keychain, biometrics: member.vault.biometrics,
            clock: member.vault.clock, sync: setting.sync, seed: 937, deviceKeys: member.vault.deviceKeys)
        await device.session.configureSharing(
            SharingSettings(state: member.state, contacts: member.contacts, directory: setting.household.directory))
        try await device.session.unlock(password: TestVault.password)
        try #require(try await store.record(key) != other)
        await store.arm(setting.bank, at: .commit) { try await store.replace(with: other) }
        let report = try await device.session.syncAll()
        #expect(await store.ran)
        #expect(await store.failure == nil)
        #expect(await store.base.record(key) == other, "taken out unjudged")
        #expect(report.sharing[vaultID]?.failure != nil, "and left to the next sync")
    }

    /// Threat: none is needed; a person takes a vault they left off their device, knowing that it holds nothing of
    /// theirs that nobody else has. The rows are the ones that were counted: another in the place of one of them is no
    /// part of the answer, and it goes only when they are asked again.
    @Test("removing a left vault's items from a device removes the rows it counted, all or none")
    func removalOfTheRowsCounted() async throws {
        let household = SharedVaultHousehold()
        let store = ItemReadHookStore()
        let owner = try await household.account(seed: 985)
        let member = try await household.account(seed: 1_002, store: store)
        let vaultID = try await owner.session.createVault(name: "Household").id
        try await owner.session.shareVault(vaultID)
        try await owner.invite(member, to: vaultID, as: .readWrite, owner: owner)
        let bank = try await owner.session.save(Self.bank(in: vaultID))
        let router = try await owner.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([owner, member], rounds: 2)
        try await owner.session.removeMember(member.accountID, from: vaultID)
        try await Self.syncAll([owner, member], rounds: 3)
        #expect(try await member.session.items(in: vaultID).items.count == 2)

        var draft = try await owner.session.item(id: bank.id)
        draft.notes = "arrived meanwhile"
        try await owner.session.save(draft)
        let other = try #require(
            try await owner.vault.store.record(RecordKey(recordID: bank.id, kind: .item)))
        await store.arm(bank.id, at: .commit) { try await store.replace(with: other) }
        await #expect(throws: RecordStoreError.versionConflict(recordID: bank.id)) {
            try await member.session.removeLocalCopies(ofSharedVault: vaultID)
        }
        #expect(await store.base.record(other.key) == other)
        #expect(await store.base.record(RecordKey(recordID: router.id, kind: .item)) != nil, "all or none")
        #expect(try await member.session.removeLocalCopies(ofSharedVault: vaultID) == 2)
    }
}
