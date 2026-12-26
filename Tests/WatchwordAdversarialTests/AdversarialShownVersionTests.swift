import Foundation
import Testing
import WatchwordAutoFill
import WatchwordModel
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordKit
@testable import WatchwordPresentation

/// A decision applies to what the person was shown, and a commit to the row it was decided on
/// (docs/02-architecture.md §7.6): the paths besides the Trash screen's own.
extension AdversarialAccountScreenTests {
    /// Threat: A1, who holds the transport, chooses when a third device's change arrives. The person is shown two
    /// passwords and keeps one; "the others" were one other, and a value that arrived since is not among them. Choosing
    /// removes the rest on every device and no history has them, so nothing is chosen until they have seen all of it
    /// (PRD F7.7; review finding Z282).
    @Test("choosing between conflicting values never discards one that arrived after they were shown")
    func conflictWithAnUnseenValue() async throws {
        let transport = InMemorySyncTransport()
        let a = TestVault(sync: SyncSettings(state: InMemorySyncStateStore(), transport: transport))
        try await a.createAccount()
        let b = try await a.enrolledDevice(over: transport)
        let c = try await a.enrolledDevice(over: transport)
        for device in [b, c] { try await device.session.unlock(password: TestVault.password) }
        let sessions = [a.session, b.session, c.session]
        let personal = try #require(await a.session.personalVaultID)
        let item = try await a.session.save(
            Item(
                vaultID: personal, title: "Bank", scopes: [],
                fields: [Field(kind: .password, label: "Password", value: "old")]))
        for session in sessions + [a.session] { try await session.sync() }
        for (session, value) in zip(sessions, ["from a", "from b", "from c"]) {
            var draft = try await session.item(id: item.id)
            draft.fields[0].value = value
            try await session.save(draft)
        }
        try await b.session.sync()
        try await a.session.sync()
        let shown = try await a.session.item(id: item.id)
        let group = try #require(shown.conflicts.keys.first)
        #expect(shown.conflicts[group]?.count == 1)

        try await c.session.sync()
        try await a.session.sync()
        await #expect(throws: VaultError.versionConflict(item.id)) {
            try await a.session.resolveConflict(
                itemID: item.id, group: group, choosing: try #require(ItemMerge.currentValue(of: group, in: shown)),
                expecting: ShownItemVersion(shown))
        }
        for session in sessions + sessions { try await session.sync() }
        for session in sessions {
            #expect(try await Self.passwords(session, item.id) == ["from a", "from b", "from c"])
        }

        // The next answer is about all three.
        let again = try await a.session.item(id: item.id)
        try await a.session.resolveConflict(
            itemID: item.id, group: group, choosing: try #require(ItemMerge.currentValue(of: group, in: again)),
            expecting: ShownItemVersion(again))
        for session in sessions + sessions { try await session.sync() }
        for session in sessions {
            #expect(try await Self.passwords(session, item.id) == [again.fields[0].value])
        }
    }

    /// Every value the item's password has, shown or kept beside it.
    private static func passwords(_ session: VaultSession, _ id: UUID) async throws -> Set<String> {
        let item = try await session.item(id: id)
        let kept = item.conflicts.values.joined().compactMap { conflict -> String? in
            if case .field(let field?) = conflict.value { return field.value }
            return nil
        }
        return Set(kept + [item.fields[0].value])
    }

    /// Two rows of one item with one number, both written by the first device, each a merge of a different other
    /// device's edit: what a take-out and the replay after it can put in each other's place in a shared vault (§8.10).
    /// Neither the number nor the writer tells them apart. The item is in the trash, and the store holds `shown`.
    private struct TwoMerges {
        let store: ItemReadHookStore
        let state: InMemorySyncStateStore
        let device: TestVault
        let others: [TestVault]
        let shown: StoredRecord
        let other: StoredRecord

        static func make() async throws -> TwoMerges {
            let base = InMemorySyncTransport()
            let a = TestVault(sync: SyncSettings(state: InMemorySyncStateStore(), transport: base))
            try await a.createAccount()
            var others: [TestVault] = []
            var views: [WithholdingTransport] = []
            for _ in 0..<2 {
                views.append(WithholdingTransport(base: base))
                others.append(try await a.enrolledDevice(over: views[views.count - 1]))
                try await others[others.count - 1].session.unlock(password: TestVault.password)
            }
            let personal = try #require(await a.session.personalVaultID)
            let item = try await a.session.save(Item(vaultID: personal, title: "Bank", scopes: [], fields: []))
            for _ in 0..<2 {
                for session in [a.session] + others.map(\.session) { try await session.sync() }
            }
            try await a.session.trash(id: item.id)

            // Each of the others edits what all three hold, and publishes it without having seen the other's edit.
            let common = Set(await base.list(prefix: ""))
            var published: [Set<String>] = []
            for (index, device) in others.enumerated() {
                await views[index].withhold(published.reduce([]) { $0.union($1) })
                let before = Set(await base.list(prefix: ""))
                var draft = try await device.session.item(id: item.id)
                draft.notes = "edit \(index)"
                try await device.session.save(draft)
                try await device.session.sync()
                published.append(Set(await base.list(prefix: "")).subtracting(before))
            }
            // The first device merges one edit or the other, from the same state.
            let key = RecordKey(recordID: item.id, kind: .item)
            var copies: [(store: InMemoryRecordStore, state: InMemorySyncStateStore)] = []
            for _ in 0..<2 { copies.append(try #require(await a.backup())) }
            var rows: [StoredRecord] = []
            for (index, copy) in copies.enumerated() {
                let view = WithholdingTransport(base: base)
                let there = Set(await base.list(prefix: ""))
                await view.withhold(there.subtracting(common).subtracting(published[index]))
                let again = TestVault(
                    store: copy.store, keychain: a.keychain, clock: a.clock,
                    sync: SyncSettings(state: copy.state, transport: view), deviceKeys: a.deviceKeys)
                try await again.session.unlock(password: TestVault.password)
                // The second finds the first's segment in the way of its own, once it has merged.
                _ = try? await again.session.sync()
                rows.append(try #require(await copy.store.record(key)))
            }
            try #require(rows[0].version == rows[1].version && rows[0].deviceID == rows[1].deviceID)
            try #require(rows[0].envelope != rows[1].envelope)

            let store = ItemReadHookStore()
            await store.base.tamper(account: try #require(await copies[0].store.loadAccount()))
            for row in await copies[0].store.allRecords { await store.base.tamper(row) }
            let device = TestVault(
                store: store, keychain: a.keychain, clock: a.clock,
                sync: SyncSettings(state: copies[0].state, transport: base), deviceKeys: a.deviceKeys)
            try await device.session.unlock(password: TestVault.password)
            for view in views { await view.reveal() }
            return TwoMerges(
                store: store, state: copies[0].state, device: device, others: others, shown: rows[0], other: rows[1])
        }
    }

    /// Threat: A4's vault, where a change of the membership takes out the row the person was shown and the replay puts
    /// another merge by this very device in its place, with the same number and writer, between two steps of one
    /// deletion. It used to go through, signed over the row nobody was shown, so the edit in it was erased wherever it
    /// went (review finding Z283). The commit names the row, bytes included, and the tombstone is made from no other.
    @Test("a deletion or restore of one merge never applies to another by the same device with the same number")
    func sameNumberSameWriter() async throws {
        for moment in [nil, .read(1), .commit] as [ItemReadHookStore.Moment?] {
            for restoring in [false, true] {
                let f = try await TwoMerges.make()
                let trash = TrashModel(context: Self.context(f.device.session))
                await trash.load()
                let row = try #require(trash.rows.first)
                let (store, other) = (f.store, f.other)
                if let moment {
                    await store.arm(row.id, at: moment) { try await store.replace(with: other) }
                } else {
                    try await store.replace(with: other)
                }
                if restoring { await trash.restore(row) } else { await trash.deletePermanently(row) }
                #expect(await store.failure == nil)
                #expect(trash.errorMessage == TrashModel.changedMessage, "at \(String(describing: moment))")
                #expect(await store.base.record(other.key) == other, "neither deleted nor restored")
                #expect(await f.state.pendingDeletions(vaultID: other.vaultID).isEmpty, "nothing was signed for")
            }
        }
        // And of the row that was shown, both go through.
        let f = try await TwoMerges.make()
        let trash = TrashModel(context: Self.context(f.device.session))
        await trash.load()
        await trash.deletePermanently(try #require(trash.rows.first))
        #expect(trash.errorMessage == nil && trash.rows.isEmpty)
        #expect(await f.state.pendingDeletions(vaultID: f.shown.vaultID)[f.shown.key]?.record == f.shown)
    }

    /// Two devices hold one item; each edited it once from the same state, so both hold a row of the same number.
    private struct TwoEdits {
        static let there = "written there, and not seen here"
        let f: Unseen
        let own: Item
        let other: StoredRecord

        @MainActor static func make(trashing: Bool = false) async throws -> TwoEdits {
            let f = try await Unseen.make()
            for session in [f.a.session, f.b.session, f.a.session] { try await session.sync() }
            try await f.a.session.restore(id: f.itemID)
            for session in [f.a.session, f.b.session] { try await session.sync() }
            if trashing {
                try await f.a.session.trash(id: f.itemID)
            } else {
                var draft = try await f.a.session.item(id: f.itemID)
                draft.fields[0].value = "written here"
                try await f.a.session.save(draft)
            }
            var draft = try await f.b.session.item(id: f.itemID)
            draft.notes = there
            draft.fields[0].value = there
            try await f.b.session.save(draft)
            let own = try await f.a.session.item(id: f.itemID)
            let other = try #require(await f.b.store.record(RecordKey(recordID: f.itemID, kind: .item)))
            try #require(own.version == other.version)
            return TwoEdits(f: f, own: own, other: other)
        }

        /// What this device holds is the other's edit, whole.
        func isUntouched() async throws -> Bool { try await f.store.record(other.key) == other }
    }

    /// Threat: A4's vault again, and an editor left open: a take-out replaces the row the draft was made from by another
    /// of the same number. Stamped as an edit that had seen it, the draft replaced that row's password and its notes on
    /// every device, and the notes are in no history (review finding Z285). The draft is of what the editor was given,
    /// by number and clock, whether the app saves it or the AutoFill model does.
    @Test("a draft made from one version never replaces another with the same number, from the app or from AutoFill")
    func draftOverAnotherVersion() async throws {
        for autoFill in [false, true] {
            for moment in [nil, .commit] as [ItemReadHookStore.Moment?] {
                let edits = try await TwoEdits.make()
                let (store, session, other) = (edits.f.store, edits.f.a.session, edits.other)
                if let moment {
                    await store.arm(edits.own.id, at: moment) { try await store.replace(with: other) }
                } else {
                    try await store.replace(with: other)
                }
                var draft = edits.own
                draft.title = "Library card"
                if autoFill {
                    await #expect(throws: CredentialVaultError.versionConflict(draft.id)) {
                        try await session.saveCredentialItem(draft, replacing: edits.own)
                    }
                } else {
                    let editor = ItemEditorModel(context: Self.context(session))
                    #expect(await editor.save(draft) == nil)
                    #expect(editor.isOutdated && editor.errorMessage == ItemEditorModel.outdatedMessage)
                    // Nothing saves from that editor any more, whatever is given to it, and it goes on saying so.
                    let current = try await session.item(id: draft.id)
                    #expect(await editor.save(current) == nil)
                    editor.acceptHosts()
                    #expect(await editor.confirmAndSave() == nil)
                    #expect(editor.errorMessage == ItemEditorModel.outdatedMessage)
                }
                #expect(try await edits.isUntouched(), "at \(String(describing: moment))")
                // Made again from what is there now, it is an edit of that, and keeps the rest.
                var again = try await session.item(id: draft.id)
                again.title = "Library card"
                let saved = try await session.save(again)
                #expect(saved.notes == TwoEdits.there && saved.fields[0].value == TwoEdits.there)
            }
        }
    }

    /// Threat: none is needed; A1 chooses the moment. The person moves the item on screen to the trash while a sync
    /// merges, or a replay puts in its place, an edit they never saw. Trashed as it was then, the item was the
    /// person's trash, edit included (`Item.isTrashedByPerson`), and 30 days later the purge deleted that edit on every
    /// device, having asked nobody (review finding Z287). The question says "this item": the answer is of the version it
    /// was asked about, the item's screen says why nothing was done, and the list is read again.
    @Test("an edit that arrives while an item is moved to the trash is never in it, and so never purged")
    func trashOfTheVersionShown() async throws {
        for moment in [nil, .read(1), .commit] as [ItemReadHookStore.Moment?] {
            for replaying in [false, true] {
                let edits = try await TwoEdits.make()
                let (f, other) = (edits.f, edits.other)
                let (store, session) = (f.store, f.a.session)
                if !replaying { try await f.b.session.sync() }
                let arrival: @Sendable () async throws -> Void = {
                    if replaying { try await store.replace(with: other) } else { _ = try await session.sync() }
                }
                if let moment { await store.arm(f.itemID, at: moment, arrival) } else { try await arrival() }
                var read: Item?
                let decisions = ItemDecisionModel(context: Self.context(session)) {
                    read = try await session.item(id: f.itemID)
                }
                try await decisions.trash(edits.own)
                #expect(await store.failure == nil)
                #expect(
                    decisions.notice(about: f.itemID)
                        == ErrorWording.message(for: VaultError.versionConflict(f.itemID)),
                    "at \(String(describing: moment)), replaying: \(replaying)")
                #expect(decisions.notice(about: UUID()) == nil)
                let now = try #require(read, "read again, though nothing was done")
                #expect(!now.isTrashed && now.notes == TwoEdits.there)

                // The purge, a month later, finds nothing of the person's to delete.
                await f.a.clock.advance(by: VaultConfiguration.trashRetention * 2)
                try await session.purgeExpiredTrash()
                #expect(try await session.item(id: f.itemID).notes == TwoEdits.there)

                // Asked again of the item as it is now, the answer counts, and is what the purge acts on.
                try await decisions.trash(now)
                #expect(decisions.notice(about: f.itemID) == nil)
                #expect(try #require(read).isTrashedByPerson)
            }
        }
    }

    /// Threat: A4's vault, at the unlock that purges the trash: the row found expired gives way, before it is deleted, to
    /// another of the same number that was never in the trash. Nobody chose to discard that one, so it stays, and the
    /// next unlock asks again (PRD F1.5, F7.7; review finding Z284).
    @Test("the purge deletes the row it found expired and never another with the same number")
    func purgeOfAnotherVersion() async throws {
        let edits = try await TwoEdits.make(trashing: true)
        let (store, session, other) = (edits.f.store, edits.f.a.session, edits.other)
        await edits.f.a.clock.advance(by: VaultConfiguration.trashRetention * 2)
        await store.arm(edits.own.id, at: .commit) { try await store.replace(with: other) }
        await #expect(throws: RecordStoreError.versionConflict(recordID: edits.own.id)) {
            try await session.purgeExpiredTrash()
        }
        #expect(await store.ran)
        #expect(try await edits.isUntouched())
        try await session.purgeExpiredTrash()
        #expect(try await session.item(id: edits.own.id).notes == TwoEdits.there)
    }

    /// Threat: A4's vault, which its owner deletes after confirming how many items it holds: a row counted gives way to
    /// another of the same number before the commit. The deletion is of the rows that were counted, all or none.
    @Test("a vault's deletion is of the rows that were counted, and never of another with the same number")
    func vaultDeletionOfTheRowsCounted() async throws {
        let transport = InMemorySyncTransport()
        let store = ItemReadHookStore()
        let a = TestVault(store: store, sync: SyncSettings(state: InMemorySyncStateStore(), transport: transport))
        try await a.createAccount()
        let b = try await a.enrolledDevice(over: transport)
        try await b.session.unlock(password: TestVault.password)
        let work = try await a.session.createVault(name: "Work").id
        let item = try await a.session.save(Item(vaultID: work, title: "Router", scopes: [], fields: []))
        for session in [a.session, b.session, a.session, b.session] { try await session.sync() }
        for (device, note) in [(a, "here"), (b, TwoEdits.there)] {
            var draft = try await device.session.item(id: item.id)
            draft.notes = note
            try await device.session.save(draft)
        }
        let key = RecordKey(recordID: item.id, kind: .item)
        let other = try #require(await b.store.record(key))
        try #require(await store.base.record(key)?.version == other.version)
        await store.arm(item.id, at: .commit) { try await store.replace(with: other) }
        await #expect(throws: RecordStoreError.versionConflict(recordID: item.id)) {
            try await a.session.deleteVault(id: work, confirmingItemCount: 1)
        }
        #expect(await store.base.record(key) == other)
        #expect(try await a.session.vaults().contains { $0.id == work })
        try await a.session.deleteVault(id: work, confirmingItemCount: 1)
        #expect(await store.base.record(key) == nil)
    }

    /// Threat: none; a screen that passed one row's answer with another's ID. Numbers and clocks are counted per vault,
    /// so the first item of each of two vaults has the same of both.
    @Test("what was shown of one item is no answer about another")
    func shownOfAnotherItem() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        var items: [Item] = []
        for name in ["Work", "Home"] {
            let vaultID = try await vault.session.createVault(name: name).id
            let item = try await vault.session.save(Item(vaultID: vaultID, title: name, scopes: [], fields: []))
            try await vault.session.trash(id: item.id)
            items.append(try await vault.session.item(id: item.id))
        }
        try #require(items[0].version == items[1].version && items[0].clock == items[1].clock)
        await #expect(throws: VaultError.versionConflict(items[0].id)) {
            try await vault.session.deletePermanently(id: items[0].id, expecting: ShownItemVersion(items[1]))
        }
        #expect(try await vault.session.item(id: items[0].id).isTrashed)
    }
}
