import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordSharing
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordKit
@testable import WatchwordPresentation

/// Runs a hook before the nth read of one record's row, an item's unless told otherwise, counted from `arm`: what an
/// actor's other work can do while one of its calls waits for the store.
actor ItemReadHookStore: RecordStore {
    /// The `n`th read of the row since it was armed, whatever call of the store comes next after that read, or the
    /// commit that writes or deletes the row.
    enum Moment: Sendable, Equatable {
        case read(Int)
        case after(Int)
        case commit
    }

    let base: InMemoryRecordStore
    private(set) var reads = 0
    private var target: RecordKey?
    private var hook: (moment: Moment, run: @Sendable () async throws -> Void)?
    /// What the hook threw: a hook that failed changed nothing, and the test would pass for the wrong reason.
    private(set) var failure: (any Error)?
    private(set) var ran = false

    init(base: InMemoryRecordStore = InMemoryRecordStore()) {
        self.base = base
    }

    func arm(
        _ id: UUID, kind: EnvelopeKind = .item, at moment: Moment? = nil,
        _ run: @escaping @Sendable () async throws -> Void = {}
    ) {
        (target, reads, ran, failure) = (RecordKey(recordID: id, kind: kind), 0, false, nil)
        hook = moment.map { ($0, run) }
    }

    private func reach(_ moment: Moment) async {
        guard let due = hook, due.moment == moment else { return }
        hook = nil
        ran = true
        do { try await due.run() } catch { failure = error }
    }

    func loadAccount() async throws -> AccountRecord? {
        await reach(.after(reads))
        return await base.loadAccount()
    }

    func record(_ key: RecordKey) async throws -> StoredRecord? {
        await reach(.after(reads))
        if key == target {
            reads += 1
            await reach(.read(reads))
        }
        return await base.record(key)
    }

    func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        await reach(.after(reads))
        return await base.records(in: vaultID, kind: kind)
    }

    func commit(_ change: StoreChange) async throws {
        await reach(.after(reads))
        let written = change.upserts.map(\.key) + change.conditionalDeletions.map(\.key)
        if let target, written.contains(target) { await reach(.commit) }
        try await base.commit(change)
    }

    func eraseAll() async throws { await base.eraseAll() }

    /// Puts `row` in the place of the one held, whatever their versions, as a shared vault's take-out and the replay
    /// after it do (docs/02-architecture.md §8.10).
    func replace(with row: StoredRecord) async throws {
        try await base.commit(StoreChange(deletions: [row.key]))
        try await base.commit(StoreChange(upserts: [row]))
    }
}

/// The Trash screen's Delete Permanently and Restore, and what the screen says of them.
extension AdversarialAccountScreenTests {
    /// Two devices of one account with one item, which the second has just edited and published and the first has
    /// moved to the trash without having seen that.
    struct Unseen {
        static let note = "a recovery phrase written on the iPad"
        let store: ItemReadHookStore
        let a: TestVault
        let b: TestVault
        let itemID: UUID
        let trash: TrashModel

        @MainActor static func make() async throws -> Unseen {
            let transport = InMemorySyncTransport()
            let store = ItemReadHookStore()
            let a = TestVault(store: store, sync: SyncSettings(state: InMemorySyncStateStore(), transport: transport))
            try await a.createAccount()
            let b = try await a.enrolledDevice(over: transport)
            try await b.session.unlock(password: TestVault.password)
            let personal = try #require(await a.session.personalVaultID)
            let item = try await a.session.save(
                Item(
                    vaultID: personal, title: "Library", scopes: [],
                    fields: [Field(kind: .password, label: "Password", value: "a password of old")]))
            for session in [b.session, a.session, b.session] { try await session.sync() }
            var draft = try await b.session.item(id: item.id)
            draft.notes = note
            try await b.session.save(draft)
            try await b.session.sync()
            try await a.session.trash(id: item.id)
            let trash = TrashModel(context: AdversarialAccountScreenTests.context(a.session))
            await trash.load()
            return Unseen(store: store, a: a, b: b, itemID: item.id, trash: trash)
        }
    }

    /// Threat: no adversary is needed, and one helps: A1, who holds the transport, chooses when another device's edit
    /// arrives. The person confirms the deletion of the item on screen, and a sync merges an edit they never saw while
    /// the deletion is on its way through the session. A deletion covers what its author had seen, on every device and
    /// for good, so it must be of the version that was shown: whenever the edit lands, nothing is deleted, the item is
    /// listed again as it is now, and the edit is there on both devices (PRD F7.7).
    @Test("an edit that arrives while a confirmed deletion runs is never deleted with the item, on either device")
    func deletionOfTheVersionShown() async throws {
        let plain = try await Unseen.make()
        await plain.store.arm(plain.itemID)
        await plain.trash.deletePermanently(try #require(plain.trash.rows.first))
        #expect(plain.trash.errorMessage == nil && plain.trash.rows.isEmpty)
        let reads = await plain.store.reads
        #expect(reads == 1, "the comparison, on the row the deletion then names")

        for moment in (1...reads).map(ItemReadHookStore.Moment.read) + [.commit] {
            let f = try await Unseen.make()
            let session = f.a.session
            await f.store.arm(f.itemID, at: moment) { _ = try await session.sync() }
            await f.trash.deletePermanently(try #require(f.trash.rows.first))
            #expect(await f.store.ran)
            #expect(await f.store.failure == nil)
            #expect(f.trash.errorMessage == TrashModel.changedMessage, "at \(moment)")
            #expect(f.trash.rows.map(\.fate) == [.changedElsewhere], "listed again, as it is now")
            for session in [f.a.session, f.b.session, f.a.session] { try await session.sync() }
            for device in [f.a, f.b] {
                let kept = try await device.session.item(id: f.itemID)
                #expect(kept.notes == Unseen.note, "the edit was erased with the item, at \(moment)")
            }

            // The next answer is about what the person sees now, and counts everywhere.
            await f.trash.load()
            await f.trash.deletePermanently(try #require(f.trash.rows.first))
            #expect(f.trash.errorMessage == nil && f.trash.rows.isEmpty)
            for session in [f.a.session, f.b.session] { try await session.sync() }
            await #expect(throws: VaultError.itemNotFound(f.itemID)) { try await f.b.session.item(id: f.itemID) }
        }
    }

    /// Threat: A4, a member of a shared vault whose removal takes their version of an item out, so that the replay puts
    /// another member's in its place: a version with the same number, written by someone else, holding an edit the person
    /// never saw. The number alone says nothing changed. What is compared is what the shown version contains, and what
    /// the commit names is the row that was compared.
    @Test("another device's version with the same number is not the one that was shown")
    func sameNumberOtherVersion() async throws {
        for moment in [nil, .read(1), .commit] as [ItemReadHookStore.Moment?] {
            let f = try await Unseen.make()
            // Both write twice from what both hold, so both arrive at the same number.
            for session in [f.a.session, f.b.session, f.a.session] { try await session.sync() }
            try await f.a.session.restore(id: f.itemID)
            for session in [f.a.session, f.b.session] { try await session.sync() }
            for (device, note) in [(f.a, "written here"), (f.b, "written there, and not seen here")] {
                var draft = try await device.session.item(id: f.itemID)
                draft.notes = note
                try await device.session.save(draft)
                try await device.session.trash(id: f.itemID)
            }
            await f.trash.load()
            let key = RecordKey(recordID: f.itemID, kind: .item)
            let own = try #require(try await f.a.store.record(key))
            let other = try #require(try await f.b.store.record(key))
            try #require(own.version == other.version && own.deviceID != other.deviceID)

            let store = f.store
            if let moment {
                await store.arm(f.itemID, at: moment) { try await store.replace(with: other) }
            } else {
                try await store.replace(with: other)
            }
            let row = try #require(f.trash.rows.first)
            await f.trash.deletePermanently(row)
            #expect(f.trash.errorMessage == TrashModel.changedMessage, "at \(String(describing: moment))")
            #expect(try await f.a.session.item(id: f.itemID).notes == "written there, and not seen here")
            await f.trash.restore(row)
            #expect(f.trash.errorMessage == TrashModel.changedMessage)
            #expect(try await f.a.session.item(id: f.itemID).isTrashed, "restored on an answer about another version")
        }
    }

    /// Threat: A4's vault seen from a device the session lets change nothing there (one whose ID does not commit to its
    /// account, which every other member's device ignores, Z162). A screen that offered it Restore and Delete, and a
    /// day on which the item goes, told the person something untrue, and the deletion they thought made was not. What
    /// the screen says is the session's own answer, the one its writes are refused with.
    @Test("a device that may not change a shared vault is offered nothing in its trash and told no date")
    func deviceThatMayNotWrite() async throws {
        let household = SharedVaultHousehold()
        let home = try await household.household(roles: [.readWrite], seed: 16_200)
        let item = try await home.owner.session.save(
            Item(vaultID: home.vaultID, title: "Router", scopes: [], fields: []))
        try await home.owner.session.trash(id: item.id)
        try await home.owner.session.syncAll()
        let deviceID = try #require(UUID(uuidString: "D1620000-0000-4000-8000-000000000162"))
        let device = try await home.members[0].enrolledDevice(
            deviceID: deviceID, over: household.transport, directory: household.directory, modifiedClient: true)
        try await device.session.acceptInvitation(
            Invitation(vaultID: home.vaultID, ownerAccountID: home.owner.accountID),
            ownerEvidence: .safetyNumber(home.owner.safetyNumber))
        try await device.session.syncAll()
        await device.session.playModifiedClient(false)

        #expect(try await device.session.writeRefusal(inVault: home.vaultID) == .deviceIDDoesNotCommit)
        let reason = ErrorWording.message(for: SharedVaultError.deviceIDDoesNotCommit)
        let model = TrashModel(context: Self.context(device.session))
        for afterward in [false, true] {
            if afterward {
                await device.vault.clock.advance(by: VaultConfiguration.trashRetention * 2)
                await device.session.lock()
                try await device.session.unlock(password: TestVault.password)
            }
            await model.load()
            let row = try #require(model.rows.first, "the purge, a write too, left it")
            #expect(row.fate == .readOnly(reason: reason) && !row.mayRestore && !row.mayDelete)
            #expect(!row.explanation.contains("Kept until") && !row.explanation.contains("30 days"))
            await model.deletePermanently(row)
            #expect(model.errorMessage == reason && model.rows.count == 1, "asked all the same, the session refuses")
        }
        let vault = try #require(try await VaultRow.load(from: device.session).first { $0.id == home.vaultID })
        #expect(vault.isReadOnly && vault.readOnlyReason == reason)
        let vaults = VaultsModel(context: Self.context(device.session))
        await vaults.load()
        #expect(vaults.row(home.vaultID)?.readOnlyReason == reason)
        #expect(try await home.members[0].session.writeRefusal(inVault: home.vaultID) == nil)
    }

    /// Threat: none; the same answer when the device's key cannot be read for a moment. It is said while it lasts and
    /// not after, and the account's own vaults are not affected.
    @Test("a device key that cannot be read just now closes a shared vault's trash, until it can be")
    func unreadableDeviceKeyInTheTrash() async throws {
        let keys = UnreadableDeviceKeyStore(base: FakeDeviceKeyStore(seed: 16_241))
        let vault = TestVault(
            sync: SyncSettings(state: InMemorySyncStateStore(), transport: InMemorySyncTransport()), seed: 16_241,
            deviceKeys: keys)
        try await vault.createAccount()
        await vault.session.configureSharing(
            SharingSettings(
                state: InMemorySharingStateStore(), contacts: InMemoryVerifiedContactStore(),
                directory: InMemoryKeyBundleDirectory(), shareAccess: RecordingShareAccess()))
        try await vault.session.sync()
        let shared = try await vault.session.createVault(name: "Household").id
        try await vault.session.shareVault(shared)
        let personal = try #require(await vault.session.personalVaultID)
        for vaultID in [shared, personal] {
            let item = try await vault.session.save(Item(vaultID: vaultID, title: "Router", scopes: [], fields: []))
            try await vault.session.trash(id: item.id)
        }
        let model = TrashModel(context: Self.context(vault.session))
        await keys.setUnreadable(true)
        await model.load()
        #expect(model.rows.filter(\.mayDelete).count == 1, "the Personal vault's")
        let reason = ErrorWording.message(for: SharedVaultError.deviceKeyUnreadable)
        #expect(model.rows.contains { $0.fate == .readOnly(reason: reason) })
        // Its owner is not offered a new name for it either, which the session refuses for the same reason.
        let vaults = try await VaultRow.load(from: vault.session)
        #expect(vaults.filter(\.isReadOnly).map(\.id) == [shared])
        #expect(vaults.first { $0.id == shared }?.readOnlyReason == reason)
        await #expect(throws: SharedVaultError.deviceKeyUnreadable) {
            try await vault.session.renameVault(id: shared, to: "Family")
        }
        await keys.setUnreadable(false)
        await model.load()
        #expect(model.rows.count == 2 && model.rows.allSatisfy(\.mayDelete))
    }
}
