import Foundation
import Testing
import WatchwordCommonServices
import WatchwordEnvelope
import WatchwordLinuxServices
import WatchwordModel
import WatchwordPresentation
import WatchwordSharing
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordKit

extension VaultSession {
    /// For tests: the vault's index as it is where no segment recorded here is `device`'s, so that a row of that
    /// device's is one no segment carried here: as an earlier ID's unpublished work is after a restore.
    func forgetStreamForTest(_ device: UUID, in vaultID: UUID) {
        sharing.vaults[vaultID]?.index.forget(stream: device)
    }

    /// For tests: a segment of another device's stream recorded that carried a version of `row`'s record with `row`'s
    /// number, as two devices that edit one item at once give theirs, and that was held aside here rather than merged.
    func recordAnotherVersionForTest(numberedAs row: StoredRecord) {
        let version = VersionKey(recordID: row.recordID, kind: row.kind.rawValue, version: row.version)
        sharing.vaults[row.vaultID]?.index.record(
            device: SyncFixtures.deviceB, sequence: 1,
            segment: SharedStreamIndex.Segment(
                digest: [UInt8](repeating: 1, count: 32), account: SyncFixtures.deviceC, entries: [version]))
    }

    /// For tests: the vault's membership, and the keys it hands this account, taken in with no replay asked for: what a
    /// change of what counts that brings no key leaves, as a revocation does (Z153). A removal alone always brings one.
    func takeInMembershipWithoutReplayForTest(_ vaultID: UUID) async throws {
        let before = try sharedVault(vaultID)
        _ = try await ingestMembership(vaultID)
        _ = try await admitVaultKeys(vaultID)
        _ = try await fetchCurrentKey(vaultID)
        sharing.vaults[vaultID]?.needsReconcile = before.needsReconcile
        sharing.vaults[vaultID]?.index.judgedHead = before.index.judgedHead
        try await saveSharedVault(vaultID)
    }

    /// For tests: the vault as it is where its ledger could not be loaded.
    func dropLedgerForTest(of vaultID: UUID) {
        sharing.vaults[vaultID] = nil
    }

    /// For tests: `versions` as the names of what this device's take-outs held aside.
    func nameTakenOutForTest(_ versions: Set<VersionKey>, in vaultID: UUID) {
        sharing.vaults[vaultID]?.ownTakenOut = versions
    }
}

// Review finding Z299 (docs/06-adversarial-review.md): a take-out whose row the quarantine's store refuses for a crowded
// digest, over the store the app uses. In the suite "shared vaults through the session".
extension AdversarialSharedVaultTests {
    /// What A8 does with `sync.sqlite` to have the quarantine refuse `row`: sixteen kept rows given its lookup digest,
    /// which the record store beside it is enough to compute. `first` is the first of the sixteen record IDs.
    private static func crowdTheDigest(of row: StoredRecord, first: UInt8, state: SQLiteSyncStateStore, url: URL)
        async throws
    {
        let entry = SyncEntry(row)
        let planted = (first..<first + 16).map { SyncFixtures.entry($0) }
        for plant in planted { #expect(try state.quarantine(plant, vaultID: row.vaultID)) }
        let raw = try AdversarialSyncTests.rawConnection(url)
        for plant in planted {
            try raw.query(
                "UPDATE quarantine_entries SET digest = ? WHERE digest = ?",
                [
                    .integer(Int64(bitPattern: entry.quarantineDigest)),
                    .integer(Int64(bitPattern: plant.quarantineDigest)),
                ])
        }
        raw.close()
        try #require(try !state.quarantine(entry, vaultID: row.vaultID), "the digest is not crowded: nothing is tested")
        try #require(try !state.holdsQuarantined(entry, vaultID: row.vaultID))
    }

    /// Threat: A8, who can read the record store and write `sync.sqlite`, against a member who moved an item into a
    /// shared vault, and edited another there, and was removed from it before their device synced. The take-out holds
    /// both aside, as writes after the cut. With sixteen rows planted under each one's digest, the store refused them,
    /// the take-out removed the rows whatever it said, and nothing was reported. The edit was lost. So was the moved
    /// item, everywhere: its only copy was neither in the vault nor held aside, so nothing held back the deletion of
    /// the original (Z44), which this sync published. Both are held aside now, nothing of them goes out, no sync
    /// replays the log for them, and the deletion goes only once the person has discarded the copy. The edited item is
    /// gone from the removed member's device (it has no key of the vault's now to merge the log with). A store that
    /// cannot write them (here a trigger that fails the insert, for a full disk) leaves both in the vault for the next
    /// sync.
    @Test("a take-out holds this device's unpublished work aside however crowded its digest is")
    func unpublishedWorkUnderACrowdedDigest() async throws {
        let household = SharedVaultHousehold()
        let url = StateStoreFixtures.temporaryURL()
        let state = try SQLiteSyncStateStore(url: url, attributes: NoFileAttributePolicy())
        let owner = try await household.account(seed: 29_900)
        let member = try await household.account(seed: 29_917, syncState: state)
        let vaultID = try await owner.session.createVault(name: "Household").id
        try await owner.session.shareVault(vaultID)
        try await owner.invite(member, to: vaultID, as: .readWrite, owner: owner)
        let personal = try #require(await member.session.personalVaultID)
        let shared = try await owner.session.save(Self.bank(in: vaultID))
        let original = try await member.session.save(Self.bank(in: personal))
        try await Self.syncAll([owner, member])

        let copy = try await member.session.move(itemID: original.id, to: vaultID)
        var edit = try await member.session.item(id: shared.id)
        edit.title = "Edited before the removal was known"
        try await member.session.save(edit)
        let keys = [copy.id, shared.id].map { RecordKey(recordID: $0, kind: .item) }
        var rows: [StoredRecord] = []
        for key in keys { rows.append(try #require(try await member.vault.store.record(key))) }
        try await Self.crowdTheDigest(of: rows[0], first: 1, state: state, url: url)
        try await Self.crowdTheDigest(of: rows[1], first: 101, state: state, url: url)
        try await owner.session.removeMember(member.accountID, from: vaultID)

        // Another device's version with the edit's number does not make the edit one the log holds.
        await member.session.recordAnotherVersionForTest(numberedAs: rows[1])

        let raw = try AdversarialSyncTests.rawConnection(url)
        try raw.execute(
            "CREATE TRIGGER full BEFORE INSERT ON quarantine_entries BEGIN SELECT RAISE(ABORT, 'full'); END")
        let failed = try await member.session.syncAll()
        #expect(failed.sharing[vaultID]?.failure != nil, "the take-out did not fail: nothing is tested")
        for (key, row) in zip(keys, rows) {
            #expect(try await member.vault.store.record(key) == row, "removed though it could not be held aside")
        }
        #expect(try state.pendingDeletions(vaultID: personal).count == 1)
        try raw.execute("DROP TRIGGER full")
        raw.close()

        for round in 1...3 {
            let report = try await member.session.syncAll()
            let context: Comment = "sync \(round)"
            for row in rows {
                #expect(try state.holdsQuarantined(SyncEntry(row), vaultID: vaultID), context)
            }
            #expect(try state.quarantined(vaultID: vaultID).count == 34, "each is kept once")
            for key in keys {
                #expect(try await member.vault.store.record(key) == nil, "what does not count stayed in the vault")
            }
            #expect(try await member.session.unsharedWork(inSharedVault: vaultID) == 2, context)
            #expect(report.deletionsHeldBack == [vaultID], context)
            #expect(report.takeOutUnfinished.isEmpty && report.sharing[vaultID]?.failure == nil, context)
            #expect(report.vaults[vaultID]?.pushedEntries == 0, context)
            #expect(try state.pendingDeletions(vaultID: personal).count == 1, "the original's deletion went out")
            if round > 1 { #expect(report.vaults[vaultID]?.fetched == 0, "the log is replayed at every sync") }
        }
        try await owner.session.sync()
        #expect(try await owner.session.items(in: vaultID).items.map(\.title) == [shared.title])

        // The person discards both; then, and only then, the deletion goes.
        let mine = try await member.session.quarantine().filter { version in
            rows.contains { SyncEntry($0) == version.entry }
        }
        #expect(mine.count == 2, "the held-aside list does not show them")
        try await member.session.discardQuarantined(mine)
        let last = try await member.session.syncAll()
        #expect(last.deletionsHeldBack.isEmpty)
        #expect(try state.pendingDeletions(vaultID: personal).isEmpty)
    }

    /// Threat: a member (A5) who, once removed, publishes a late write which this device merges before it learns of the
    /// removal, its digest crowded: by versions the member crafted to share it, or by rows A8 planted, as here. The
    /// late write must not stay in the vault, shown and filled, because the quarantine will not keep it, nor hold this
    /// device's own changes and deletions. It is taken out; the report counts it as not kept; and it is not lost, the
    /// log holding it: once its author is a member again it is back. It is counted once, though the take-out and the
    /// replay after it are both refused, and not at all if the quarantine held it already. Where no segment recorded
    /// here carried the version, nothing says that the log holds it, so it is held aside like this device's unpublished
    /// work.
    @Test(
        "another member's late write goes out of the vault though its digest is crowded, counted or held aside",
        arguments: LateWrite.allCases)
    fileprivate func lateWriteUnderACrowdedDigest(late write: LateWrite) async throws {
        let household = SharedVaultHousehold()
        let url = StateStoreFixtures.temporaryURL()
        let state = try SQLiteSyncStateStore(url: url, attributes: NoFileAttributePolicy())
        let owner = try await household.account(seed: 29_950)
        let (removed, removedView) = try await household.withheldAccount(seed: 29_967)
        let memberView = WithholdingTransport(base: household.transport)
        let member = try await SharingAccount.make(
            over: memberView, directory: household.directory, seed: 29_984, syncState: state)
        let vaultID = try await owner.session.createVault(name: "Household").id
        try await owner.session.shareVault(vaultID)
        for account in [removed, member] {
            try await owner.invite(account, to: vaultID, as: .readWrite, owner: owner)
        }
        let bank = try await owner.session.save(Self.bank(in: vaultID))
        let deleted = try await member.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([owner, removed, member])

        for view in [removedView, memberView] {
            await view.withholdNew(under: SharingObjectLocation.vaultPrefix(vaultID))
        }
        try await owner.session.removeMember(removed.accountID, from: vaultID)
        try await removed.session.save(
            Self.setting(.password, to: "late-password", in: try await removed.session.item(id: bank.id)))
        try await removed.session.sync()
        try await member.session.sync()
        let key = RecordKey(recordID: bank.id, kind: .item)
        let late = try #require(try await member.vault.store.record(key))
        try #require(try await member.session.item(id: bank.id).field(.password)?.value == "late-password")
        try #require(late.deviceID == (try await removed.vault.store.loadAccount()?.deviceID))
        if write == .heldAlready {
            try #require(try state.quarantine(SyncEntry(late), vaultID: vaultID))
        } else {
            try await Self.crowdTheDigest(of: late, first: 1, state: state, url: url)
        }
        await memberView.reveal()
        if write == .uncarried { await member.session.forgetStreamForTest(late.deviceID, in: vaultID) }
        var own = Self.bank(in: vaultID)
        own.title = "The member's own"
        own = try await member.session.save(own)
        // A deletion goes out in a pass of its own, after the replay whose count the report keeps.
        try await member.session.trash(id: deleted.id)
        try await member.session.deletePermanently(id: deleted.id)

        let first = try await member.session.syncAll()
        #expect(try await member.session.item(id: bank.id).field(.password)?.value == "bank-password")
        #expect(try state.holdsQuarantined(SyncEntry(late), vaultID: vaultID) == (write != .refused))
        #expect(try state.quarantined(vaultID: vaultID).count == write.kept)
        #expect(first.vaults[vaultID]?.quarantineFull == (write == .refused ? 1 : 0), "counted once, if kept nowhere")
        #expect(try state.pendingDeletions(vaultID: vaultID).isEmpty, "this device's deletion waited")
        #expect(first.takeOutUnfinished.isEmpty && first.deletionsHeldBack.isEmpty)
        let second = try await member.session.syncAll()
        #expect(second.vaults[vaultID]?.fetched == 0 && second.vaults[vaultID]?.quarantineFull == 0)
        try await owner.session.sync()
        #expect(try await owner.session.item(id: own.id).title == own.title, "the member's own change waited")

        await removedView.reveal()
        try await owner.invite(removed, to: vaultID, as: .readWrite, owner: owner)
        try await Self.syncAll([owner, removed, member])
        #expect(try await member.session.item(id: bank.id).field(.password)?.value == "late-password")
    }

    /// Threat: A8 as above, against a version number this device used twice. A removed member's late write (A5) is
    /// merged here and edited, and the edit published; once this device learns of the removal it is taken out, so the
    /// record is back at a lower version, and after a relaunch the person's next edits reach the published one's
    /// number again. The stream index names that number and not its bytes, so the unpublished edit read as one the log
    /// holds: with its digest crowded it was refused and removed, held nowhere and counted nowhere. What a device of
    /// this account wrote is held aside whatever the index says.
    @Test("an unpublished edit whose version number this device published before is held aside")
    func reusedVersionNumberUnderACrowdedDigest() async throws {
        let household = SharedVaultHousehold()
        let url = StateStoreFixtures.temporaryURL()
        let state = try SQLiteSyncStateStore(url: url, attributes: NoFileAttributePolicy())
        let (owner, ownerView) = try await household.withheldAccount(seed: 30_000)
        let (removed, removedView) = try await household.withheldAccount(seed: 30_017)
        let memberView = WithholdingTransport(base: household.transport)
        let member = try await SharingAccount.make(
            over: memberView, directory: household.directory, seed: 30_034, syncState: state)
        let vaultID = try await owner.session.createVault(name: "Household").id
        try await owner.session.shareVault(vaultID)
        for account in [removed, member] {
            try await owner.invite(account, to: vaultID, as: .readWrite, owner: owner)
        }
        let bank = try await owner.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([owner, removed, member])

        // The owner never sees what follows in the logs, so no cut of theirs holds it.
        await ownerView.withholdNew(under: SyncObjectLocation.vaultPrefix(vaultID))
        for view in [removedView, memberView] {
            await view.withholdNew(under: SharingObjectLocation.vaultPrefix(vaultID))
        }
        try await owner.session.removeMember(removed.accountID, from: vaultID)
        try await removed.session.save(
            Self.setting(.password, to: "late-password", in: try await removed.session.item(id: bank.id)))
        try await removed.session.sync()
        try await member.session.sync()
        var edit = try await member.session.item(id: bank.id)
        try #require(edit.field(.password)?.value == "late-password")
        // Several, so that the published number is above the row that the owner's reseal leaves.
        for index in 1...4 {
            edit.title = "Built on the late write, \(index)"
            edit = try await member.session.save(edit)
        }
        let published = edit
        try await member.session.sync()
        await memberView.reveal()
        try await member.session.sync()
        try #require(try await member.session.item(id: bank.id).version < published.version)

        await member.session.lock()
        let relaunched = member.vault.relaunched()
        await relaunched.session.configureSharing(
            SharingSettings(state: member.state, contacts: member.contacts, directory: household.directory))
        try await relaunched.session.unlock(password: TestVault.password)
        var own = try await relaunched.session.item(id: bank.id)
        while own.version < published.version {
            own.title = "Unpublished, after version \(own.version)"
            own = try await relaunched.session.save(own)
        }
        try #require(own.version == published.version, "no version number is used twice: nothing is tested")
        let row = try #require(try await member.vault.store.record(RecordKey(recordID: bank.id, kind: .item)))
        try await Self.crowdTheDigest(of: row, first: 1, state: state, url: url)
        try await owner.session.removeMember(member.accountID, from: vaultID)

        let report = try await relaunched.session.syncAll()
        #expect(try await member.vault.store.record(row.key) == nil, "nothing was taken out")
        #expect(try state.holdsQuarantined(SyncEntry(row), vaultID: vaultID), "the unpublished edit is gone")
        #expect(report.vaults[vaultID]?.quarantineFull == 0)
    }

    /// Threat: A8 as above, against an edit a revoked device had published. No replay reads a revoked device's
    /// stream, and a shared vault writes no snapshot to hand its work on, so what the take-out removes of it and the
    /// store refuses is never offered again. The person's own laptop, revoked once their phone had merged its edit: the
    /// edit is held aside like the phone's own. Another member's laptop: refused, since a member can craft versions
    /// that share a digest and then revoke the device, but counted, though no replay counts it, and once only.
    @Test(
        "a revoked device's version is held aside if it is this account's, and counted if not",
        arguments: [true, false])
    func revokedDeviceUnderACrowdedDigest(own: Bool) async throws {
        let household = SharedVaultHousehold()
        let url = StateStoreFixtures.temporaryURL()
        let state = try SQLiteSyncStateStore(url: url, attributes: NoFileAttributePolicy())
        let (owner, ownerView) = try await household.withheldAccount(seed: own ? 30_100 : 30_200)
        let laptop = try await household.account(seed: own ? 30_117 : 30_217)
        let vaultID = try await owner.session.createVault(name: "Household").id
        try await owner.session.shareVault(vaultID)
        try await owner.invite(laptop, to: vaultID, as: .readWrite, owner: owner)
        let phone = try await laptop.enrolledDevice(
            over: household.transport, directory: household.directory, syncState: own ? state : nil)
        try await phone.session.acceptInvitation(
            Invitation(vaultID: vaultID, ownerAccountID: owner.accountID),
            ownerEvidence: .safetyNumber(owner.safetyNumber))
        let device: SharingAccount
        if own {
            device = phone
        } else {
            device = try await household.account(seed: 30_234, syncState: state)
            try await owner.invite(device, to: vaultID, as: .readWrite, owner: owner)
        }
        let bank = try await owner.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([owner, laptop, phone, device])

        await ownerView.withholdNew(under: SyncObjectLocation.vaultPrefix(vaultID))
        var edit = try await laptop.session.item(id: bank.id)
        edit.title = "Edited on the laptop"
        try await laptop.session.save(edit)
        try await Self.syncAll([laptop, phone, device])
        let row = try #require(try await device.vault.store.record(RecordKey(recordID: bank.id, kind: .item)))
        let laptopID = try await Self.deviceID(of: laptop)
        try #require(row.deviceID == laptopID)
        try await phone.session.revokeDevice(laptopID, password: .keepPassword(current: TestVault.password))
        try await Self.syncAll([phone, device])
        try #require(try await device.session.item(id: bank.id).title == "Edited on the laptop")
        try await Self.crowdTheDigest(of: row, first: 1, state: state, url: url)
        try await owner.session.removeMember(laptop.accountID, from: vaultID)

        let first = try await device.session.syncAll()
        // A removed member's own device has no key left to merge what counts with.
        #expect(
            (try? await device.session.item(id: bank.id).title) == (own ? nil : bank.title), "nothing was taken out")
        #expect(try state.holdsQuarantined(SyncEntry(row), vaultID: vaultID) == own)
        #expect(first.vaults[vaultID]?.quarantineFull == (own ? 0 : 1), "kept nowhere, and not counted once")
        let second = try await device.session.syncAll()
        #expect(second.vaults[vaultID]?.fetched == 0 && second.vaults[vaultID]?.quarantineFull == 0)
    }

    /// A member, over `store`, who has moved two items of theirs into a shared vault and was removed from it before the
    /// next sync: the vault and the two copies.
    private static func twoMovedCopies(seed: UInt64, store: RemovalSnapshotStore) async throws -> (
        household: SharedVaultHousehold, member: SharingAccount, vaultID: UUID, copies: Set<UUID>
    ) {
        let household = SharedVaultHousehold()
        let owner = try await household.account(seed: seed)
        let member = try await household.account(seed: seed + 17, store: store)
        let vaultID = try await owner.session.createVault(name: "Household").id
        try await owner.session.shareVault(vaultID)
        try await owner.invite(member, to: vaultID, as: .readWrite, owner: owner)
        let personal = try #require(await member.session.personalVaultID)
        var originals: Set<UUID> = []
        for _ in 0..<2 { originals.insert(try await member.session.save(Self.bank(in: personal)).id) }
        try await Self.syncAll([owner, member])
        var copies: Set<UUID> = []
        for original in originals { copies.insert(try await member.session.move(itemID: original, to: vaultID).id) }
        try await owner.session.removeMember(member.accountID, from: vaultID)
        return (household, member, vaultID, copies)
    }

    /// Threat: none but the process ending, as iOS ends one, between two removals of a take-out. A member moves two
    /// items into a shared vault and is removed from it before syncing; the take-out holds both copies aside, and the
    /// set that names them, for which the deletions of the originals wait (Z44, Z121), was saved with the first only.
    /// Relaunched, the device took the second copy for one that is nobody's work, and once the person had discarded
    /// the first, the second's original was erased everywhere. The set is saved, with both, before the first row goes.
    @Test("a take-out interrupted between two rows has saved the name of each it removed")
    func interruptedTakeOutNamesWhatItRemoved() async throws {
        let store = RemovalSnapshotStore(base: InMemoryRecordStore())
        let (household, member, vaultID, copies) = try await Self.twoMovedCopies(seed: 30_300, store: store)
        let personal = try #require(await member.session.personalVaultID)

        // The device's files as they are when the second copy has just left the record store.
        let sync = try #require(member.vault.sync)
        await store.snapshot(afterRemoving: copies) {
            await TestVault(store: store.base, sync: sync).backup()
        } sharing: {
            let copy = InMemorySharingStateStore()
            for key in SharingStateKey.allCases {
                await copy.setValue(await member.state.value(key, vaultID: vaultID), for: key, vaultID: vaultID)
            }
            return copy
        }
        _ = try await member.session.syncAll()
        await member.session.lock()
        let files = try #require(await store.taken, "the copies were not taken out: nothing is tested")
        let relaunched = TestVault(
            store: files.device.store, keychain: member.vault.keychain, biometrics: member.vault.biometrics,
            clock: member.vault.clock, sync: SyncSettings(state: files.device.state, transport: sync.transport),
            seed: 30_334, deviceKeys: member.vault.deviceKeys)
        await relaunched.session.configureSharing(
            SharingSettings(state: files.sharing, contacts: member.contacts, directory: household.directory))
        try await relaunched.session.unlock(password: TestVault.password)
        _ = try await relaunched.session.syncAll()
        #expect(try await relaunched.session.unsharedWork(inSharedVault: vaultID) == 2, "a copy is not named")

        let heldAside = try await relaunched.session.quarantine()
        #expect(Set(heldAside.map(\.entry.recordID)) == copies)
        for (index, version) in heldAside.enumerated() {
            #expect(await files.device.state.pendingDeletions(vaultID: personal).count == 2, "after \(index) discarded")
            try await relaunched.session.discardQuarantined([version])
            _ = try await relaunched.session.syncAll()
        }
        #expect(await files.device.state.pendingDeletions(vaultID: personal).isEmpty)
    }

    /// Threat: none but local failure: a sharing store that has room for one name and not for two (a full disk). Both
    /// names are saved at once, so neither row goes, and both go once the store takes them. Saved one at a time, each
    /// name cost a signature over all before it and a write of them, so a take-out of many cost their square.
    @Test("a take-out that cannot save the names of what it removes removes nothing")
    func unsavedNamesLeaveTheRows() async throws {
        let store = RemovalSnapshotStore(base: InMemoryRecordStore())
        let (household, member, vaultID, copies) = try await Self.twoMovedCopies(seed: 30_400, store: store)
        let personal = try #require(await member.session.personalVaultID)
        let state = try #require(member.vault.sync?.state)
        let empty = try #require(await member.state.value(.ownTakenOut, vaultID: vaultID)).count
        let sharing = SteppedSharingStore(base: member.state, limit: empty + 25)
        await member.session.configureSharing(
            SharingSettings(state: sharing, contacts: member.contacts, directory: household.directory))

        let failed = try await member.session.syncAll()
        #expect(failed.sharing[vaultID]?.failure != nil, "the take-out did not fail: nothing is tested")
        let left = Set(await store.base.records(in: vaultID, kind: .item).map(\.recordID))
        #expect(left == copies, "a row was removed before every name was saved")
        #expect(try await state.quarantined(vaultID: vaultID).isEmpty)
        #expect(try await state.pendingDeletions(vaultID: personal).count == 2)

        await sharing.heal()
        let healed = try await member.session.syncAll()
        #expect(healed.sharing[vaultID]?.failure == nil)
        #expect(try await member.session.unsharedWork(inSharedVault: vaultID) == 2)
        #expect(try await state.pendingDeletions(vaultID: personal).count == 2)
    }

    /// Threat: a removed member (A5) whose two late writes, each under a crowded digest, reach this device in one sync
    /// that replays the vault's log twice, as one does that learns something while it merges. Each replay is refused
    /// both, and the summary said that four could not be kept, of two. A version is counted once, and only if it is
    /// kept nowhere when the sync reports: not if the quarantine had room for it by the second replay, nor if its
    /// author is a member again by then and it is in the vault, as its row or as the edit the row was made on.
    @Test(
        "a version refused at two replays of one sync is counted once, and only if it is kept nowhere",
        arguments: Second.allCases)
    fileprivate func refusedAtTwoReplays(second: Second) async throws {
        let household = SharedVaultHousehold()
        let url = StateStoreFixtures.temporaryURL()
        let sqlite = try SQLiteSyncStateStore(url: url, attributes: NoFileAttributePolicy())
        let state = LoadFailingSyncState(base: sqlite, vaultID: SyncFixtures.vault)
        let owner = try await household.account(seed: 30_500)
        let (removed, removedView) = try await household.withheldAccount(seed: 30_517)
        let memberView = WithholdingTransport(base: household.transport)
        let member = try await SharingAccount.make(
            over: memberView, directory: household.directory, seed: 30_534, syncState: state)
        let vaultID = try await owner.session.createVault(name: "Household").id
        try await owner.session.shareVault(vaultID)
        for account in [removed, member] {
            try await owner.invite(account, to: vaultID, as: .readWrite, owner: owner)
        }
        let bank = try await owner.session.save(Self.bank(in: vaultID))
        let deleted = try await member.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([owner, removed, member])

        for view in [removedView, memberView] {
            await view.withholdNew(under: SharingObjectLocation.vaultPrefix(vaultID))
        }
        try await owner.session.removeMember(removed.accountID, from: vaultID)
        let key = RecordKey(recordID: bank.id, kind: .item)
        for (index, password) in ["late-1", "late-2"].enumerated() {
            try await removed.session.save(
                Self.setting(.password, to: password, in: try await removed.session.item(id: bank.id)))
            try await removed.session.sync()
            let row = try #require(try await removed.vault.store.record(key))
            try await Self.crowdTheDigest(of: row, first: UInt8(1 + index * 100), state: sqlite, url: url)
        }
        try await member.session.sync()
        try #require(try await member.session.item(id: bank.id).field(.password)?.value == "late-2")
        await memberView.reveal()
        // A deletion goes out in a pass of its own after the replays, which offers nothing.
        try await member.session.trash(id: deleted.id)
        try await member.session.deletePermanently(id: deleted.id)

        // The take-out is refused the row, and the first replay both versions; then this, before the second.
        let removedID = removed.accountID
        await state.afterRefusals(3) {
            switch second {
            case .refused: break
            case .room:
                let raw = try AdversarialSyncTests.rawConnection(url)
                try raw.execute("DELETE FROM quarantine_entries")
                raw.close()
            case .admitted:
                _ = try await owner.session.invite(removedID, to: vaultID, as: .readWrite)
                _ = try await member.session.ingestMembership(vaultID)
            }
            await member.session.requestReplay(vaultID)
        }
        let report = try await member.session.syncAll()
        let left = second == .refused ? 2 : 0
        #expect(report.vaults[vaultID]?.quarantineFull == left)
        #expect(report.combined.quarantineFull == left)
        #expect(report.combined.notKept[key]?.count ?? 0 == left)
        #expect(try sqlite.quarantined(vaultID: vaultID).count == second.kept)
        let shown = try await member.session.item(id: bank.id).field(.password)?.value
        #expect(shown == (second == .admitted ? "late-2" : "bank-password"))
        // The same of a kind with no clock: a description that is the vault's own is kept.
        let description = try #require(await member.vault.store.records(in: vaultID, kind: .vaultMetadata).first)
        #expect(
            await member.session.versionsKeptNowhere([description.key: [RecordStamp(description)]], in: vaultID)
                .isEmpty)
    }

    /// Threat: none but timing. A person removes a member, or rotates the vault's key, while a sync asks whether
    /// anything this device holds aside still waits (`holdsUnpublishedWork`), and the take-out of that removal holds
    /// this device's own edit aside after the quarantine was listed and before the answer. The gate took the names it
    /// had read for the whole set, or the edit's name for one that nothing here bears any more, and dropped it: the
    /// edit was held aside and not named, so deletions no longer waited for it (Z44). `named`: an earlier take-out that
    /// failed had saved the name already. A name of which nothing is left goes all the same.
    @Test("a take-out that runs while the deletion gate reads keeps the names it saved", arguments: [false, true])
    func takeOutWhileTheGateReads(named: Bool) async throws {
        let household = SharedVaultHousehold()
        let base = InMemorySyncStateStore()
        let state = LoadFailingSyncState(base: base, vaultID: SyncFixtures.vault)
        let owner = try await household.account(seed: named ? 30_600 : 30_700)
        let member = try await household.account(seed: named ? 30_617 : 30_717, syncState: state)
        let vaultID = try await owner.session.createVault(name: "Household").id
        try await owner.session.shareVault(vaultID)
        try await owner.invite(member, to: vaultID, as: .readWrite, owner: owner)
        var bank = try await owner.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([owner, member])
        bank = try await member.session.item(id: bank.id)
        bank.title = "Edited before the removal was known"
        try await member.session.save(bank)
        let row = try #require(try await member.vault.store.record(RecordKey(recordID: bank.id, kind: .item)))
        try await owner.session.removeMember(member.accountID, from: vaultID)

        let gone = VersionKey(recordID: SyncFixtures.vault, kind: EnvelopeKind.item.rawValue, version: 1)
        let account = try #require(try await member.vault.store.loadAccount())
        await member.session.nameTakenOutForTest([gone, VersionKey(row)], in: vaultID)
        #expect(
            await !member.session.holdsUnpublishedWork(in: vaultID, account: account),
            "a name whose row is still in the vault holds the deletions")
        #expect(await member.session.sharing.vaults[vaultID]?.ownTakenOut == [VersionKey(row)])

        await member.session.nameTakenOutForTest(named ? [gone, VersionKey(row)] : [gone], in: vaultID)
        await state.afterListing {
            _ = try await member.session.ingestMembership(vaultID)
            try await member.session.takeOutWhatNoLongerCounts(vaultID)
        }
        let holds = await member.session.holdsUnpublishedWork(in: vaultID, account: account)
        try #require(
            await base.quarantined(vaultID: vaultID).map(\.stamp) == [RecordStamp(row)], "nothing was taken out")
        #expect(await member.session.sharing.vaults[vaultID]?.ownTakenOut == [VersionKey(row)])
        if !named { #expect(holds, "an edit held aside since does not hold the deletions") }
        #expect(await member.session.holdsUnpublishedWork(in: vaultID, account: account))
    }

    /// A shared vault's owner, and a member whose sharing store and sync state a test can step into and whose view of the
    /// transport it controls.
    private struct Stepped {
        let household = SharedVaultHousehold()
        let owner: SharingAccount
        let member: SharingAccount
        let view: WithholdingTransport
        let vaultID: UUID
        let sharing: SteppedSharingStore
        let state = LoadFailingSyncState(base: InMemorySyncStateStore(), vaultID: SyncFixtures.vault)

        init(seed: UInt64) async throws {
            owner = try await household.account(seed: seed)
            view = WithholdingTransport(base: household.transport)
            member = try await SharingAccount.make(
                over: view, directory: household.directory, seed: seed + 17, syncState: state)
            vaultID = try await owner.session.createVault(name: "Household").id
            try await owner.session.shareVault(vaultID)
            try await owner.invite(member, to: vaultID, as: .readWrite, owner: owner)
            sharing = SteppedSharingStore(base: member.state)
            await member.session.configureSharing(
                SharingSettings(state: sharing, contacts: member.contacts, directory: household.directory))
        }

        /// Removes the member, on the owner's device and the transport; the member's device learns of it when it next
        /// asks.
        func remove() async throws {
            try await owner.session.removeMember(member.accountID, from: vaultID)
        }

        /// The record that makes the member one again, taken in by a call of the member's own.
        func addAgain() async throws {
            _ = try await owner.session.invite(member.accountID, to: vaultID, as: .readWrite)
            _ = try await member.session.ingestMembership(vaultID)
        }
    }

    /// Threat: none but timing. A member with unpublished edits is removed, and while their device takes those out, the
    /// record that adds them again arrives through another call. The rows still there had been judged on the head
    /// before, and all of them went: held aside and named, but gone from the vault for good, since no replay offers
    /// what was never published. The take-out stops at the row it has reached and is owed; the next, in the same sync
    /// since the addition brought a key, judges again and finds they count. `holding`: the record arrives while the
    /// first row is being held aside, so that version is in the vault and the held-aside list both, and stops holding
    /// the deletions once it has gone out.
    @Test("a take-out stops when a record that adds the member again arrives", arguments: [false, true])
    func takeOutOvertakenByANewHead(holding: Bool) async throws {
        let stepped = try await Stepped(seed: holding ? 30_800 : 30_900)
        let (owner, member, vaultID, state) = (stepped.owner, stepped.member, stepped.vaultID, stepped.state)
        let first = try await owner.session.save(Self.bank(in: vaultID))
        let second = try await owner.session.save(Self.bank(in: vaultID))
        let deleted = try await member.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([owner, member])
        for item in [first, second] {
            var edit = try await member.session.item(id: item.id)
            edit.title = "Edited, not yet sent"
            try await member.session.save(edit)
        }
        try await member.session.trash(id: deleted.id)
        try await member.session.deletePermanently(id: deleted.id)
        try await stepped.remove()

        if holding {
            await state.afterHoldingAside { try await stepped.addAgain() }
        } else {
            await stepped.sharing.whileTakingOut(vaultID, of: member.session) { try await stepped.addAgain() }
        }
        let stopped = try await member.session.syncAll()
        for item in [first, second] {
            #expect(try await member.session.item(id: item.id).title == "Edited, not yet sent", "an edit was taken out")
        }
        #expect(stopped.sharing[vaultID]?.failure != nil, "the take-out did not stop: nothing is tested")
        #expect(stopped.vaults[vaultID]?.quarantineFull == 0)
        #expect(try await state.quarantined(vaultID: vaultID).count == (holding ? 1 : 0))

        let finished = try await member.session.syncAll()
        #expect(finished.takeOutUnfinished.isEmpty && finished.sharing[vaultID]?.failure == nil)
        #expect(await !member.session.takeOutsOwed.contains(vaultID))
        try await owner.session.sync()
        for item in [first, second] {
            #expect(try await owner.session.item(id: item.id).title == "Edited, not yet sent", "an edit was not sent")
        }
        if holding {
            #expect(finished.deletionsHeldBack.isEmpty, "a version that went out holds the deletions")
        }
        #expect(try await state.pendingDeletions(vaultID: vaultID).isEmpty)
        // The names saved before the take-out stopped go with the versions they name.
        for item in [first, second] {
            var edit = try await member.session.item(id: item.id)
            edit.title = "Edited again"
            try await member.session.save(edit)
        }
        try await member.session.sync()
        #expect(await member.session.sharing.vaults[vaultID]?.ownTakenOut.isEmpty == true)
        if holding { #expect(try await member.session.quarantine().map(\.reason) == [.heldAside]) }
    }

    /// Threat: none but timing, and a device that used a version number twice. The gate lets go of a version held
    /// aside only where the vault's row is that very version, nothing else of this device's is held aside under its
    /// number, and exactly it was published. Without any one of the three, work that is in the quarantine and nowhere
    /// else would no longer hold the deletions, one of which may be of the item it was moved from (Z44).
    @Test(
        "a version held aside holds the deletions until the vault's own row of it went out", arguments: Unsent.allCases)
    fileprivate func heldAsideIsReleasedOnlyOncePublished(unsent: Unsent) async throws {
        let stepped = try await Stepped(seed: 31_400 + unsent.rawValue * 100)
        let (member, vaultID, state) = (stepped.member, stepped.vaultID, stepped.state)
        let bank = try await member.session.save(Self.bank(in: vaultID))
        try await member.session.sync()
        let key = RecordKey(recordID: bank.id, kind: .item)
        var row = try #require(try await member.vault.store.record(key))
        let account = try #require(try await member.vault.store.loadAccount())
        await member.session.nameTakenOutForTest([VersionKey(row)], in: vaultID)
        try await state.quarantineTakenOut(SyncEntry(row), vaultID: vaultID)
        var other = SyncEntry(row)
        other.envelope = [1]
        switch unsent {
        case .nothing: break
        case .anotherUnderTheNumber: try await state.quarantineTakenOut(other, vaultID: vaultID)
        case .notTheRow:
            try await state.discardQuarantined([SyncEntry(row)], vaultID: vaultID)
            try await state.quarantineTakenOut(other, vaultID: vaultID)
        case .laterPublished:
            // The row is put back as it was, below what the device has published since.
            var edit = try await member.session.item(id: bank.id)
            edit.title = "Edited and sent"
            try await member.session.save(edit)
            try await member.session.sync()
            await member.session.nameTakenOutForTest([VersionKey(row)], in: vaultID)
            let later = try #require(try await member.vault.store.record(key))
            try await member.vault.store.commit(StoreChange(conditionalDeletions: [later]))
            try await member.vault.store.commit(StoreChange(upserts: [row]))
        case .notPublished:
            var edit = try await member.session.item(id: bank.id)
            edit.title = "Edited, not yet sent"
            try await member.session.save(edit)
            row = try #require(try await member.vault.store.record(key))
            try await state.quarantineTakenOut(SyncEntry(row), vaultID: vaultID)
            await member.session.nameTakenOutForTest([VersionKey(row)], in: vaultID)
        }
        let holds = await member.session.holdsUnpublishedWork(in: vaultID, account: account)
        #expect(holds == (unsent != .nothing))
        #expect(await member.session.sharing.vaults[vaultID]?.ownTakenOut == (holds ? [VersionKey(row)] : []))
        #expect(try await !state.quarantined(vaultID: vaultID).isEmpty, "the entry is the person's to discard")
        guard unsent == .nothing else { return }
        // Listed as a shared vault's while no ledger of the vault is loaded, too.
        await member.session.dropLedgerForTest(of: vaultID)
        let screen = await QuarantineModel(context: ScreenContext(session: member.session))
        await screen.load()
        #expect(await screen.sharedRows.map(\.version.reason) == [.heldAsideAndInVault])
        let explanation = try #require(await screen.sharedRows.first?.explanation)
        #expect(explanation.contains("still holds this same version"), "\(explanation)")
    }

    /// Threat: none but timing, as above, with only a deletion queued: the take-out withdraws what an account that may
    /// not write had queued (Z57), and the record that adds it again arrived before it did.
    @Test("a take-out withdraws no deletion of a member who may write again by then")
    func withdrawalOvertakenByANewHead() async throws {
        let stepped = try await Stepped(seed: 31_000)
        let (owner, member, vaultID, state) = (stepped.owner, stepped.member, stepped.vaultID, stepped.state)
        let item = try await member.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([owner, member])
        try await member.session.trash(id: item.id)
        try await member.session.sync()
        try await member.session.deletePermanently(id: item.id)
        try await stepped.remove()
        await stepped.sharing.whileTakingOut(vaultID, of: member.session) { try await stepped.addAgain() }
        let stopped = try await member.session.syncAll()
        #expect(stopped.sharing[vaultID]?.failure != nil, "the take-out did not stop: nothing is tested")
        #expect(try await state.pendingDeletions(vaultID: vaultID).count == 1, "the deletion was withdrawn")
        try await member.session.sync()
        #expect(try await state.pendingDeletions(vaultID: vaultID).isEmpty)
        try await owner.session.sync()
        #expect(try await owner.session.items(in: vaultID).items.isEmpty, "the deletion was not sent")
    }

    /// Threat: none but timing: the same, of a revocation, which the judged basis names beside the head (Z153). The
    /// phone's unpublished edit is built on the laptop's, whose stream is missing here, so it waits for that stream and
    /// does not count; while it is being taken out the person revokes the laptop. Its stream is then waited for no
    /// longer, what names it is believed (Z144), and the edit counts. `holding`: revoked while the row is being held
    /// aside. The revocation stands from then on, and stops no later take-out: that of an item saved before the account
    /// was removed finishes.
    @Test("a take-out stops when a revocation changes what counts", arguments: [false, true])
    func takeOutOvertakenByARevocation(holding: Bool) async throws {
        let household = SharedVaultHousehold()
        let owner = try await household.account(seed: holding ? 32_100 : 31_100)
        let laptop = try await household.account(seed: holding ? 32_117 : 31_117)
        let vaultID = try await owner.session.createVault(name: "Household").id
        try await owner.session.shareVault(vaultID)
        try await owner.invite(laptop, to: vaultID, as: .readWrite, owner: owner)
        let state = LoadFailingSyncState(base: InMemorySyncStateStore(), vaultID: SyncFixtures.vault)
        let phone = try await laptop.enrolledDevice(
            over: household.transport, directory: household.directory, syncState: state)
        let sharing = SteppedSharingStore(base: phone.state)
        await phone.session.configureSharing(
            SharingSettings(state: sharing, contacts: phone.contacts, directory: household.directory))
        try await phone.session.acceptInvitation(
            Invitation(vaultID: vaultID, ownerAccountID: owner.accountID),
            ownerEvidence: .safetyNumber(owner.safetyNumber))
        let bank = try await laptop.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([laptop, owner, phone])
        var edit = try await phone.session.item(id: bank.id)
        edit.title = "Edited on the phone"
        try await phone.session.save(edit)

        let laptopID = try await Self.deviceID(of: laptop)
        await phone.session.forgetStreamForTest(laptopID, in: vaultID)
        await phone.session.requestReplay(vaultID)
        let key = RecordKey(recordID: bank.id, kind: .item)
        let row = try #require(try await phone.vault.store.record(key))
        try #require(try await !phone.session.judgeAdmits(row), "the edit counts already: nothing is tested")
        let revoke: @Sendable () async throws -> Void = {
            try await phone.session.revokeDevice(laptopID, password: .keepPassword(current: TestVault.password))
        }
        if holding {
            await state.afterHoldingAside(run: revoke)
        } else {
            await sharing.whileTakingOut(vaultID, of: phone.session, run: revoke)
        }
        await #expect(throws: VaultSession.JudgedStandingMoved.self) {
            try await phone.session.takeOutWhatNoLongerCounts(vaultID)
        }
        #expect(try await phone.vault.store.record(row.key) == row, "the edit was taken out")
        #expect(try await state.quarantined(vaultID: vaultID).count == (holding ? 1 : 0))
        let finished = try await phone.session.syncAll()
        #expect(finished.takeOutUnfinished.isEmpty && finished.sharing[vaultID]?.failure == nil)
        #expect(try await phone.session.item(id: bank.id).title == "Edited on the phone")

        // The next take-out judges with the laptop revoked, and relies on it for the owner's edit of what it wrote.
        try await owner.session.sync()
        edit = try await owner.session.item(id: bank.id)
        edit.title = "Edited by the owner"
        try await owner.session.save(edit)
        try await Self.syncAll([owner, phone])
        let unsent = try await phone.session.save(Self.bank(in: vaultID))
        let version = try #require(try await phone.vault.store.record(RecordKey(recordID: unsent.id, kind: .item)))
        try await owner.session.removeMember(laptop.accountID, from: vaultID)
        _ = try await phone.session.ingestMembership(vaultID)
        try await phone.session.takeOutWhatNoLongerCounts(vaultID)
        #expect(await phone.session.sharing.vaults[vaultID]?.index.relied.contains(laptopID) == true)
        #expect(try await phone.vault.store.record(version.key) == nil, "the item was not taken out")
        #expect(try await state.quarantined(vaultID: vaultID).contains(SyncEntry(version)))
        let last = try await phone.session.syncAll()
        #expect(last.takeOutUnfinished.isEmpty && last.sharing[vaultID]?.failure == nil)
    }

    /// Threat: none but timing: a device that no judgement in the vault rests on is revoked during a take-out. What
    /// counts is as before, so the take-out goes on: stopped by every revocation, it would leave the late write in the
    /// vault and hold the deletions for nothing.
    @Test("a revocation that no judgement rests on does not stop a take-out")
    func takeOutDuringAnUnrelatedRevocation() async throws {
        let stepped = try await Stepped(seed: 32_200)
        let (owner, member, vaultID, state) = (stepped.owner, stepped.member, stepped.vaultID, stepped.state)
        let tablet = try await stepped.household.secondDevice(of: member)
        let tabletID = try await Self.deviceID(of: tablet)
        let bank = try await owner.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([owner, member])
        var edit = try await member.session.item(id: bank.id)
        edit.title = "Edited, not yet sent"
        try await member.session.save(edit)
        try await stepped.remove()
        _ = try await member.session.ingestMembership(vaultID)
        await state.afterHoldingAside {
            try await member.session.revokeDevice(tabletID, password: .keepPassword(current: TestVault.password))
        }
        try await member.session.takeOutWhatNoLongerCounts(vaultID)
        try #require(
            try await member.session.devices().first { $0.id == tabletID }?.isRevoked == true, "nothing is tested")
        #expect(try await state.quarantined(vaultID: vaultID).count == 1)
        #expect(try await member.vault.store.record(RecordKey(recordID: bank.id, kind: .item)) == nil)
    }

    /// Threat: a removed member (A5) whose late write an administrator's device merged before it learnt of the
    /// removal, and a person there who rotates the vault's key. While the rotation seals again, its take-out of that
    /// write is overtaken by another record and stops. The rotation has gone through, its record published and its
    /// plan saved, and the person was told that it had failed. It is reported as still sealing again, and the next
    /// sync finishes it.
    @Test("a rotation whose take-out was overtaken is reported as sealing again, and the next sync finishes it")
    func rotationOvertakenByANewHead() async throws {
        let stepped = try await Stepped(seed: 32_300)
        let (owner, member, vaultID) = (stepped.owner, stepped.member, stepped.vaultID)
        let (removed, removedView) = try await stepped.household.withheldAccount(seed: 32_334)
        try await owner.invite(removed, to: vaultID, as: .readWrite, owner: owner)
        let third = try await stepped.household.account(seed: 32_351)
        try await owner.invite(third, to: vaultID, as: .readWrite, owner: owner)
        try await owner.session.changeRole(of: member.accountID, in: vaultID, to: .administrator)
        let bank = try await owner.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([owner, removed, member])
        for view in [removedView, stepped.view] {
            await view.withholdNew(under: SharingObjectLocation.vaultPrefix(vaultID))
        }
        try await owner.session.removeMember(removed.accountID, from: vaultID)
        try await removed.session.save(
            Self.setting(.password, to: "late-password", in: try await removed.session.item(id: bank.id)))
        try await Self.syncAll([removed, member])
        try #require(try await member.session.item(id: bank.id).field(.password)?.value == "late-password")
        await stepped.view.reveal()

        let oldKey = try await member.session.sharedVault(vaultID).ledger.state.vaultKeyID
        try await member.session.planRotation(.routine, in: vaultID)
        await stepped.sharing.whileTakingOut(vaultID, of: member.session) {
            try await owner.session.changeRole(of: third.accountID, in: vaultID, to: .administrator)
            _ = try await member.session.ingestMembership(vaultID)
        }
        // As if an automatic sync were under way, so that the call's own does not finish what it left.
        await member.session.setSyncInFlightForTest(true)
        var status: RotationStatus?
        do { status = try await member.session.carryOutRotation(in: vaultID) } catch { Issue.record(error) }
        await member.session.setSyncInFlightForTest(false)
        guard case .resealing(let remaining) = status, remaining > 0 else {
            Issue.record("a rotation that went through is reported as \(String(describing: status))")
            return
        }
        #expect(await member.session.takeOutsOwed.contains(vaultID), "the take-out did not stop: nothing is tested")
        #expect(try await member.session.sharedVault(vaultID).plan != nil)
        let current = try await member.session.sharedVault(vaultID).ledger.state.vaultKeyID
        #expect(current != oldKey, "the rotation's record was not adopted")

        let next = try await member.session.syncAll()
        #expect(next.takeOutUnfinished.isEmpty && next.sharing[vaultID]?.rotation == .complete)
        #expect(try await member.session.sharedVault(vaultID).plan == nil)
        #expect(try await member.session.item(id: bank.id).field(.password)?.value == "bank-password")
        let row = try await member.vault.store.record(RecordKey(recordID: bank.id, kind: .item))
        #expect(row?.keyID == current, "the item stayed under the old key")
    }

    /// Threat: none but timing: a person who edits an item while the late write it holds, a removed member's (A5), is
    /// being taken out. The edit is not lost under the removal: the take-out stops there, the first sync leaves the edit
    /// in the vault and says that it could not finish, and the second holds the edit aside, once, as built on what does
    /// not count.
    @Test("an edit made between the judgement and the removal of its row is kept, and the next sync finishes")
    func editBetweenJudgementAndRemoval() async throws {
        let stepped = try await Stepped(seed: 31_200)
        let (owner, member, vaultID, state) = (stepped.owner, stepped.member, stepped.vaultID, stepped.state)
        let (removed, removedView) = try await stepped.household.withheldAccount(seed: 31_234)
        try await owner.invite(removed, to: vaultID, as: .readWrite, owner: owner)
        let bank = try await owner.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([owner, removed, member])
        for view in [removedView, stepped.view] {
            await view.withholdNew(under: SharingObjectLocation.vaultPrefix(vaultID))
        }
        try await owner.session.removeMember(removed.accountID, from: vaultID)
        try await removed.session.save(
            Self.setting(.password, to: "late-password", in: try await removed.session.item(id: bank.id)))
        try await Self.syncAll([removed, member])
        try #require(try await member.session.item(id: bank.id).field(.password)?.value == "late-password")
        await stepped.view.reveal()
        try await member.session.takeInMembershipWithoutReplayForTest(vaultID)

        let edited = "Edited during the take-out"
        await stepped.sharing.whileTakingOut(vaultID, of: member.session) {
            var edit = try await member.session.item(id: bank.id)
            edit.title = edited
            try await member.session.save(edit)
        }
        let first = try await member.session.syncAll()
        #expect(try await member.session.item(id: bank.id).title == edited, "the edit is gone")
        #expect(first.takeOutUnfinished == [vaultID])
        #expect(first.vaults[vaultID]?.quarantineFull == 0 && first.vaults[vaultID]?.pushedEntries == 0)
        #expect(try await state.quarantined(vaultID: vaultID).isEmpty, "held aside though its row stayed")

        let row = try #require(try await member.vault.store.record(RecordKey(recordID: bank.id, kind: .item)))
        let second = try await member.session.syncAll()
        #expect(second.takeOutUnfinished.isEmpty && second.sharing[vaultID]?.failure == nil)
        #expect(second.vaults[vaultID]?.quarantineFull == 0)
        #expect(try await member.session.item(id: bank.id).title == bank.title)
        #expect(try await state.quarantined(vaultID: vaultID).contains(SyncEntry(row)), "the edit is held nowhere")
        #expect(try await member.session.unsharedWork(inSharedVault: vaultID) == 1)
    }

    /// Threat: none: a member's own edit, published while the record that removed them had not reached their
    /// device, is taken out when it does, being outside the cut. Everyone who reads the log has it, so it is not named
    /// as work nobody else has: named, it would have held every vault's deletions back until the person discarded it.
    @Test("a member's own late write that was published does not hold the deletions when it is taken out")
    func ownPublishedLateWriteIsNotNamed() async throws {
        let stepped = try await Stepped(seed: 31_300)
        let (owner, member, vaultID, state) = (stepped.owner, stepped.member, stepped.vaultID, stepped.state)
        let bank = try await owner.session.save(Self.bank(in: vaultID))
        let personal = try #require(await member.session.personalVaultID)
        let deleted = try await member.session.save(Self.bank(in: personal))
        try await Self.syncAll([owner, member])
        await stepped.view.withholdNew(under: SharingObjectLocation.vaultPrefix(vaultID))
        try await stepped.remove()
        var edit = try await member.session.item(id: bank.id)
        edit.title = "Late, and published"
        try await member.session.save(edit)
        try await member.session.sync()
        let row = try #require(try await member.vault.store.record(RecordKey(recordID: bank.id, kind: .item)))
        try await member.session.trash(id: deleted.id)
        try await member.session.deletePermanently(id: deleted.id)
        await stepped.view.reveal()

        let report = try await member.session.syncAll()
        #expect(try await member.vault.store.record(row.key) == nil, "nothing was taken out")
        #expect(try await state.quarantined(vaultID: vaultID).contains(SyncEntry(row)))
        #expect(await member.session.sharing.vaults[vaultID]?.ownTakenOut.isEmpty == true)
        #expect(report.deletionsHeldBack.isEmpty)
        #expect(try await state.pendingDeletions(vaultID: personal).isEmpty, "the deletion waited")
    }

    /// What `versionsKeptNowhere` takes a version for, of a record whose row a member wrote on top of the owner's first
    /// version. Threat: a report that says a version is kept, on the word of a row that does not hold it.
    @Test("a version counts as kept by the vault's row only if the row holds it")
    func keptByTheRow() async throws {
        let stepped = try await Stepped(seed: 31_400)
        let (owner, member, vaultID) = (stepped.owner, stepped.member, stepped.vaultID)
        let bank = try await owner.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([owner, member])
        var edit = try await member.session.item(id: bank.id)
        edit.title = "Edited by the member"
        try await member.session.save(edit)
        let key = RecordKey(recordID: bank.id, kind: .item)
        let row = try #require(try await member.vault.store.record(key))
        let ownerID = try await Self.deviceID(of: owner)
        let known = RecordStamp(version: bank.version, device: ownerID)

        for kept in [RecordStamp(row), known] {
            #expect(await member.session.versionsKeptNowhere([key: [kept]], in: vaultID).isEmpty, "\(kept) is kept")
        }
        // A later edit of the owner's; a deletion of theirs, which no row holds; and the row's own version, asked about
        // in another vault.
        let later = RecordStamp(version: bank.version + 1, device: ownerID)
        let deletion = RecordStamp(version: bank.version, device: ownerID, deleted: true)
        for lost in [later, deletion] {
            #expect(await member.session.versionsKeptNowhere([key: [lost]], in: vaultID) == [key: [lost]])
        }
        let named = [key: Set([RecordStamp(row), known])]
        #expect(await member.session.versionsKeptNowhere(named, in: SyncFixtures.vault) == named)
    }
}

/// What the second replay of one sync finds, of versions the first was refused (`refusedAtTwoReplays`).
private enum Second: CaseIterable {
    /// The digests as crowded as before.
    case refused
    /// Room: the person has discarded what crowded them.
    case room
    /// Their author a member again.
    case admitted

    /// The rows the quarantine holds afterwards, those that crowd the digests among them.
    var kept: Int { self == .room ? 2 : 32 }
}

/// What of a version held aside has not gone out, beside a row of the vault (`heldAsideIsReleasedOnlyOncePublished`).
private enum Unsent: UInt64, CaseIterable {
    /// Nothing: it is the row, and exactly it was published.
    case nothing
    /// Another version under the same number, held aside beside it.
    case anotherUnderTheNumber
    /// It is not the row, which has the same number and was published.
    case notTheRow
    /// It is the row, and a later version was published.
    case laterPublished
    /// It is the row, and an earlier version was published.
    case notPublished
}

/// What becomes of another member's late write that a take-out removes (`lateWriteUnderACrowdedDigest`).
private enum LateWrite: CaseIterable {
    /// Its author's stream carried it, and its digest is crowded.
    case refused
    /// The same, with nothing recorded here of the stream.
    case uncarried
    /// Its author's stream carried it, and the quarantine holds it from an earlier take-out.
    case heldAlready

    /// The rows the quarantine holds afterwards, the sixteen that crowd the digest among them.
    var kept: Int {
        switch self {
        case .refused: 16
        case .uncarried: 17
        case .heldAlready: 1
        }
    }
}

/// A sharing store that, given a `limit`, refuses a longer set of names of what a take-out put aside until it is healed,
/// and that can run a step while a take-out is under way.
private actor SteppedSharingStore: SharingStateStore {
    struct Full: Error {}

    let base: InMemorySharingStateStore
    private var limit: Int?
    private var underWay: (@Sendable () async -> Bool)?
    private var step: (@Sendable () async throws -> Void)?

    init(base: InMemorySharingStateStore, limit: Int? = nil) {
        self.base = base
        self.limit = limit
    }

    func heal() { limit = nil }

    /// Runs `step`, once, at the first save while a take-out of the vault is owed: what a take-out saves once it has
    /// judged every row, and before it changes anything.
    func whileTakingOut(
        _ vaultID: UUID, of session: VaultSession, run step: @escaping @Sendable () async throws -> Void
    ) {
        underWay = { await session.takeOutsOwed.contains(vaultID) }
        self.step = step
    }

    func sharedVaultIDs() async throws -> [UUID] { await base.sharedVaultIDs() }
    func value(_ key: SharingStateKey, vaultID: UUID) async throws -> [UInt8]? {
        await base.value(key, vaultID: vaultID)
    }
    func setValue(_ value: [UInt8]?, for key: SharingStateKey, vaultID: UUID) async throws {
        if key == .ownTakenOut, let limit, let value, value.count > limit { throw Full() }
        await base.setValue(value, for: key, vaultID: vaultID)
        if let step, let underWay {
            self.step = nil
            if await underWay() { try await step() } else { self.step = step }
        }
    }
}

/// A record store that has the test copy the device's files as they are once the last of some rows has been removed: what
/// a process that ends there leaves behind.
private actor RemovalSnapshotStore: RecordStore {
    typealias Device = (store: InMemoryRecordStore, state: InMemorySyncStateStore)

    let base: InMemoryRecordStore
    private(set) var taken: (device: Device, sharing: InMemorySharingStateStore)?
    private var awaited: Set<UUID> = []
    private var device: (@Sendable () async -> Device?)?
    private var sharing: (@Sendable () async -> InMemorySharingStateStore)?

    init(base: InMemoryRecordStore) {
        self.base = base
    }

    func snapshot(
        afterRemoving records: Set<UUID>, device: @escaping @Sendable () async -> Device?,
        sharing: @escaping @Sendable () async -> InMemorySharingStateStore
    ) {
        awaited = records
        self.device = device
        self.sharing = sharing
    }

    func loadAccount() async throws -> AccountRecord? { await base.loadAccount() }
    func record(_ key: RecordKey) async throws -> StoredRecord? { await base.record(key) }
    func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        await base.records(in: vaultID, kind: kind)
    }
    func eraseAll() async throws { await base.eraseAll() }

    func commit(_ change: StoreChange) async throws {
        try await base.commit(change)
        guard !awaited.isEmpty else { return }
        awaited.subtract(change.conditionalDeletions.map(\.recordID))
        if awaited.isEmpty, let device = await device?(), let sharing = await sharing?() { taken = (device, sharing) }
    }
}
