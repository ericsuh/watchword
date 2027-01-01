import Foundation
import Testing
import WatchwordModel
import WatchwordPresentation
import WatchwordSharing
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordKit

extension VaultSession {
    /// For tests: a registration of this installation under way (`registrationInFlight`), as an unlock's is while a
    /// sync reads the device's standing.
    func setRegistrationInFlightForTest(_ inFlight: Bool) {
        registrationInFlight = inFlight
    }

    /// For tests: a sync under way (`syncInFlight`), as an automatic one is when it began while a person's removal or
    /// rotation awaited between its first sync and its last.
    func setSyncInFlightForTest(_ inFlight: Bool) {
        syncInFlight = inFlight
    }

    /// For tests: the vault's take-out owed from now on (`takeOutsOwed`), as for a vault whose take-out became owed
    /// between its first pass, which was not owed, and its replay: in production a take-out run re-entrantly during
    /// the sync, by a person's removal or rotation (`carryOutRotation`'s reseal; V72, V75). A carried vault's first
    /// pass is the carry's and publishes nothing, so there the notice says the changes wait.
    func markTakeOutOwedForTest(_ vaultID: UUID) {
        takeOutsOwed.insert(vaultID)
    }

    /// For tests: what a take-out left where it took `key`'s row out (into the quarantine, out of the store) and then
    /// threw, with the vault still owed, and the basis since come back to the one judged. Since Z274 a take-out saves
    /// the judged head unsettled before its first row goes, so this is the state of one before then; the judged-basis
    /// guard's request for a replay (Z269) stays, and this pins it.
    func leavePartialTakeOut(of key: RecordKey, in vaultID: UUID) async throws {
        guard let row = try await store.record(key), let syncSettings, let account = try await loadAccount() else {
            return
        }
        try await syncSettings.state.quarantine(SyncEntry(row), vaultID: vaultID)
        try await store.commit(StoreChange(conditionalDeletions: [row]), as: account.deviceID)
        takeOutsOwed.insert(vaultID)
    }

    /// For tests: a vault whose index is being rebuilt (`indexRebuilding`, a replay asked for, nothing judged, as
    /// `shareVault` and joining leave it) while an entry of `takeOutsOwed` stands for it from before, as for a take-out
    /// owed against the index the rebuild replaces.
    func rebuildIndexWhileOwedForTest(_ vaultID: UUID) {
        guard sharing.vaults[vaultID] != nil else { return }
        sharing.vaults[vaultID]?.indexRebuilding = true
        sharing.vaults[vaultID]?.needsReconcile = true
        sharing.vaults[vaultID]?.index.judgedHead = nil
        takeOutsOwed.insert(vaultID)
    }

    /// For tests: the vault's judged basis comes back to the head last judged and saved (a revocation the basis was
    /// bound by stops counting), stood for by moving that judged head to the basis as it is now, saved. An unsettled
    /// head (`nil`) is one no basis equals, and is left as it is.
    func basisComesBackToTheJudgedHead(_ vaultID: UUID) async throws {
        guard sharing.vaults[vaultID]?.index.judgedHead != nil, let basis = await judgedBasis(vaultID) else { return }
        sharing.vaults[vaultID]?.index.judgedHead = basis
        sharing.vaults[vaultID]?.indexChanged = true
        try await saveSharedVault(vaultID)
    }
}

// The review of round 24 (docs/06-adversarial-review.md Z267 on): a take-out that is owed (`takeOutsOwed`, Z262) and
// what the sync does meanwhile, in the suite "shared vaults through the session".
extension AdversarialSharedVaultTests {
    /// Z262's setting: a removed member's late write that the member merged before learning of the removal, the
    /// member's device relaunched over `failing` with a replay owed, and a permanent deletion in the member's Personal
    /// vault queued before that. Without `replayOwed` no replay is asked for either, as where a revocation, which
    /// brings no key, moves what counts.
    struct OwedTakeOut {
        let household: SharedVaultHousehold
        let owner: SharingAccount
        let removed: SharingAccount
        let member: SharingAccount
        let vaultID: UUID
        let bank: UUID
        let personal: UUID
        let sync: SyncSettings
        let failing: LoadFailingSyncState
        let relaunched: TestVault
    }

    static func owedTakeOut(replayOwed: Bool = true, memberRole: MemberRole = .readWrite) async throws -> OwedTakeOut {
        let household = SharedVaultHousehold()
        let owner = try await household.account(seed: 900)
        let (removed, removedView) = try await household.withheldAccount(seed: 917)
        let (member, memberView) = try await household.withheldAccount(seed: 934)
        let vaultID = try await owner.session.createVault(name: "Household").id
        try await owner.session.shareVault(vaultID)
        try await owner.invite(removed, to: vaultID, as: .readWrite, owner: owner)
        try await owner.invite(member, to: vaultID, as: memberRole, owner: owner)
        let bank = try await owner.session.save(Self.bank(in: vaultID))
        let personal = try #require(try await member.vault.store.loadAccount()?.personalVaultID)
        let doomed = try await member.session.save(Self.bank(in: personal))
        try await Self.syncAll([owner, removed, member])
        var before = try await removed.session.item(id: bank.id)
        before.title = "Written while a member"
        try await removed.session.save(before)
        try await Self.syncAll([removed, owner, member])

        // The removal is withheld from both members; the removed member writes late, and the member merges it.
        await removedView.withholdNew(under: SharingObjectLocation.vaultPrefix(vaultID))
        await memberView.withholdNew(under: SharingObjectLocation.vaultPrefix(vaultID))
        try await owner.session.removeMember(removed.accountID, from: vaultID)
        try await removed.session.save(
            Self.setting(.password, to: "late-password", in: try await removed.session.item(id: bank.id)))
        try await removed.session.sync()
        try await member.session.sync()
        #expect(try await member.session.item(id: bank.id).field(.password)?.value == "late-password")
        try await owner.session.sync()
        // A deletion of the member's own, in a vault the removal does not touch.
        try await member.session.trash(id: doomed.id)
        try await member.session.deletePermanently(id: doomed.id)

        await member.session.lock()
        let sync = try #require(member.vault.sync)
        let failing = LoadFailingSyncState(base: sync.state, vaultID: vaultID)
        let relaunched = TestVault(
            store: member.vault.store, keychain: member.vault.keychain, biometrics: member.vault.biometrics,
            clock: member.vault.clock,
            sync: SyncSettings(state: failing, transport: sync.transport, configuration: sync.configuration),
            seed: 935, deviceKeys: member.vault.deviceKeys)
        await relaunched.session.configureSharing(
            SharingSettings(
                state: member.state, contacts: member.contacts, directory: household.directory,
                shareAccess: member.shareAccess))
        try await relaunched.session.unlock(password: TestVault.password)
        await memberView.reveal()
        _ = try? await relaunched.session.sharedVaultStatus(vaultID)
        if replayOwed {
            await relaunched.session.requestReplay(vaultID)
            #expect(await relaunched.session.replayIsRequested(vaultID), "no replay owed: nothing is tested")
        } else {
            try await relaunched.session.takeInMembershipWithoutReplayForTest(vaultID)
        }
        return OwedTakeOut(
            household: household, owner: owner, removed: removed, member: member, vaultID: vaultID, bank: bank.id,
            personal: personal,
            sync: sync, failing: failing, relaunched: relaunched)
    }

    /// The person's edit of the item that holds the late write, on the relaunched device, before its sync.
    static func editOverTheLateWrite(_ setting: OwedTakeOut) async throws {
        var edit = try await setting.relaunched.session.item(id: setting.bank)
        edit.title = "Edited over the late write"
        try await setting.relaunched.session.save(edit)
    }

    /// Once a take-out has finished, the edit, built on the late write, is held aside here with it, as an edit made
    /// before this device learnt of the removal is with no failure at all (S44), and the deletions wait for it like
    /// for any work of this device's that reached nobody (Z44), until the person discards it under Held-Aside Changes,
    /// as here; then a sync sends them.
    static func discardTheHeldAsideEdit(_ setting: OwedTakeOut, after last: AccountSyncReport, in session: VaultSession)
        async throws
    {
        #expect(last.deletionsHeldBack == [setting.vaultID])
        let ownDevice = try #require(try await setting.member.vault.store.loadAccount()?.deviceID)
        let edits = try await session.quarantine().filter {
            $0.vaultID == setting.vaultID && $0.entry.recordID == setting.bank && $0.entry.device == ownDevice
        }
        #expect(!edits.isEmpty, "the edit was not held aside")
        try await session.discardQuarantined(edits)
        _ = try await session.syncAll()
    }

    /// Threat: a removed member (A4) whose late write this device merged before it learnt of the removal, and a sync
    /// state store that fails the reads of both take-outs of one sync, the sharing pass's and the replay loop's (a busy
    /// or damaged database); the review of round 24 (Z267, the replay loop's failure path of Z262, pinned by nothing).
    /// `prepareSharedReplay` must throw, so that no replay runs after a take-out that did not finish, and the replay
    /// loop must hold this device's deletions in every vault for that sync: what the take-out may have put aside of
    /// this device's own could be the copy half of a move whose deletion is queued (PRD F7.6). With `try?` the replay
    /// ran, and without the hold the Personal vault's deletion went out. After a relaunch over a store that reads, the
    /// owed take-out is not forgotten: the late write is taken out and the deletion goes out.
    @Test("a sync whose two take-outs fail holds every deletion, and a relaunch takes the late write out")
    func replayLoopTakeOutThatFailsHoldsDeletions() async throws {
        let setting = try await Self.owedTakeOut()
        let (vaultID, failing, relaunched) = (setting.vaultID, setting.failing, setting.relaunched)
        // The person's edit of the item, over the late write: unpublished work of this device's in the vault, which
        // a replay that runs after a take-out that did not finish would publish.
        try await Self.editOverTheLateWrite(setting)
        // The third read of the vault's state is the sharing pass's take-out, the sixth the replay loop's (as traced;
        // a change in the reads between them shows below, as a take-out that did not fail).
        await failing.script([.read, .read, .fail(before: nil), .read, .read, .fail(before: nil)])
        let first = try await relaunched.session.syncAll()
        #expect(await failing.failed == 2, "not both take-outs failed: nothing is tested")
        #expect(first.sharing[vaultID]?.failure != nil, "the take-out's failure was not reported")
        #expect(first.vaults[vaultID]?.pushedEntries == 0, "a replay ran after a take-out that did not finish")
        // Said, in words of its own (Z268): not as something moved that reached nobody.
        #expect(first.takeOutUnfinished == [vaultID], "the hold was silent")
        // Nothing of this device's went out there, so the notice says its changes wait (Z273).
        #expect(first.takeOutUnfinishedSentNothing == [vaultID])
        #expect(SyncSummary(first).notices.contains(.takeOutUnfinished(changesWait: true)))
        #expect(!SyncSummary(first).notices.contains(.deletionsHeldBack))
        let pending = try await setting.sync.state.pendingDeletions(vaultID: setting.personal)
        #expect(pending.count == 1, "the deletion went out after a take-out that did not finish")
        #expect(try await relaunched.session.item(id: setting.bank).field(.password)?.value == "late-password")

        // Relaunched again over a state store that reads: the owed take-out is not forgotten.
        await relaunched.session.lock()
        let member = setting.member
        let again = TestVault(
            store: member.vault.store, keychain: member.vault.keychain, biometrics: member.vault.biometrics,
            clock: member.vault.clock, sync: setting.sync, seed: 936, deviceKeys: member.vault.deviceKeys)
        await again.session.configureSharing(
            SharingSettings(state: member.state, contacts: member.contacts, directory: setting.household.directory))
        try await again.session.unlock(password: TestVault.password)
        var last = AccountSyncReport()
        for _ in 0..<3 {
            last = try await again.session.syncAll()
            try await setting.owner.session.sync()
        }
        #expect(last.takeOutUnfinished.isEmpty, "a take-out that finished is still reported unfinished")
        let settled = try await again.session.item(id: setting.bank)
        #expect(settled.field(.password)?.value == "bank-password", "the removed member's late write was kept")
        try await Self.discardTheHeldAsideEdit(setting, after: last, in: again.session)
        #expect(
            try await setting.sync.state.pendingDeletions(vaultID: setting.personal).isEmpty,
            "the deletion never went out")
    }

    /// Threat: none but local failure; the review of round 24 (Z269, finding 5, pre-existing). A take-out that took
    /// rows out of the vault and then threw (a conditional commit lost to a save, a quarantine write) leaves the vault
    /// owed; if the basis then comes back to the one judged (a revocation it was bound by stops counting), the next
    /// take-out returns at its judged-basis guard. It cleared the owed entry and asked for nothing, so what it had
    /// taken out stayed out of the vault, in the quarantine, until some later replay happened to rebuild it: nothing
    /// lost, but items missing meanwhile. The guard now asks for the replay when it clears an owed entry.
    @Test("an owed take-out found at the judged basis asks for the replay that rebuilds what it took out")
    func owedTakeOutAtTheJudgedBasisReplays() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, members) = try await household.household(roles: [.readWrite], seed: 30_900)
        let member = members[0]
        let saved = try await owner.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([owner, member])
        #expect(await member.session.judgementIsSettled(vaultID), "the judgement is not settled: nothing is tested")
        let key = RecordKey(recordID: saved.id, kind: .item)
        try await member.session.leavePartialTakeOut(of: key, in: vaultID)
        #expect(try await member.vault.store.record(key) == nil, "the row was not taken out: nothing is tested")

        try await member.session.syncAll()
        #expect(try await member.vault.store.record(key) != nil, "what the take-out took out was not rebuilt")
        #expect(try await member.session.item(id: saved.id).field(.password)?.value == "bank-password")
        #expect(await member.session.judgementIsSettled(vaultID))
    }

    /// Threat: a removed member (A4) whose late write this device merged before it learnt of the removal, and a record
    /// store whose listing fails once in the middle of the sharing pass's take-out (a busy or damaged database), after
    /// it has taken the late write's row out; the review of round 25 (Z274, finding 2, Z269 across a relaunch). The
    /// take-out throws with the row out of the vault and the vault owed (`takeOutsOwed`), which is in memory. If the
    /// basis then comes back to the head last judged and the app is relaunched, the next take-out found
    /// `judgedHead == basis` with nothing owed, asked for no replay, and the item stayed missing from the vault (held
    /// aside in the quarantine) until some later replay. The take-out now saves the judged head unsettled before the
    /// first row goes, so a relaunch takes out and replays, and the item is rebuilt from what counts.
    @Test("a take-out that took a row out and threw leaves the basis unsettled, so a relaunch rebuilds the item")
    func partialTakeOutReplaysAfterARelaunch() async throws {
        let setting = try await Self.owedTakeOut(replayOwed: false)
        let (member, vaultID) = (setting.member, setting.vaultID)
        let key = RecordKey(recordID: setting.bank, kind: .item)
        await setting.relaunched.session.lock()
        // What the owner's device published since the removal, its re-seal of the item among it, is not shown: merged,
        // it would rebuild the item with no replay, and nothing would be tested.
        let view = try #require(setting.sync.transport as? WithholdingTransport)
        let ownerDevice = try #require(try await setting.owner.vault.store.loadAccount()).deviceID
        let merged = try #require(try await setting.sync.state.loadState(vaultID: vaultID)?.merged[ownerDevice])
        await view.withhold(
            Set(
                (merged + 1...merged + 20).map {
                    SyncObjectLocation.segment(vaultID: vaultID, author: ownerDevice, sequence: $0).name
                }))
        let listing = ListingFailingStore(base: member.vault.store)
        let failing = TestVault(
            store: listing, keychain: member.vault.keychain, biometrics: member.vault.biometrics,
            clock: member.vault.clock, sync: setting.sync, seed: 937, deviceKeys: member.vault.deviceKeys)
        await failing.session.configureSharing(
            SharingSettings(state: member.state, contacts: member.contacts, directory: setting.household.directory))
        try await failing.session.unlock(password: TestVault.password)
        #expect(try await member.vault.store.record(key) != nil)
        // The take-out lists the vault's items, takes the late write out, and fails listing its description.
        await listing.failListings(of: .vaultMetadata, times: 1)
        let first = try await failing.session.syncAll()
        #expect(await listing.refused == 1, "no listing failed: nothing is tested")
        #expect(first.sharing[vaultID]?.failure != nil, "the take-out's failure was not reported")
        #expect(first.takeOutUnfinished == [vaultID], "the take-out finished: nothing is tested")
        #expect(try await member.vault.store.record(key) == nil, "the row was not taken out: nothing is tested")

        // The basis comes back to the head last judged (stood for), and the app is relaunched.
        try await failing.session.basisComesBackToTheJudgedHead(vaultID)
        await failing.session.lock()
        let again = TestVault(
            store: member.vault.store, keychain: member.vault.keychain, biometrics: member.vault.biometrics,
            clock: member.vault.clock, sync: setting.sync, seed: 938, deviceKeys: member.vault.deviceKeys)
        await again.session.configureSharing(
            SharingSettings(state: member.state, contacts: member.contacts, directory: setting.household.directory))
        try await again.session.unlock(password: TestVault.password)
        for _ in 0..<2 { _ = try await again.session.syncAll() }
        #expect(try await member.vault.store.record(key) != nil, "what the take-out took out stayed out, relaunched")
        #expect(try await again.session.item(id: setting.bank).field(.password)?.value == "bank-password")
        #expect(await again.session.judgementIsSettled(vaultID))
    }

    /// Threat: a removed member (A4) whose late write this device merged before it learnt of the removal, the person's
    /// edit of that item made before the sync, and a sync state store that fails the sharing pass's take-out (a busy
    /// or damaged database); the review of round 24 (Z270, finding 7, a window of the design's that Z262 made sure
    /// ends). While the take-out was owed the vault's first pass still published, so the edit went out on a version
    /// built on the late write, which every other device holds aside (S44). An owed vault's first pass now publishes
    /// nothing; where no replay follows, or its take-out fails too, the vault is named (`takeOutUnfinished`) and no
    /// deletion goes out. Not wedged: the next take-out that finishes ends it, and the vault publishes again.
    @Test(
        "an owed take-out's vault publishes nothing in its first pass, and publishes again once one finishes",
        arguments: [true, false])
    func owedTakeOutPublishesNothingFirst(replayOwed: Bool) async throws {
        let setting = try await Self.owedTakeOut(replayOwed: replayOwed)
        let (vaultID, failing, relaunched) = (setting.vaultID, setting.failing, setting.relaunched)
        try await Self.editOverTheLateWrite(setting)
        // The third read of the vault's state is the sharing pass's take-out.
        await failing.script([.read, .read, .fail(before: nil)])
        let first = try await relaunched.session.syncAll()
        #expect(await failing.failed == 1, "the take-out did not fail: nothing is tested")
        #expect(first.sharing[vaultID]?.failure != nil, "the take-out's failure was not reported")
        #expect(first.vaults[vaultID]?.pushedEntries == 0, "an owed vault published")
        if replayOwed {
            // The replay's take-out finished in the same sync: nothing is owed, and the edit was taken out with the
            // late write it was built on.
            #expect(first.takeOutUnfinished.isEmpty)
        } else {
            #expect(first.takeOutUnfinished == [vaultID], "the vault that published nothing was not named")
            #expect(first.takeOutUnfinishedSentNothing == [vaultID])
            #expect(
                try await setting.sync.state.pendingDeletions(vaultID: setting.personal).count == 1,
                "a deletion went out while the vault was owed")
        }

        // The next take-out finishes: nothing is owed, and the vault publishes again.
        var last = AccountSyncReport()
        for _ in 0..<2 { last = try await relaunched.session.syncAll() }
        #expect(last.takeOutUnfinished.isEmpty, "a take-out that finished is still reported unfinished")
        #expect(try await relaunched.session.item(id: setting.bank).field(.password)?.value == "bank-password")
        try await Self.discardTheHeldAsideEdit(setting, after: last, in: relaunched.session)
        #expect(try await setting.sync.state.pendingDeletions(vaultID: setting.personal).isEmpty)
        let later = try await relaunched.session.save(Self.bank(in: vaultID))
        _ = try await relaunched.session.syncAll()
        try await setting.owner.session.sync()
        #expect((try? await setting.owner.session.item(id: later.id)) != nil, "the vault never published again")
    }

    /// Threat: none but local failure, as Z262's (the review of round 24, Z270). A vault whose take-out was not owed as
    /// its first pass ran (nothing to take out then), where that pass learnt something that asks for a replay, and the
    /// replay's take-out fails on its state read: the first pass published, so only the replay loop's own hold
    /// (`takeOutFailed`) keeps the deletions back after what the take-out may have put aside. Without it the Personal
    /// vault's deletion went out in that sync.
    @Test("a replay's take-out that fails holds deletions where the vault's first pass was not owed")
    func replayTakeOutFailsAfterAPassThatPublished() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, members) = try await household.household(roles: [.readWrite], seed: 31_100)
        let member = members[0]
        _ = try await owner.session.save(Self.bank(in: vaultID))
        let personal = try #require(try await member.vault.store.loadAccount()?.personalVaultID)
        let doomed = try await member.session.save(Self.bank(in: personal))
        try await Self.syncAll([owner, member])
        try await member.session.trash(id: doomed.id)
        try await member.session.deletePermanently(id: doomed.id)

        await member.session.lock()
        let sync = try #require(member.vault.sync)
        let failing = LoadFailingSyncState(base: sync.state, vaultID: vaultID)
        let relaunched = TestVault(
            store: member.vault.store, keychain: member.vault.keychain, biometrics: member.vault.biometrics,
            clock: member.vault.clock,
            sync: SyncSettings(state: failing, transport: sync.transport, configuration: sync.configuration),
            seed: 31_101, deviceKeys: member.vault.deviceKeys)
        await relaunched.session.configureSharing(
            SharingSettings(state: member.state, contacts: member.contacts, directory: household.directory))
        try await relaunched.session.unlock(password: TestVault.password)
        // Work of this device's in the shared vault, which its first pass publishes: that pass was not owed.
        let added = try await relaunched.session.save(Self.bank(in: vaultID))
        let session = relaunched.session
        // The third read of the vault's state is its first pass's, where the replay is asked for; the seventh is the
        // replay loop's take-out (as traced; a change shows below, as a take-out that did not fail).
        await failing.script([
            .read, .read, .readAfter({ await session.requestReplay(vaultID) }), .read, .read, .read, .fail(before: nil),
        ])
        let first = try await relaunched.session.syncAll()
        #expect(await failing.failed == 1, "the replay's take-out did not fail: nothing is tested")
        #expect((first.vaults[vaultID]?.pushedEntries ?? 0) > 0, "the first pass did not publish: nothing is tested")
        #expect(first.takeOutUnfinished == [vaultID], "the hold was silent")
        // The first pass sent this device's changes: the notice says only that changes made there may wait (Z273).
        #expect(first.takeOutUnfinishedSentNothing.isEmpty, "a vault that published is said to have sent nothing")
        let notices = SyncSummary(first).notices
        #expect(notices.contains(.takeOutUnfinished(changesWait: false)))
        #expect(!notices.contains(.takeOutUnfinished(changesWait: true)), "changes this sync sent are said to wait")
        #expect(SyncNotice.takeOutUnfinished(changesWait: false).text.contains("may wait too"))
        #expect(
            try await sync.state.pendingDeletions(vaultID: personal).count == 1,
            "the deletion went out after a take-out that did not finish")

        // The next take-out finishes, and the deletion goes out.
        let next = try await relaunched.session.syncAll()
        #expect(next.takeOutUnfinished.isEmpty)
        #expect(try await sync.state.pendingDeletions(vaultID: personal).isEmpty, "the deletion never went out")
        try await owner.session.sync()
        #expect((try? await owner.session.item(id: added.id)) != nil)
    }

    /// Threat: none but a stale entry of `takeOutsOwed` beside an index being rebuilt; the review of round 25 (Z275,
    /// finding 3, by mutation). The rebuilding guard of the take-out clears the owed entry, and that is load-bearing:
    /// `sharedEngineDidRun` asks whether the vault is owed before whether its index is being rebuilt, so without the
    /// clear no pass ever ended the rebuild, every take-out returned at the guard, and the vault stayed owed for the
    /// session: its first pass published nothing (Z270) and every sync held every deletion (`takeOutUnfinished`). With
    /// it, the rebuild ends in the first sync, and the vault publishes and settles.
    @Test("a vault owed while its index is rebuilt is not owed for good: it publishes and settles")
    func owedWhileRebuildingIsNotWedged() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, members) = try await household.household(roles: [.readWrite], seed: 31_600)
        let member = members[0]
        _ = try await owner.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([owner, member])
        await member.session.rebuildIndexWhileOwedForTest(vaultID)
        let added = try await member.session.save(Self.bank(in: vaultID))

        let first = try await member.session.syncAll()
        #expect(first.takeOutUnfinished.isEmpty, "the stale owed entry held every deletion")
        let second = try await member.session.syncAll()
        #expect(second.takeOutUnfinished.isEmpty, "the vault stayed owed")
        #expect(await member.session.judgementIsSettled(vaultID), "the rebuild never ended")
        try await owner.session.sync()
        #expect((try? await owner.session.item(id: added.id)) != nil, "the vault never published")
    }

    /// Threat: none needed; the review of round 24 (Z272, finding 4). An unlocked sync whose device key is held but
    /// that a registration under way keeps download-only (a same-ID registration begun while the sync read the
    /// standing as active, Z253) is said to wait for the registration (`ownDeviceKeyWait == .registering`, Z264), not
    /// for an unlock. No other test reached the branch: a restored store registers through `.absent`.
    @Test("a held key with a registration under way says the sync waits for the registration")
    func heldKeyWhileRegistering() async throws {
        let vault = TestVault(
            sync: SyncSettings(state: InMemorySyncStateStore(), transport: InMemorySyncTransport()), seed: 31_200)
        try await vault.createAccount()
        #expect(try await vault.session.syncAll().ownDeviceKeyWait == nil)
        await vault.session.setRegistrationInFlightForTest(true)
        let report = try await vault.session.syncAll()
        #expect(report.ownDeviceKeyWait == .registering, "the registration under way was not said")
        #expect(report.combined.deferredUntilUnlock, "a sync with a registration under way wrote")
        await vault.session.setRegistrationInFlightForTest(false)
        #expect(try await vault.session.syncAll().ownDeviceKeyWait == nil)
    }
}
