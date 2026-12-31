import Foundation
import SecureMemory
import Testing
import WatchwordEnvelope
import WatchwordHygiene
import WatchwordModel
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordKit

/// Rows a newer version of the app left in the store (docs/02-architecture.md §7.5), read by this build after the app
/// was put back to it: nothing is written over them. And revoking a device whose changes wait for an update (§7.8).
@Suite("Vault session: later versions")
struct LaterVersionRowTests {
    /// `row` as a build that writes `schemaVersion` would have named it. It does not decrypt, which no reader gets to
    /// find out: the context is compared first.
    /// `ahead` versions on, for a store that takes no row over one of the same version.
    static func relabelled(_ row: StoredRecord, schemaVersion: UInt64, ahead: UInt64 = 0) throws -> StoredRecord {
        let (header, offset) = try EnvelopeHeader.parse(row.envelope, expecting: row.kind)
        var context = EnvelopeContext(
            recordID: row.recordID, vaultID: row.vaultID, schemaVersion: 1, kind: row.kind, keyID: row.keyID,
            recordVersion: row.version)
        #expect(header.aad == context.canonicalAAD())
        context.schemaVersion = schemaVersion
        context.recordVersion += ahead
        var later = row
        later.version += ahead
        later.envelope = try Envelope(
            header: EnvelopeHeader(
                kind: row.kind, keyID: row.keyID, nonce: header.nonce, aad: context.canonicalAAD()),
            ciphertext: Array(row.envelope[offset...])
        ).serialized()
        return later
    }

    /// Each merger on its own, without the engine's check before it: a later version is an error, and a row damaged in
    /// any other way is still replaced.
    @Test("no merger takes a stored row of a later version for damage")
    func mergers() async throws {
        let pair = try await SyncedHygieneTests.Pair.make()
        let item = try await pair.a.session.save(
            HygieneSessionFixture.login(pair.vaultID, title: "Bank", host: "bank.example", password: "Zr8@Wn4&x7#Vq9!"))
        _ = try await pair.scan(pair.a)
        // The Personal vault has no description until it is renamed.
        try await pair.a.session.renameVault(id: pair.vaultID, to: "Mine")
        let adapter = VaultSyncAdapter(session: pair.a.session)
        let device = try #require(await pair.a.session.account?.deviceID)
        let mergers: [(RecordKey, any RecordMerger)] = [
            (
                RecordKey(recordID: item.id, kind: .item),
                ItemRecordMerger(sealer: adapter, deviceID: device)
            ),
            (RecordKey(recordID: pair.vaultID, kind: .vaultMetadata), VaultMetadataMerger(sealer: adapter)),
            (RecordKey(recordID: item.id, kind: .scanStatus), ScanStatusMerger(sealer: adapter)),
        ]
        for (key, merger) in mergers {
            let remote = try #require(try await pair.a.store.record(key), "\(key.kind)")
            let later = try Self.relabelled(remote, schemaVersion: 2)
            await #expect(throws: EnvelopeError.laterSchemaVersion(2), "\(key.kind)") {
                try await merger.merge(local: later, remote: remote)
            }
            // Below what any build wrote, so a mismatch.
            let damaged = try Self.relabelled(remote, schemaVersion: 0)
            guard case .replace(let row) = try await merger.merge(local: damaged, remote: remote) else {
                Issue.record("a damaged \(key.kind) row was kept")
                continue
            }
            #expect(row.version == remote.version + 1)
        }
    }

    @Test("a vault described by a newer version is not renamed over it, nor its scan results written over")
    func otherWriters() async throws {
        let pair = try await SyncedHygieneTests.Pair.make()
        let session = pair.a.session
        let item = try await session.save(
            HygieneSessionFixture.login(pair.vaultID, title: "Bank", host: "bank.example", password: "Zr8@Wn4&x7#Vq9!"))
        _ = try await pair.scan(pair.a)
        // The Personal vault has no description until it is renamed.
        try await pair.a.session.renameVault(id: pair.vaultID, to: "Mine")
        for key in [
            RecordKey(recordID: pair.vaultID, kind: .vaultMetadata), RecordKey(recordID: item.id, kind: .scanStatus),
        ] {
            let row = try #require(try await pair.a.store.record(key))
            let later = try Self.relabelled(row, schemaVersion: 2, ahead: 1)
            try await pair.a.store.commit(StoreChange(upserts: [later]))
            if key.kind == .vaultMetadata {
                await #expect(throws: EnvelopeError.laterSchemaVersion(2)) {
                    try await session.renameVault(id: pair.vaultID, to: "Renamed")
                }
            } else {
                await session.publishScanObservation(of: item, since: await session.lockEpoch)
            }
            #expect(try await pair.a.store.record(key) == later, "\(key.kind)")
            // Damaged in any other way, it is replaced, as before.
            try await pair.a.store.commit(StoreChange(upserts: [Self.relabelled(row, schemaVersion: 0, ahead: 2)]))
            if key.kind == .vaultMetadata {
                try await session.renameVault(id: pair.vaultID, to: "Renamed")
            } else {
                await session.publishScanObservation(of: item, since: await session.lockEpoch)
            }
            #expect(try await pair.a.store.record(key)?.version ?? 0 > row.version + 2, "\(key.kind)")
        }
    }

    // MARK: - Revoking a device whose changes wait (§7.8)

    /// Two devices of one account: `second` wrote an item with something in the same segment that `first`, on an older
    /// build, does not read.
    struct Waiting {
        let first: TestVault
        let second: TestVault
        let secondID: UUID
        let itemID: UUID
        let personalID: UUID
        /// The account's other vault, empty.
        let workID: UUID

        /// The kinds an older build reads: scan results only at a version that no build ever wrote.
        static let older: [EnvelopeKind: ClosedRange<UInt64>] = [
            .item: ItemCodec.schemaVersions, .vaultMetadata: VaultMetadataCodec.schemaVersions, .scanStatus: 0...0,
        ]

        static func make() async throws -> Waiting {
            let transport = InMemorySyncTransport()
            let original = TestVault.syncing(over: transport)
            try await original.createAccount()
            let work = try await original.session.createVault(name: "Work")
            try await original.session.sync()
            let second = try await original.enrolledDevice(over: transport)
            try await second.session.unlock(password: TestVault.password)
            try await original.session.sync()
            await original.session.lock()
            let first = original.relaunched(reading: older)
            try await first.session.unlock(password: TestVault.password)
            let vaultID = try #require(await second.session.personalVaultID)
            let secondID = try #require(await second.session.account?.deviceID)
            let item = try await second.session.save(Item(vaultID: vaultID, title: "Bank", scopes: [], fields: []))
            let waiting = Waiting(
                first: first, second: second, secondID: secondID, itemID: item.id, personalID: vaultID,
                workID: work.id)
            try await waiting.writeScanRecordAndSync(beside: item)
            return waiting
        }

        func writeScanRecordAndSync(beside item: Item) async throws {
            try await second.session.storeScanRecord(beside: item)
            try await second.session.sync()
            #expect(try await first.session.syncAll().combined.requiresNewerVersion)
        }

        /// One more change of `second`'s in `vaultID`, whose key this build does not lack, and one it does not read.
        func writeMore(in vaultID: UUID) async throws {
            let item = try await second.session.save(Item(vaultID: vaultID, title: "More", scopes: [], fields: []))
            try await writeScanRecordAndSync(beside: item)
        }

        /// Runs `more` while `first` derives the last key a removal needs, after the first question was asked.
        func duringTheDerivation(_ choice: Int, _ more: @escaping @Sendable () async throws -> Void) async {
            let step: AwayWork = choice == 0 ? .passwordChangeCheck : .passwordChangeDerivation
            await first.session.setAwayWorkHook { current, _ in
                guard current == step else { return }
                await #expect(throws: Never.self) { try await more() }
            }
        }

        func updated() async throws -> TestVault {
            await first.session.lock()
            let updated = first.relaunched(seed: 12, reading: SyncSettings.everyKind)
            try await updated.session.unlock(password: TestVault.password)
            return updated
        }

        func isRevoked(on vault: TestVault) async throws -> Bool {
            try await vault.session.devices().first { $0.id == secondID }?.isRevoked == true
        }
    }

    static func refusal(_ body: () async throws -> Void) async throws -> ChangesAwaitingUpdate? {
        do {
            try await body()
        } catch VaultError.changesAwaitUpdate(let changes) {
            return changes
        }
        return nil
    }

    static let choices: [RevocationPasswordChoice] = [
        .keepPassword(current: TestVault.password),
        .change(current: TestVault.password, new: "a brand new passphrase"),
    ]

    @Test("a device whose changes wait for an update is not revoked unasked, and after the update nothing is lost")
    func revocationWaits() async throws {
        let setup = try await Waiting.make()
        let changes = try #require(
            try await Self.refusal {
                try await setup.first.session.revokeDevice(setup.secondID, password: Self.choices[0])
            })
        #expect(
            changes.deviceID == setup.secondID && changes.vaults == [setup.personalID]
                && changes.uncheckedVaults.isEmpty && !changes.isFollowUp)
        #expect(try await !setup.isRevoked(on: setup.first))
        // Asked before a password is derived.
        let derived = LockedValue(0)
        await setup.first.session.setDerivedKeyProbe { _, _ in derived.withLock { $0 += 1 } }
        #expect(
            try await Self.refusal {
                try await setup.first.session.revokeDevice(
                    setup.secondID, password: .keepPassword(current: "not the password"))
            } == changes)
        #expect(derived.withLock { $0 } == 0)

        let updated = try await setup.updated()
        try await updated.session.sync()
        try await updated.session.revokeDevice(setup.secondID, password: Self.choices[0])
        try await updated.session.sync()
        #expect(try await setup.isRevoked(on: updated))
        #expect(try await updated.session.item(id: setup.itemID).title == "Bank")
    }

    /// A stolen device: the person says yes, and it is out at once, whether or not the password changes with it.
    @Test("told of it, the person can revoke the device at once", arguments: [0, 1])
    func revocationConfirmed(_ choice: Int) async throws {
        let setup = try await Waiting.make()
        let session = setup.first.session
        let changes = try #require(
            try await Self.refusal { try await session.revokeDevice(setup.secondID, password: Self.choices[choice]) })
        try await session.revokeDevice(setup.secondID, password: Self.choices[choice], losing: changes)
        #expect(try await setup.isRevoked(on: setup.first))
        let report = try await session.syncAll()
        #expect(!report.combined.requiresNewerVersion)
        // Dropped, as the person was told.
        #expect(try await session.items().items.isEmpty)
    }

    /// A stolen device that goes on publishing: what it sends to a vault the person said yes for is behind what waits
    /// there and lost with it, so it asks nothing again, however much of it comes and whenever.
    @Test("nothing the device sends to a vault answered for asks again", arguments: [0, 1])
    func moreInTheSameVault(_ choice: Int) async throws {
        let setup = try await Waiting.make()
        let session = setup.first.session
        let changes = try #require(
            try await Self.refusal { try await session.revokeDevice(setup.secondID, password: Self.choices[choice]) })
        try await setup.writeMore(in: setup.personalID)
        await setup.duringTheDerivation(choice) { try await setup.writeMore(in: setup.personalID) }
        try await session.revokeDevice(setup.secondID, password: Self.choices[choice], losing: changes)
        #expect(try await setup.isRevoked(on: setup.first))
    }

    /// A stolen device that prepared for its removal: four vaults made beforehand, beside the account's two, and each
    /// time the person has said yes its changes arrive in another. It is out after the second yes.
    @Test("a device with vaults prepared for it is asked about twice and no more")
    func preparedVaults() async throws {
        let setup = try await Waiting.make()
        let session = setup.first.session
        var vaults = [setup.workID]
        for number in 1...4 {
            vaults.append(try await setup.second.session.createVault(name: "Prepared \(number)").id)
        }
        try await setup.second.session.sync()
        try await session.sync()
        var yes: ChangesAwaitingUpdate?
        var questions = 0
        while let asked = try await Self.refusal({
            try await session.revokeDevice(setup.secondID, password: Self.choices[0], losing: yes)
        }) {
            (yes, questions) = (asked, questions + 1)
            try #require(questions <= 2)
            try await setup.writeMore(in: vaults.removeFirst())
        }
        #expect(questions == 2 && yes?.isFollowUp == true)
        #expect(try await setup.isRevoked(on: setup.first))
    }

    /// The order at the end of the step (§7.8): the question, the registry, the intent, the commit. Changes in another
    /// vault come while a key is derived, after the first question was answered: it is asked once more, about that vault
    /// alone, and nothing of the refused removal is left here or sent, the new key and its intent included.
    @Test(
        "changes in another vault ask once more, and the refusal leaves no key, intent, row or object",
        arguments: [0, 1])
    func anotherVault(_ choice: Int) async throws {
        let setup = try await Waiting.make()
        let (session, secondID) = (setup.first.session, setup.secondID)
        let first = try #require(
            try await Self.refusal { try await session.revokeDevice(secondID, password: Self.choices[choice]) })
        let accountID = try #require(await session.account?.accountID)
        let account = try await setup.first.store.loadAccount()
        let anchor = try #require(await session.readAnchor(accountID))
        let rows = try await setup.first.store.records(in: accountID, kind: .deviceRegistry)

        await setup.duringTheDerivation(choice) { try await setup.writeMore(in: setup.workID) }
        let wiped = LockedValue<[AwayWork: @Sendable () -> Bool]>([:])
        await session.setDerivedKeyProbe { step, isWiped in wiped.withLock { $0[step] = isWiped } }
        let second = try #require(
            try await Self.refusal {
                try await session.revokeDevice(secondID, password: Self.choices[choice], losing: first)
            })
        await session.setAwayWorkHook(nil)
        #expect(second.vaults == [setup.workID] && second.isFollowUp)
        let keys = wiped.withLock { $0 }
        #expect(keys.count == choice + 1 && keys.values.allSatisfy { $0() }, "a key outlived the refusal")
        #expect(try await setup.first.store.loadAccount() == account)
        #expect(await session.readAnchor(accountID) == anchor)
        #expect(try await setup.first.store.records(in: accountID, kind: .deviceRegistry) == rows)
        try await session.sync()
        try await setup.second.session.sync()
        #expect(try await !setup.isRevoked(on: setup.second))

        // The second yes answers for both.
        try await setup.writeMore(in: setup.personalID)
        try await session.revokeDevice(secondID, password: Self.choices[choice], losing: second)
        #expect(try await setup.isRevoked(on: setup.first))
    }

    @Test("a vault whose stage cannot be read is named as unchecked, and does not keep a device from being removed")
    func uncheckedVault() async throws {
        let setup = try await Waiting.make()
        await setup.first.session.lock()
        var sync = try #require(setup.first.sync)
        sync.state = UnreadableStage(base: sync.state, vaultID: setup.workID)
        let vault = TestVault(
            store: setup.first.store, keychain: setup.first.keychain, clock: setup.first.clock, sync: sync,
            deviceKeys: setup.first.deviceKeys)
        try await vault.session.unlock(password: TestVault.password)
        let changes = try #require(
            try await Self.refusal {
                try await vault.session.revokeDevice(setup.secondID, password: Self.choices[0])
            })
        #expect(changes.vaults == [setup.personalID] && changes.uncheckedVaults == [setup.workID])
        try await vault.session.revokeDevice(setup.secondID, password: Self.choices[0], losing: changes)
        #expect(try await setup.isRevoked(on: vault))
    }

    @Test("a yes answers for one device and the vaults it named, a second one for every vault")
    func whatAYesAnswersFor() throws {
        let (device, a, b) = (UUID(), UUID(), UUID())
        func asked(
            of device: UUID = device, waiting: Set<UUID> = [], unchecked: Set<UUID> = [],
            after yes: ChangesAwaitingUpdate? = nil
        ) -> ChangesAwaitingUpdate? {
            ChangesAwaitingUpdate(deviceID: device, waiting: waiting, unchecked: unchecked, after: yes)
        }
        #expect(asked() == nil)
        let yes = try #require(asked(waiting: [a]))
        #expect(yes.vaults == [a] && !yes.isFollowUp)
        #expect(asked(waiting: [a], after: yes) == nil)
        #expect(asked(unchecked: [a], after: yes) == nil, "told that changes wait there, which is more")
        // What could not be checked is less than what is known to wait.
        let unchecked = try #require(asked(unchecked: [a]))
        #expect(unchecked.vaults.isEmpty && unchecked.uncheckedVaults == [a] && !unchecked.isFollowUp)
        #expect(asked(unchecked: [a], after: unchecked) == nil)
        #expect(asked(waiting: [a], after: unchecked)?.vaults == [a])

        let second = try #require(asked(waiting: [a, b], after: yes))
        #expect(second.vaults == [b] && second.isFollowUp, "only what is new is named")
        #expect(asked(unchecked: [b], after: yes)?.isFollowUp == true)
        #expect(asked(waiting: [a, b, UUID()], unchecked: [UUID()], after: second) == nil)
        // A yes about another device answers for nothing, and is no first question of this one's.
        for other in [yes, second] {
            let fresh = try #require(asked(of: UUID(), waiting: [a], after: other))
            #expect(fresh.vaults == [a] && !fresh.isFollowUp)
        }
    }
}

/// A sync state store over `base` that cannot read what is staged in one vault.
struct UnreadableStage: SyncStateStore {
    let base: any SyncStateStore
    let vaultID: UUID

    func staged(vaultID: UUID) async throws -> [StagedObject] {
        guard vaultID != self.vaultID else { throw RecordStoreError.malformedRow("staged") }
        return try await base.staged(vaultID: vaultID)
    }
    func loadState(vaultID: UUID) async throws -> SyncState? { try await base.loadState(vaultID: vaultID) }
    func saveState(_ state: SyncState) async throws { try await base.saveState(state) }
    func stage(_ object: StagedObject) async throws { try await base.stage(object) }
    func unstage(_ locations: [SyncObjectLocation]) async throws { try await base.unstage(locations) }
    func prepared(_ deletion: PendingDeletion) async throws -> PendingDeletion { try await base.prepared(deletion) }
    func addPendingDeletion(_ deletion: PendingDeletion) async throws { try await base.addPendingDeletion(deletion) }
    func pendingDeletions(vaultID: UUID) async throws -> [RecordKey: PendingDeletion] {
        try await base.pendingDeletions(vaultID: vaultID)
    }
    func removePendingDeletions(_ deletions: [RecordKey: RecordStamp], vaultID: UUID) async throws {
        try await base.removePendingDeletions(deletions, vaultID: vaultID)
    }
    func quarantine(_ entry: SyncEntry, vaultID: UUID) async throws -> Bool {
        try await base.quarantine(entry, vaultID: vaultID)
    }
    func quarantineTakenOut(_ entry: SyncEntry, vaultID: UUID) async throws {
        try await base.quarantineTakenOut(entry, vaultID: vaultID)
    }
    func quarantined(vaultID: UUID) async throws -> [SyncEntry] { try await base.quarantined(vaultID: vaultID) }
    func discardQuarantined(_ entries: [SyncEntry], vaultID: UUID) async throws {
        try await base.discardQuarantined(entries, vaultID: vaultID)
    }
    func holdsQuarantined(_ entry: SyncEntry, vaultID: UUID) async throws -> Bool {
        try await base.holdsQuarantined(entry, vaultID: vaultID)
    }
    func quarantineUsage(vaultID: UUID) async throws -> QuarantineUsage {
        try await base.quarantineUsage(vaultID: vaultID)
    }
    func stash(vaultID: UUID) async throws -> [UInt8]? { try await base.stash(vaultID: vaultID) }
    func saveStash(_ bytes: [UInt8], vaultID: UUID) async throws { try await base.saveStash(bytes, vaultID: vaultID) }
    func eraseAll() async throws { try await base.eraseAll() }
}

extension SyncSettings {
    /// What this build reads of every kind.
    static let everyKind: [EnvelopeKind: ClosedRange<UInt64>] = [
        .item: ItemCodec.schemaVersions, .vaultMetadata: VaultMetadataCodec.schemaVersions,
        .scanStatus: ScanStatusCodec.schemaVersions,
    ]
}

extension VaultSession {
    /// Stores a synced scan record for `item`, as a check of it here would, without hygiene configured: the next segment
    /// this device publishes carries it beside whatever else it wrote.
    func storeScanRecord(beside item: Item) async throws {
        guard let account = try await loadAccount(), let keys,
            let vaultKey = currentVaultKey(item.vaultID, keys: keys, account: account)
        else { throw VaultError.noAccount }
        let key = RecordKey(recordID: item.id, kind: .scanStatus)
        let existing = try await store.record(key)
        let revision = try nextRevision(in: item.vaultID, above: existing, account: account)
        let row = try sealScanStatus(
            SyncedScanRecord(
                itemID: item.id, vaultID: item.vaultID, version: revision.version,
                observations: [
                    SyncedScanRecord.Observation(
                        device: account.deviceID, revision: revision.version, keyID: vaultKey.key.keyID,
                        scannedAt: Date(timeIntervalSince1970: 1_800_000_000), results: [:])
                ]), vaultKey: vaultKey, account: account)
        var change = StoreChange(upserts: [row])
        change.expectations[key] = .asRead(existing)
        try await writer(for: account).commit(change)
    }
}
