import Foundation
import Testing
import WatchwordCommonServices
import WatchwordCrypto
import WatchwordLinuxServices
import WatchwordPresentation
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordKit

/// The rows the record store keeps for the band engine (docs/02-architecture.md §6.1). The adversary is A8 of §2, who
/// can edit this device's files, and holds copies of them from any earlier moment and of other devices' of the same
/// account, but has no key. Rule 1: only what the account signed for its place acts, and what a later version signed is
/// held.
@Suite("Adversarial: signed rows of the record store", .tags(.adversarial))
struct AdversarialSignedRowTests {
    private static let (vaultID, recordID, deviceID) = (UUID(), UUID(), UUID())

    private static func journalRow(_ keyset: Keyset) throws -> DeletionJournalRow {
        try VaultSession.journalRow(
            of: JournalledDeletion(
                vaultID: vaultID, kind: .item, recordID: recordID, version: 7, deviceID: deviceID,
                erasureSummary: [1, 2, 3], after: .init(vaultID: UUID(), recordID: UUID()),
                membershipHead: Array(repeating: 4, count: 32)), signedBy: keyset)
    }

    private static func keyset(_ seed: UInt64 = 1) throws -> (Keyset, signingKey: [UInt8]) {
        var random = SeededGenerator(seed: TestEnvironment.seed(fallback: 0) &+ seed)
        let keyset = Keyset.generate(accountID: UUID(), using: &random)
        return (keyset, try keyset.publicKeyBundle().signingKey)
    }

    /// Threat: A8 changes a journal row, to have another item deleted or to have more erased than the person had seen.
    /// A change of any bit anywhere in it, a byte more and a byte less each leave a row nobody signed.
    @Test("a journal row changed anywhere is not signed")
    func changedJournalRow() throws {
        let (keyset, key) = try Self.keyset()
        let row = try Self.journalRow(keyset)
        #expect(VaultSession.deletion(in: row, signingKey: key) != .notSigned)
        for offset in row.bytes.indices {
            var changed = row
            changed.bytes[offset] ^= 1 << UInt8(offset % 8)
            #expect(VaultSession.deletion(in: changed, signingKey: key) == .notSigned, "offset \(offset)")
        }
        for bytes in [row.bytes + [0], Array(row.bytes.dropLast()), [], Array(row.bytes.prefix(62))] {
            let changed = DeletionJournalRow(key: row.key, bytes: bytes)
            #expect(VaultSession.deletion(in: changed, signingKey: key) == .notSigned)
        }
    }

    /// Threat: A8 puts a genuine row under another key: another vault's or item's, which it would then delete, or the
    /// same item's at a later stamp, which would outrank what was written since.
    @Test("a journal row moved to another place is not signed")
    func movedJournalRow() throws {
        let (keyset, key) = try Self.keyset()
        let row = try Self.journalRow(keyset)
        let moves: [(inout DeletionJournalRow.Key) -> Void] = [
            { $0.vaultID = UUID() }, { $0.recordID = UUID() }, { $0.kind += 1 }, { $0.version += 1 },
            { $0.deviceID = UUID() },
        ]
        for move in moves {
            var moved = row
            move(&moved.key)
            #expect(VaultSession.deletion(in: moved, signingKey: key) == .notSigned)
        }
    }

    /// Threat: A8 plants a row that is signed, by another account of theirs or by this one for something else: the
    /// signature of a pending deletion of the log engine, or of a record of given-up IDs, is none of a journal row.
    @Test("a journal row signed by another account, or for another purpose, is not signed")
    func otherSignatures() throws {
        let (keyset, key) = try Self.keyset()
        let row = try Self.journalRow(keyset)
        #expect(VaultSession.deletion(in: row, signingKey: try Self.keyset(2).signingKey) == .notSigned)
        let message = Array(row.bytes.dropLast(64))
        for domain in SignatureDomain.allCases where domain != .deletionJournal {
            let other = DeletionJournalRow(key: row.key, bytes: message + (try keyset.sign(message, domain: domain)))
            #expect(VaultSession.deletion(in: other, signingKey: key) == .notSigned, "\(domain)")
        }
    }

    /// Threat: A8 plants journal rows in the database of a device, for an item it holds. Nothing is deleted at an
    /// unlock or a sync, whatever the row says, and the planted rows do not keep a genuine deletion from being
    /// recorded.
    @Test("a planted journal row erases nothing")
    func plantedJournalRow() async throws {
        let fixture = try await AdversarialAccountTests.fixture(seed: 19_001)
        let store = try #require(fixture.a.store as? InMemoryRecordStore)
        let items = await store.records(in: fixture.personal, kind: .item)
        let item = try #require(items.first)
        let account = try #require(await store.loadAccount())
        let key = DeletionJournalRow.Key(
            vaultID: item.vaultID, kind: item.kind.rawValue, recordID: item.recordID, version: item.version + 1,
            deviceID: account.deviceID)
        await store.tamper(journal: DeletionJournalRow(key: key, bytes: Array(repeating: 0xAA, count: 200)))

        let signing = try await fixture.a.session.signingKey()
        let planted = try #require(await store.deletionJournal(in: fixture.personal).first)
        #expect(VaultSession.deletion(in: planted, signingKey: signing) == .notSigned)
        await fixture.a.session.lock()
        try await fixture.a.session.unlock(password: TestVault.password)
        try await fixture.a.session.sync()
        #expect(await store.record(item.key) == item)
    }

    // MARK: - The record of given-up device IDs

    /// Threat: a store restored onto other hardware twice before anything was taken over, with no adversary: each
    /// registration records the ID it gives up after those before it, in the commit that names the new one. Syncing is
    /// not configured: the record is made all the same, since it may have been until the restore.
    @Test("each registration records the ID it gives up, with or without syncing", arguments: [true, false])
    func registrationsRecordTheID(_ syncs: Bool) async throws {
        let (vault, store) = try await Self.vault(syncs: syncs, seed: 19_010)
        let first = try #require(await store.loadAccount())
        #expect(first.givenUp == nil)
        try await Self.register(vault)
        let second = try #require(await store.loadAccount())
        #expect(second.deviceID != first.deviceID)
        #expect(try await vault.givenUp() == .verified([first.deviceID]))
        try await Self.register(vault)
        #expect(try await vault.givenUp() == .verified([first.deviceID, second.deviceID]))

        // Every other write of the account row leaves it.
        let held = await store.loadAccount()?.givenUp
        try await vault.session.confirmEmergencyKitSaved()
        try await vault.session.changePassword(current: TestVault.password, new: "another long password")
        #expect(await store.loadAccount()?.givenUp == held && held != nil)
    }

    /// Threat: none; a crash at the commit that registers a new ID. Before it lands the store names the old ID and no
    /// record says it was given up; once it landed both are there, whatever the caller was told.
    @Test("the new ID and the record of the one given up are written together or not at all", arguments: [true, false])
    func crashAtTheRegistration(_ lands: Bool) async throws {
        let store = HookedRecordStore()
        let vault = TestVault(store: store, seed: 19_020)
        try await vault.createAccount()
        let before = try #require(await store.base.loadAccount())
        if lands { await store.landAndFailNextAccountCommit() } else { await store.failNextAccountCommit() }
        try? await Self.register(vault)
        let after = try #require(await store.base.loadAccount())
        #expect((after.deviceID != before.deviceID) == lands)
        #expect((after.givenUp != nil) == lands)
        let relaunched = vault.relaunched()
        try await relaunched.session.unlock(password: TestVault.password)
        // Told that it failed, the session deleted the new ID's key, so the relaunch gives that ID up in its turn.
        #expect(
            try await relaunched.givenUp() == .verified([before.deviceID] + (lands ? [after.deviceID] : [])))
    }

    /// Threat: A8 changes the record anywhere, to name a device whose work this installation would then rename.
    @Test("a record of given-up IDs changed anywhere is not signed")
    func changedRecord() async throws {
        let (vault, store) = try await Self.vault(syncs: false, seed: 19_030)
        try await Self.register(vault)
        let account = try #require(await store.loadAccount())
        let (bytes, signing) = (try #require(account.givenUp), try await vault.session.signingKey())
        for offset in bytes.indices {
            var changed = account
            changed.givenUp?[offset] ^= 1 << UInt8(offset % 8)
            #expect(VaultSession.givenUpDevices(of: changed, signingKey: signing) == .notSigned, "offset \(offset)")
        }
    }

    /// Threat: A8 copies a genuine record here from a sibling, another device of the account, or from this device's own
    /// past. Each is signed for the ID its installation had then, so neither is one of this installation now; and the
    /// next registration does not take over the IDs it names. What A8 can do is put back this installation's whole
    /// earlier store, whose record is then true of the ID that store names (§2).
    @Test("a sibling's genuine record, and an earlier one of this device's, verify for no other ID")
    func plantedRecords() async throws {
        let fixture = try await AdversarialAccountTests.fixture(seed: 19_040)
        let sibling = try await fixture.a.enrolledDevice(over: fixture.transport, name: "Sibling")
        try await sibling.session.unlock(password: TestVault.password)
        try await Self.register(sibling)
        let siblings = try #require(await sibling.store.loadAccount()?.givenUp)

        let store = try #require(fixture.a.store as? InMemoryRecordStore)
        try await Self.register(fixture.a)
        let second = try #require(await store.loadAccount())
        try await Self.register(fixture.a)
        for planted in [siblings, try #require(second.givenUp)] {
            var account = try #require(await store.loadAccount())
            account.givenUp = planted
            #expect(
                VaultSession.givenUpDevices(of: account, signingKey: try await fixture.a.session.signingKey())
                    == .notSigned)
            await store.tamper(account: account)
            try await Self.register(fixture.a)
            #expect(try await fixture.a.givenUp() == .verified([account.deviceID]))
        }
    }

    /// Threat: none needed; a store written by a later version and opened by this one. Its record is signed and says
    /// something this version cannot read. Replaced, the IDs it names are forgotten for good, so no new ID is taken
    /// while it stands, and the record stays as it is, however long a later version made it. The person is told the one
    /// thing that ends it, which is no retry: to update the app. Nothing was synced before, so this device would have
    /// vault keys to vouch for and no key to sign that with, which must not end the sync first.
    @Test(
        "a later version's record is never replaced: the registration waits, and the person is asked to update",
        arguments: [GivenUpDevices.maximumCount * 16 + 102, GivenUpDevices.maximumCount * 16 + 103, 64 << 10])
    func laterRecord(_ length: Int) async throws {
        let (vault, store) = try await Self.vault(syncs: true, seed: 19_050)
        try await Self.register(vault)
        var account = try #require(await store.loadAccount())
        #expect(account.migration == nil)
        var message = Array(try #require(account.givenUp).dropLast(64))
        message += Array(repeating: 0, count: length - 64 - message.count)
        message[GivenUpDevices.magic.count] = GivenUpDevices.format + 1
        account.givenUp = message + (try await vault.session.sign(message, domain: .givenUpDevices))
        await store.tamper(account: account)
        #expect(try await vault.givenUp() == .held)

        await vault.forgetDeviceKey(accountID: account.accountID)
        await vault.session.lock()
        try await vault.session.unlock(password: TestVault.password)
        #expect(await store.loadAccount() == account, "the record, or the ID it is signed for, was replaced")
        let keys = try await vault.session.unlockedKeys()
        await #expect(throws: VaultError.requiresNewerVersion) {
            try await vault.session.registerThisDevice(account: account, keys: keys, asNewDevice: true)
        }

        let summary = SyncSummary(try await vault.session.syncAll())
        #expect(await store.loadAccount() == account)
        #expect(summary.headline == "Changes were downloaded and will be applied once you have updated Watchword.")
        let told = summary.notices.filter { $0.text.hasPrefix("Update Watchword") }
        #expect(told == [.deviceRegistrationNeedsUpdate])
        #expect(!summary.notices.contains(.deviceRegistering), "it is said to end by itself")
    }

    /// Threat: none; the disk is full when a restored store registers at a sync. Nothing was written, so this one ends
    /// by itself: the sync says that the device is registering, and the next one registers it.
    @Test("a registration the store refuses is said to be under way, and the next sync makes it")
    func refusedRegistration() async throws {
        let store = HookedRecordStore()
        let sync = SyncSettings(state: InMemorySyncStateStore(), transport: InMemorySyncTransport())
        let vault = TestVault(store: store, sync: sync, seed: 19_055)
        try await vault.createAccount()
        try await vault.session.sync()
        let before = try #require(await store.base.loadAccount())
        await vault.forgetDeviceKey(accountID: before.accountID)
        await store.failNextAccountCommit()
        let report = try await vault.session.syncAll()
        #expect(report.ownDeviceKeyWait == .registering)
        #expect(SyncSummary(report).notices.contains(.deviceRegistering))
        #expect(await store.base.loadAccount() == before)
        #expect(try await vault.session.syncAll().ownDeviceKeyWait == nil)
        #expect(await store.base.loadAccount()?.deviceID != before.deviceID)
    }

    /// Threat: A8 plants rows in the database file itself. The store gives them back as they are, never as none, so the
    /// reader sees that somebody put something there.
    @Test("the database gives back damaged rows as they are")
    func damagedRowsInTheDatabase() async throws {
        let store = try SQLiteRecordStore(
            url: StoreFixtures.temporaryDatabaseURL(), attributes: NoFileAttributePolicy())
        let (keyset, key) = try Self.keyset()
        var row = try Self.journalRow(keyset)
        row.bytes[9] ^= 1
        try store.commit(
            StoreChange(account: .create(StoreFixtures.account()), givenUp: .set([]), journal: [row]))
        #expect(try await store.loadAccount()?.givenUp == [])
        let read = try #require(try await store.deletionJournal(in: Self.vaultID).first)
        #expect(read == row && VaultSession.deletion(in: read, signingKey: key) == .notSigned)
    }

    // MARK: - Helpers

    private static func vault(syncs: Bool, seed: UInt64) async throws -> (TestVault, InMemoryRecordStore) {
        let store = InMemoryRecordStore()
        let sync = syncs ? SyncSettings(state: InMemorySyncStateStore(), transport: InMemorySyncTransport()) : nil
        let vault = TestVault(store: store, sync: sync, seed: seed)
        try await vault.createAccount()
        return (vault, store)
    }

    /// Loses the device's key, as a restore onto other hardware does, and unlocks: the installation takes a new ID.
    private static func register(_ vault: TestVault) async throws {
        let accountID = try #require(await vault.store.loadAccount()).accountID
        await vault.forgetDeviceKey(accountID: accountID)
        await vault.session.lock()
        try await vault.session.unlock(password: TestVault.password)
    }
}

extension TestVault {
    /// The IDs the store's record names, read as the session reads it.
    fileprivate func givenUp() async throws -> SignedRow<[UUID]>? {
        let account = try #require(await store.loadAccount())
        switch VaultSession.givenUpDevices(of: account, signingKey: try await session.signingKey()) {
        case .verified(let record): return .verified(record.deviceIDs)
        case .held: return .held
        case .notSigned: return .notSigned
        case nil: return nil
        }
    }
}

extension VaultSession {
    fileprivate func signingKey() throws -> [UInt8] { try requireKeys().keyset.publicKeyBundle().signingKey }

    fileprivate func sign(_ message: [UInt8], domain: SignatureDomain) throws -> [UInt8] {
        try requireKeys().keyset.sign(message, domain: domain)
    }

    fileprivate func unlockedKeys() throws -> UnlockedKeys { try requireKeys() }
}
