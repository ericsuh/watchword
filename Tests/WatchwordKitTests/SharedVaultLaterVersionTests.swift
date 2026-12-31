import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordSharing
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordKit

/// A shared vault read by a build that is behind (docs/02-architecture.md §7.5, §8.10): a segment that waits for a newer
/// version is part of its author's stream, so a write cut's chain runs over it, and what this device had merged stays
/// when its writer's permission ends. The older build here reads no version of a scan record that was ever written, so a
/// segment holding one beside an item waits; the updated one is a relaunch that reads them.
@Suite("Vault session: shared vaults and later versions")
struct SharedVaultLaterVersionTests {
    typealias Waiting = LaterVersionRowTests.Waiting

    enum Ending: Sendable, CaseIterable { case removal, demotion }

    /// An owner, a member who writes, and a third account of `role` on the older build. The member's edit of `bank` was
    /// merged everywhere; their next segment, with `second` and a scan record in it, waits at the older build, and so
    /// does `third`, readable but for that.
    struct Household {
        let base: SharedVaultHousehold
        /// The older build's view of the store.
        let view: RecordingTransport
        let vaultID: UUID
        let owner: SharingAccount
        let member: SharingAccount
        let older: SharingAccount
        let bank: Item
        let second: Item
        let third: Item

        static func make(older role: MemberRole, seed: UInt64) async throws -> Household {
            let base = SharedVaultHousehold()
            let view = RecordingTransport(base: base.transport)
            let owner = try await base.account(seed: seed)
            let member = try await base.account(seed: seed + 17)
            let older = try await SharingAccount.make(
                over: view, directory: base.directory, seed: seed + 34,
                configuration: SyncConfiguration(schemaVersions: Waiting.older))
            let vaultID = try await owner.session.createVault(name: "Household").id
            try await owner.session.shareVault(vaultID)
            try await owner.invite(member, to: vaultID, as: .readWrite, owner: owner)
            try await owner.invite(older, to: vaultID, as: role, owner: owner)
            for account in [owner, member, older] { try await account.session.sync() }

            var bank = try await owner.session.save(
                Item(vaultID: vaultID, title: "Bank", scopes: [], fields: [Self.password("the owner's")]))
            for account in [owner, member, older] { try await account.session.sync() }
            bank.fields[0].value = "the member's"
            bank = try await member.session.save(bank)
            for account in [member, owner, older] { try await account.session.sync() }
            #expect(try await older.session.item(id: bank.id).fields[0].value == "the member's")

            let second = try await member.session.save(
                Item(vaultID: vaultID, title: "Second", scopes: [], fields: [Self.password("second")]))
            try await member.session.storeScanRecord(beside: second)
            try await member.session.sync()
            let third = try await member.session.save(
                Item(vaultID: vaultID, title: "Third", scopes: [], fields: [Self.password("third")]))
            try await member.session.sync()
            let household = Household(
                base: base, view: view, vaultID: vaultID, owner: owner, member: member, older: older, bank: bank,
                second: second,
                third: third)
            #expect(try await household.olderWaits())
            return household
        }

        static func password(_ value: String) -> Field {
            Field(kind: .password, label: "Password", value: value)
        }

        /// Syncs the older build once: whether it still says that an update is needed for this vault.
        func olderWaits() async throws -> Bool {
            try await older.session.syncAll().vaults[vaultID]?.requiresNewerVersion == true
        }

        func updated() async throws -> VaultSession {
            await older.session.lock()
            let session = older.vault.relaunched(seed: 12, reading: SyncSettings.everyKind).session
            await session.configureSharing(
                SharingSettings(
                    state: older.state, contacts: older.contacts, directory: base.directory,
                    shareAccess: older.shareAccess, board: base.board))
            try await session.unlock(password: TestVault.password)
            return session
        }

        func end(_ ending: Ending, by account: SharingAccount) async throws {
            switch ending {
            case .removal:
                #expect(try await account.session.removeMember(member.accountID, from: vaultID) == .complete)
            case .demotion:
                try await account.session.changeRole(of: member.accountID, in: vaultID, to: .readOnly)
            }
        }
    }

    /// The reviewer's scenario: the judge used to pass over the waiting segment without a word in the stream index, so
    /// the cut's chain had a hole, none of the member's segments counted, and the older build took their merged edit
    /// out: the item went back to the password before it.
    @Test("what an older build had merged stays when its writer's permission ends", arguments: Ending.allCases)
    func bystander(_ ending: Ending) async throws {
        let home = try await Household.make(older: .readWrite, seed: ending == .removal ? 6_100 : 6_200)
        try await home.end(ending, by: home.owner)
        try await home.owner.session.sync()
        for _ in 0..<2 {
            #expect(try await home.olderWaits(), "what waits is still said to")
            #expect(try await home.older.session.item(id: home.bank.id).fields[0].value == "the member's")
        }
        for id in [home.second.id, home.third.id] {
            #expect((try? await home.older.session.item(id: id)) == nil, "nothing is merged past what waits")
        }

        let updated = try await home.updated()
        let report = try #require(try await updated.syncAll().vaults[home.vaultID])
        #expect(!report.requiresNewerVersion && report.waiting.isEmpty)
        #expect(try await updated.item(id: home.bank.id).fields[0].value == "the member's")
        #expect(try await updated.item(id: home.second.id).fields == home.second.fields)
        #expect(try await updated.item(id: home.third.id).fields == home.third.fields)
        try await home.owner.session.sync()
        for id in [home.bank.id, home.second.id, home.third.id] {
            #expect(
                try await updated.item(id: id).fields == home.owner.session.item(id: id).fields)
        }
    }

    /// The cut names what the administrator's device has of the member's stream. What waits there was published while the
    /// member could write; left out of the cut, it would be taken out on every device that had merged it.
    @Test("an administrator on an older build cuts nothing off that waits there", arguments: Ending.allCases)
    func administrator(_ ending: Ending) async throws {
        let home = try await Household.make(older: .administrator, seed: ending == .removal ? 6_300 : 6_400)
        try await home.owner.session.sync()
        #expect(try await home.owner.session.item(id: home.third.id).title == "Third")
        try await home.end(ending, by: home.older)
        try await home.older.session.sync()
        try await home.owner.session.sync()
        try await home.owner.session.sync()
        #expect(try await home.owner.session.item(id: home.bank.id).fields[0].value == "the member's")
        #expect(try await home.owner.session.item(id: home.second.id).fields == home.second.fields)
        #expect(try await home.owner.session.item(id: home.third.id).fields == home.third.fields)

        let updated = try await home.updated()
        try await updated.sync()
        try await updated.sync()
        for item in [home.bank, home.second, home.third] {
            #expect(try await updated.item(id: item.id).fields == item.fields)
        }
    }

    /// The administrator's app was put back to an earlier version after a newer one had saved `bank`: every segment is
    /// readable, and the member's next one is refused all the same, for the row it would be merged with. The cut ended
    /// there, and the owner lost the member's edit and the item after it, both merged long before.
    @Test("a cut runs on past a segment that waits for a stored row of a later version", arguments: Ending.allCases)
    func laterRow(_ ending: Ending) async throws {
        let home = try await PutBack.make(seed: ending == .removal ? 6_500 : 6_600)
        let (owner, administrator, vaultID) = (home.owner, home.administrator, home.vaultID)
        switch ending {
        case .removal: _ = try await administrator.session.removeMember(home.member.accountID, from: vaultID)
        case .demotion:
            try await administrator.session.changeRole(of: home.member.accountID, in: vaultID, to: .readOnly)
        }
        try await administrator.session.sync()
        for _ in 0..<2 { try await owner.session.sync() }
        #expect(try await owner.session.item(id: home.bank.id).fields == home.bank.fields)
        #expect(try await owner.session.item(id: home.third.id).fields == home.third.fields)
    }

    /// Whether the segment waits is asked of the database. A cut taken as if it did not, because a read failed, would
    /// be signed short and take the member's work out everywhere.
    @Test("no cut is taken where the database cannot say what waits", arguments: UnreadableStore.Read.allCases)
    func unreadable(_ read: UnreadableStore.Read) async throws {
        let store = UnreadableStore()
        let home = try await PutBack.make(seed: 6_800, store: store)
        let session = home.administrator.session
        let whole = try await session.takeWriteCut(of: home.member.accountID, in: home.vaultID)
        #expect(whole != (try SyncWriteCut(positions: [:]).encoded()))

        await session.invalidateRegistry()
        await store.fail(read)
        await #expect(throws: UnreadableStore.failure) {
            try await session.takeWriteCut(of: home.member.accountID, in: home.vaultID)
        }
        await store.fail(nil)
        #expect(try await session.takeWriteCut(of: home.member.accountID, in: home.vaultID) == whole)
    }

    /// An administrator whose app was put back to an earlier version after a newer one had saved `bank`. The member's
    /// edit of it waits there, and `third` behind that; the owner has merged both.
    struct PutBack {
        let vaultID: UUID
        let owner: SharingAccount
        let member: SharingAccount
        let administrator: SharingAccount
        let bank: Item
        let third: Item
    }
}

extension SharedVaultLaterVersionTests.PutBack {
    static func make(seed: UInt64, store: UnreadableStore = UnreadableStore()) async throws -> Self {
        typealias Household = SharedVaultLaterVersionTests.Household
        let base = SharedVaultHousehold()
        let owner = try await base.account(seed: seed)
        let member = try await base.account(seed: seed + 17)
        let administrator = try await base.account(seed: seed + 34, store: store)
        let vaultID = try await owner.session.createVault(name: "Household").id
        try await owner.session.shareVault(vaultID)
        try await owner.invite(member, to: vaultID, as: .readWrite, owner: owner)
        try await owner.invite(administrator, to: vaultID, as: .administrator, owner: owner)
        for account in [owner, member, administrator] { try await account.session.sync() }
        var bank = try await owner.session.save(
            Item(vaultID: vaultID, title: "Bank", scopes: [], fields: [Household.password("the owner's")]))
        for account in [owner, member, administrator] { try await account.session.sync() }

        let row = try #require(await store.record(RecordKey(recordID: bank.id, kind: .item)))
        await store.base.tamper(try LaterVersionRowTests.relabelled(row, schemaVersion: ItemCodec.schemaVersion + 1))
        bank.fields[0].value = "the member's"
        bank = try await member.session.save(bank)
        try await member.session.sync()
        let third = try await member.session.save(
            Item(vaultID: vaultID, title: "Third", scopes: [], fields: [Household.password("third")]))
        for account in [member, owner] { try await account.session.sync() }
        #expect(try await administrator.session.syncAll().vaults[vaultID]?.requiresNewerVersion == true)
        return Self(
            vaultID: vaultID, owner: owner, member: member, administrator: administrator, bank: bank, third: third)
    }
}

extension SharedVaultLaterVersionTests {
    /// The owner's edit is built on what waits, so it waits for the member's stream. One more segment of that stream
    /// which waits too tells nothing of what is awaited: every such one had the whole log downloaded again.
    @Test("a segment that waits for an update asks for no replay on behalf of what waits for it")
    func noReplayForWhatIsUnread() async throws {
        let home = try await Household.make(older: .readWrite, seed: 6_700)
        try await home.owner.session.sync()
        var second = try await home.owner.session.item(id: home.second.id)
        second.fields[0].value = "the owner's"
        second = try await home.owner.session.save(second)
        try await home.owner.session.sync()
        #expect(try await home.olderWaits())
        let stream = try #require(await home.member.session.account?.deviceID)
        #expect(await home.older.session.sharing.vaults[home.vaultID]?.index.awaiting.contains(stream) == true)

        for _ in 0..<3 {
            let before = Set(try await home.base.transport.list(prefix: "vault/"))
            try #require(!before.isEmpty)
            try await home.member.session.storeScanRecord(beside: home.third)
            try await home.member.session.sync()
            await home.view.startOver()
            #expect(try await home.olderWaits())
            let fetched = await home.view.fetched.filter { $0.hasPrefix("vault/") }
            #expect(!fetched.isEmpty && before.isDisjoint(with: fetched), "\(fetched)")
        }

        let updated = try await home.updated()
        for _ in 0..<2 { try await updated.sync() }
        #expect(try await updated.item(id: second.id).fields == second.fields)
    }
}

/// A database that fails one kind of read while asked to.
actor UnreadableStore: RecordStore {
    enum Read: Sendable, CaseIterable { case item, registry }

    static let failure = RecordStoreError.malformedRow("a failed read")

    let base = InMemoryRecordStore()
    private var failing: Read?

    func fail(_ read: Read?) { failing = read }

    func loadAccount() async throws -> AccountRecord? { await base.loadAccount() }
    func record(_ key: RecordKey) async throws -> StoredRecord? {
        if failing == .item, key.kind == .item { throw Self.failure }
        return await base.record(key)
    }
    func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        if failing == .registry, kind == .deviceRegistry { throw Self.failure }
        return await base.records(in: vaultID, kind: kind)
    }
    func commit(_ change: StoreChange) async throws { try await base.commit(change) }
    func eraseAll() async throws { await base.eraseAll() }
}

/// `base`, remembering the names that were fetched.
actor RecordingTransport: SyncTransport {
    let base: any SyncTransport
    private(set) var fetched: [String] = []

    init(base: any SyncTransport) {
        self.base = base
    }

    func startOver() { fetched = [] }

    func list(prefix: String) async throws -> [String] { try await base.list(prefix: prefix) }
    func listWithCopies(prefix: String) async throws -> SyncListing { try await base.listWithCopies(prefix: prefix) }
    func fetch(_ name: String, maximumLength: Int) async throws -> [UInt8]? {
        fetched.append(name)
        return try await base.fetch(name, maximumLength: maximumLength)
    }
    func fetchCopies(_ name: String, maximumLength: Int, maximumCopies: Int) async throws -> SyncObjectCopies {
        fetched.append(name)
        return try await base.fetchCopies(name, maximumLength: maximumLength, maximumCopies: maximumCopies)
    }
    func create(_ name: String, contents: [UInt8]) async throws { try await base.create(name, contents: contents) }
    func delete(_ name: String) async throws { try await base.delete(name) }
    func startStoreAgain() async throws { try await base.startStoreAgain() }
}
