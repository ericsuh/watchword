import Foundation
import Testing
import WatchwordHygiene
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordKit

/// The session's hygiene wiring (docs/02-architecture.md §13.8; PRD F9.1 to F9.3).
@Suite("Vault session: hygiene")
struct SessionHygieneTests {
    typealias Fixture = HygieneSessionFixture

    static func unlocked() async throws -> (Fixture, UUID) {
        let fixture = await Fixture()
        _ = try await fixture.session.createAccount(password: TestVault.password)
        return (fixture, try #require(await fixture.session.personalVaultID))
    }

    @Test("scheduled steps check every password, and the report says which are breached and which are reused")
    func reportAfterScans() async throws {
        let (fixture, vaultID) = try await Self.unlocked()
        let breached = try await fixture.session.save(
            Fixture.login(vaultID, title: "Forum", host: "forum.example", password: "password"))
        let unique = try await fixture.session.save(
            Fixture.login(vaultID, title: "Bank", host: "bank.example", password: "V3ry-Un1que+Phrase"))
        let reused = try await fixture.session.save(
            Fixture.login(vaultID, title: "Shop", host: "shop.example", password: "password"))

        let before = try await fixture.session.hygieneReport()
        #expect(before.totals.itemsAwaitingBreachCheck == 3)
        let outcomes = try await fixture.scanUntilIdle()
        #expect(outcomes.count == 3)
        let report = try await fixture.session.hygieneReport()
        #expect(report.totals.itemsAwaitingBreachCheck == 0)
        #expect(report.item(breached.id)?.findings.contains { $0.kind == .breachedPassword } == true)
        #expect(report.item(reused.id)?.findings.contains { $0.kind == .reusedPassword } == true)
        #expect(report.item(unique.id)?.findings.contains { $0.kind == .breachedPassword } == false)
        #expect(Set(try await fixture.session.itemsUsingPassword("password")) == [breached.id, reused.id])

        // Only range requests left, each with five hexadecimal characters.
        for request in await fixture.http.requests {
            #expect(request.url.absoluteString.hasPrefix("https://api.pwnedpasswords.com/range/"))
            #expect(request.url.path.count == "/range/".count + 5)
        }
    }

    @Test("a save is due for a check at once, and an edit's new password replaces the old one's result")
    func saveUpdatesEngine() async throws {
        let (fixture, vaultID) = try await Self.unlocked()
        var item = try await fixture.session.save(
            Fixture.login(vaultID, title: "Forum", host: "forum.example", password: "V3ry-Un1que+Phrase"))
        try await fixture.scanUntilIdle()
        guard case .clear = try await fixture.session.hygieneReport().item(item.id)?.breachStatus else {
            Issue.record("a password not in the corpus is clear once checked")
            return
        }

        item.fields[1].value = "123456"
        item = try await fixture.session.save(item)
        let pending = try await fixture.session.hygieneReport()
        #expect(pending.totals.itemsAwaitingBreachCheck == 1)
        guard case .scanned(item.id, .scanned(breachedPasswords: 1, _)) = try await fixture.session.runHygieneStep()
        else {
            Issue.record("the edited item was not the one checked next")
            return
        }
        let after = try await fixture.session.hygieneReport()
        #expect(after.item(item.id)?.findings.contains { $0.kind == .breachedPassword } == true)
    }

    @Test("rows written behind the session's back (as the sync engine writes them) are in the next report")
    func reconcileWithStore() async throws {
        let (fixture, vaultID) = try await Self.unlocked()
        let kept = try await fixture.session.save(
            Fixture.login(vaultID, title: "Forum", host: "forum.example", password: "hunter2"))
        let deleted = try await fixture.session.save(
            Fixture.login(vaultID, title: "Old", host: "old.example", password: "qwerty"))
        #expect(try await fixture.session.hygieneReport().items.count == 2)

        // A merge stores a new version, and a deletion arrives, without going through `save`.
        var merged = Fixture.login(vaultID, title: "Merged", host: "merged.example", password: "letmein")
        merged.version = 1
        let row = try await fixture.session.syncSealItem(merged)
        try await fixture.store.commit(
            StoreChange(upserts: [row], deletions: [RecordKey(recordID: deleted.id, kind: .item)]))

        let report = try await fixture.session.hygieneReport()
        #expect(Set(report.items.map(\.id)) == [kept.id, merged.id])
    }

    @Test("the ledger and the prefix cache are kept sealed across a relaunch: nothing is asked for twice")
    func persistedAcrossRelaunch() async throws {
        let (fixture, vaultID) = try await Self.unlocked()
        let item = try await fixture.session.save(
            Fixture.login(vaultID, title: "Forum", host: "forum.example", password: "password"))
        try await fixture.scanUntilIdle()
        let sent = await fixture.http.requests.count
        #expect(sent == 1)
        #expect(!(await fixture.local.contents).isEmpty)

        let relaunched = await fixture.relaunched()
        try await relaunched.session.unlock(password: TestVault.password)
        let report = try await relaunched.session.hygieneReport()
        #expect(report.item(item.id)?.findings.contains { $0.kind == .breachedPassword } == true)
        #expect(report.totals.itemsAwaitingBreachCheck == 0)
        #expect(try await relaunched.scanUntilIdle().isEmpty)
        #expect(await fixture.http.requests.count == sent)

        // The cached range is found under its sealed record, by prefix.
        let prefix = try #require(PwnedRangePrefix("5BAA6"))
        #expect(await relaunched.session.hygieneCachedRange(prefix, in: vaultID)?.range.prefix == prefix)
        await relaunched.session.lock()
        #expect(await relaunched.session.hygieneCachedRange(prefix, in: vaultID) == nil)
    }

    @Test("an evicted or removed range is gone from the device-local store, and an account deletion erases it all")
    func cacheBoundsAndErasure() async throws {
        let (fixture, vaultID) = try await Self.unlocked()
        for (index, password) in ["password", "123456", "hunter2", "qwerty", "letmein"].enumerated() {
            try await fixture.session.save(
                Fixture.login(vaultID, title: "Item \(index)", host: "site\(index).example", password: password),
                confirmingHosts: ["site\(index).example"])
        }
        try await fixture.scanUntilIdle()
        // Five ranges, an index and a ledger.
        #expect(await fixture.local.contents.count == 7)
        await fixture.session.hygieneCacheRemove(nil)
        #expect(await fixture.local.contents.count == 2)
        let accountID = try #require(await fixture.session.account?.accountID)
        #expect(await fixture.keychain.contains(.deviceLocalSecret(accountID: accountID)))
        try await fixture.session.deleteAccount(password: TestVault.password)
        #expect(await fixture.local.contents.isEmpty)
        #expect(await !fixture.keychain.contains(.deviceLocalSecret(accountID: accountID)))
    }

    /// What is left behind is said, and keeps nothing else from going.
    @Test("an account deletion that could not erase this device's records says so, and erases the rest")
    func erasureFails() async throws {
        let local = InMemoryDeviceLocalStore()
        let failing = UnreliableLocalStore(local)
        let fixture = await HygieneSessionFixture(local: local, localStore: failing)
        _ = try await fixture.session.createAccount(password: TestVault.password)
        await failing.failErasure()
        await #expect(throws: VaultError.accountCleanupIncomplete(keychainItems: 0, deviceRecords: true)) {
            try await fixture.session.deleteAccount(password: TestVault.password)
        }
        #expect(try await fixture.session.state() == .noAccount)
        #expect(await fixture.keychain.isEmpty)
    }

    /// The erasure takes every record of the device's, whoever wrote it. The new account is begun while it waits.
    @Test("no account is created until an account deletion's erasure of this device's records has ended")
    func createdDuringErasure() async throws {
        let local = InMemoryDeviceLocalStore()
        let store = UnreliableLocalStore(local)
        let fixture = await HygieneSessionFixture(local: local, localStore: store)
        let session = fixture.session
        _ = try await session.createAccount(password: TestVault.password)
        try await confirmation { refused in
            await store.onErasure {
                await #expect(throws: VaultError.accountAlreadyExists) {
                    _ = try await session.createAccount(password: TestVault.password)
                }
                refused()
            }
            try await session.deleteAccount(password: TestVault.password)
        }
        #expect(try await session.state() == .noAccount)
        _ = try await session.createAccount(password: TestVault.password)
    }

    /// The device secret (`KeychainItem.deviceLocalSecret`) is made at the first unlock and kept only in this device's
    /// Keychain. A store restored onto other hardware arrives without it, as here: its sealed records open as nothing,
    /// so everything is due again, and a new secret is made.
    @Test("without this device's Keychain secret, the sealed ledger and cache open as nothing")
    func deviceSecretIsInTheKeychain() async throws {
        let (fixture, vaultID) = try await Self.unlocked()
        let item = try await fixture.session.save(
            Fixture.login(vaultID, title: "Forum", host: "forum.example", password: "password"))
        try await fixture.scanUntilIdle()
        let accountID = try #require(await fixture.session.account?.accountID)
        let secretItem = KeychainItem.deviceLocalSecret(accountID: accountID)
        let secret = try #require(await fixture.keychain.raw(secretItem))
        #expect(secret.count == 32)

        // A relaunch with the same Keychain reads the same secret: nothing is due.
        await fixture.session.lock()
        try await fixture.session.unlock(password: TestVault.password)
        #expect(try await fixture.session.hygieneReport().totals.itemsAwaitingBreachCheck == 0)
        #expect(await fixture.keychain.raw(secretItem) == secret)

        await fixture.session.lock()
        await fixture.keychain.delete(secretItem)
        try await fixture.session.unlock(password: TestVault.password)
        let report = try await fixture.session.hygieneReport()
        #expect(report.totals.itemsAwaitingBreachCheck == 1)
        #expect(await fixture.session.hygieneCachedRange(try #require(PwnedRangePrefix("5BAA6")), in: vaultID) == nil)
        let renewed = try #require(await fixture.keychain.raw(secretItem))
        #expect(renewed.count == 32 && renewed != secret)
        try await fixture.scanUntilIdle()
        #expect(
            try await fixture.session.hygieneReport().item(item.id)?.findings.contains {
                $0.kind == .breachedPassword
            } == true)
    }

    @Test("hygiene calls on a session without hygiene settings say so; while locked they say locked")
    func notConfiguredAndLocked() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        await #expect(throws: VaultError.hygieneNotConfigured) { try await vault.session.hygieneReport() }
        let (fixture, _) = try await Self.unlocked()
        await fixture.session.lock()
        await #expect(throws: VaultError.locked) { try await fixture.session.hygieneReport() }
        await #expect(throws: VaultError.locked) { try await fixture.session.runHygieneStep() }
        await #expect(throws: VaultError.locked) { try await fixture.session.itemsUsingPassword("password") }
    }

    /// `VaultError.locked` sends the app to its unlock screen and stops the scan until the next unlock. An engine that
    /// could not start is another matter: the vault is open.
    @Test("an engine that could not start is not a locked vault: the call says so, and the next one tries again")
    func engineThatCouldNotStart() async throws {
        let store = UnreliableScanStore()
        let fixture = await Fixture(store: store)
        _ = try await fixture.session.createAccount(password: TestVault.password)
        let vaultID = try #require(await fixture.session.personalVaultID)
        let item = try await fixture.session.save(
            Fixture.login(vaultID, title: "Forum", host: "forum.example", password: "password"))
        await fixture.session.hygieneSettled()
        await fixture.session.lock()
        await store.failScanReads()
        try await fixture.session.unlock(password: TestVault.password)
        await #expect(throws: VaultError.hygieneUnavailable) { try await fixture.session.hygieneReport() }
        #expect(await store.scanReads == 2, "one attempt at the unlock and one for the call")
        await #expect(throws: VaultError.hygieneUnavailable) { try await fixture.session.runHygieneStep() }
        await #expect(throws: VaultError.hygieneUnavailable) {
            try await fixture.session.itemsUsingPassword("password")
        }
        #expect(try await fixture.session.items().items.map(\.id) == [item.id])
        #expect(try await fixture.session.status().state == .unlocked)
        #expect(await fixture.http.requests.isEmpty)

        await store.onScanRead(nil)
        #expect(try await fixture.scanUntilIdle().count == 1)
        #expect(try await fixture.session.hygieneReport().totals.itemsNeedingAttention == 1)
        #expect(try await fixture.session.itemsUsingPassword("password") == [item.id])
    }

    @Test("an engine that is locked while the vault is open refuses one call and is started again by the next")
    func engineLockedOnItsOwn() async throws {
        let (fixture, vaultID) = try await Self.unlocked()
        let item = try await fixture.session.save(
            Fixture.login(vaultID, title: "Forum", host: "forum.example", password: "password"))
        let engine = try #require(await fixture.session.hygieneEngine)
        // Its unlock is over, so that locking it is the last word.
        #expect(try await fixture.session.hygieneReport().items.count == 1)
        await engine.lock()
        await #expect(throws: VaultError.hygieneUnavailable) { try await fixture.session.hygieneReport() }
        #expect(try await fixture.session.hygieneReport().items.map(\.id) == [item.id])
        await engine.lock()
        await #expect(throws: VaultError.hygieneUnavailable) { try await fixture.session.runHygieneStep() }
        #expect(try await fixture.scanUntilIdle().count == 1)
        await engine.lock()
        await #expect(throws: VaultError.hygieneUnavailable) {
            try await fixture.session.itemsUsingPassword("password")
        }
        #expect(try await fixture.session.itemsUsingPassword("password") == [item.id])
    }

    @Test("calls that arrive together share one new attempt to start the engine")
    func oneAttemptForAll() async throws {
        let store = UnreliableScanStore()
        let fixture = await Fixture(store: store)
        _ = try await fixture.session.createAccount(password: TestVault.password)
        await fixture.session.hygieneSettled()
        await fixture.session.lock()
        await store.failScanReads()
        try await fixture.session.unlock(password: TestVault.password)
        await fixture.session.hygieneSettled()
        #expect(await store.scanReads == 1)
        // The failure is over; the new attempt is held until every call has had time to arrive.
        await store.onScanRead { for _ in 0..<200 { await Task.yield() } }
        let session = fixture.session
        let reports = await withTaskGroup(of: Bool.self) { group in
            for _ in 0..<4 { group.addTask { (try? await session.hygieneReport()) != nil } }
            return await group.reduce(into: 0) { $0 += $1 ? 1 : 0 }
        }
        #expect(reports == 4)
        #expect(await store.scanReads == 1 + 4, "one start, and each call's own reconcile")
    }

    @Test("a row that no longer opens is counted, holds nothing up, and is taken in again when it opens")
    func unreadableWhileUnlocked() async throws {
        let store = InMemoryRecordStore()
        let fixture = await Fixture(store: store)
        _ = try await fixture.session.createAccount(password: TestVault.password)
        let vaultID = try #require(await fixture.session.personalVaultID)
        var saved: [Item] = []
        for password in ["password", "123456", "a passphrase of its own"] {
            var item = Fixture.login(vaultID, title: password, host: "forum.example", password: password)
            item.scopes = []
            saved.append(try await fixture.session.save(item))
        }
        #expect(try await fixture.session.hygieneReport().totals.unreadableItems == 0)
        // One that the schedule would name again and again, whichever it names first.
        let whole = await store.allRecords.filter { row in row.kind == .item && row.recordID != saved[2].id }
        for row in whole {
            var damaged = row
            damaged.envelope[damaged.envelope.count - 1] ^= 1
            await store.tamper(damaged)
        }
        // Damaged where they stand, at the versions already read: found when their turn to be checked comes.
        let outcomes = try await fixture.scanUntilIdle()
        #expect(outcomes.filter { $0 == .stale }.count == 2)
        #expect(outcomes.filter { if case .scanned = $0 { true } else { false } }.count == 1)
        let report = try await fixture.session.hygieneReport()
        #expect(report.totals.unreadableItems == 2)
        #expect(report.items.map(\.id) == [saved[2].id], "a row that does not open is judged by an older reading")
        for row in whole { await store.tamper(row) }
        #expect(try await fixture.scanUntilIdle().count == 2)
        let again = try await fixture.session.hygieneReport().totals
        #expect(again.unreadableItems == 0 && again.itemsAwaitingBreachCheck == 0 && again.items == 3)
    }

    @Test("a read that failed is the caller's to hear of, and says nothing about the item")
    func failedReadIsNotDamage() async throws {
        let store = UnreliableScanStore()
        let fixture = await Fixture(store: store)
        _ = try await fixture.session.createAccount(password: TestVault.password)
        let vaultID = try #require(await fixture.session.personalVaultID)
        _ = try await fixture.session.save(
            Fixture.login(vaultID, title: "Forum", host: "forum.example", password: "password"))
        await store.failNextItemRead()
        await #expect(throws: UnreliableScanStore.Failure.self) { try await fixture.session.runHygieneStep() }
        #expect(try await fixture.session.hygieneReport().items.count == 1)
        #expect(try await fixture.scanUntilIdle().count == 1)
    }

    @Test("an item set aside while its row did not open keeps what was found about it")
    func unreadableKeepsItsResult() async throws {
        let store = InMemoryRecordStore()
        let fixture = await Fixture(store: store)
        _ = try await fixture.session.createAccount(password: TestVault.password)
        let vaultID = try #require(await fixture.session.personalVaultID)
        let item = try await fixture.session.save(
            Fixture.login(vaultID, title: "Forum", host: "forum.example", password: "password"))
        try await fixture.scanUntilIdle()
        let row = try #require(await store.allRecords.first { $0.recordID == item.id && $0.kind == .item })
        var damaged = row
        // A row that says it is newer, as a sync would leave one, and does not open.
        damaged.version += 1
        await store.tamper(damaged)
        #expect(try await fixture.session.hygieneReport().items.isEmpty)
        #expect(try await fixture.session.hygieneReport().totals.unreadableItems == 1)
        await store.tamper(row)
        await fixture.http.forgetRequests()
        guard case .breached = try await fixture.session.hygieneReport().item(item.id)?.breachStatus else {
            Issue.record("the breach this device found was forgotten")
            return
        }
        #expect(try await fixture.scanUntilIdle().isEmpty)
        #expect(await fixture.http.requests.isEmpty)
    }

    /// Why an item that exists may be in no analysis when the engine starts.
    enum Hidden: CaseIterable {
        /// Its row does not open.
        case damaged
        /// The directory no longer names its vault, so no listing has its row.
        case unlisted
        /// A shared vault took the row out, and has still to rebuild it (§8.10).
        case takenOut
    }

    struct HiddenItem {
        let fixture: Fixture
        let store: UnreliableScanStore
        let localStore: UnreliableLocalStore
        let item: Item
        let hidden: Hidden
        private let row: StoredRecord
        private let directoryRow: StoredRecord

        /// A breached item in a vault of its own, checked, and beside it a clear one in the Personal vault.
        static func checked(_ hidden: Hidden) async throws -> HiddenItem {
            let store = UnreliableScanStore()
            let local = InMemoryDeviceLocalStore()
            let localStore = UnreliableLocalStore(local)
            let fixture = await Fixture(store: store, local: local, localStore: localStore)
            _ = try await fixture.session.createAccount(password: TestVault.password)
            let vaultID = try await fixture.session.createVault(name: "Travel").id
            let item = try await fixture.session.save(
                Fixture.login(vaultID, title: "Forum", host: "forum.example", password: "password"))
            #expect(try await fixture.scanUntilIdle().count == 1)
            let rows = await store.base.allRecords
            return HiddenItem(
                fixture: fixture, store: store, localStore: localStore, item: item, hidden: hidden,
                row: try #require(rows.first { $0.recordID == item.id && $0.kind == .item }),
                directoryRow: try #require(rows.first { $0.recordID == vaultID && $0.kind == .vaultDirectory }))
        }

        func hide() async throws {
            switch hidden {
            case .damaged:
                var damaged = row
                damaged.envelope[damaged.envelope.count - 1] ^= 1
                await store.base.tamper(damaged)
            case .unlisted:
                try await store.commit(StoreChange(deletions: [directoryRow.key]))
            case .takenOut:
                try await store.commit(StoreChange(deletions: [row.key]))
                await fixture.session.noteTakenOutForHygiene([item.id])
            }
        }

        func show() async {
            await store.base.tamper(hidden == .unlisted ? directoryRow : row)
        }

        /// What a replay that settles the take-out does: the row is back, and nothing is taken out any more.
        func rebuild() async {
            await store.base.tamper(row)
            await fixture.session.noteTakenOutForHygiene([])
        }

        func deleteRow() async throws {
            try await store.commit(StoreChange(deletions: [row.key]))
        }

        /// Whether the ledger this device has on disk names the item.
        func storedLedgerNames() async -> Bool {
            await fixture.session.storedScanLedger()?.items.contains(item.id) == true
        }

        func relock() async throws {
            await fixture.session.lock()
            try await fixture.session.unlock(password: TestVault.password)
        }

        /// Runs `body` in the next write of the ledger, before its bytes land.
        func onNextLedgerWrite(_ body: @escaping @Sendable () async throws -> Void) async throws {
            let name = try #require(await fixture.session.scanLedgerName())
            await localStore.onNextWrite(as: name) {
                await #expect(throws: Never.self) { try await body() }
            }
        }

        /// Has something change the ledger during each of its next `count` writes.
        func changeLedgerInWrites(_ count: Int, of engine: HygieneEngine) async throws {
            guard count > 0 else { return }
            try await onNextLedgerWrite {
                await engine.ledgerNeedsStoring()
                try await changeLedgerInWrites(count - 1, of: engine)
            }
        }

        func saveAnother(_ password: String) async throws -> Item {
            let vaultID = try #require(await fixture.session.personalVaultID)
            var other = Fixture.login(vaultID, title: password, host: "other.example", password: password)
            other.scopes = []
            return try await fixture.session.save(other)
        }

        /// Checks an item, so that the ledger is stored again.
        func checkAnother(_ password: String) async throws {
            _ = try await saveAnother(password)
            #expect(try await fixture.scanUntilIdle().count == 1)
        }

        func isBreached() async throws -> Bool {
            if case .breached = try await fixture.session.hygieneReport().item(item.id)?.breachStatus { return true }
            return false
        }

        func ledgerNames() async throws -> Bool {
            _ = try await fixture.session.hygieneReport()
            return try #require(try await fixture.session.hygieneEngine?.ledger()).items.contains(item.id)
        }
    }

    /// The rule of review finding N1 (docs/02-architecture.md §13.9): only a permanent deletion forgets what this
    /// device found. An engine started while the item could not be read once kept nothing of it, and stored that.
    @Test("a breach found stays found across unlocks in which its item cannot be read", arguments: Hidden.allCases)
    func hiddenAcrossUnlocks(_ hidden: Hidden) async throws {
        let vault = try await HiddenItem.checked(hidden)
        await vault.fixture.session.lock()
        try await vault.hide()
        for password in ["a passphrase of its own", "another passphrase of its own"] {
            try await vault.relock()
            try await vault.checkAnother(password)
            let report = try await vault.fixture.session.hygieneReport()
            #expect(report.item(vault.item.id) == nil)
            // One taken out is not there to be read; a report of it would say nothing the person could act on.
            #expect(report.totals.unreadableItems == (hidden == .takenOut ? 0 : 1))
        }
        await vault.show()
        await vault.fixture.http.forgetRequests()
        // The key of a vault that was in no directory at the unlock is read at the next one.
        if hidden != .unlisted { #expect(try await vault.isBreached(), "without a new unlock") }
        try await vault.relock()
        #expect(try await vault.isBreached(), "after one")
        #expect(try await vault.fixture.session.hygieneReport().totals.unreadableItems == 0)
        #expect(try await vault.fixture.scanUntilIdle().isEmpty)
        #expect(await vault.fixture.http.requests.isEmpty)
    }

    @Test("an item whose vault leaves the directory while unlocked is set aside, not forgotten")
    func unlistedWhileUnlocked() async throws {
        let vault = try await HiddenItem.checked(.unlisted)
        #expect(try await vault.isBreached())
        try await vault.hide()
        for _ in 0..<2 {
            let report = try await vault.fixture.session.hygieneReport()
            #expect(report.items.isEmpty && report.totals.unreadableItems == 1)
        }
        await vault.show()
        await vault.fixture.http.forgetRequests()
        #expect(try await vault.isBreached())
        #expect(try await vault.fixture.scanUntilIdle().isEmpty)
        #expect(await vault.fixture.http.requests.isEmpty)
    }

    /// The other half of the rule: without a row, and with nobody about to rebuild it, the item is gone.
    @Test("an item deleted while it could not be read is forgotten", arguments: Hidden.allCases, [true, false])
    func deletedWhileHidden(_ hidden: Hidden, locked: Bool) async throws {
        let vault = try await HiddenItem.checked(hidden)
        await vault.fixture.session.lock()
        try await vault.hide()
        try await vault.fixture.session.unlock(password: TestVault.password)
        #expect(try await vault.ledgerNames())
        if locked { await vault.fixture.session.lock() }
        try await vault.deleteRow()
        await vault.fixture.session.noteTakenOutForHygiene([])
        if locked { try await vault.fixture.session.unlock(password: TestVault.password) }
        #expect(try await !vault.ledgerNames())
        #expect(await !vault.storedLedgerNames(), "still on disk")
    }

    /// A take-out that ends, or begins, while the store is asked whether the item exists. The answer, that there is no
    /// row, is held on its way; the item is not gone in either case (review finding S47).
    @Test(
        "an item is not taken for gone when its take-out ends or begins while the store is asked",
        arguments: [true, false], [true, false])
    func takeOutDuringTheLookup(ends: Bool, atAnUnlock: Bool) async throws {
        let vault = try await HiddenItem.checked(.takenOut)
        let session = vault.fixture.session
        if atAnUnlock { await session.lock() }
        if ends { try await vault.hide() } else { try await vault.deleteRow() }
        await vault.store.onNextItemRead {
            if ends { await vault.rebuild() } else { await session.noteTakenOutForHygiene([vault.item.id]) }
        }
        if atAnUnlock {
            try await session.unlock(password: TestVault.password)
            await session.hygieneSettled()
        }
        _ = try await session.hygieneReport()
        if !ends { await vault.rebuild() }
        await vault.fixture.http.forgetRequests()
        #expect(try await vault.isBreached())
        #expect(try await vault.fixture.scanUntilIdle().isEmpty)
        #expect(await vault.fixture.http.requests.isEmpty)
    }

    @Test("a take-out that begins once the item's row was read is not taken for over")
    func takeOutAfterTheRowWasRead() async throws {
        let vault = try await HiddenItem.checked(.takenOut)
        await vault.store.onNextListing(of: vault.item.vaultID) { try await vault.hide() }
        _ = try await vault.fixture.session.hygieneReport()
        _ = try await vault.fixture.session.hygieneReport()
        await vault.rebuild()
        #expect(try await vault.isBreached())
    }

    /// A shared vault's take-out can settle without the item and a later replay admit it again, at the version it had.
    @Test("an item that was forgotten and comes back at the same version is in the report, and is checked")
    func forgottenItemComesBack() async throws {
        let vault = try await HiddenItem.checked(.takenOut)
        let session = vault.fixture.session
        try await vault.deleteRow()
        #expect(try await session.hygieneReport().items.contains { $0.id == vault.item.id } == false)
        await vault.rebuild()
        #expect(try await session.hygieneReport().items.contains { $0.id == vault.item.id })
        _ = try await vault.fixture.scanUntilIdle()
        #expect(try await vault.isBreached())
    }

    /// The engine refuses the row, and by the time the session looks it up again the store no longer has it.
    @Test("an item deleted right after its row was read is not brought back by the row the engine refused")
    func deletedAfterTheRowWasRead() async throws {
        let vault = try await HiddenItem.checked(.takenOut)
        let session = vault.fixture.session
        try await vault.deleteRow()
        _ = try await session.hygieneReport()
        await vault.rebuild()
        await vault.store.onNextListing(of: vault.item.vaultID) { try await vault.deleteRow() }
        #expect(try await session.hygieneReport().items.contains { $0.id == vault.item.id } == false)
    }

    /// The save shows the engine its version at once; the row listed before it is older, and looks like a rebuild.
    @Test("a save right after an item's row was read is what the report is about")
    func savedAfterTheRowWasRead() async throws {
        let vault = try await HiddenItem.checked(.damaged)
        let session = vault.fixture.session
        await session.lock()
        try await session.unlock(password: TestVault.password)
        await session.hygieneSettled()
        await vault.store.onNextListing(of: vault.item.vaultID) {
            var edited = vault.item
            let field = try #require(edited.fields.firstIndex { $0.kind == .password })
            edited.fields[field].value = "a passphrase nobody else has thought of"
            _ = try await session.save(edited)
        }
        // The first report: a wrong one would be put right by the next question.
        let report = try await session.hygieneReport()
        let status = try #require(report.item(vault.item.id)).breachStatus
        if case .breached = status { Issue.record("the report is about the row from before the save") }
    }

    @Test("a lock while the store is asked whether an item exists wins: nothing is counted after it")
    func lockDuringTheLookup() async throws {
        let vault = try await HiddenItem.checked(.unlisted)
        let session = vault.fixture.session
        #expect(try await vault.isBreached())
        try await vault.hide()
        let writes = await vault.localStore.writes
        await vault.store.onNextItemRead { await session.lock() }
        await #expect(throws: VaultError.locked) { try await session.hygieneReport() }
        #expect(await session.unreadableItemsForHygiene == 0)
        #expect(await vault.localStore.writes == writes)
    }

    @Test("a permanent deletion takes what was found about the item off the disk, with no check to wait for")
    func deletionLeavesTheStoredLedger() async throws {
        let vault = try await HiddenItem.checked(.damaged)
        let session = vault.fixture.session
        #expect(await vault.storedLedgerNames())
        try await session.trash(id: vault.item.id)
        _ = try await session.hygieneReport()
        #expect(await vault.storedLedgerNames(), "the trash forgets nothing")
        try await session.deletePermanently(id: vault.item.id)
        _ = try await session.hygieneReport()
        #expect(await !vault.storedLedgerNames())
        // Once: nothing is dropped after that, at an unlock or in one.
        let writes = await vault.localStore.writes
        _ = try await session.hygieneReport()
        try await vault.relock()
        _ = try await session.hygieneReport()
        _ = try await session.runHygieneStep()
        #expect(await vault.localStore.writes == writes)
    }

    @Test("a ledger that could not be stored after a deletion is stored at the next question")
    func refusedLedgerIsStoredLater() async throws {
        let vault = try await HiddenItem.checked(.damaged)
        let session = vault.fixture.session
        try await vault.deleteRow()
        await vault.localStore.failWrites(true)
        for question in 1...2 {
            #expect(try await session.hygieneReport().items.isEmpty)
            #expect(await vault.localStore.refusals == question, "asked once a question")
        }
        #expect(await vault.storedLedgerNames())
        await vault.localStore.failWrites(false)
        _ = try await session.hygieneReport()
        #expect(await !vault.storedLedgerNames())
    }

    @Test("a deletion a lock came right after leaves the disk at the next unlock, once the engine starts")
    func deletionBeforeALockLeavesTheStoredLedger() async throws {
        let vault = try await HiddenItem.checked(.damaged)
        let session = vault.fixture.session
        await vault.localStore.failWrites(true)
        try await vault.deleteRow()
        _ = try await session.hygieneReport()
        await session.lock()
        await vault.localStore.failWrites(false)
        // An engine that does not start writes nothing.
        let stored = await vault.fixture.local.contents
        await vault.store.failScanReads()
        try await session.unlock(password: TestVault.password)
        await session.hygieneSettled()
        await #expect(throws: VaultError.hygieneUnavailable) { try await session.hygieneReport() }
        #expect(await vault.fixture.local.contents == stored)
        #expect(await vault.storedLedgerNames())
        await vault.store.onScanRead(nil)
        try await vault.relock()
        await session.hygieneSettled()
        #expect(await !vault.storedLedgerNames())
    }

    /// Two stores in flight can land in either order. The older ledger, landing last, would name a deleted item again, or
    /// lose a breach just found, until the next write.
    @Test("a ledger that changes while an older one is being written is the one on disk at the end")
    func ledgerChangedDuringAWrite() async throws {
        let vault = try await HiddenItem.checked(.damaged)
        let session = vault.fixture.session
        try await vault.onNextLedgerWrite {
            // A deletion while a check's ledger is written.
            try await vault.deleteRow()
            _ = try await session.hygieneReport()
            #expect(await vault.storedLedgerNames(), "left to the write in flight")
        }
        let found = try await vault.saveAnother("hunter2")
        #expect(try await vault.fixture.scanUntilIdle().count == 1)
        #expect(await session.storedScanLedger()?.items == [found.id])

        // A check while a deletion's is.
        try await vault.onNextLedgerWrite {
            _ = try await vault.saveAnother("a passphrase of its own")
            #expect(try await vault.fixture.scanUntilIdle().count == 1)
        }
        try await vault.store.commit(StoreChange(deletions: [RecordKey(recordID: found.id, kind: .item)]))
        _ = try await session.hygieneReport()
        let stored = try #require(await session.storedScanLedger())
        #expect(stored.entries.count == 1 && stored.entries[found.id] == nil)
        // Alone, a call still returns with its ledger on disk.
        let last = try await vault.saveAnother("another passphrase of its own")
        #expect(try await vault.fixture.scanUntilIdle().count == 1)
        #expect(await session.storedScanLedger()?.entries[last.id] != nil)
    }

    @Test("a refused write ends the writer's turn, and what changed meanwhile is stored at the next question")
    func ledgerChangedDuringARefusedWrite() async throws {
        let vault = try await HiddenItem.checked(.damaged)
        let session = vault.fixture.session
        try await vault.onNextLedgerWrite {
            try await vault.deleteRow()
            _ = try await session.hygieneReport()
            await vault.localStore.failWrites(true)
        }
        let other = try await vault.saveAnother("a passphrase of its own")
        #expect(try await vault.fixture.scanUntilIdle().count == 1)
        #expect(await vault.storedLedgerNames())
        await vault.localStore.failWrites(false)
        _ = try await session.hygieneReport()
        #expect(await session.storedScanLedger()?.items == [other.id])
    }

    @Test("a lock during a write holds up no write of the next unlock, and its end lets no two of them overlap")
    func lockDuringALedgerWrite() async throws {
        let vault = try await HiddenItem.checked(.damaged)
        let session = vault.fixture.session
        let second = try await vault.saveAnother("a passphrase of its own")
        #expect(try await vault.fixture.scanUntilIdle().count == 1)
        let gate = CheckpointGate(holdingAfter: 1)
        let (tasks, started) = AsyncStream<Task<Void, Never>>.makeStream()
        try await vault.onNextLedgerWrite {
            try await vault.relock()
            await session.hygieneSettled()
            // The old write is still out, and the new unlock stores all the same.
            try await vault.deleteRow()
            _ = try await session.hygieneReport()
            #expect(await !vault.storedLedgerNames())
            // Another write of the new unlock is out when the old one ends.
            try await vault.onNextLedgerWrite { await gate.pass() }
            try await vault.store.commit(StoreChange(deletions: [RecordKey(recordID: second.id, kind: .item)]))
            started.yield(
                Task {
                    let report = try? await session.hygieneReport()
                    await gate.nobodyWillPass()
                    #expect(report != nil)
                })
            await gate.waitUntilHeld()
            #expect(await gate.passes == 1)
        }
        _ = try await vault.saveAnother("another passphrase of its own")
        #expect(try await vault.fixture.session.runHygieneStep() != .lockDue)
        let writes = await vault.localStore.writes
        await session.hygieneEngine?.ledgerNeedsStoring()
        _ = try await session.hygieneReport()
        #expect(await vault.localStore.writes == writes, "one at a time")
        await gate.release()
        started.finish()
        for await task in tasks { await task.value }
        #expect(await session.storedScanLedger()?.items == [])
    }

    @Test("a write refused after a lock came leaves the next unlock's ledger as it is")
    func ledgerRefusedAfterALock() async throws {
        let vault = try await HiddenItem.checked(.damaged)
        let session = vault.fixture.session
        try await vault.onNextLedgerWrite {
            try await vault.relock()
            await session.hygieneSettled()
            await vault.localStore.failWrites(true)
        }
        _ = try await vault.saveAnother("a passphrase of its own")
        _ = try await session.runHygieneStep()
        #expect(await vault.localStore.refusals == 1)
        #expect(try await session.hygieneEngine?.takeChangedLedger() == nil)
    }

    @Test("a call stores the ledger again only so often for changes others make, and leaves the rest to the next")
    func ledgerWritesAreBounded() async throws {
        let vault = try await HiddenItem.checked(.damaged)
        let session = vault.fixture.session
        let engine = try #require(await session.hygieneEngine)
        let before = await vault.localStore.writes
        try await vault.changeLedgerInWrites(9, of: engine)
        await engine.ledgerNeedsStoring()
        _ = try await session.hygieneReport()
        #expect(await vault.localStore.writes == before + VaultSession.maximumLedgerWrites)
        _ = try await session.hygieneReport()
        #expect(await vault.localStore.writes == before + 2 * VaultSession.maximumLedgerWrites)
        _ = try await session.hygieneReport()
        #expect(await vault.localStore.writes == before + 10, "and then nothing is left")
        _ = try await session.hygieneReport()
        #expect(await vault.localStore.writes == before + 10)
    }

    @Test("an engine that cannot ask whether an item still exists does not start, and forgets nothing")
    func failedLookupForgetsNothing() async throws {
        let store = UnreliableScanStore()
        let fixture = await Fixture(store: store)
        _ = try await fixture.session.createAccount(password: TestVault.password)
        let vaultID = try await fixture.session.createVault(name: "Travel").id
        let item = try await fixture.session.save(
            Fixture.login(vaultID, title: "Forum", host: "forum.example", password: "password"))
        try await fixture.scanUntilIdle()
        await fixture.session.lock()
        try await store.commit(StoreChange(deletions: [RecordKey(recordID: vaultID, kind: .vaultDirectory)]))
        await store.failNextItemRead()
        try await fixture.session.unlock(password: TestVault.password)
        await fixture.session.hygieneSettled()
        let engine = try #require(await fixture.session.hygieneEngine)
        #expect(await !engine.isUnlocked)
        #expect(try await fixture.session.hygieneReport().totals.unreadableItems == 1)
        #expect(try await engine.ledger().entries[item.id] != nil)
    }

    /// ADR 0012, D1: an app gives options, and the composition the services; nothing of either may be lost on the way.
    @Test("the settings made from an app's options are those options over the services given")
    func settingsFromOptions() async throws {
        let userAgent = try #require(HygieneUserAgent(version: "1.0"))
        let localStore = InMemoryDeviceLocalStore()
        let record = UUID()
        try await localStore.write([1], as: record)
        let policy = HygienePolicy(oldPasswordAge: 5)
        let limits = TransportHTTPClient.Limits(idleTimeout: 3, totalTimeout: 8)
        let server = HTTPScriptServer()
        let options = HygieneOptions(
            userAgent: userAgent, policy: policy, scanPolicy: ScanPolicy(fullScanInterval: 12_345),
            cacheCapacity: 100_000, cacheMaximumBytes: 77, limits: limits)
        var given: [TransportHTTPClient.Limits] = []
        let make = { (limits: TransportHTTPClient.Limits) in
            given.append(limits)
            return ScriptedHTTPTransport(server: server)
        }
        let settings = options.settings(over: make, localStore: localStore)
        #expect(given == [limits], "the transport's timeouts and the client's deadline are one value")
        #expect((settings.http as? TransportHTTPClient)?.limits == limits)
        let request = server.rangeRequest(answering: .respond(status: 299))
        #expect(try await settings.http.send(request).status == 299)
        #expect(try await settings.localStore.read(record) == [1])
        #expect(settings.userAgent == userAgent)
        #expect(settings.policy.oldPasswordAge == 5)
        #expect(settings.scanPolicy == options.scanPolicy)
        #expect(settings.cacheCapacity == HygieneSettings.maximumCacheCapacity, "the bounds are the settings'")
        #expect(settings.cacheMaximumBytes == 77)

        // An app that names only its user agent gets what `HygieneSettings` gives by default.
        let defaults = HygieneOptions(userAgent: userAgent).settings(over: make, localStore: localStore)
        let expected = HygieneSettings(http: FakeHTTPClient(), userAgent: userAgent, localStore: localStore)
        #expect(given.last == TransportHTTPClient.Limits(idleTimeout: 15, totalTimeout: 30))
        #expect(defaults.scanPolicy == expected.scanPolicy)
        #expect(defaults.policy.oldPasswordAge == expected.policy.oldPasswordAge)
        #expect(defaults.cacheCapacity == expected.cacheCapacity)
        #expect(defaults.cacheMaximumBytes == expected.cacheMaximumBytes)
    }

    /// The sealed cache index lists at most `RangeCacheIndex.maximumEntries` prefixes, and one that lists more does not
    /// decode, so the session would read it as empty and leave every range record it named on disk for good. The
    /// capacity a session is configured with can therefore never exceed what the index can hold.
    @Test("the prefix cache's capacity is clamped to what its sealed index can list")
    func cacheCapacityIsClamped() throws {
        let http = FakeHTTPClient()
        var settings = HygieneSettings(
            http: http, userAgent: try #require(HygieneUserAgent(version: "1.0")),
            localStore: InMemoryDeviceLocalStore(), cacheCapacity: 100_000)
        #expect(settings.cacheCapacity == RangeCacheIndex.maximumEntries)
        #expect(HygieneSettings.maximumCacheCapacity == 4096)
        settings.cacheCapacity = 5000
        #expect(settings.cacheCapacity == 4096)
        settings.cacheCapacity = 0
        #expect(settings.cacheCapacity == 1)
        settings.cacheCapacity = 300
        #expect(settings.cacheCapacity == 300)

        // Why: an index at the bound round-trips, and one past it is refused as a whole.
        var index = RangeCacheIndex()
        let vault = UUID()
        for prefix in 0..<UInt32(RangeCacheIndex.maximumEntries) {
            index.entries[RangeCacheIndex.Key(vault: vault, prefix: prefix)] = RangeCacheIndex.Entry(
                fetchedAt: 1, size: 100)
        }
        #expect(RangeCacheIndex(decoding: index.encoded()) == index)
        #expect(index.encoded().count + 64 <= VaultSession.hygieneIndexLimit, "the full index fits its read limit")
        index.entries[RangeCacheIndex.Key(vault: vault, prefix: UInt32(RangeCacheIndex.maximumEntries))] =
            RangeCacheIndex.Entry(fetchedAt: 1, size: 100)
        #expect(RangeCacheIndex(decoding: index.encoded()) == nil)
    }
}

extension VaultSession {
    /// What a shared vault's take-out notes of the rows it takes out, and the replay that settles it clears.
    func noteTakenOutForHygiene(_ items: Set<UUID>) {
        hygieneRuntime?.takenOut = items
    }

    var unreadableItemsForHygiene: Int? { hygieneRuntime?.unreadableItems }

    func scanLedgerName() -> UUID? { localName("scan-ledger", since: lockEpoch) }

    /// The ledger this device has on disk, opened.
    func storedScanLedger() async -> ScanLedger? { await loadScanLedger(since: lockEpoch) }
}
