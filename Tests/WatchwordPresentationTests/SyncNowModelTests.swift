import Foundation
import Testing
import WatchwordEnvelope
import WatchwordKit
import WatchwordModel
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordPresentation

/// Settings' Sync Now and its summary (docs/02-architecture.md §15; review findings Z171, Z176, Z183, Z188, Z282), over
/// real sessions; the sync itself is stood in for where the report has to name items.
@Suite("Screen models: Sync Now")
@MainActor
struct SyncNowModelTests {
    struct Refused: Error, Equatable {}

    /// A vault of two items, and a report that names both.
    struct Setting {
        let store = AskedStore()
        let vault: TestVault
        let report: AccountSyncReport
        var session: VaultSession { vault.session }

        static func make() async throws -> Setting {
            let sync = SyncSettings(state: InMemorySyncStateStore(), transport: InMemorySyncTransport())
            return try await Setting(sync: sync)
        }

        private init(sync: SyncSettings) async throws {
            vault = TestVault(store: store, sync: sync)
            try await vault.createAccount()
            let personal = try #require(await vault.session.personalVaultID)
            var items: Set<UUID> = []
            for title in ["Bank", "Post"] {
                let saved = try await vault.session.save(
                    login(personal, title, host: "example.com", username: "pat", password: "secret"))
                items.insert(saved.id)
            }
            var report = AccountSyncReport()
            report.copiesNobodyReceived = [personal: items]
            self.report = report
        }

        /// Whether `summary` names the report's items: that the sweep's quiet run read them.
        func names(_ summary: SyncSummary?) -> Bool {
            let text = (summary?.notices ?? []).map(\.text).joined()
            return text.contains("Bank") && text.contains("Post")
        }
    }

    /// How a lock lands during a sync.
    enum Lock: CaseIterable {
        /// The signal has told every model of it before the sync goes on.
        case heard
        /// Nothing has told a model of it.
        case unheard
        /// As `unheard`, and the vault was opened again: what is read from then on is read under good keys.
        case reopened
    }

    /// The central property: a lock at any point between the start of a sync and the store of its summary leaves none.
    /// First from inside the sync itself, then at every call its reads make of the store. One nobody has told the model
    /// of can be caught only up to the summary's store; after that its announcement clears the summary (`heard`, which
    /// is swept through the reading again too).
    @Test("a lock at any point of a sync leaves no summary, heard of or not", arguments: Lock.allCases)
    func sweep(_ lock: Lock) async throws {
        let setting = try await Setting.make()
        let session = setting.session
        let store = setting.store
        let locks = lock == .heard ? await LockSignal.watching(session) : LockSignal()
        let probe = LockProbe()
        locks.register(probe)
        let land: @Sendable () async throws -> Void = {
            let before = await probe.drops
            await session.lock()
            switch lock {
            case .heard: for _ in 0..<10_000 where await probe.drops == before { await Task.yield() }
            case .unheard: break
            case .reopened: try await session.unlock(password: TestVault.password)
            }
        }

        /// One sync with the lock at the store's `point`-th call (0: inside the sync itself, `nil`: nowhere), from a
        /// vault just opened. Returns the calls made before the summary was stored and in all.
        func run(_ point: Int?) async throws -> (stored: Int, all: Int, last: SyncSummary?) {
            await session.lock()
            try await session.unlock(password: TestVault.password)
            let model = SyncNowModel(
                session: session, locks: locks,
                sync: {
                    if point == 0 { try await land() }
                    return setting.report
                })
            await store.watch(landing: point ?? 0, land)
            var stored = 0
            do {
                try await model.sync {
                    stored = await store.calls
                    _ = try await session.items()
                }
            } catch VaultError.locked {
                #expect(point != nil && lock != .reopened)
            }
            let all = await store.calls
            #expect(await store.landed == (point ?? 0 > 0))
            return (stored, all, model.last)
        }

        let quiet = try await run(nil)
        #expect(setting.names(quiet.last))
        #expect(quiet.stored >= 3 && quiet.all > quiet.stored, "the sweep has nothing to sweep")
        for point in 0...(lock == .heard ? quiet.all : quiet.stored) {
            let swept = try await run(point)
            #expect(swept.last == nil, "a lock at call \(point) left a summary")
        }
        locks.stop()
    }

    @Test("a lock the app reports itself clears the summary, and one during a sync drops the sync's")
    func appsOwnLock() async throws {
        let setting = try await Setting.make()
        let locks = LockSignal()
        var firesInside = false
        let model = SyncNowModel(
            session: setting.session, locks: locks,
            sync: {
                if firesInside { locks.fire() }
                return setting.report
            })
        try await model.sync {}
        #expect(setting.names(model.last))
        locks.fire()
        #expect(model.last == nil)
        firesInside = true
        try await model.sync {}
        #expect(model.last == nil)
    }

    @Test("while a sync runs, and after one that failed, the last one's summary is gone, and the items are read again")
    func failed() async throws {
        let setting = try await Setting.make()
        let model = Box<SyncNowModel>()
        var fails = false
        model.value = SyncNowModel(
            session: setting.session, locks: LockSignal(),
            sync: {
                #expect(model.value?.last == nil)
                if fails { throw Refused() }
                return setting.report
            })
        let syncing = try #require(model.value)
        var reads = 0
        try await syncing.sync { reads += 1 }
        #expect(syncing.last != nil && reads == 1)
        fails = true
        await #expect(throws: Refused()) { try await syncing.sync { reads += 1 } }
        #expect(syncing.last == nil && reads == 2)
    }

    @Test("a sync that was done and could not be read again keeps its summary, and says which of the two failed")
    func readFails() async throws {
        let setting = try await Setting.make()
        let model = SyncNowModel(session: setting.session, locks: LockSignal(), sync: { setting.report })
        await #expect(throws: ReadAgainFailed()) { try await model.sync { throw Refused() } }
        #expect(setting.names(model.last))
    }

    @Test("without a stand-in it is the session that syncs, and devices are named as the device list names them")
    func realSync() async throws {
        let devices = try await TwoDevices.make()
        let model = SyncNowModel(session: devices.first.session, locks: LockSignal())
        var reads = 0
        try await model.sync { reads += 1 }
        #expect(model.last?.headline == SyncSummary(try await devices.first.session.syncAll()).headline)
        #expect(reads == 1)
    }

    /// The Personal vault opens here, so the session refuses to stop waiting for what a sync carries. The refusal is
    /// the person's answer: a sync run after it took it off the screen.
    @Test("a notice's action that is refused says so and syncs nothing; one that is done syncs once")
    func actions() async throws {
        let setting = try await Setting.make()
        let personal = try #require(await setting.session.personalVaultID)
        var syncs = 0
        let model = SyncNowModel(
            session: setting.session, locks: LockSignal(),
            sync: {
                syncs += 1
                return setting.report
            })
        var reads = 0
        // Nothing is on screen to act on yet.
        try await model.act(.stopWaitingForRestoredWork(vaultID: personal, vault: nil)) { reads += 1 }
        #expect(syncs == 0 && reads == 0)
        try await model.sync { reads += 1 }
        await #expect(throws: VaultError.restoredWorkCanBeCarried(personal)) {
            try await model.act(.stopWaitingForRestoredWork(vaultID: personal, vault: nil)) { reads += 1 }
        }
        #expect(syncs == 1 && reads == 1)
        #expect(model.last != nil, "the notice stays, for the person to try again")
        // A vault with no key here: nothing waits in it, and there is nothing to refuse.
        try await model.act(.stopWaitingForRestoredWork(vaultID: UUID(), vault: nil)) { reads += 1 }
        #expect(syncs == 2 && reads == 2)
    }
}

@MainActor
private final class Box<Value> {
    var value: Value?
}

/// A record store that counts the calls it gets and, from `watch` on, has something happen at one of them, whose own
/// calls are not counted. Otherwise an `InMemoryRecordStore`.
actor AskedStore: RecordStore {
    private let base = InMemoryRecordStore()
    private(set) var calls = 0
    /// Whether what `watch` was given has happened, without an error.
    private(set) var landed = false
    private var landing = 0
    private var isLanding = false
    private var body: (@Sendable () async throws -> Void)?

    /// Counts from nought, and runs `body` at the `landing`-th call (0: never).
    func watch(landing: Int, _ body: @escaping @Sendable () async throws -> Void) {
        calls = 0
        landed = false
        self.landing = landing
        self.body = body
    }

    private func asked() async {
        guard !isLanding else { return }
        calls += 1
        guard calls == landing, let body else { return }
        isLanding = true
        landed = (try? await body()) != nil
        isLanding = false
    }

    func loadAccount() async throws -> AccountRecord? {
        await asked()
        return await base.loadAccount()
    }

    func record(_ key: RecordKey) async throws -> StoredRecord? {
        await asked()
        return await base.record(key)
    }

    func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        await asked()
        return await base.records(in: vaultID, kind: kind)
    }

    func commit(_ change: StoreChange) async throws {
        await asked()
        try await base.commit(change)
    }

    func eraseAll() async throws { await base.eraseAll() }
}
