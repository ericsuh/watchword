import Foundation
import SecureMemory
import WatchwordCrypto
import WatchwordEnvelope
import WatchwordHygiene
import WatchwordModel
import WatchwordStore

/// What the session needs to check passwords against Pwned Passwords and keep the hygiene report
/// (docs/02-architecture.md §13.8). The network is the `HTTPClient` port, injected here: in the app a
/// `TransportHTTPClient` over `WatchwordAppleServices`' transport (`HygieneOptions`). `localStore` holds this device's
/// sealed scan ledger and prefix cache.
public struct HygieneSettings: Sendable {
    public var http: any HTTPClient
    public var userAgent: HygieneUserAgent
    public var localStore: any DeviceLocalStore
    public var policy: HygienePolicy
    public var scanPolicy: ScanPolicy
    /// The persisted prefix cache's bounds (`InMemoryPwnedRangeCache`'s defaults): beyond either, the oldest go. The
    /// capacity is clamped to 1 through `maximumCacheCapacity`, the most prefixes the sealed index can list: an index
    /// of more would not decode, so it would be read as empty and every record it named would be left on disk, sealed
    /// but never evicted or found again.
    public var cacheCapacity: Int {
        get { storedCacheCapacity }
        set { storedCacheCapacity = Self.clampedCapacity(newValue) }
    }
    public var cacheMaximumBytes: Int
    private var storedCacheCapacity: Int

    /// The most prefixes the persisted cache holds whatever `cacheCapacity` asks for (`RangeCacheIndex.maximumEntries`).
    public static let maximumCacheCapacity = RangeCacheIndex.maximumEntries

    static func clampedCapacity(_ capacity: Int) -> Int {
        min(max(1, capacity), maximumCacheCapacity)
    }

    public init(
        http: any HTTPClient, userAgent: HygieneUserAgent, localStore: any DeviceLocalStore,
        policy: HygienePolicy = HygienePolicy(), scanPolicy: ScanPolicy = .standard,
        cacheCapacity: Int = InMemoryPwnedRangeCache.defaultCapacity,
        cacheMaximumBytes: Int = InMemoryPwnedRangeCache.defaultMaximumBytes
    ) {
        self.http = http
        self.userAgent = userAgent
        self.localStore = localStore
        self.policy = policy
        self.scanPolicy = scanPolicy
        self.storedCacheCapacity = Self.clampedCapacity(cacheCapacity)
        self.cacheMaximumBytes = max(0, cacheMaximumBytes)
    }
}

/// What an app chooses of `HygieneSettings`; the composition that takes it supplies the network and the store, so an app
/// names neither (ADR 0012, D1). The bounds of `HygieneSettings` hold for these too: it applies them.
public struct HygieneOptions: Sendable {
    public var userAgent: HygieneUserAgent
    public var policy: HygienePolicy
    public var scanPolicy: ScanPolicy
    public var cacheCapacity: Int
    public var cacheMaximumBytes: Int
    /// How long a request may take.
    public var limits: TransportHTTPClient.Limits

    public init(
        userAgent: HygieneUserAgent, policy: HygienePolicy = HygienePolicy(), scanPolicy: ScanPolicy = .standard,
        cacheCapacity: Int = InMemoryPwnedRangeCache.defaultCapacity,
        cacheMaximumBytes: Int = InMemoryPwnedRangeCache.defaultMaximumBytes,
        limits: TransportHTTPClient.Limits = TransportHTTPClient.Limits()
    ) {
        self.userAgent = userAgent
        self.policy = policy
        self.scanPolicy = scanPolicy
        self.cacheCapacity = cacheCapacity
        self.cacheMaximumBytes = cacheMaximumBytes
        self.limits = limits
    }

    /// The settings these stand for, over the services given: the client that ships, on the transport `makeTransport`
    /// makes from the client's own limits.
    public func settings(
        over makeTransport: (TransportHTTPClient.Limits) -> any HTTPTransport, localStore: any DeviceLocalStore
    ) -> HygieneSettings {
        HygieneSettings(
            http: TransportHTTPClient(limits: limits, over: makeTransport), userAgent: userAgent,
            localStore: localStore,
            policy: policy, scanPolicy: scanPolicy, cacheCapacity: cacheCapacity, cacheMaximumBytes: cacheMaximumBytes)
    }
}

/// What one scheduled hygiene step did (`VaultSession.runHygieneStep()`).
public enum HygieneStep: Sendable, Hashable {
    /// The scheduler named this item, and the engine checked it (or said why not).
    case scanned(item: UUID, ScanOutcome)
    /// Something is due, but not before `until`. Call again then.
    case wait(until: Date, ScanWait)
    /// Every item is current; the next weekly pass starts at `nextFullScanAt`.
    case idle(nextFullScanAt: Date)
    /// Something is due, and so is the auto-lock: the idle timeout has passed, and the vault locks at the next tick or
    /// action (PRD F5.5). Nothing was sent, and nothing will be while that is so. It ends with the lock, or without
    /// one if the clock is put right first, so this is no reason never to ask again.
    case lockDue
}

/// The hygiene engine and what the session keeps to drive it. Actor-isolated to the session: the device-local key
/// lives here, is used only on the actor, and is zeroised by `lock()` with the keyset.
struct HygieneRuntime {
    struct Known: Hashable {
        var version: UInt64
        /// The device that wrote the row, where it is known: a shared vault that takes out a version that no longer
        /// counts can rebuild the item at the same version, written by another device (§8.10).
        var device: UUID? = nil
        var inDeletedVault: Bool
        /// The version of the item's scan-status row the engine's evidence was matched from (§13.9); `nil` for none.
        var scanVersion: UInt64? = nil
        /// The row no longer opens, so the engine has set the item aside. Never equal to what a row that opens gives,
        /// so the item is shown to the engine again when it does.
        var isUnreadable = false

        /// An item that exists and that the engine has not been shown in this unlock.
        static let unread = Known(version: 0, inDeletedVault: false, isUnreadable: true)
    }

    let engine: HygieneEngine
    let settings: HygieneSettings
    /// The device-local key; `nil` while locked, and until the engine's unlock task has read the device secret.
    var localKey: EncryptionKey?
    /// The engine's `unlock`, running in a task of its own; cancelled by `lock()`.
    var unlockTask: Task<Void, Never>?
    /// The engine's `lock()`, which the next unlock waits for.
    var lockTask: Task<Void, Never>?
    /// The lock epoch for which the engine finished analysing the vault.
    var readyEpoch: UInt64?
    /// The lock epoch for which the engine's unlock ended without that, though no lock came: the next call that needs
    /// the engine begins another (`readyHygiene`).
    var failedEpoch: UInt64?
    /// What the engine was last shown of each item, so a reconcile decrypts only what changed.
    var known: [UUID: Known] = [:]
    /// How many items could not be read at the last reconcile: in no analysis, so the report says how many.
    var unreadableItems = 0
    /// Items whose row a shared vault took out to rebuild it (`takeOutWhatNoLongerCounts`), until the replay that
    /// rebuilds them has run: absent from the store meanwhile, but not deleted, so a reconcile must not forget them.
    var takenOut: Set<UUID> = []
    /// The lock epoch of the unlock that is writing its ledger to the device-local store, if one is. A lock leaves it:
    /// it says nothing about another unlock (`storeChangedScanLedger`).
    var ledgerWrite: UInt64?
}

/// The prefix cache the engine's client uses: sealed records in the device-local store, read and written only
/// through the session, which seals and opens them on its own actor and refuses while locked. It holds nothing
/// itself, so its `lock()` has nothing to drop: once the session's keys are gone, no prefix is readable (ADR 0005,
/// amendment). The session is held weakly, so the cache cannot keep it alive.
actor SealedPwnedRangeCache: PwnedRangeCache {
    private weak var session: VaultSession?

    init(session: VaultSession) {
        self.session = session
    }

    func cachedRange(for prefix: PwnedRangePrefix, in partition: UUID) async -> CachedPwnedRange? {
        await session?.hygieneCachedRange(prefix, in: partition)
    }

    func store(_ entry: CachedPwnedRange, in partition: UUID) async {
        await session?.hygieneCacheStore(entry, in: partition)
    }

    func remove(_ prefix: PwnedRangePrefix, in partition: UUID) async {
        await session?.hygieneCacheRemove([RangeCacheIndex.Key(vault: partition, prefix: prefix.value)])
    }

    func removeAll() async {
        await session?.hygieneCacheRemove(nil)
    }

    func lock() async {}
}

/// The sealed index of the prefix cache: for each vault and prefix, when it was fetched and how large its record is,
/// so eviction needs no record opened. `"WWRI"`, a version byte (2), a count, then 16 + 3 + 8 + 4 bytes an entry
/// (vault ID, prefix, fetch time, record size), big-endian, in key order. Version 1 named prefixes only, from before
/// the cache was partitioned by vault (Z88); it reads as no index (no released build wrote one).
struct RangeCacheIndex: Hashable {
    struct Entry: Hashable {
        var fetchedAt: Int64
        var size: UInt32
    }

    /// A record's place: the vault whose check fetched it, and the prefix.
    struct Key: Hashable, Comparable {
        var vault: UUID
        var prefix: UInt32

        static func < (lhs: Key, rhs: Key) -> Bool {
            if lhs.prefix != rhs.prefix { return lhs.prefix < rhs.prefix }
            return lhs.vault.uuidString < rhs.vault.uuidString
        }
    }

    static let magic = Array("WWRI".utf8)
    static let version: UInt8 = 2
    static let maximumEntries = 4096
    static let entryLength = 16 + 3 + 8 + 4
    var entries: [Key: Entry] = [:]

    func encoded() -> [UInt8] {
        var out = Self.magic + [Self.version]
        out += Self.bigEndian(UInt64(entries.count), bytes: 4)
        for (key, entry) in entries.sorted(by: { $0.key < $1.key }) {
            out += VaultSession.bytes(key.vault)
            out += Self.bigEndian(UInt64(key.prefix), bytes: 3)
            out += Self.bigEndian(UInt64(bitPattern: entry.fetchedAt), bytes: 8)
            out += Self.bigEndian(UInt64(entry.size), bytes: 4)
        }
        return out
    }

    init() {}

    /// Exact: every length and count checked, a key listed once, a prefix within the twenty bits a prefix has.
    init?(decoding bytes: [UInt8]) {
        guard bytes.count >= 9, Array(bytes[0..<4]) == Self.magic, bytes[4] == Self.version else { return nil }
        let count = Int(Self.read(bytes, 5, 4))
        guard count <= Self.maximumEntries, bytes.count == 9 + count * Self.entryLength else { return nil }
        for index in 0..<count {
            let offset = 9 + index * Self.entryLength
            let vault = UUID(uuid: VaultSession.uuidTuple(Array(bytes[offset..<(offset + 16)])))
            let prefix = UInt32(Self.read(bytes, offset + 16, 3))
            let key = Key(vault: vault, prefix: prefix)
            guard prefix < 1 << 20, entries[key] == nil else { return nil }
            entries[key] = Entry(
                fetchedAt: Int64(bitPattern: Self.read(bytes, offset + 19, 8)),
                size: UInt32(Self.read(bytes, offset + 27, 4)))
        }
    }

    private static func bigEndian(_ value: UInt64, bytes: Int) -> [UInt8] {
        (0..<bytes).map { UInt8(truncatingIfNeeded: value >> UInt64(8 * (bytes - 1 - $0))) }
    }

    private static func read(_ bytes: [UInt8], _ offset: Int, _ count: Int) -> UInt64 {
        bytes[offset..<(offset + count)].reduce(0) { $0 << 8 | UInt64($1) }
    }
}

// Hygiene in the session (PRD F9.1 to F9.3; docs/02-architecture.md §13.8; ADR 0005 and its amendment).
//
// The session owns one `HygieneEngine` for its lifetime (so the engine's pacing survives a lock). At every unlock it
// derives the reuse key from the keyset (`DeviceLocalKeys.hygieneReuseKey`, never the raw key) and starts the
// engine's `unlock` in a task of its own, which derives the device-local key from the keyset and this device's
// Keychain secret and unseals the scan ledger; `lock()` zeroises the keyset first, then drops the engine's keys (the
// engine runs on the session's executor), then the local key, cancels that task and has the engine empty its cache,
// never the other way round. Saves update the
// engine; every query reconciles it with the store first, so a sync merge, a deletion or anything else that changed
// a row is reflected in what the person is shown. Nothing here runs by itself: the app's driver
// (`WatchwordPresentation`'s `BreachCheckDriver`) and the report's Check Now call `runHygieneStep()`, and the engine's
// schedule decides whether anything is sent.
extension VaultSession {
    /// Whether this session was given what the security report and the breach checks need (`HygieneSettings`).
    public nonisolated var isHygieneConfigured: Bool {
        configuration.hygiene != nil
    }

    static let hygieneLedgerLimit = 48 << 20
    static let hygieneRangeLimit = 2 << 20
    /// The sealed index at its 4,096 entries of 31 bytes (`RangeCacheIndex`), with room for the envelope.
    static let hygieneIndexLimit = 128 << 10

    /// How often one call stores the ledger again because others changed it meanwhile. What is left waits for the next.
    static let maximumLedgerWrites = 4

    // MARK: - Unlock and lock

    /// After `install`, and again where that unlock of the engine failed (`readyHygiene`): keys are resident. Derives
    /// the engine's keys now, on the actor, and starts its unlock.
    func startHygiene() {
        guard let settings = configuration.hygiene, let keys else { return }
        if hygieneRuntime == nil {
            let client = PwnedPasswordsClient(
                http: settings.http, cache: SealedPwnedRangeCache(session: self), userAgent: settings.userAgent)
            hygieneRuntime = HygieneRuntime(
                engine: HygieneEngine(
                    client: client, policy: settings.policy, scanPolicy: settings.scanPolicy, random: random,
                    sharingExecutorWith: executorOwner),
                settings: settings)
        }
        guard var runtime = hygieneRuntime else { return }
        let epoch = lockEpoch
        runtime.unlockTask?.cancel()
        runtime.localKey?.zeroise()
        runtime.localKey = nil
        runtime.readyEpoch = nil
        runtime.failedEpoch = nil
        runtime.known = [:]
        runtime.unreadableItems = 0
        let reuseKey = DeviceLocalKeys.hygieneReuseKey(keyset: keys.keyset)
        let previousLock = runtime.lockTask
        runtime.unlockTask = Task(priority: .utility) {
            await previousLock?.value
            await self.unlockHygieneEngine(reuseKey: reuseKey, since: epoch)
            // One that was cancelled was replaced by another, or a lock came.
            if !Task.isCancelled { self.noteHygieneUnlockEnded(since: epoch) }
        }
        hygieneRuntime = runtime
    }

    /// From `lock()`, after the keyset is zeroised. Synchronous: the lock never waits for the engine. The engine runs
    /// on this session's executor (`SharesExecutor`), so its reuse key and analyses are dropped here, before `lock()`
    /// returns; the task only has it empty the prefix cache. With the drop in that task, everything derived from a
    /// password stayed resident for as long as the session was busy or the process suspended (review finding L2).
    func stopHygiene() {
        guard var runtime = hygieneRuntime else { return }
        runtime.engine.assumeIsolated { $0.dropKeys() }
        runtime.localKey?.zeroise()
        runtime.localKey = nil
        runtime.unlockTask?.cancel()
        runtime.unlockTask = nil
        runtime.readyEpoch = nil
        runtime.failedEpoch = nil
        runtime.known = [:]
        runtime.unreadableItems = 0
        let engine = runtime.engine
        let previousLock = runtime.lockTask
        runtime.lockTask = Task {
            await previousLock?.value
            await engine.lock()
        }
        hygieneRuntime = runtime
    }

    /// The engine's unlock task has run to its end. If the engine is not ready and no lock came, it failed.
    private func noteHygieneUnlockEnded(since epoch: UInt64) {
        guard epoch == lockEpoch, hygieneRuntime?.readyEpoch != epoch else { return }
        hygieneRuntime?.failedEpoch = epoch
    }

    /// Any failure leaves the engine locked and `readyEpoch` unset; the vault is open all the same.
    private func unlockHygieneEngine(reuseKey: SecureBytes, since epoch: UInt64) async {
        guard let engine = hygieneRuntime?.engine, epoch == lockEpoch, keys != nil else {
            reuseKey.zeroise()
            return
        }
        await installLocalKey(since: epoch)
        let ledger = await loadScanLedger(since: epoch) ?? ScanLedger()
        let listing: ItemListing
        let deleted: Set<UUID>
        let evidence: [SyncedScanEvidence]
        let unread: Set<UUID>
        var scanRows: [UUID: StoredRecord] = [:]
        do {
            listing = try await items()
            guard let account = try await loadAccount() else { throw VaultError.noAccount }
            let directory = try await vaultDirectory(account)
            deleted = Set(directory.filter { $0.value.isDeleted }.keys)
            for vaultID in directory.keys {
                for row in try await store.records(in: vaultID, kind: .scanStatus) { scanRows[row.recordID] = row }
            }
            // Asked of the store by ID, not of the listing: that has the rows that do not open, and not those of a
            // vault the directory no longer names.
            let existing = try await existingItems(among: ledger.items.subtracting(listing.items.map(\.id)))
            unread = existing.held.union(existing.takenOut)
            let keys = try requireKeys(since: epoch)
            evidence = listing.items.compactMap { item in
                scanRows[item.id].map { scanEvidence(for: item, row: $0, keys: keys, deviceID: account.deviceID) }
            }
        } catch {
            reuseKey.zeroise()
            return
        }
        hygieneRuntime?.known = Dictionary(
            listing.items.map {
                (
                    $0.id,
                    HygieneRuntime.Known(
                        version: $0.version, inDeletedVault: deleted.contains($0.vaultID),
                        scanVersion: scanRows[$0.id].flatMap { [vaultID = $0.vaultID] in
                            $0.vaultID == vaultID ? $0.version : nil
                        })
                )
            } + unread.map { ($0, .unread) }, uniquingKeysWith: { first, _ in first })
        do {
            // What this device found about an item goes only when the item does, so the engine is told of those that
            // exist and could not be read: pruned here, a breach would be gone from the stored ledger at the next
            // check, and another device's "not found" could stand in for it once the row opens (§13.9).
            try await engine.unlock(
                reuseKey: reuseKey, ledger: ledger, items: listing.items, synced: evidence, keeping: unread,
                now: await clock.now())
        } catch {
            reuseKey.zeroise()
            return
        }
        guard epoch == lockEpoch, keys != nil else { return }
        hygieneRuntime?.readyEpoch = epoch
        // Reports taken in from synced results are this device's to remember from now on (§13.9).
        await storeChangedScanLedger(since: epoch)
    }

    /// Which of `ids`, items that were not read, the store holds a row of, whether or not it opens or a vault of the
    /// directory lists it; and every item a shared vault has taken out to rebuild it, which has none and is not gone.
    /// Any other of `ids` is. Ordinarily `ids` are the few items deleted since, and none is held.
    ///
    /// The taken-out ones are those of before the first lookup and after the last: a take-out can begin while the store
    /// is asked, and a replay can put a row back, and end the take-out, while the answer that there is none is on its
    /// way.
    private func existingItems(among ids: Set<UUID>) async throws -> (held: Set<UUID>, takenOut: Set<UUID>) {
        let takenOutBefore = hygieneRuntime?.takenOut ?? []
        var held: Set<UUID> = []
        for id in ids where try await store.record(RecordKey(recordID: id, kind: .item)) != nil { held.insert(id) }
        return (held, takenOutBefore.union(hygieneRuntime?.takenOut ?? []))
    }

    /// Derives the device-local key from the keyset and this device's secret, which it reads from the Keychain
    /// (creating it the first time). Without the secret (the Keychain refused), there is no local key for this unlock:
    /// the engine runs from an empty ledger and nothing is cached or stored, which is the safe reading.
    ///
    /// The key is one device ID's, so a registration under another ID forgets it and asks for another
    /// (`renewLocalKey`). One that lands while the secret is read here wins: the key of the ID given up is not
    /// installed.
    func installLocalKey(since epoch: UInt64) async {
        guard hygieneRuntime != nil, let account else { return }
        guard let secret = try? await deviceLocalSecret(accountID: account.accountID) else { return }
        defer { secret.zeroise() }
        guard epoch == lockEpoch, let keys, self.account?.deviceID == account.deviceID,
            let key = try? DeviceLocalKeys.deviceLocalKey(
                keyset: keys.keyset, deviceSecret: secret, deviceID: account.deviceID)
        else { return }
        hygieneRuntime?.localKey?.zeroise()
        hygieneRuntime?.localKey = key
    }

    /// After a registration under a new device ID: the key of that ID, and the ledger the engine holds stored under it
    /// now, not at the next check.
    func renewLocalKey(since epoch: UInt64) async {
        await installLocalKey(since: epoch)
        await storeScanLedger(since: epoch)
    }

    /// Nothing is read or written of the local records until the next `installLocalKey`.
    func forgetLocalKey() {
        hygieneRuntime?.localKey?.zeroise()
        hygieneRuntime?.localKey = nil
    }

    /// This device's secret for its local records (`KeychainItem.deviceLocalSecret`). The Keychain is the only place
    /// it is kept: never in the store, never synced. One of any other length is replaced (it would open nothing).
    private func deviceLocalSecret(accountID: UUID) async throws -> SecureBytes {
        let item = KeychainItem.deviceLocalSecret(accountID: accountID)
        if let stored = try await keychain.read(item, prompt: "") {
            if stored.count == DeviceLocalKeys.deviceSecretLength { return stored }
            stored.zeroise()
        }
        // Not for an account erased during the read (`deleteAccount`), whose Keychain items nothing would delete again.
        guard account?.accountID == accountID else { throw VaultError.noAccount }
        let fresh = SecureBytes(randomCount: DeviceLocalKeys.deviceSecretLength, using: &random)
        do {
            try await keychain.store(fresh, for: item)
        } catch {
            fresh.zeroise()
            throw error
        }
        return fresh
    }

    /// Waits for the engine's unlock of this unlock, then brings it up to date with the store. Throws `locked` if the
    /// vault is locked or was meanwhile, and for nothing else: the app shows the unlock screen for it.
    ///
    /// An engine whose unlock failed is unlocked again here, once a call, so it is retried as often as someone asks
    /// and never in a loop of its own; if that fails too, `hygieneUnavailable`. Callers that arrive together share
    /// the one attempt.
    private func readyHygiene() async throws -> (HygieneEngine, UInt64) {
        let epoch = lockEpoch
        _ = try requireKeys()
        guard let runtime = hygieneRuntime else {
            throw configuration.hygiene == nil ? VaultError.hygieneNotConfigured : VaultError.hygieneUnavailable
        }
        await runtime.unlockTask?.value
        _ = try requireKeys(since: epoch)
        if hygieneRuntime?.readyEpoch != epoch {
            if hygieneRuntime?.failedEpoch == epoch { startHygiene() }
            await hygieneRuntime?.unlockTask?.value
            _ = try requireKeys(since: epoch)
        }
        guard hygieneRuntime?.readyEpoch == epoch else { throw VaultError.hygieneUnavailable }
        try await reconcileHygiene(since: epoch)
        return (runtime.engine, epoch)
    }

    /// What the engine's refusal of a call means to the session's caller: `locked` only if a lock came since `epoch`.
    /// Otherwise the engine is locked while the vault is open, and the next call starts it again.
    private func hygieneFailure(since epoch: UInt64) -> VaultError {
        guard (try? requireKeys(since: epoch)) != nil else { return .locked }
        hygieneRuntime?.readyEpoch = nil
        hygieneRuntime?.failedEpoch = epoch
        return .hygieneUnavailable
    }

    /// Shows the engine every item whose row changed since it was last shown, and removes what is gone. Rows are
    /// compared by version (and whether their vault was deleted, which changes how the item is presented), so only
    /// changed items are decrypted, and those that do not open, which are counted each time. An item the engine knows
    /// whose row stopped opening is set aside: named by the schedule, it could never be checked, and would hold up
    /// every item behind it. So is one whose row the store holds though no vault of the directory lists it: only an
    /// item without a row is gone.
    func reconcileHygiene(since epoch: UInt64? = nil) async throws {
        let epoch = epoch ?? lockEpoch
        guard let engine = hygieneRuntime?.engine, hygieneRuntime?.readyEpoch == epoch else { return }
        _ = try requireKeys(since: epoch)
        guard let account = try await loadAccount() else { return }
        let directory = try await vaultDirectory(account)
        let takenOutBefore = hygieneRuntime?.takenOut ?? []
        var rows: [StoredRecord] = []
        var scanRows: [UUID: StoredRecord] = [:]
        for vaultID in directory.keys {
            rows += try await store.records(in: vaultID, kind: .item)
            for row in try await store.records(in: vaultID, kind: .scanStatus) { scanRows[row.recordID] = row }
        }
        let keys = try requireKeys(since: epoch)
        guard let known = hygieneRuntime?.known else { return }
        let deviceID = account.deviceID
        var seen: Set<UUID> = []
        var unreadable: [UUID] = []
        var changed: [(Item, HygieneRuntime.Known, SyncedScanEvidence)] = []
        for row in rows {
            seen.insert(row.recordID)
            let scanRow = scanRows[row.recordID].flatMap { $0.vaultID == row.vaultID ? $0 : nil }
            // Rebuilt, unless the take-out began only after this row was read.
            if takenOutBefore.contains(row.recordID) { hygieneRuntime?.takenOut.remove(row.recordID) }
            let now = HygieneRuntime.Known(
                version: row.version, device: row.deviceID, inDeletedVault: directory[row.vaultID]?.isDeleted ?? false,
                scanVersion: scanRow?.version)
            guard known[row.recordID] != now else { continue }
            guard let item = try? openItem(row, keys: keys) else {
                unreadable.append(row.recordID)
                continue
            }
            // Only the results changed: the engine keeps its analysis and takes the new evidence.
            let presented = Self.presented(item, inDeletedVault: now.inDeletedVault)
            changed.append(
                (presented, now, scanEvidence(for: presented, row: scanRow, keys: keys, deviceID: deviceID)))
        }
        let unlisted = Set(known.keys).subtracting(seen)
        let (held, takenOut) = try await existingItems(among: unlisted)
        _ = try requireKeys(since: epoch)
        unreadable += held
        hygieneRuntime?.unreadableItems = unreadable.count
        for id in unreadable where known[id]?.isUnreadable == false {
            guard await setAsideForHygiene(id, in: engine, since: epoch) else { return }
        }
        // An item taken out to be rebuilt is not gone: forgetting it would forget its breaches (review finding S47).
        for id in unlisted.subtracting(held).subtracting(takenOut) {
            await engine.remove(id)
            guard epoch == lockEpoch else { return }
            hygieneRuntime?.known[id] = nil
        }
        let now = await clock.now()
        guard epoch == lockEpoch else { return }
        for (item, state, evidence) in changed {
            let previous = hygieneRuntime?.known[item.id]
            if previous?.version != state.version || previous?.device != state.device
                || previous?.inDeletedVault != state.inDeletedVault || previous?.isUnreadable == true
            {
                // A row that replaces the one the engine saw without being newer is the item rebuilt by a shared
                // vault's take-out (S47): the engine would refuse it as a stale copy, and go on analysing a version
                // the vault no longer holds.
                let rebuilt = previous.map { previous in
                    state.version < previous.version
                        || (state.version == previous.version && previous.device.map { $0 != state.device } == true)
                }
                var taken = false
                if rebuilt != true {
                    guard let updated = try? await engine.update(item), epoch == lockEpoch else { return }
                    taken = updated
                }
                if !taken {
                    // Rebuilt, or stale to the engine, which saw this version before the item was forgotten, trashed or
                    // archived. The store's row is the truth, so it is taken in if it is still that row; if it changed
                    // since it was read above (a save meanwhile), the next question reads it again.
                    let row = try await store.record(RecordKey(recordID: item.id, kind: .item))
                    _ = try requireKeys(since: epoch)
                    guard row?.version == state.version, row?.deviceID == state.device else { continue }
                    guard (try? await engine.replace(item)) != nil, epoch == lockEpoch else { return }
                }
            }
            guard (try? await engine.updateSynced(evidence, now: now)) != nil, epoch == lockEpoch else { return }
            hygieneRuntime?.known[item.id] = state
        }
        // For an item forgotten above as well: what was found about it leaves the disk now, not at the next check.
        await storeChangedScanLedger(since: epoch)
    }

    /// An item the engine knows whose row no longer opens. `false` if the vault locked meanwhile.
    private func setAsideForHygiene(_ id: UUID, in engine: HygieneEngine, since epoch: UInt64) async -> Bool {
        await engine.setAside(id)
        guard epoch == lockEpoch else { return false }
        hygieneRuntime?.known[id]?.isUnreadable = true
        return true
    }

    /// After a commit of `item`: the engine sees the new version at once (an edit of a password is due for a check),
    /// with what other devices reported about the passwords it holds now.
    func noteHygieneWrite(_ item: Item) async {
        let epoch = lockEpoch
        guard let engine = hygieneRuntime?.engine, hygieneRuntime?.readyEpoch == epoch else { return }
        guard (try? await engine.update(item)) == true, epoch == lockEpoch else { return }
        hygieneRuntime?.known[item.id] = HygieneRuntime.Known(
            version: item.version, device: account?.deviceID, inDeletedVault: false)
        guard let scanRow = try? await scanStatusRow(for: item), let account = try? await loadAccount() else { return }
        let now = await clock.now()
        guard epoch == lockEpoch, let keys else { return }
        let evidence = scanEvidence(for: item, row: scanRow, keys: keys, deviceID: account.deviceID)
        guard (try? await engine.updateSynced(evidence, now: now)) == true, epoch == lockEpoch else { return }
        hygieneRuntime?.known[item.id]?.scanVersion = scanRow.version
        await storeChangedScanLedger(since: epoch)
    }

    /// Erases the sealed ledger and cache: the account is being deleted.
    func eraseHygieneRecords() async throws {
        try await configuration.hygiene?.localStore.deleteAll()
    }

    // MARK: - What the UI calls

    // Each throws `locked` only for a locked vault, or one that a lock reached during the call; an engine that is not
    // to be had for another reason is `hygieneUnavailable`, and the next call tries again (`readyHygiene`).

    /// The hygiene report (PRD F9.3): every unlocked item's findings and the totals behind them, with how many items
    /// could not be read. Waits for the engine to finish analysing the vault after an unlock, and reconciles it with
    /// the store first.
    public func hygieneReport() async throws -> HygieneReport {
        let (engine, epoch) = try await readyHygiene()
        let now = await clock.now()
        _ = try requireKeys(since: epoch)
        do {
            return try await engine.report(now: now, unreadableItems: hygieneRuntime?.unreadableItems ?? 0)
        } catch is HygieneEngineError {
            throw hygieneFailure(since: epoch)
        }
    }

    /// The items already using `password`, for the editor to warn before a reused password is saved (PRD F9.2).
    public func itemsUsingPassword(_ password: String) async throws -> [UUID] {
        let (engine, epoch) = try await readyHygiene()
        do {
            return try await engine.items(using: password)
        } catch is HygieneEngineError {
            throw hygieneFailure(since: epoch)
        }
    }

    /// One step of the breach scan, for the app to call (there is no timer in the session; `BreachCheckDriver`): asks
    /// the engine's schedule what is due, checks that item if anything is, and stores the sealed ledger after a check
    /// that completed or failed. Returns when to call again. Nothing is sent while locked, nor once the auto-lock is
    /// due, and a scan that a lock interrupts records nothing (the engine drops its answers; the session, without
    /// keys, writes nothing).
    public func runHygieneStep() async throws -> HygieneStep {
        let (engine, epoch) = try await readyHygiene()
        let now = await clock.now()
        _ = try requireKeys(since: epoch)
        let decision = await engine.next(now: now)
        // Deciding may have marked a deferral to synced checks (§13.9), which must last across a restart.
        await storeChangedScanLedger(since: epoch)
        switch decision {
        case .locked:
            throw hygieneFailure(since: epoch)
        case .wait(let until, let reason):
            return .wait(until: until, reason)
        case .idle(let next):
            return .idle(nextFullScanAt: next)
        case .scan(let id, _):
            guard !isAutoLockDue(at: now) else { return .lockDue }
            let item: Item
            do {
                item = try await self.item(id: id)
            } catch VaultError.itemNotFound {
                // Deleted since the engine last saw it: the next reconcile removes it.
                try await reconcileHygiene(since: epoch)
                return .scanned(item: id, .stale)
            } catch {
                // A row damaged where it stands, at the version the engine saw, which no reconcile opens again. Any
                // other failure is the caller's to hear of.
                let row = try await store.record(RecordKey(recordID: id, kind: .item))
                let keys = try requireKeys(since: epoch)
                guard let row, (try? openItem(row, keys: keys)) == nil else { throw error }
                guard await setAsideForHygiene(id, in: engine, since: epoch) else { throw VaultError.locked }
                return .scanned(item: id, .stale)
            }
            _ = try requireKeys(since: epoch)
            let outcome = await engine.scan(item, now: now)
            switch outcome {
            case .scanned:
                await storeScanLedger(since: epoch)
                // The vault's other devices need not repeat it (§13.9).
                await publishScanObservation(of: item, since: epoch)
            case .failed:
                // Failed checks too: the failure in the ledger keeps one refused range from being asked for first at
                // every unlock and every launch (§13.3).
                await storeScanLedger(since: epoch)
            case .stale:
                try? await reconcileHygiene(since: epoch)
            case .locked, .busy, .nothingToCheck, .deferred, .interrupted:
                break
            }
            return .scanned(item: id, outcome)
        }
    }

    // MARK: - Sealed local records

    static func localContext(name: UUID, accountID: UUID, key: EncryptionKey) -> EnvelopeContext {
        // `accountHeader`, as for quick unlock's wrapped AUK: an account-level record kept on this device only, under
        // a key nothing else is sealed with.
        EnvelopeContext(
            recordID: name, vaultID: accountID, schemaVersion: 1, kind: .accountHeader, keyID: key.keyID,
            recordVersion: 0)
    }

    private struct LocalSealing {
        let key: EncryptionKey
        let accountID: UUID
        let store: any DeviceLocalStore
    }

    /// The device-local key and this account, if the vault is still unlocked at `epoch`. Asked again after every
    /// suspension, before the key is used.
    private func localSealing(since epoch: UInt64) -> LocalSealing? {
        guard epoch == lockEpoch, keys != nil, let account, let runtime = hygieneRuntime,
            let key = runtime.localKey, !key.isZeroised
        else { return nil }
        return LocalSealing(key: key, accountID: account.accountID, store: runtime.settings.localStore)
    }

    private func sealLocal(_ plaintext: SecureBytes, name: UUID, since epoch: UInt64) async throws {
        guard let local = localSealing(since: epoch) else { throw VaultError.locked }
        let envelope = try RecordCipher.seal(
            plaintext, context: Self.localContext(name: name, accountID: local.accountID, key: local.key),
            key: local.key, using: &random)
        try await local.store.write(envelope, as: name)
    }

    /// The plaintext of the record under `name`, or `nil` if there is none, it does not open under this device's key
    /// at this name, or the vault locked meanwhile.
    private func openLocal(name: UUID, maximumLength: Int, since epoch: UInt64) async -> SecureBytes? {
        guard let store = localSealing(since: epoch)?.store,
            let envelope = try? await store.read(name), envelope.count <= maximumLength + 4096,
            let local = localSealing(since: epoch)
        else { return nil }
        return try? RecordCipher.open(
            envelope, context: Self.localContext(name: name, accountID: local.accountID, key: local.key),
            key: local.key, maximumLength: maximumLength)
    }

    func localName(_ label: String, _ message: [UInt8] = [], since epoch: UInt64) -> UUID? {
        guard let local = localSealing(since: epoch) else { return nil }
        return DeviceLocalKeys.recordName(label, message, key: local.key)
    }

    /// The scan ledger this device stored, or `nil` (none, or not this device's, or damaged): an empty ledger is the
    /// safe reading, since everything is then due for a check.
    func loadScanLedger(since epoch: UInt64) async -> ScanLedger? {
        guard let name = localName("scan-ledger", since: epoch),
            let plaintext = await openLocal(name: name, maximumLength: Self.hygieneLedgerLimit, since: epoch)
        else { return nil }
        defer { plaintext.zeroise() }
        return try? JSONDecoder().decode(ScanLedger.self, from: Data(plaintext.unprotectedCopy()))
    }

    /// Stores the ledger if something other than a scan changed it, or it could not be stored the last time
    /// (`HygieneEngine.takeChangedLedger`).
    ///
    /// One write at a time: two in flight can land in either order, and the older ledger would bring back an item
    /// deleted since, or lose a breach just found. A call that finds one in flight returns, and the writer stores again
    /// what changed meanwhile, unless a lock came. One that cannot be stored is left for the next question, or, after a
    /// lock, made again by the next unlock. So a caller must not take its return for the ledger being on disk.
    private func storeChangedScanLedger(since epoch: UInt64) async {
        guard let engine = hygieneRuntime?.engine, epoch == lockEpoch, hygieneRuntime?.ledgerWrite != epoch else {
            return
        }
        hygieneRuntime?.ledgerWrite = epoch
        defer { if hygieneRuntime?.ledgerWrite == epoch { hygieneRuntime?.ledgerWrite = nil } }
        // Nothing suspends between the last look at the ledger and the end of the write (the engine shares this
        // actor's executor), or a change noted there would be left to nobody.
        for _ in 0..<Self.maximumLedgerWrites {
            guard case .some(.some(let ledger)) = try? withoutSuspending(engine, { try $0.takeChangedLedger() }) else {
                return
            }
            let stored = await storeScanLedger(ledger, since: epoch)
            guard epoch == lockEpoch else { return }
            guard stored else {
                withoutSuspending(engine) { $0.ledgerNeedsStoring() }
                return
            }
        }
    }

    /// Runs `body` on the engine, which shares this actor's executor (`SharesExecutor`), as part of the current step.
    private func withoutSuspending<T: Sendable>(
        _ engine: HygieneEngine, _ body: (isolated HygieneEngine) throws -> T
    ) rethrows -> T {
        try engine.assumeIsolated(body)
    }

    /// After a check was recorded.
    private func storeScanLedger(since epoch: UInt64) async {
        guard epoch == lockEpoch, let engine = hygieneRuntime?.engine else { return }
        withoutSuspending(engine) { $0.ledgerNeedsStoring() }
        await storeChangedScanLedger(since: epoch)
    }

    private func storeScanLedger(_ ledger: ScanLedger, since epoch: UInt64) async -> Bool {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let name = localName("scan-ledger", since: epoch), var encoded = try? Array(encoder.encode(ledger)) else {
            return false
        }
        let plaintext = SecureBytes(wiping: &encoded)
        defer { plaintext.zeroise() }
        return (try? await sealLocal(plaintext, name: name, since: epoch)) != nil
    }

    private static func prefixBytes(_ value: UInt32) -> [UInt8] {
        [UInt8(value >> 16 & 0xFF), UInt8(value >> 8 & 0xFF), UInt8(value & 0xFF)]
    }

    static func uuidTuple(_ bytes: [UInt8]) -> uuid_t {
        (
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9],
            bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
        )
    }

    private func loadCacheIndex(since epoch: UInt64) async -> RangeCacheIndex {
        guard let name = localName("range-index", since: epoch),
            let plaintext = await openLocal(name: name, maximumLength: Self.hygieneIndexLimit, since: epoch)
        else { return RangeCacheIndex() }
        defer { plaintext.zeroise() }
        return RangeCacheIndex(decoding: plaintext.unprotectedCopy()) ?? RangeCacheIndex()
    }

    private func storeCacheIndex(_ index: RangeCacheIndex, since epoch: UInt64) async throws {
        guard let name = localName("range-index", since: epoch) else { throw VaultError.locked }
        var encoded = index.encoded()
        let plaintext = SecureBytes(wiping: &encoded)
        defer { plaintext.zeroise() }
        try await sealLocal(plaintext, name: name, since: epoch)
    }

    /// The record name of the range for `key`: derived from the vault and the prefix, so a vault's checks find only
    /// what was fetched for that vault (Z88).
    func rangeRecordName(_ key: RangeCacheIndex.Key, since epoch: UInt64) -> UUID? {
        localName("range", Self.bytes(key.vault) + Self.prefixBytes(key.prefix), since: epoch)
    }

    func hygieneCachedRange(_ prefix: PwnedRangePrefix, in vault: UUID) async -> CachedPwnedRange? {
        let epoch = lockEpoch
        guard let name = rangeRecordName(RangeCacheIndex.Key(vault: vault, prefix: prefix.value), since: epoch),
            let plaintext = await openLocal(name: name, maximumLength: Self.hygieneRangeLimit, since: epoch)
        else { return nil }
        defer { plaintext.zeroise() }
        // The record opened under this name, which is derived from the prefix; the decoded prefix must agree.
        guard let entry = try? CachedPwnedRange(decodingPadded: plaintext.unprotectedCopy()),
            entry.range.prefix == prefix
        else { return nil }
        return entry
    }

    func hygieneCacheStore(_ entry: CachedPwnedRange, in vault: UUID) async {
        let epoch = lockEpoch
        let key = RangeCacheIndex.Key(vault: vault, prefix: entry.range.prefix.value)
        guard let settings = hygieneRuntime?.settings, let name = rangeRecordName(key, since: epoch) else { return }
        // Padded, so the sealed record's length says nothing of how many suffixes the range holds (Z89).
        var bytes = entry.encodedPadded()
        let size = bytes.count
        guard size <= Self.hygieneRangeLimit else { return }
        let plaintext = SecureBytes(wiping: &bytes)
        defer { plaintext.zeroise() }
        do {
            try await sealLocal(plaintext, name: name, since: epoch)
            var index = await loadCacheIndex(since: epoch)
            let fetchedAt = Int64(entry.fetchedAt.timeIntervalSince1970.rounded(.down))
            index.entries[key] = RangeCacheIndex.Entry(fetchedAt: fetchedAt, size: UInt32(size))
            // Expired entries answer nothing (`PwnedPasswordsClient.cacheLifetime`); then the oldest beyond the
            // bounds, the prefix breaking ties so eviction is deterministic.
            var evicted = index.entries.filter {
                Double(fetchedAt - $0.value.fetchedAt) >= PwnedPasswordsClient.cacheLifetime
            }.map(\.key)
            for key in evicted { index.entries[key] = nil }
            let ordered = index.entries.sorted {
                ($0.value.fetchedAt, $0.key) < ($1.value.fetchedAt, $1.key)
            }
            var total = ordered.reduce(0) { $0 + Int($1.value.size) }
            var count = ordered.count
            for (other, value) in ordered where count > settings.cacheCapacity || total > settings.cacheMaximumBytes {
                guard other != key || count > 1 else { break }
                index.entries[other] = nil
                evicted.append(other)
                count -= 1
                total -= Int(value.size)
            }
            if !evicted.isEmpty {
                let names = evicted.compactMap { rangeRecordName($0, since: epoch) }
                try await settings.localStore.delete(names)
            }
            try await storeCacheIndex(index, since: epoch)
        } catch {
            // Failing to store is not an error (`PwnedRangeCache.store`). A record written without its index line is
            // found by name all the same, and replaced or erased with the account.
        }
    }

    /// Removes the named ranges, or every cached range for `nil`.
    func hygieneCacheRemove(_ keys: [RangeCacheIndex.Key]?) async {
        let epoch = lockEpoch
        guard let settings = hygieneRuntime?.settings else { return }
        var index = await loadCacheIndex(since: epoch)
        let targets = keys ?? Array(index.entries.keys)
        let names = targets.compactMap { rangeRecordName($0, since: epoch) }
        guard names.count == targets.count else { return }
        try? await settings.localStore.delete(names)
        for key in targets { index.entries[key] = nil }
        try? await storeCacheIndex(index, since: epoch)
    }

    // MARK: - Tests

    /// Waits for the engine's pending unlock or lock to finish (tests only: nothing in the session waits on it).
    func hygieneSettled() async {
        await hygieneRuntime?.unlockTask?.value
        await hygieneRuntime?.lockTask?.value
    }

    var hygieneEngine: HygieneEngine? {
        hygieneRuntime?.engine
    }
}
