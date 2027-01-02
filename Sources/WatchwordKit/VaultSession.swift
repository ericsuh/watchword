import Foundation
import SecureMemory
import WatchwordCrypto
import WatchwordEnvelope
import WatchwordMatching
import WatchwordModel
import WatchwordSharing
import WatchwordStore
import WatchwordSync

/// How a new account (or a password change) chooses its PBKDF2 parameters.
public enum KDFStrategy: Sendable, Hashable {
    /// Time a probe on this device and scale to ≥300 ms, never below the floor (ADR 0003).
    case calibrate
    /// Fixed parameters, still validated against the floor and ceiling. Tests and UI-test launches use
    /// `KDFParameters.baseline`.
    case fixed(KDFParameters)
}

public struct VaultConfiguration: Sendable {
    public static let minimumPasswordLength = 10
    /// PRD F1.5.
    public static let trashRetention: TimeInterval = 30 * 24 * 60 * 60

    public var appVersion: String
    public var kdf: KDFStrategy
    public var quickUnlock: QuickUnlockSettings
    public var autoLock: AutoLockSettings
    /// What this device is called in the account's list of devices ("Eric's iPhone"). Sealed under the keyset before
    /// it is written anywhere; at most 64 characters are kept.
    public var deviceName: String
    /// Breach checks and the hygiene report (docs/02-architecture.md §13.8); `nil` turns hygiene off.
    public var hygiene: HygieneSettings?
    /// Whether this is the app's session or the AutoFill extension's (docs/02-architecture.md §10).
    public var role: SessionRole

    public init(
        appVersion: String,
        kdf: KDFStrategy = .calibrate,
        quickUnlock: QuickUnlockSettings = .standard,
        autoLock: AutoLockSettings,
        deviceName: String = "",
        hygiene: HygieneSettings? = nil,
        role: SessionRole = .app
    ) {
        self.appVersion = appVersion
        self.kdf = kdf
        self.quickUnlock = quickUnlock
        self.autoLock = autoLock
        self.deviceName = deviceName
        self.hygiene = hygiene
        self.role = role
    }
}

/// Where a vault syncs to, and where this device keeps what it knows about that (docs/02-architecture.md §7).
public struct SyncSettings: Sendable {
    public var state: any SyncStateStore
    public var transport: any SyncTransport
    public var configuration: SyncConfiguration

    public init(
        state: any SyncStateStore,
        transport: any SyncTransport,
        configuration: SyncConfiguration = SyncConfiguration(schemaVersions: [
            .item: ItemCodec.schemaVersion, .vaultMetadata: VaultMetadataCodec.schemaVersion,
            .scanStatus: ScanStatusCodec.schemaVersion,
        ])
    ) {
        self.state = state
        self.transport = transport
        self.configuration = configuration
    }
}

public enum VaultState: Sendable, Hashable {
    case noAccount
    case locked
    case unlocked
}

public struct VaultStatus: Sendable, Hashable {
    public var state: VaultState
    public var accountID: UUID?
    public var emergencyKitConfirmed: Bool
    /// Whether quick unlock is enrolled, and what the policy would say about using it now. `nil` when not enrolled.
    public var quickUnlock: UnlockDecision?

    package init(state: VaultState, accountID: UUID?, emergencyKitConfirmed: Bool, quickUnlock: UnlockDecision?) {
        self.state = state
        self.accountID = accountID
        self.emergencyKitConfirmed = emergencyKitConfirmed
        self.quickUnlock = quickUnlock
    }
}

/// The items of every unlocked vault, and the records that could not be opened. One bad record is reported rather
/// than hiding the rest of the vault, and is never repaired or overwritten silently.
public struct ItemListing: Sendable, Hashable {
    public var items: [Item]
    public var unreadable: [UUID]
}

/// Key material held while unlocked. Immutable once built; `zeroise()` on lock destroys every buffer
/// (PRD SEC4, F5.5).
final class UnlockedKeys: Sendable {
    let accountUnlockKey: EncryptionKey
    let keyset: Keyset
    /// By key ID.
    let vaultKeys: [UUID: VaultKey]

    init(accountUnlockKey: EncryptionKey, keyset: Keyset, vaultKeys: [UUID: VaultKey]) {
        self.accountUnlockKey = accountUnlockKey
        self.keyset = keyset
        self.vaultKeys = vaultKeys
    }

    func zeroise() {
        accountUnlockKey.zeroise()
        keyset.zeroise()
        for key in vaultKeys.values {
            key.zeroise()
        }
    }

    var isZeroised: Bool {
        accountUnlockKey.isZeroised && keyset.isZeroised && vaultKeys.values.allSatisfy(\.key.isZeroised)
    }
}

/// The façade every UI target uses, and the one the scenario tests drive (docs/02-architecture.md §10, §15;
/// docs/04-test-plan.md §2).
///
/// State machine: `noAccount` → `createAccount` → `unlocked`; `locked` → `unlock(password:)` or `quickUnlock()` →
/// `unlocked`; `unlocked` → `lock()` (or an auto-lock event) → `locked`, which zeroises every key.
///
/// It is an actor, and actors are re-entrant across `await`, so every operation that suspends re-checks the lock
/// epoch before touching key material again: a `lock()` that lands while an unlock or a save is waiting on the
/// store or the Keychain wins, and the in-flight operation fails with `locked` rather than resurrecting keys or
/// reading a zeroised buffer.
public actor VaultSession: SharesExecutor {
    /// Reads, and commits that name the device they are made as (`SessionStore`).
    let store: SessionStore
    let keychain: any KeychainStore
    let biometrics: any BiometricGate
    let clock: any WallClock
    let configuration: VaultConfiguration
    let syncSettings: SyncSettings?
    let deviceKeys: any DeviceKeyStore
    var random: InjectedGenerator

    var keys: UnlockedKeys?
    var account: AccountRecord?
    /// How often this session has written the account row, counted as each commit comes back (`remember`).
    var accountWrites: UInt64 = 0
    /// How often this session has erased an account (`deleteAccount`). What was asked for an account before says so by
    /// this alone: `account` names the same one where it was enrolled again since, and is `nil` also while it is read
    /// again.
    private var accountErasures: UInt64 = 0
    var lockEpoch: UInt64 = 0
    /// The lock epoch in which the installed keys were opened with the account password (creation, enrolment, a
    /// password unlock); `nil` after a quick unlock. Only `unconfirmedEmergencyKit` reads it (Z86).
    var passwordEnteredEpoch: UInt64?
    private var lastActivity: Date?
    /// When the app went to the background, with the vault open or an opening under way; `nil` in front.
    private var backgroundedAt: Date?
    /// The calls now opening the vault (`beginOpening()`).
    private var openings = 0
    /// Lamport high-water mark per vault, so one record with an absurd version cannot freeze writes elsewhere.
    var highestVersionSeen: [UUID: UInt64] = [:]
    /// Per vault, the names the latest download in this session that listed the vault found it does not merge past
    /// for their copies (`SyncReport.copyStops`): where a restore's carry, and the hold and the records that answer
    /// to it, stop counting the earlier ID's stream as published (`mergeReach(in:of:)`, a merge review of round 17,
    /// V58). Remembered only for that: a download makes them again, and a name not remembered (none downloaded in
    /// this session yet) stops nothing, as a position not downloaded yet does not. Names of objects, no secret.
    var downloadCopyStops: [UUID: Set<SyncObjectLocation>] = [:]
    /// Per vault, the names that same download left unfetched for want of its bound of copies (`SyncReport.copyWaits`,
    /// a merge review of the hygiene branch, V62): a stop for the hold and the records (which then hold or record
    /// more), and, where one would bound a restore's carry, a reason for the carry to wait for the next sync.
    var downloadCopyWaits: [UUID: Set<SyncObjectLocation>] = [:]
    /// Whoever asked to be told of every lock (`lockEvents()`), by a number of their own.
    var lockListeners: [Int: AsyncStream<UInt64>.Continuation] = [:]
    var nextLockListener = 0
    var syncInFlight = false
    /// A registration of this installation is between its first await and its end (`registerThisDevice`): another,
    /// begun by an unlock or a sync meanwhile, would make a second device key over the first and register an ID whose
    /// key the first's failure then deleted (review of round 12, L1). One at a time.
    var registrationInFlight = false
    /// A restore's move of its earlier device ID's sync state is between its first await and its end
    /// (`completeDeviceMigration`): another, begun by an unlock, a sync or `configureSharing` meanwhile from an account
    /// read before the first cleared its record, would start each vault's state over after the engine had published
    /// there (review of round 19, Z237). One at a time.
    var migrationInFlight = false
    /// A caller of `completeDeviceMigration` was turned away while a move was in flight: the move under way is made
    /// once more when it ends (review of round 20, Z241), from the account the store holds then, never the caller's,
    /// which may be older (review of round 21, Z247), so that the caller's attempt is not lost.
    var migrationAskedAgain = false
    /// The shared vaults whose take-out (`takeOutWhatNoLongerCounts`) began for a judged basis it had still to act on
    /// and did not finish (it threw: a sync state that could not be read, the store, the quarantine). Until one ends
    /// normally, no replay settles the vault's basis (`sharedEngineDidRun`): settled, every later take-out returned at
    /// its first guard, and what it should have taken out, a removed member's late write merged before the removal was
    /// known, stayed current here for good (review of round 23, Z262).
    var takeOutsOwed: Set<UUID> = []
    /// The device registry as last evaluated from the local store; `nil` whenever it may have changed.
    var registryView: RegistryView? {
        didSet { if registryView == nil { registryChanges &+= 1 } }
    }
    /// Moved whenever the registry may have changed, so that rows read before that are not remembered after it.
    private(set) var registryChanges: UInt64 = 0
    /// Registry entries fetched from the transport and found worth nothing (they can never count, or wait on a
    /// parent that is not there), not fetched again by this session until a sync keeps something new: a revoked
    /// device that floods the transport costs each of them one fetch (docs/02-architecture.md §7.8).
    var skippedRegistryEntries: Set<ObjectDigest> = []
    /// The hygiene engine and what drives it (`VaultSession+Hygiene.swift`); built at the first unlock.
    var hygieneRuntime: HygieneRuntime?
    /// The serial executor the session shares with its hygiene engine, so that `lock()` drops the engine's keys
    /// before it returns (`SharesExecutor`; docs/02-architecture.md §13.8).
    package nonisolated let executorOwner = SerialExecutorOwner()
    /// Shared vaults: settings, ledgers, plans, proposals and stream indexes (VaultSession+Sharing.swift).
    var sharing = SharingRuntime()
    /// The vault sharing code session running, if any (ADR 0010; `VaultSession+SharingCode.swift`). In memory only,
    /// and dropped by `lock()`.
    var sharingCodeRun: SharingCodeRun?
    var sharingCodeGeneration: UInt64 = 0
    /// Numbers this device answered as a joiner, with when, for `SharingCodeLimits.answeredMemory`: not dropped by
    /// `lock()` or by ending a session, so that a board that serves a fresh commit under a number already answered
    /// cannot turn one starter session into several tries (docs/06-adversarial-review.md, V23). Public values only.
    var answeredSharingNumbers: [String: Date] = [:]
    /// Invitations `inviteThroughSharingCode` issued (the invitee added, the grant published) and has not delivered,
    /// by vault and invitee, outside any one run (review finding V35): a run replaced or dropped after `invite` returned
    /// (Start Over, another window, a lock) must not lose the invitation, or the invitee is added with no way to join
    /// and a retry is refused (`memberAlreadyPresent`). An invitation names only the vault and its owner: nothing
    /// secret, and kept in memory only.
    var issuedSharingInvitations: [IssuedInvitationKey: Invitation] = [:]
    /// An import read but not yet committed: drafts with every secret in the file, dropped by `lock()` (§14.1).
    var pendingImport: PendingImport?
    /// The step of this device's own being committed (`commitOwnStep`), for as long as it is: its intent is not one to
    /// settle yet, and is not to be lost. In memory only, so that a crash ends it; a lock does not.
    var ownStep: RegistryAnchor.Intent? {
        didSet { ownStepChanges += 1 }
    }
    /// Moved when such a step begins and when it ends, so that nobody writes over its anchor what they read before.
    private(set) var ownStepChanges: UInt64 = 0
    /// Bumped by every preview and `discardImport()`, so a preview still being read when either runs is dropped.
    var importGeneration: UInt64 = 0
    /// Tests only (`AwayWorkHook`); `nil` in production.
    var awayWorkHook: AwayWorkHook?
    /// Tests only: told of each key a password change derives, by its step, with a way to ask whether it has been wiped
    /// and nothing of the key itself. `nil` in production.
    var derivedKeyProbe: (@Sendable (AwayWork, @escaping @Sendable () -> Bool) -> Void)?
    /// Tests only: this session stands in for an adversary's modified client (A4, A5), which would not refuse to
    /// write, accept or publish in a shared vault as a device whose ID does not commit to its account (review finding
    /// Z162). The refusals are client rules; what other devices do with such a device's objects is what the
    /// adversarial suites check. `false` in production, and settable only from this package
    /// (`playModifiedClient()`).
    var playsModifiedClient = false

    /// Times the probe that chooses a new account's KDF iterations (`kdfParameters`).
    private let calibrationClock: any Clock<Duration>

    /// Production passes `SystemRandomNumberGenerator()`; only tests inject anything else (CLAUDE.md).
    public init(
        store: any RecordStore,
        keychain: any KeychainStore,
        biometrics: any BiometricGate,
        clock: any WallClock = SystemWallClock(),
        configuration: VaultConfiguration,
        sync: SyncSettings? = nil,
        deviceKeys: (any DeviceKeyStore)? = nil,
        random: any RandomNumberGenerator & Sendable = SystemRandomNumberGenerator()
    ) {
        self.init(
            store: store, keychain: keychain, biometrics: biometrics, clock: clock, configuration: configuration,
            sync: sync, deviceKeys: deviceKeys, random: random, calibrationClock: ContinuousClock())
    }

    /// The initialiser above over a clock of the caller's (ADR 0012, D8.3). The iterations never leave the policy's
    /// bounds whatever the clock says (`KDFCalibration`).
    package init(
        store: any RecordStore,
        keychain: any KeychainStore,
        biometrics: any BiometricGate,
        clock: any WallClock = SystemWallClock(),
        configuration: VaultConfiguration,
        sync: SyncSettings? = nil,
        deviceKeys: (any DeviceKeyStore)? = nil,
        random: any RandomNumberGenerator & Sendable = SystemRandomNumberGenerator(),
        calibrationClock: any Clock<Duration>
    ) {
        self.store = SessionStore(store)
        // Until the Secure Enclave adapter exists, a device's signing key is a software key in the Keychain. The
        // extension signs nothing and gets none.
        switch configuration.role {
        case .app: self.deviceKeys = deviceKeys ?? KeychainDeviceKeyStore(keychain: keychain)
        case .autoFillExtension: self.deviceKeys = deviceKeys ?? RefusingDeviceKeyStore()
        }
        self.keychain = keychain
        self.biometrics = biometrics
        self.clock = clock
        self.configuration = configuration
        self.syncSettings = sync
        self.random = InjectedGenerator(base: random)
        self.calibrationClock = calibrationClock
    }

    /// The configured sync state store, behind the wrapper that signs pending deletions as they are recorded and
    /// ignores any that does not verify (`AuthenticatedSyncState`).
    var syncState: (any SyncStateStore)? {
        syncState(within: nil)
    }

    /// `syncState`, with the states and stashes it saves bound to what one sync began with (`SyncStateWrites`, review
    /// of round 22, Z253): signed only while that sync is still entitled to write them.
    func syncState(within writes: SyncStateWrites?) -> (any SyncStateStore)? {
        syncSettings.map { AuthenticatedSyncState(base: $0.state, session: self, writes: writes) }
    }

    // MARK: - State

    public func state() async throws -> VaultState {
        if keys != nil { return .unlocked }
        return try await loadAccount() == nil ? .noAccount : .locked
    }

    public func status() async throws -> VaultStatus {
        let state = try await state()
        guard let account = try await loadAccount() else {
            return VaultStatus(state: state, accountID: nil, emergencyKitConfirmed: false, quickUnlock: nil)
        }
        var decision: UnlockDecision?
        if let quickState = try await loadQuickUnlockState(accountID: account.accountID) {
            decision = UnlockPolicy.evaluate(
                now: await clock.now(),
                state: quickState,
                currentAppVersion: configuration.appVersion,
                currentCredentialGeneration: account.credentialGeneration,
                enrolment: await biometrics.enrolment(),
                settings: configuration.quickUnlock,
                role: configuration.role
            )
        }
        return VaultStatus(
            state: state,
            accountID: account.accountID,
            emergencyKitConfirmed: account.emergencyKitConfirmedAt != nil,
            quickUnlock: decision
        )
    }

    func loadAccount() async throws -> AccountRecord? {
        if let account { return account }
        let writes = accountWrites
        let stored = try await store.loadAccount()
        // Not where this session wrote the row during the read: what was read may be from before it.
        if writes == accountWrites { account = stored }
        return stored
    }

    /// Remembers `written`, which a commit just landed, and gives the account as the store holds it then. A store keeps
    /// three fields whatever a written row says (`StoreChange.plan`), and a writer that read the row before its awaits
    /// has those of that moment: so the row is read again. Two commits can land in one order and come back here in the
    /// other, so only the last one's read is remembered; it began after both had landed.
    ///
    /// Until the read answers, and where it fails, the account is `written` with the session's own copy of the fields
    /// it does not set: the kit's confirmation, which nothing takes back, and unless `settingMigration` the migration.
    /// That is never `nil`, which a sync under way would take for an account changed under it (`requireEntitlement`).
    /// The record of IDs given up needs no copy: it changes only with the device ID, which the commit named.
    ///
    /// Only a read that failed says nothing. One that finds no account, or another, says that this one was erased while
    /// its commit was on the way back (`deleteAccount`), and that is what is remembered: held on to, an erased account
    /// would refuse a new one until the app is opened again. What the caller does next for the account it wrote, it
    /// asks `account` about.
    ///
    /// What the session derived from the row goes here too, before the first suspension after the commit that changed
    /// it (docs/02-architecture.md §6.1): a registry evaluated before a registration does not know the new device ID, and
    /// whoever asks it in between would be told that this device was revoked.
    @discardableResult
    func remember(_ written: AccountRecord, settingMigration: Bool = false) async -> AccountRecord {
        var known = written
        if let cached = account, cached.accountID == written.accountID {
            known.emergencyKitConfirmedAt = written.emergencyKitConfirmedAt ?? cached.emergencyKitConfirmedAt
            if !settingMigration { known.migration = cached.migration }
        }
        account = known
        accountWrites &+= 1
        registryView = nil
        let writes = accountWrites
        let stored: AccountRecord?
        do { stored = try await store.loadAccount() } catch { return known }
        if writes == accountWrites { account = stored }
        guard let stored, stored.accountID == written.accountID else { return known }
        return stored
    }

    func requireKeys(since epoch: UInt64? = nil) throws -> UnlockedKeys {
        if let epoch, epoch != lockEpoch { throw VaultError.locked }
        guard let keys else { throw VaultError.locked }
        return keys
    }

    /// For calls that exist to change what the app and the extension share (docs/02-architecture.md §10).
    private func requireAppRole() throws {
        guard configuration.role == .app else { throw VaultError.notAvailableInAutoFill }
    }

    // MARK: - Account creation (PRD F5.1)

    /// Creates the account on this device and leaves the vault unlocked. The returned kit must be shown and its
    /// saving confirmed (`confirmEmergencyKitSaved()`).
    public func createAccount(password: String) async throws -> EmergencyKit {
        guard password.count >= VaultConfiguration.minimumPasswordLength else {
            throw VaultError.passwordTooShort(minimum: VaultConfiguration.minimumPasswordLength)
        }
        let epoch = beginOpening()
        defer { endOpening() }
        guard try await loadAccount() == nil else { throw VaultError.accountAlreadyExists }
        let now = await clock.now()

        let accountID = UUID.random(using: &random)
        // This device's key first, so that its ID can commit to the account under it (review finding Z157).
        let device = try await deviceKeys.createDevice(accountID: accountID)
        let secretKey = SecretKey.generate(using: &random)
        defer { secretKey.zeroise() }
        let kdf = try kdfParameters()
        let salt = randomBytes(kdf.saltLength)
        let unlockKey = try TwoSecretKeyDerivation.accountUnlockKey(
            password: password, secretKey: secretKey, accountID: accountID, parameters: kdf, salt: salt,
            keyID: UUID.random(using: &random))
        let keyset = Keyset.generate(accountID: accountID, using: &random)
        let personalVaultID = UUID.random(using: &random)
        let vaultKey = VaultKey.generate(vaultID: personalVaultID, using: &random)
        let newKeys = UnlockedKeys(
            accountUnlockKey: unlockKey, keyset: keyset, vaultKeys: [vaultKey.key.keyID: vaultKey])

        let record = AccountRecord(
            accountID: accountID,
            deviceID: device.id,
            personalVaultID: personalVaultID,
            personalVaultKeyID: vaultKey.key.keyID,
            kdf: kdf,
            salt: salt,
            unlockKeyID: unlockKey.keyID,
            wrappedKeyset: try keyset.wrap(with: unlockKey, recordVersion: 0, using: &random),
            keysetVersion: 0,
            credentialGeneration: 0,
            createdAt: now
        )
        let vaultKeyRecord = try vaultKeyRecord(vaultKey, keyset: keyset, deviceID: record.deviceID)
        let kit = EmergencyKit(accountID: accountID, secretKey: secretKey.formatted, createdAt: now)
        // The device registry starts here: this device, its own signing key, and the enrolment key the new AUK
        // yields; and the account header as other devices will fetch it (docs/02-architecture.md §7.7, §7.8).
        let genesis: (rows: [StoredRecord], anchor: RegistryAnchor)
        do {
            genesis = try await registryGenesis(account: record, unlockKey: unlockKey, keyset: keyset, now: now)
        } catch {
            newKeys.zeroise()
            throw error
        }

        // Keychain first: if the store commit then fails, an orphaned Secret Key is harmless and is replaced by
        // the next attempt. The other order could leave an account whose Secret Key exists nowhere, before the
        // person has even seen the Emergency Kit.
        try await keychain.store(
            secretKey.bytes.extracting(0..<SecretKey.byteCount), for: .secretKey(accountID: accountID))
        do {
            try await store.create(record, with: [vaultKeyRecord] + genesis.rows)
        } catch {
            try? await keychain.delete(.secretKey(accountID: accountID))
            try? await deviceKeys.delete(accountID: accountID)
            newKeys.zeroise()
            throw error
        }
        account = record
        accountWrites &+= 1
        registryView = nil
        try? await writeAnchor(genesis.anchor, accountID: accountID)
        try requireStillOpening(since: epoch, discarding: newKeys)
        install(newKeys, at: now, withPassword: true)
        try? await refreshSigningKey(account: record, keys: newKeys)
        // Which vaults are shared, read before anything picks a key for one (VaultSession+SharedMarker.swift). Last:
        // nothing after it reads `newKeys`, which a lock during the read would have zeroised.
        await loadSharedMarkersIfNeeded(force: true)
        try requireNoLock(since: epoch)
        return kit
    }

    /// Records that the person confirmed saving the Emergency Kit (PRD F5.1).
    public func confirmEmergencyKitSaved() async throws {
        try await asThisDevice { read, _ in
            guard read.emergencyKitConfirmedAt == nil else { return }
            let now = await clock.now()
            // The one field, not the row: what else changes in it meanwhile is another writer's.
            try await store.commit(StoreChange(kitConfirmation: .set(now)), as: read.deviceID)
            var known = account ?? read
            known.emergencyKitConfirmedAt = now
            await remember(known)
        }
    }

    /// The Emergency Kit again, for printing a replacement (PRD F5.1). The account password is asked for in the same
    /// call and re-derived under the stored header (`verifyAccountPassword`), as for an export: the Secret Key is the
    /// one secret that still matters once the device is back in its owner's hands, and an unlocked session (quick
    /// unlock included) must not hand it to whoever holds the device (Z86). Throws `CryptoError.authenticationFailed`
    /// for a wrong password.
    public func emergencyKit(password: String) async throws -> EmergencyKit {
        let epoch = lockEpoch
        _ = try requireKeys()
        let record = try await verifyAccountPassword(password, since: epoch)
        return try await currentEmergencyKit(record, since: epoch)
    }

    /// The kit the person has not yet confirmed saving, shown again after an unlock without asking for the password
    /// twice (F5.1: the kit until it is confirmed). Only while the account records no confirmation *and* this
    /// session's keys were opened with the account password (account creation, enrolment or a password unlock);
    /// otherwise, quick unlock included, `accountPasswordRequired`, and `emergencyKit(password:)` is the way (Z86).
    /// The confirmation flag is a plain column, so a file edited to clear it gains a quick-unlocked holder nothing.
    public func unconfirmedEmergencyKit() async throws -> EmergencyKit {
        let epoch = lockEpoch
        _ = try requireKeys()
        guard let record = try await loadAccount() else { throw VaultError.noAccount }
        guard record.emergencyKitConfirmedAt == nil, passwordEnteredEpoch == epoch else {
            throw VaultError.accountPasswordRequired
        }
        return try await currentEmergencyKit(record, since: epoch)
    }

    private func currentEmergencyKit(_ record: AccountRecord, since epoch: UInt64) async throws -> EmergencyKit {
        guard let bytes = try await keychain.read(.secretKey(accountID: record.accountID), prompt: "") else {
            throw VaultError.secretKeyMissing
        }
        _ = try requireKeys(since: epoch)
        let secretKey = try SecretKey(bytes: bytes)
        defer { secretKey.zeroise() }
        return EmergencyKit(
            accountID: record.accountID, secretKey: secretKey.formatted, createdAt: record.createdAt)
    }

    // MARK: - Opening the vault (docs/02-architecture.md §10, "Lock wins")

    /// Begins a call that will install keys: creating the account, enrolling, both unlocks. Until `endOpening()`,
    /// `handle(_:)` judges what happens to the device and the app as if the vault were open already, so that it does not
    /// open behind a screen that locked meanwhile. Called before the first `await`, so that no event falls in between.
    /// Returns the epoch the keys may be installed in.
    func beginOpening() -> UInt64 {
        // Whoever starts an opening is in front of the app: another window's old background is not this one's.
        if openings == 0, keys == nil { backgroundedAt = nil }
        openings += 1
        return lockEpoch
    }

    func endOpening() {
        openings -= 1
    }

    /// The last look before an opening installs `newKeys`, with no suspension in between; they are zeroised if it may
    /// not. A lock is said first: only where none came was another opening faster (`alreadyUnlocked`).
    func requireStillOpening(since epoch: UInt64, discarding newKeys: UnlockedKeys) throws {
        do {
            try requireNoLock(since: epoch)
            guard keys == nil else { throw VaultError.alreadyUnlocked }
        } catch {
            newKeys.zeroise()
            throw error
        }
    }

    /// The last line of every opening: a lock that came after the keys were installed took them, so the vault did not
    /// open, and the caller is told that and not "open".
    func requireNoLock(since epoch: UInt64) throws {
        guard epoch == lockEpoch else { throw VaultError.lockedDuringUnlock }
    }

    // MARK: - Unlock (PRD F5.2)

    /// Unlocks with the account password and the Secret Key held in this device's Keychain. In the AutoFill extension
    /// the password is tried against this device's own header alone, and nothing is written (§10).
    public func unlock(password: String) async throws {
        try await unlock(password: password, enteredSecretKey: nil, ignoringPasswordChange: false)
    }

    /// As `unlock(password:)`, with a say in what happens while a password change is pending.
    ///
    /// If the password was changed on another device and this one has been told, the old password is refused with
    /// `passwordChangedOnAnotherDevice` and the new one adopts that change. `ignoringPasswordChange` is for the
    /// person who did not make the change: it unlocks with the password this device still has, so they can revoke
    /// the device that made it and set a password of their own (docs/02-architecture.md §7.8).
    public func unlock(password: String, ignoringPasswordChange: Bool) async throws {
        try requireAppRole()
        try await unlock(
            password: password, enteredSecretKey: nil, ignoringPasswordChange: ignoringPasswordChange)
    }

    /// Unlocks with the password and a Secret Key typed or scanned from the Emergency Kit, for a device whose
    /// Keychain does not hold it (a store restored from backup; Keychain items are device-only, ADR 0004). On
    /// success the Secret Key is saved to this device's Keychain.
    ///
    /// The two must open the header this device has, or, failing that, a password change made elsewhere, as when the
    /// key is in the Keychain: an entered key changes where the key comes from and nothing else. So
    /// `ignoringPasswordChange` means here what it means there (docs/02-architecture.md §7.8): this device's own header
    /// or nothing, with no candidate read.
    public func unlock(password: String, secretKey text: String, ignoringPasswordChange: Bool = false) async throws {
        try requireAppRole()
        // From here, not from after the reads below: a lock during those counts too.
        let epoch = beginOpening()
        defer { endOpening() }
        var keyText = text
        if let setup = EmergencyKit.parseSetupCode(text) {
            guard try await loadAccount()?.accountID == setup.accountID else {
                throw VaultError.secretKeyForAnotherAccount
            }
            keyText = setup.secretKey
        }
        let secretKey = try SecretKey(parsing: keyText)
        defer { secretKey.zeroise() }
        try await unlock(
            password: password, enteredSecretKey: secretKey, ignoringPasswordChange: ignoringPasswordChange,
            since: epoch)
    }

    /// `began` is the epoch in which the person's call began, where something was awaited before this.
    private func unlock(
        password: String, enteredSecretKey: SecretKey?, ignoringPasswordChange: Bool, since began: UInt64? = nil
    ) async throws {
        guard keys == nil else { throw VaultError.alreadyUnlocked }
        let opening = beginOpening()
        defer { endOpening() }
        let epoch = began ?? opening
        guard var record = try await loadAccount() else { throw VaultError.noAccount }

        let secretKey: SecretKey
        if let enteredSecretKey {
            secretKey = try SecretKey(bytes: enteredSecretKey.bytes.extracting(0..<SecretKey.byteCount))
        } else {
            guard let bytes = try await keychain.read(.secretKey(accountID: record.accountID), prompt: "") else {
                throw VaultError.secretKeyMissing
            }
            secretKey = try SecretKey(bytes: bytes)
        }
        defer { secretKey.zeroise() }

        let opened = try await openAccount(
            password: password, secretKey: secretKey, account: record,
            ignoringPasswordChange: ignoringPasswordChange, since: epoch)
        record = opened.account
        let unlockKey = opened.unlockKey
        let newKeys: UnlockedKeys
        do {
            // The keyset opened, so the header's version is what its writer sealed. Older than the credentials this
            // device already follows means the file was rolled back to a password the person retired.
            do {
                try await refuseRolledBackHeader(record)
                // And which vault is the Personal one is what the header seals under this key, not what the row
                // says (Z5).
                try await requirePersonalVaultBinding(record, unlockKey: unlockKey)
            } catch {
                opened.keyset.zeroise()
                throw error
            }
            newKeys = try await openVaultKeys(unlockKey: unlockKey, keyset: opened.keyset, account: record)
        } catch {
            unlockKey.zeroise()
            throw error
        }
        if enteredSecretKey != nil {
            try await keychain.store(
                secretKey.bytes.extracting(0..<SecretKey.byteCount), for: .secretKey(accountID: record.accountID))
        }
        let now = await clock.now()
        try requireStillOpening(since: epoch, discarding: newKeys)
        install(newKeys, at: now, withPassword: true)
        guard configuration.role == .app else {
            await loadSharedMarkersIfNeeded(force: true)
            return try requireNoLock(since: epoch)
        }
        // Best effort: a Keychain hiccup here must not turn a correct password into a failed unlock.
        try? await refreshQuickUnlock(after: now, account: record)
        try? await refreshSigningKey(account: record, keys: newKeys)
        do {
            try await reconcileAccountObjects(account: record, keys: newKeys)
        } catch VaultError.accountHeaderRolledBack {
            // A failure that is not best effort: the file holds a header from before a password change this
            // device had already followed (A8). The password that opened it is not the account's any more.
            lock()
            throw VaultError.accountHeaderRolledBack
        } catch VaultError.personalVaultMismatch {
            // Nor is this one: the row's Personal vault stopped being the one the header seals (Z5).
            lock()
            throw VaultError.personalVaultMismatch
        } catch {
            // The person keeps access to their vault. A sync tries each of these again and says what stops it: a
            // registry it cannot use (`AccountSyncReport.registryUnavailable`), an unfinished move
            // (`deviceMigrationIncomplete`), or a registration that has not happened (`ownDeviceKeyWait`, `standing`),
            // one that waits for a newer version of the app included. Where syncing is not configured nothing is held
            // up, so there is nothing to say: the installation goes on writing under the ID it has.
        }
        // Which vaults are shared (VaultSession+SharedMarker.swift); until this has been read, every vault but the
        // Personal one is held closed.
        await loadSharedMarkersIfNeeded(force: true)
        // The chain rows a restore's move could not write without sharing configured (Z222).
        if let account = try? await loadAccount() { await backfillRestoredChains(account: account, since: epoch) }
        try? await purgeExpiredTrash()
        try requireNoLock(since: epoch)
    }

    /// Derives the AUK and opens the keyset: under the header this device has, and only if the password does not
    /// open that, under an account header for a password changed on another device (which adopts it).
    ///
    /// The order is the point (review finding Z1). This device's own header is the one thing here that an
    /// adversary did not write, so the password is tried against it first, and no derivation under parameters
    /// someone else chose runs ahead of it. If it opens while a change made elsewhere is pending, the password is
    /// the one that was retired: refused (`passwordChangedOnAnotherDevice`), never adopted as a "change" that
    /// happens to use the same password (a revoked device that knew it can publish exactly that). With
    /// `ignoringPasswordChange` it unlocks and no candidate is so much as read. Otherwise each device that published
    /// a pending change gets one attempt, on its newest header; a change that branches off *before* the credentials
    /// this device follows is not tried from the lock screen at all (`followPasswordChange`).
    private func openAccount(
        password: String, secretKey: SecretKey, account record: AccountRecord, ignoringPasswordChange: Bool,
        since epoch: UInt64
    ) async throws -> (unlockKey: EncryptionKey, keyset: Keyset, account: AccountRecord) {
        do {
            // A count tampered with is refused here, with nothing begun (SEC5, SEC9).
            try record.kdf.validate()
            // Off the actor, so that a lock during it takes effect at once and does not wait for it.
            let derived = await awayFromSession(
                .unlockDerivation, unlessLockedSince: epoch, discarding: { try? $0.get().zeroise() },
                { Result { try Self.deriveUnlockKey(password: password, secretKey: secretKey, account: record) } })
            guard let derived else { throw VaultError.lockedDuringUnlock }
            let unlockKey = try derived.get()
            let keyset: Keyset
            do {
                keyset = try unwrapKeyset(unlockKey: unlockKey, account: record)
            } catch {
                unlockKey.zeroise()
                throw error
            }
            do {
                // A header from before a change this device already followed is refused as that, whatever else.
                try await refuseRolledBackHeader(record)
                if !ignoringPasswordChange, await passwordChangePending(record) {
                    throw VaultError.passwordChangedOnAnotherDevice
                }
            } catch {
                unlockKey.zeroise()
                keyset.zeroise()
                throw error
            }
            return (unlockKey, keyset, record)
        } catch CryptoError.authenticationFailed {
            // Not this device's password. The person who did not make the change never follows one by accident.
            guard !ignoringPasswordChange else { throw CryptoError.authenticationFailed }
            // The extension follows no change: that writes, and is the person's to do in the app. The same answer as
            // the retired password gets above, so it says nothing about the one typed.
            guard configuration.role == .app else {
                throw await passwordChangePending(record)
                    ? VaultError.passwordChangedOnAnotherDevice : CryptoError.authenticationFailed
            }
            let pending = await candidateHeaders(record).pending
            for candidate in pending.prefix(Self.maximumHeaderAttempts) {
                if let adopted = try await adopt(
                    candidate, password: password, secretKey: secretKey, account: record, since: epoch,
                    lockError: .lockedDuringUnlock)
                {
                    return adopted
                }
            }
            // More devices have published a change than were tried: the password may open one of the others.
            if pending.count > Self.maximumHeaderAttempts { throw VaultError.tooManyPasswordChangesPending }
            throw CryptoError.authenticationFailed
        }
    }

    /// Tries `password` against a candidate header. If it opens the keyset — the same keyset, for the same personal
    /// vault — the person has confirmed that password change on this device: the header becomes this device's, and
    /// the registry is followed along its credential entry from now on. Returns `nil` if it does not open, or if
    /// the registry does not replay along it.
    ///
    /// A change whose own history revokes this device is refused with `passwordChangeRevokesThisDevice` (Z1):
    /// following it would have this device hold itself revoked and its revoker's entries as final, on the word of
    /// whoever wrote the branch.
    ///
    /// The derivation, under the candidate's parameters (up to the ceiling, its author's choice), runs off the actor
    /// (`AwayWork.candidateDerivation`, review finding Z14), so `lock()` never waits for it; a lock meanwhile zeroises
    /// what it derived and throws `lockError`.
    private func adopt(
        _ candidate: AccountHeaderObject, password: String, secretKey: SecretKey, account record: AccountRecord,
        since epoch: UInt64, lockError: VaultError
    ) async throws -> (unlockKey: EncryptionKey, keyset: Keyset, account: AccountRecord)? {
        guard let view = try? await registry(record) else { return nil }
        guard epoch == lockEpoch else { throw lockError }
        let accountID = record.accountID
        let derived = await awayFromSession(
            .candidateDerivation, unlessLockedSince: epoch,
            discarding: {
                $0?.unlockKey.zeroise()
                $0?.keyset.zeroise()
            },
            { () -> (unlockKey: EncryptionKey, keyset: Keyset)? in
                guard
                    let unlockKey = try? TwoSecretKeyDerivation.accountUnlockKey(
                        password: password, secretKey: secretKey, accountID: accountID, parameters: candidate.kdf,
                        salt: candidate.salt, keyID: candidate.unlockKeyID)
                else { return nil }
                guard
                    let keyset = try? Keyset.unwrap(
                        candidate.wrappedKeyset, accountID: accountID, with: unlockKey,
                        recordVersion: candidate.keysetVersion)
                else {
                    unlockKey.zeroise()
                    return nil
                }
                return (unlockKey, keyset)
            })
        guard let derived else { throw lockError }
        guard let opened = derived else { return nil }
        let (unlockKey, keyset) = (opened.unlockKey, opened.keyset)
        let rows = try await store.records(in: record.accountID, kind: .deviceRegistry)
        guard (try? candidate.openBinding(with: unlockKey)) == record.personalVaultID,
            (try? keyset.publicKeyBundle().signingKey) == view.state.accountSigningKey,
            let followed = try? Self.evaluateRegistry(
                rows.map(\.envelope), accountID: record.accountID, accountKey: view.state.accountSigningKey,
                genesis: view.state.genesis, credential: candidate.credentialID)
        else {
            unlockKey.zeroise()
            keyset.zeroise()
            return nil
        }
        guard followed.state.standing(of: record.deviceID) != .revoked else {
            unlockKey.zeroise()
            keyset.zeroise()
            throw VaultError.passwordChangeRevokesThisDevice
        }
        var updated = record
        updated.kdf = candidate.kdf
        updated.salt = candidate.salt
        updated.unlockKeyID = candidate.unlockKeyID
        updated.wrappedKeyset = candidate.wrappedKeyset
        updated.keysetVersion = candidate.keysetVersion
        updated.credentialGeneration = candidate.generation
        do {
            let existing = try await store.record(Self.headerKey(record.accountID))
            let stale = try await store.records(in: record.accountID, kind: .accountHeader)
                .filter { $0.recordID != record.accountID }.map(\.key)
            let row = Self.headerRow(
                candidate, recordID: record.accountID, version: try Self.version(replacing: existing))
            try await commitOwnStep(
                StoreChange(
                    account: .update(updated, expectedKeysetVersion: record.keysetVersion), upserts: [row],
                    deletions: stale),
                credential: candidate.credentialID, header: row, account: record)
        } catch {
            unlockKey.zeroise()
            keyset.zeroise()
            throw error
        }
        updated = await remember(updated)
        // Committed: if this pin cannot be written, the intent written before the commit completes it.
        try? await pinRegistry(followed, accountID: record.accountID)
        return (unlockKey, keyset, updated)
    }

    /// Commits a step of this device's own that moves it to `credential` (an adoption or a password change), with
    /// the intent written to the Keychain first (review finding Z9, `RegistryAnchor.Intent`): a header row ahead of
    /// the anchor is this device's own only where the Keychain named it. If the intent cannot be written nothing is
    /// committed.
    ///
    /// A commit that throws is settled by what the file holds then, as after a crash (`trustedAnchor`; §7.8): this
    /// returns where the step was made after all, and throws where it was not or that cannot be read, the intent then
    /// still in place for the next read. One step at a time, until the anchor names none: a second one's intent would
    /// replace the first one's.
    ///
    /// The change is `account`'s device's: written over an account that names another ID by now, it would put the old
    /// one back, for it writes the account row whole.
    func commitOwnStep(
        _ change: StoreChange, credential: ObjectDigest, header: StoredRecord, account record: AccountRecord
    ) async throws {
        let accountID = record.accountID
        guard ownStep == nil else { throw RecordStoreError.accountVersionConflict }
        let intent = RegistryAnchor.Intent(credential: credential, header: ObjectDigest(hashing: header.envelope))
        do {
            ownStep = intent
            defer { ownStep = nil }
            guard var intended = await readAnchor(accountID) else { throw VaultError.deviceRegistryUnavailable }
            guard intended.intent == nil else { throw RecordStoreError.accountVersionConflict }
            intended.intent = intent
            try await writeAnchor(intended, accountID: accountID)
            try await store.commit(change, as: record.deviceID)
        } catch {
            // The account as read before says nothing now: the next read is the file's.
            account = nil
            accountWrites &+= 1
            registryView = nil
            guard let stored = try? await loadAccount(), await trustedAnchor(stored)?.credential == credential else {
                throw error
            }
        }
    }

    /// Follows a password change made on `device`, from an unlocked session: the way to follow a change the lock
    /// screen does not try (review findings Z1, Z8).
    ///
    /// That is a change that branches off *before* the credentials this device follows: two devices changed the
    /// password at once and the person is bringing this one over to the other, or it was made with a password since
    /// retired. From the lock screen such a change would let anyone who knows a retired password, and holds a
    /// registered device to publish the fork from, open this device with it; here they must also give `current`, the
    /// password this device follows now, re-derived under the stored header as `changePassword` does (review finding
    /// Z14): an unlocked session alone, or one opened by quick unlock, is not enough. It is also how a pending change
    /// is reached when more devices have published one than an unlock tries (`tooManyPasswordChangesPending`):
    /// unlock with `ignoringPasswordChange`, then name the device. The header is fetched from the transport if a
    /// sync has not kept it.
    ///
    /// `password` is the one that change set. On success this device follows it: the old password is wrong from
    /// now on, and quick unlock is enrolled again under the new credentials if it was enrolled. Both derivations run
    /// off the actor; a `lock()` meanwhile wins.
    public func followPasswordChange(by device: UUID, current: String, password: String) async throws {
        let epoch = lockEpoch
        _ = try requireKeys()
        // The password this device follows now, under the header it has, not anything in memory.
        let record = try await verifyAccountPassword(current, since: epoch)
        let secretKey = try await storedSecretKey(accountID: record.accountID)
        defer { secretKey.zeroise() }
        let view = try await registry(record)
        _ = try requireKeys(since: epoch)

        let held = await candidateHeaders(record)
        var candidates = (held.pending + held.forked).filter { $0.author == device }
        if candidates.isEmpty, let transport = syncSettings?.transport,
            let author = Self.passwordChangeAuthors(view).first(where: { $0.id == device })
        {
            for change in author.changes.prefix(Self.maximumHeaderAttempts) {
                if let header = await fetchCandidateHeader(
                    for: change, by: author, account: record, view: view, transport: transport)
                {
                    candidates.append(header)
                    break
                }
            }
        }
        guard !candidates.isEmpty else { throw VaultError.noPasswordChangeToFollow(device) }
        // At most one change of that device's that follows this device's credentials and one that forks from them.
        for candidate in candidates.prefix(Self.maximumHeaderAttempts) {
            _ = try requireKeys(since: epoch)
            guard
                let adopted = try await adopt(
                    candidate, password: password, secretKey: secretKey, account: record, since: epoch,
                    lockError: .locked)
            else { continue }
            // The same keyset under a new Account Unlock Key: the copy just opened is not needed.
            let adoptedKeyset = adopted.keyset.symmetricKey.keyID
            adopted.keyset.zeroise()
            // Committed: this device follows the change whatever became of the session meanwhile. The keys resident
            // now may be another object than when this began (a vault created or a key received meanwhile); what
            // must match is the keyset (Z14), and the retired Account Unlock Key never stays.
            guard epoch == lockEpoch, let now = keys, !now.keyset.isZeroised,
                now.keyset.accountID == record.accountID, now.keyset.symmetricKey.keyID == adoptedKeyset
            else {
                adopted.unlockKey.zeroise()
                return
            }
            keys = UnlockedKeys(
                accountUnlockKey: adopted.unlockKey, keyset: now.keyset, vaultKeys: now.vaultKeys)
            now.accountUnlockKey.zeroise()
            try? await refreshQuickUnlock(after: await clock.now(), account: adopted.account)
            guard epoch == lockEpoch, let installed = keys else { return }
            // The change is followed whatever happens here; a sync and the next unlock do the rest, and say why not.
            try? await reconcileAccountObjects(account: adopted.account, keys: installed)
            return
        }
        throw CryptoError.authenticationFailed
    }

    /// Quick unlock (PRD F5.3, F5.4): the policy must allow it, then the Keychain must release the Local Unlock Key
    /// after biometric authentication, that key must open the wrapped AUK, and the AUK must open the keyset. No
    /// step is a boolean; each is a key that only the previous step can produce.
    public func quickUnlock(prompt: String = "Unlock Watchword") async throws {
        guard keys == nil else { throw VaultError.alreadyUnlocked }
        let epoch = beginOpening()
        defer { endOpening() }
        guard let record = try await loadAccount() else { throw VaultError.noAccount }
        let accountID = record.accountID
        guard try await loadQuickUnlockState(accountID: accountID) != nil else {
            throw VaultError.quickUnlockRefused(.notEnabled)
        }
        // The password was changed on another device: the key this device would release opens credentials that are
        // no longer the account's. Destroyed, like any refused enrolment; the new password re-enrols. Asked of the
        // Keychain's anchor and the registry's entries, not of whether the change's header is in the file (Z3).
        if await passwordChangePending(record) {
            try await suspendQuickUnlock(accountID: accountID, forget: false)
            throw VaultError.quickUnlockRefused(.credentialsChanged)
        }
        let now = await clock.now()
        let enrolment = await biometrics.enrolment()
        // Read here, with nothing awaited between it and the count written below: the app and the extension share the
        // state, and a count written into one read earlier would undo an enrolment or a count made since.
        guard var state = try await loadQuickUnlockState(accountID: accountID) else {
            throw VaultError.quickUnlockRefused(.notEnabled)
        }
        let decision = UnlockPolicy.evaluate(
            now: now,
            state: state,
            currentAppVersion: configuration.appVersion,
            currentCredentialGeneration: record.credentialGeneration,
            enrolment: enrolment,
            settings: configuration.quickUnlock,
            role: configuration.role
        )
        if case .requirePassword(let reason) = decision {
            // Destroy the key rather than merely refusing to use it, so a later bug in this function cannot
            // revive an expired enrolment. Re-enrolment changes are final (F5.3); the others re-enrol on the next
            // password unlock.
            try await suspendQuickUnlock(accountID: accountID, forget: reason == .enrolmentChanged)
            throw VaultError.quickUnlockRefused(reason)
        }

        // Every prompt that does not end in the key counts, cancels included. With `biometryCurrentSet` and no
        // passcode fallback, the system prompt retries a face or finger internally and a run of failures usually
        // ends in Cancel (`errSecUserCanceled`), not in `errSecAuthFailed`; counting only the latter would let
        // someone who can clear the OS lockout with the device passcode keep trying indefinitely (F5.4).
        //
        // And it counts **before the prompt is shown** (review finding Z7): the attempt is written to the Keychain
        // first and taken back only once the key the prompt released has opened the keyset. A count made after the
        // read returned was never made if the app was killed while the prompt was up, so that same person could
        // present a face until the prompt was about to give up, kill the app, and start again without limit. The
        // price is that a crash or a kill during the prompt counts as a failed attempt, and three send the person
        // back to the password.
        //
        // A lock that came before this shows no prompt and counts nothing. One that comes while the count is written
        // shows none either, and that attempt stays counted: taken back, it could take another's with it, since the
        // state is shared and read before it is written.
        try requireNoLock(since: epoch)
        state.failedAttempts += 1
        // Gone since it was read (quick unlock turned off, or the account erased): nothing is counted and no prompt shown.
        guard try await replaceQuickUnlockState(state, accountID: accountID) else {
            throw VaultError.quickUnlockRefused(.notEnabled)
        }
        try requireNoLock(since: epoch)
        let releasedKey: SecureBytes?
        do {
            releasedKey = try await keychain.read(.quickUnlockKey(accountID: accountID), prompt: prompt)
        } catch let error as KeychainError where error == .authenticationFailed || error == .userCancelled {
            if state.failedAttempts >= configuration.quickUnlock.maximumFailedAttempts {
                try await suspendQuickUnlock(accountID: accountID, forget: false)
            }
            throw error == .userCancelled ? error : VaultError.biometricAuthenticationFailed
        }
        guard let releasedKey else {
            // Gone: the OS invalidated it after a biometric enrolment change, or it was deleted.
            try await suspendQuickUnlock(accountID: accountID, forget: true)
            throw VaultError.quickUnlockRefused(.enrolmentChanged)
        }

        // The LUK → AUK → keyset chain. A failure here means what the Keychain released does not lead to the keyset,
        // so the enrolment is destroyed and never retried. Failures after the keyset opens (a bad vault-key row in
        // the store) are not the enrolment's fault and leave it alone.
        let unlockKey: EncryptionKey
        let keyset: Keyset
        do {
            let localKey = try EncryptionKey(keyID: state.unlockKeyID, material: releasedKey)
            defer { localKey.zeroise() }
            let unlockKeyMaterial = try RecordCipher.open(
                Array(state.wrappedAccountUnlockKey),
                context: Self.quickUnlockContext(
                    accountID: accountID, state: state, generation: record.credentialGeneration),
                key: localKey,
                maximumLength: 1024
            )
            unlockKey = try EncryptionKey(keyID: state.accountUnlockKeyID, material: unlockKeyMaterial)
            guard unlockKey.keyID == record.unlockKeyID else {
                unlockKey.zeroise()
                throw VaultError.quickUnlockRefused(.credentialsChanged)
            }
            do {
                keyset = try unwrapKeyset(unlockKey: unlockKey, account: record)
            } catch {
                unlockKey.zeroise()
                throw error
            }
        } catch {
            try? await suspendQuickUnlock(accountID: accountID, forget: true)
            throw error
        }
        // The chain opened: the attempt counted before the prompt is taken back. If that cannot be written it stays
        // counted, which is the direction to fail in. The prompt can be up for minutes, so the state is read again: an
        // enrolment made meanwhile, or quick unlock turned off, stands, and only this enrolment's count is reset.
        if var current = try? await loadQuickUnlockState(accountID: accountID),
            current.unlockKeyID == state.unlockKeyID
        {
            current.failedAttempts = 0
            _ = try? await replaceQuickUnlockState(current, accountID: accountID)
        }
        let newKeys: UnlockedKeys
        do {
            do {
                try await refuseRolledBackHeader(record)
                try await requirePersonalVaultBinding(record, unlockKey: unlockKey)
            } catch {
                keyset.zeroise()
                throw error
            }
            newKeys = try await openVaultKeys(unlockKey: unlockKey, keyset: keyset, account: record)
        } catch {
            unlockKey.zeroise()
            throw error
        }
        // Asked again, and answered as before the prompt: a sync may have learned of the change while it was up. Asked of
        // the store, not of the registry evaluated before the prompt: the other process commits the entries first and
        // names them in the anchor afterwards. The last thing awaited before the keys are installed.
        invalidateRegistry()
        // The prompt can have been up for longer than the idle timeout, and the event that follows it must not find the
        // vault idle since before it.
        let openedAt = await clock.now()
        if await passwordChangePending(record) {
            newKeys.zeroise()
            try await suspendQuickUnlock(accountID: accountID, forget: false)
            throw VaultError.quickUnlockRefused(.credentialsChanged)
        }
        try requireStillOpening(since: epoch, discarding: newKeys)
        install(newKeys, at: openedAt, withPassword: false)
        guard configuration.role == .app else {
            await loadSharedMarkersIfNeeded(force: true)
            return try requireNoLock(since: epoch)
        }
        try? await refreshSigningKey(account: record, keys: newKeys)
        do {
            try await reconcileAccountObjects(account: record, keys: newKeys)
        } catch VaultError.accountHeaderRolledBack {
            lock()
            throw VaultError.accountHeaderRolledBack
        } catch VaultError.personalVaultMismatch {
            lock()
            throw VaultError.personalVaultMismatch
        } catch {
            // As after a password unlock: a sync says what stops it.
        }
        // Which vaults are shared (VaultSession+SharedMarker.swift); until this has been read, every vault but the
        // Personal one is held closed.
        await loadSharedMarkersIfNeeded(force: true)
        if let account = try? await loadAccount() { await backfillRestoredChains(account: account, since: epoch) }
        try requireNoLock(since: epoch)
    }

    /// Derives AUK. `KDFParameters.validate()` runs inside, before any work (SEC5, SEC9).
    func deriveUnlockKey(password: String, secretKey: SecretKey, account: AccountRecord) throws
        -> EncryptionKey
    {
        try Self.deriveUnlockKey(password: password, secretKey: secretKey, account: account)
    }

    nonisolated static func deriveUnlockKey(password: String, secretKey: SecretKey, account: AccountRecord) throws
        -> EncryptionKey
    {
        try TwoSecretKeyDerivation.accountUnlockKey(
            password: password,
            secretKey: secretKey,
            accountID: account.accountID,
            parameters: account.kdf,
            salt: account.salt,
            keyID: account.unlockKeyID
        )
    }

    private func unwrapKeyset(unlockKey: EncryptionKey, account: AccountRecord) throws -> Keyset {
        try Keyset.unwrap(
            account.wrappedKeyset, accountID: account.accountID, with: unlockKey,
            recordVersion: account.keysetVersion)
    }

    /// Requires the Personal vault the account row names to be the one the account header seals under `unlockKey`
    /// (review finding Z5). Call once the keyset has opened under that key and before any key is installed.
    ///
    /// `personal_vault_id` and `personal_vault_key_id` are plain columns of a file that is A8's. Nothing sealed held
    /// them at unlock, so one edit made a shared vault the "Personal" one: the default for new items, for AutoFill's
    /// saved logins and for new passkeys, never shared and never deleted in the session's eyes, with every later
    /// save sealed under a key that vault's other members hold. The header's binding has named the Personal vault
    /// under the AUK all along (enrolment and adoption read it); this is the same check at every unlock.
    ///
    /// The header must be this account record's own (the unlock key ID the row names) and its binding must open.
    /// With no header row at all the check has nothing to stand on: that is refused wherever the Keychain holds a
    /// registry anchor, which every account that has a header has, and let through only for an account that has
    /// neither (made before the registry existed, or a store restored onto other hardware with its header row
    /// removed). That is a residual, not a safe state (review finding Z16): such a store starts a registry at its
    /// first sync if the transport holds no header for the account (`startRegistryIfAccountPredatesIt`), and the
    /// header it then makes seals whichever Personal vault the row names.
    func requirePersonalVaultBinding(_ account: AccountRecord, unlockKey: EncryptionKey) async throws {
        guard let row = try await store.record(Self.headerKey(account.accountID)) else {
            if await readAnchor(account.accountID) == nil { return }
            throw VaultError.personalVaultMismatch
        }
        guard !unlockKey.isZeroised else { throw VaultError.lockedDuringUnlock }
        guard let header = try? AccountHeaderObject.parse(row.envelope), header.accountID == account.accountID,
            header.unlockKeyID == account.unlockKeyID,
            (try? header.openBinding(with: unlockKey)) == account.personalVaultID
        else { throw VaultError.personalVaultMismatch }
    }

    /// Unwraps the key of every vault in the directory. Identities come from the storage location (each row), never
    /// from the wraps (§4). Only the personal vault's current key is required. Any other wrap that fails to open (a
    /// row planted in the file) is skipped, so one bad row cannot block every unlock. A failure of the required key
    /// is reported as `vaultKeyUnreadable`, never as `authenticationFailed`: the password was already proven by the
    /// keyset.
    private func openVaultKeys(unlockKey: EncryptionKey, keyset: Keyset, account: AccountRecord) async throws
        -> UnlockedKeys
    {
        do {
            var rows = try await store.records(in: account.personalVaultID, kind: .vaultKeyWrap)
            for index in try await store.records(in: account.accountID, kind: .vaultDirectory)
            where index.recordID != account.personalVaultID && index.envelope.first != Self.sharedMarkerTag {
                rows += try await store.records(in: index.recordID, kind: .vaultKeyWrap)
            }
            var vaultKeys: [UUID: VaultKey] = [:]
            for row in rows {
                do {
                    vaultKeys[row.recordID] = try VaultKey.unwrap(
                        row.envelope, vaultID: row.vaultID, keyID: row.recordID, with: keyset)
                } catch  where row.recordID == account.personalVaultKeyID {
                    for key in vaultKeys.values { key.zeroise() }
                    throw VaultError.vaultKeyUnreadable(vaultID: account.personalVaultID)
                } catch {
                    continue
                }
            }
            guard let personalKey = vaultKeys[account.personalVaultKeyID] else {
                for key in vaultKeys.values { key.zeroise() }
                throw VaultError.vaultKeyMissing(vaultID: account.personalVaultID)
            }
            // The key the row names must be a key of the Personal vault, and one of the account's own making: a key
            // that reached the account by another member's grant is a shared vault's, whatever the row says (Z5).
            guard personalKey.vaultID == account.personalVaultID, !personalKey.arrivedByGrant else {
                for key in vaultKeys.values { key.zeroise() }
                throw VaultError.personalVaultMismatch
            }
            return UnlockedKeys(accountUnlockKey: unlockKey, keyset: keyset, vaultKeys: vaultKeys)
        } catch {
            keyset.zeroise()
            throw error
        }
    }

    func install(_ newKeys: UnlockedKeys, at now: Date, withPassword: Bool) {
        keys = newKeys
        passwordEnteredEpoch = withPassword ? lockEpoch : nil
        // Ledgers loaded before a lock stay loaded: the keys their vaults may use are chosen again (Z59).
        withholdUnvouchedKeys()
        // `backgroundedAt` stays: an app that went to the background during the unlock is still there.
        lastActivity = now
        if configuration.role == .app { startHygiene() }
    }

    // MARK: - Lock (PRD F5.5)

    /// How many times the session has locked: moved inside `lock()` itself, before anyone listening to `lockEvents()`
    /// hears of it, so work outside the session that must not keep what it made across a lock compares it after its
    /// awaits (review of round 11, Z188; `LockSignal.Mark`).
    public var lockCount: UInt64 { lockEpoch }

    /// `lockCount`, and whether the vault is open now, in one answer: asked one after the other, a lock can come
    /// between the two questions and be missed by both.
    public var lockStanding: (locks: UInt64, isOpen: Bool) { (lockEpoch, keys != nil) }

    /// Zeroises every key. Safe to call at any time, including while another operation is in flight: that
    /// operation then fails with `locked` or `lockedDuringUnlock`.
    public func lock() {
        lockEpoch &+= 1
        keys?.zeroise()
        keys = nil
        pendingImport = nil
        sharingCodeRun = nil
        sharingCodeGeneration &+= 1
        backgroundedAt = nil
        // After the keyset is zeroised, never before (§13.8): nothing the engine does can keep the keys resident.
        stopHygiene()
        for listener in lockListeners.values { listener.yield(lockEpoch) }
    }

    /// One element for every lock from now on, whatever caused it (`lock()`, auto-lock, a lock during an operation),
    /// for state outside the session that must go with the keys: a screen's decrypted values, an export's bytes. Each
    /// element is `lockCount` as that lock left it, so a listener that hears of a lock late, once the vault is open
    /// again, can tell. The stream ends when its consumer stops listening; at most one unread lock is kept, the latest.
    public func lockEvents() -> AsyncStream<UInt64> {
        let (stream, continuation) = AsyncStream<UInt64>.makeStream(bufferingPolicy: .bufferingNewest(1))
        let number = nextLockListener
        nextLockListener += 1
        lockListeners[number] = continuation
        continuation.onTermination = { [weak self] _ in
            Task { await self?.stopListening(number) }
        }
        return stream
    }

    private func stopListening(_ number: Int) {
        lockListeners[number] = nil
    }

    /// Call on user interaction. Resets the idle timer — unless the timeout has already passed, in which case it
    /// locks instead: activity must never revive a session that should already have ended (a timer that did not
    /// fire because the window was closed or the app was napping is not a reason to stay open).
    @discardableResult
    public func recordActivity() async -> LockReason? {
        let now = await clock.now()
        guard keys != nil else { return nil }
        if let lastActivity,
            let reason = AutoLockPolicy.decide(
                event: .tick, now: now, lastActivity: lastActivity, backgroundedAt: nil,
                settings: configuration.autoLock)
        {
            lock()
            return reason
        }
        lastActivity = now
        return nil
    }

    /// The auto-lock settings, for what the locked app itself must not keep: text typed to unlock it (`UnlockModel`).
    public nonisolated var autoLockSettings: AutoLockSettings { configuration.autoLock }

    /// Whether the idle timeout has passed at `now`: the next tick or action locks the vault, whatever it is. Locks
    /// nothing itself, because the app learns why the vault locked from the call that locked it. Asked before work
    /// that nobody is waiting for is started (`runHygieneStep()`).
    func isAutoLockDue(at now: Date) -> Bool {
        guard keys != nil, let lastActivity else { return false }
        return AutoLockPolicy.decide(
            event: .tick, now: now, lastActivity: lastActivity, backgroundedAt: nil, settings: configuration.autoLock)
            != nil
    }

    /// Applies the auto-lock policy to `event`. Returns why it locked, if it did.
    ///
    /// An unlock under way is judged as an open vault is: an event that would lock the one locks the other, and the
    /// unlock ends in `lockedDuringUnlock`. Only idle time does not count then: the person is at it, and the system's
    /// biometric prompt may be up for minutes. That prompt is no event at all: it makes the app inactive, which is not
    /// the background, and the return from it (`enteringForeground` with no background before) locks nothing.
    @discardableResult
    public func handle(_ event: AutoLockEvent) async -> LockReason? {
        let now = await clock.now()
        guard keys != nil || openings > 0 else { return nil }
        let lastActivity = keys == nil ? now : self.lastActivity ?? now
        let reason = AutoLockPolicy.decide(
            event: event, now: now, lastActivity: lastActivity, backgroundedAt: backgroundedAt,
            settings: configuration.autoLock)
        switch event {
        case .enteredBackground: backgroundedAt = now
        case .enteringForeground: backgroundedAt = nil
        case .tick, .systemSleep: break
        }
        if reason != nil {
            lock()
        }
        return reason
    }

    // MARK: - Quick unlock enrolment

    /// Enrols quick unlock: a fresh Local Unlock Key, bound by the OS to the current biometric enrolment, wraps the
    /// AUK. Requires the vault to be unlocked.
    ///
    /// The password is required, and re-verified against the stored header: enrolment starts the F5.4 password
    /// interval, so a session opened by quick unlock must not be able to restart it, or someone who can present the
    /// enrolled biometric but does not know the password could keep quick unlock alive forever.
    ///
    /// It is for the account as it is here now. If that is erased meanwhile, nothing of quick unlock is left and this
    /// throws `noAccount`, also where the same account was enrolled here again since.
    public func enableQuickUnlock(password: String) async throws {
        try requireAppRole()
        let epoch = lockEpoch
        let erasures = accountErasures
        _ = try requireKeys()
        guard let record = try await loadAccount() else { throw VaultError.noAccount }
        let secretKey = try await storedSecretKey(accountID: record.accountID)
        defer { secretKey.zeroise() }
        let verified = try deriveUnlockKey(password: password, secretKey: secretKey, account: record)
        defer { verified.zeroise() }
        try unwrapKeyset(unlockKey: verified, account: record).zeroise()
        _ = try requireKeys(since: epoch)
        let now = await clock.now()
        guard let enrolled = await biometrics.enrolment().name else {
            throw VaultError.quickUnlockRefused(.biometryUnavailable)
        }
        _ = try requireKeys(since: epoch)
        try await enrolQuickUnlock(account: record, now: now, under: enrolled, carrying: nil)
        // An erasure is counted before it deletes its first Keychain item: with none counted by now, every delete of a
        // later one comes after what was stored here.
        guard accountErasures == erasures else {
            try await suspendQuickUnlock(accountID: record.accountID, forget: true)
            throw VaultError.noAccount
        }
    }

    public func disableQuickUnlock() async throws {
        try requireAppRole()
        guard let record = try await loadAccount() else { throw VaultError.noAccount }
        try await suspendQuickUnlock(accountID: record.accountID, forget: true)
    }

    /// Stores a fresh Local Unlock Key and the state that names it, for the enrolment `enrolled` and no other (F5.3).
    ///
    /// The Keychain binds the key to whoever is enrolled when it is stored, which may no longer be `enrolled`. So the
    /// gate is asked again once the key is there and **before** the state is: only the two together open anything, and
    /// the AutoFill extension, which cannot compare the enrolment, would open with them for a finger added meanwhile.
    /// On any other answer both are deleted, whatever a `lock()` did in between, and the refusal is thrown.
    ///
    /// - Parameter previous: The state quick unlock is set up again from, which is replaced and never added: with it
    ///   gone, quick unlock stays off. `nil` where the person turns it on.
    private func enrolQuickUnlock(
        account: AccountRecord, now: Date, under enrolled: Data, carrying previous: QuickUnlockState?
    ) async throws {
        let keys = try requireKeys()
        // After a step whose outcome could not be read, the key held may be the one from before: wrapped now, it would
        // open nothing at the first quick unlock.
        guard keys.accountUnlockKey.keyID == account.unlockKeyID else {
            throw VaultError.quickUnlockRefused(.passwordUnlockNeeded)
        }
        let localKey = EncryptionKey.generate(using: &random)
        defer { localKey.zeroise() }
        var state = QuickUnlockState(
            enrolledAt: previous?.enrolledAt ?? now,
            lastPasswordUnlockAt: now,
            failedAttempts: 0,
            appVersion: configuration.appVersion,
            credentialGeneration: account.credentialGeneration,
            biometricDomainState: enrolled,
            unlockKeyID: localKey.keyID,
            accountUnlockKeyID: keys.accountUnlockKey.keyID,
            wrappedAccountUnlockKey: Data()
        )
        state.wrappedAccountUnlockKey = Data(
            try RecordCipher.seal(
                keys.accountUnlockKey.material,
                context: Self.quickUnlockContext(
                    accountID: account.accountID, state: state, generation: account.credentialGeneration),
                key: localKey,
                using: &random
            ))
        try await keychain.store(
            localKey.material.extracting(0..<EncryptionKey.byteCount),
            for: .quickUnlockKey(accountID: account.accountID))
        let enrolledNow = await biometrics.enrolment().name
        guard enrolledNow == enrolled else {
            try await suspendQuickUnlock(accountID: account.accountID, forget: true)
            throw VaultError.quickUnlockRefused(enrolledNow == nil ? .biometryUnavailable : .enrolmentChanged)
        }
        guard previous == nil else {
            // Turned off, or the account erased, since `previous` was read: nobody asked for it to come back.
            if try await !replaceQuickUnlockState(state, accountID: account.accountID) {
                try await suspendQuickUnlock(accountID: account.accountID, forget: false)
            }
            return
        }
        var encoded = try state.encoded()
        try await keychain.store(SecureBytes(wiping: &encoded), for: .quickUnlockState(accountID: account.accountID))
    }

    /// After a password unlock or change: re-enrol with a fresh key if quick unlock was enrolled and the biometric
    /// enrolment is unchanged, and still is once the key is stored; forget it if the enrolment changed (F5.3).
    private func refreshQuickUnlock(after now: Date, account: AccountRecord) async throws {
        guard let previous = try await loadQuickUnlockState(accountID: account.accountID) else { return }
        guard let enrolled = await biometrics.enrolment().name, enrolled == previous.biometricDomainState else {
            try await suspendQuickUnlock(accountID: account.accountID, forget: true)
            return
        }
        try await enrolQuickUnlock(account: account, now: now, under: enrolled, carrying: previous)
    }

    /// Deletes the Local Unlock Key; with `forget`, also the state, so quick unlock is off until re-enabled.
    ///
    /// In the AutoFill extension it deletes nothing (§10): what refused there can be the extension's own view (another
    /// process's biometrics, the app half way through a step), and using it must not turn quick unlock off in the app,
    /// which meets a lasting reason itself.
    private func suspendQuickUnlock(accountID: UUID, forget: Bool) async throws {
        guard configuration.role == .app else { return }
        try await keychain.delete(.quickUnlockKey(accountID: accountID))
        if forget {
            try await keychain.delete(.quickUnlockState(accountID: accountID))
            // Once more, for a key that `enrolQuickUnlock` stored between the two, with a state it still found. With
            // the state gone it deletes its key itself.
            try await keychain.delete(.quickUnlockKey(accountID: accountID))
        }
    }

    private func loadQuickUnlockState(accountID: UUID) async throws -> QuickUnlockState? {
        guard let bytes = try await keychain.read(.quickUnlockState(accountID: accountID), prompt: "") else {
            return nil
        }
        defer { bytes.zeroise() }
        // A malformed one is treated as absent.
        return QuickUnlockState(stored: bytes)
    }

    /// Writes over the state that is there; `false`, and nothing written, where there is none. Only turning quick
    /// unlock on adds a state: a count, or a setting up again, that did would undo its being turned off meanwhile.
    private func replaceQuickUnlockState(_ state: QuickUnlockState, accountID: UUID) async throws -> Bool {
        var encoded = try state.encoded()
        return try await keychain.replace(SecureBytes(wiping: &encoded), for: .quickUnlockState(accountID: accountID))
    }

    /// The wrapped AUK is an account-level record named by the AUK's key ID, sealed under the Local Unlock Key and
    /// bound to the credential generation, so a wrap from before a password change cannot be presented as current.
    static func quickUnlockContext(accountID: UUID, state: QuickUnlockState, generation: UInt64) -> EnvelopeContext {
        EnvelopeContext(
            recordID: state.accountUnlockKeyID,
            vaultID: accountID,
            schemaVersion: 1,
            kind: .accountHeader,
            keyID: state.unlockKeyID,
            recordVersion: generation
        )
    }

    // MARK: - Password change and account deletion (PRD F10.1, F10.3)

    /// Re-wraps the keyset under a new AUK (new salt, new key ID). The current password is derived under this device's
    /// own header and must open it; nothing is remembered from the unlock. Quick unlock enrolled before the change
    /// stops working (the credential generation changes, and the old wrapped AUK no longer opens the keyset); where it
    /// was on and the biometric enrolment is unchanged it is enrolled again with the new key, by this call or, if a
    /// lock came first, by the next unlock with the password.
    ///
    /// The change is the account's, not this device's (docs/02-architecture.md §7.8): it is recorded in the device
    /// registry as a new credential generation, signed by this device and by the enrolment key of the generation it
    /// replaces (which is what proves the current password was known), and the new account header is published at
    /// the next sync. Every other device then refuses the old password and asks for the new one, and a device can
    /// only enrol with the new one. The keyset itself does not change: someone who opened it with the old password
    /// still holds it.
    ///
    /// **An error means the password was not changed, and a return that it was**, whenever a lock comes (§7.8,
    /// "Changing the password from Settings"). Refused where the two passwords are the same (`passwordUnchanged`): a
    /// person whose password leaked would be told it is changed while it still opens everything. Refused while a
    /// change made on another device is waiting to be entered here (`passwordChangedOnAnotherDevice`): a second one
    /// beside it would leave the account's devices with two passwords. Only a change made by a device that counts here
    /// stands in the way, because only that one can the person answer here (`otherPasswordChangeStands`). Any other is
    /// asked about: `passwordChangesPassedOver` names them all, and `passingOver` is the person's answer to go on past
    /// the ones it names; one that arrived since is asked about again. `revokeDevice` refuses for none: with a new
    /// password, it is the way out.
    public func changePassword(
        current: String, new: String, passingOver named: Set<ObjectDigest> = []
    ) async throws {
        _ = try requireKeys()
        guard let record = try await loadAccount() else { throw VaultError.noAccount }
        // Before the person waits for two derivations, and again before anything is written.
        try await requireNoOtherPasswordChange(record, in: try? await registry(record).state, passingOver: named)
        try await rotateCredentials(current: current, new: new, revoking: nil, passingOver: named)
    }

    /// Whether the two derive the same key: compared as the derivation reads a password (§4.2).
    package static func isSamePassword(_ one: String, _ other: String) -> Bool {
        Array(one.decomposedStringWithCompatibilityMapping.utf8)
            == Array(other.decomposedStringWithCompatibilityMapping.utf8)
    }

    /// Throws where a step of this device's own is not settled (its registry cannot be read along it), where a change
    /// made on another device stands, and where one that does not is not `named`. `state` is the registry it is judged
    /// in, `nil` if that cannot be read.
    private func requireNoOtherPasswordChange(
        _ account: AccountRecord, in state: DeviceRegistryState?, passingOver named: Set<ObjectDigest>
    ) async throws {
        guard let anchor = await trustedAnchor(account) else { return }
        guard anchor.intent == nil else { throw VaultError.deviceRegistryUnavailable }
        guard !otherPasswordChangeStands(account, anchor: anchor, in: state) else {
            throw VaultError.passwordChangedOnAnotherDevice
        }
        let waiting = Set(anchor.pending).union(state?.pendingCredentials.map(\.id) ?? [])
        guard waiting.isSubset(of: named) else { throw VaultError.passwordChangesPassedOver(waiting) }
    }

    /// Whether a password change this device was not given stands in the way of one of its own (§7.8, "Changing the
    /// password from Settings"): one made by a device that counts here, which the person can answer by entering its
    /// password or removing that device. One made by a removed device does not, and nor by itself does one whose author
    /// this device does not know: if a genuine change let that author in, that change is listed too. The registry here
    /// names no author for a change that only the Keychain's anchor remembers (Z3), so it stands while any other device
    /// counts.
    ///
    /// A header ahead of the anchor is somebody else's step, as `passwordChangePending` judges it.
    private func otherPasswordChangeStands(
        _ account: AccountRecord, anchor: RegistryAnchor, in state: DeviceRegistryState?
    ) -> Bool {
        if account.keysetVersion > anchor.generation { return true }
        guard let state else { return !anchor.pending.isEmpty }
        let listed = state.pendingCredentials
        // By the key it is signed with: an ID can be registered here under another device's (§7.7).
        if listed.contains(where: { change in
            state.devices[change.author].map { change.authorKeys.contains($0.key) } ?? false
        }) {
            return true
        }
        let isRemembered = !Set(anchor.pending).isSubset(of: Set(listed.map(\.id)))
        return isRemembered && state.devices.keys.contains { $0 != account.deviceID }
    }

    /// The registry, for a credential change this device is to sign: it is active there, and the credential it follows
    /// is the one `enrolment` (the current password's key) belongs to.
    private func registryForOwnStep(_ account: AccountRecord, enrolment: EnrolmentKey) async throws -> RegistryView {
        let view = try await registry(account)
        guard view.state.standing(of: account.deviceID) == .active else { throw VaultError.deviceRevoked }
        guard view.state.credential.generation == account.credentialGeneration,
            try enrolment.publicKey() == view.state.credential.enrolmentKey
        else { throw VaultError.deviceRegistryUnavailable }
        return view
    }

    /// The registry is still `view`, which the step was signed over: a sync meanwhile brought neither this device's
    /// removal nor anything else a checkpoint would have to follow. With `named`, the changes waiting from other
    /// devices are judged in that same read: they move no head, so nothing else would show that one had come.
    private func requireUnmoved(
        _ view: RegistryView, account: AccountRecord, enrolment: EnrolmentKey, passingOver named: Set<ObjectDigest>?
    ) async throws {
        registryView = nil
        let now = try await registryForOwnStep(account, enrolment: enrolment)
        if let named { try await requireNoOtherPasswordChange(account, in: now.state, passingOver: named) }
        guard now.state.heads == view.state.heads else { throw VaultError.deviceRegistryUnavailable }
    }

    /// `derive` off the actor, so that `lock()` never waits for it; a lock meanwhile wins, and the key is zeroised.
    private func derivedAway<Value: Sendable>(
        _ step: AwayWork, since epoch: UInt64,
        _ derive: @escaping @Sendable () throws -> (key: EncryptionKey, with: Value)
    ) async throws -> (key: EncryptionKey, with: Value) {
        let derived = await awayFromSession(
            step, unlessLockedSince: epoch, discarding: { try? $0.get().key.zeroise() }, { Result { try derive() } })
        guard let derived else { throw VaultError.locked }
        let made = try derived.get()
        derivedKeyProbe?(step) { made.key.isZeroised }
        return made
    }

    /// A password change, a device revocation, or both as one step: the revocation first, then the credential
    /// change that names it as its parent, so on every device that follows the new password the revocation is
    /// behind a checkpoint and final (§7.8).
    ///
    /// Both derivations run off the actor, and the timing of the new one's cost; the salt, the new key's ID and every
    /// signature are made on it. The second is a long suspension, so what the change is written over is read after it: a
    /// device added meanwhile is sealed by the change, and a password changed meanwhile makes `current` the wrong one.
    /// Read again once all is signed, it must be the same.
    ///
    /// With `passingOver` it is refused where another device's change stands or is not named there (`changePassword`);
    /// without, for none. One that arrives while the step is being written makes two, as one made elsewhere at the same
    /// moment does (§7.8).
    func rotateCredentials(
        current: String, new: String?, revoking: UUID?, passingOver named: Set<ObjectDigest>? = nil
    ) async throws {
        if let new, new.count < VaultConfiguration.minimumPasswordLength {
            throw VaultError.passwordTooShort(minimum: VaultConfiguration.minimumPasswordLength)
        }
        let epoch = lockEpoch
        let oldKeys = try requireKeys()
        // Whoever changes a password for one that leaked must not be told so of the same one.
        if let new, Self.isSamePassword(current, new) { throw VaultError.passwordUnchanged }
        guard var record = try await loadAccount() else { throw VaultError.noAccount }
        let secretKey = try await storedSecretKey(accountID: record.accountID)
        defer { secretKey.zeroise() }
        // The current password is re-verified against the stored header, not against anything in memory.
        let choice = configuration.kdf
        let timer = calibrationClock
        let (verified, kdf) = try await derivedAway(.passwordChangeCheck, since: epoch) { [record] in
            let kdf = try new.map { _ in try Self.kdfParameters(choice, timedWith: timer) }
            return (try Self.deriveUnlockKey(password: current, secretKey: secretKey, account: record), kdf)
        }
        defer { verified.zeroise() }
        try Keyset.unwrap(
            record.wrappedKeyset, accountID: record.accountID, with: verified, recordVersion: record.keysetVersion
        ).zeroise()
        let previousEnrolment = EnrolmentKey.derive(from: verified, accountID: record.accountID)
        defer { previousEnrolment.zeroise() }
        // Not kept while the person waits for the second derivation.
        verified.zeroise()
        var view = try await registryForOwnStep(record, enrolment: previousEnrolment)

        // The new key goes on every way out but the one that installs it.
        var fresh: (key: EncryptionKey, kdf: KDFParameters, salt: [UInt8])?
        var installed = false
        defer { if !installed { fresh?.key.zeroise() } }
        if let new, let kdf {
            _ = try requireKeys(since: epoch)
            let salt = randomBytes(kdf.saltLength)
            let keyID = UUID.random(using: &random)
            let (key, _) = try await derivedAway(.passwordChangeDerivation, since: epoch) { [record] in
                (
                    try TwoSecretKeyDerivation.accountUnlockKey(
                        password: new, secretKey: secretKey, accountID: record.accountID, parameters: kdf, salt: salt,
                        keyID: keyID), ()
                )
            }
            fresh = (key, kdf, salt)
            guard let now = try await loadAccount() else { throw VaultError.noAccount }
            guard now.keysetVersion == record.keysetVersion, now.unlockKeyID == record.unlockKeyID else {
                throw CryptoError.authenticationFailed
            }
            record = now
            view = try await registryForOwnStep(record, enrolment: previousEnrolment)
        }

        var parents = view.state.heads
        var rows: [StoredRecord] = []
        if let revoking {
            let keys = try requireKeys(since: epoch)
            let revocation = try await signedRegistryEntry(
                parents: parents, author: .device(record.deviceID), body: .revoke(revoking), account: record,
                keyset: keys.keyset)
            rows.append(Self.registryRow(revocation, account: record))
            parents = [revocation.id]
        }
        guard let (newUnlockKey, kdf, salt) = fresh else {
            try await requireUnmoved(view, account: record, enrolment: previousEnrolment, passingOver: named)
            _ = try requireKeys(since: epoch)
            try await store.commit(StoreChange(upserts: rows), as: record.deviceID)
            registryView = nil
            try await pinRegistry(try await registry(record), accountID: record.accountID)
            return
        }

        var updated = record
        updated.kdf = kdf
        updated.salt = salt
        updated.unlockKeyID = newUnlockKey.keyID
        updated.keysetVersion = record.keysetVersion + 1
        updated.credentialGeneration = record.credentialGeneration + 1
        var keys = try requireKeys(since: epoch)
        updated.wrappedKeyset = try keys.keyset.wrap(
            with: newUnlockKey, recordVersion: updated.keysetVersion, using: &random)
        let newEnrolment = EnrolmentKey.derive(from: newUnlockKey, accountID: record.accountID)
        defer { newEnrolment.zeroise() }
        let credential = try await signedRegistryEntry(
            parents: parents, author: .device(record.deviceID),
            body: .credential(
                generation: updated.credentialGeneration, enrolmentKey: try newEnrolment.publicKey(),
                previous: view.state.credential.id),
            account: record, keyset: keys.keyset, previousCredential: previousEnrolment)
        keys = try requireKeys(since: epoch)
        let header = try await makeHeader(
            account: updated, credentialID: credential.id, genesisID: view.state.genesis,
            unlockKey: newUnlockKey, keyset: keys.keyset)
        _ = try requireKeys(since: epoch)
        let existing = try await store.record(Self.headerKey(record.accountID))
        // Headers kept for someone else's password change are beside the point now: this change supersedes or
        // forks them, and the registry says which.
        let candidates = try await store.records(in: record.accountID, kind: .accountHeader)
            .filter { $0.recordID != record.accountID }.map(\.key)
        rows.append(Self.registryRow(credential, account: record))
        let headerRow = Self.headerRow(
            header, recordID: record.accountID, version: try Self.version(replacing: existing))
        rows.append(headerRow)
        try await requireUnmoved(view, account: record, enrolment: previousEnrolment, passingOver: named)
        _ = try requireKeys(since: epoch)
        try await commitOwnStep(
            StoreChange(
                account: .update(updated, expectedKeysetVersion: record.keysetVersion), upserts: rows,
                deletions: candidates),
            credential: credential.id, header: headerRow, account: record)
        updated = await remember(updated)
        // The new password is committed: from here on, report success whatever happens to the session. Telling the
        // person "nothing changed" now would leave them believing the old password still works (F10.2). If the
        // anchor cannot be written now, the intent written before the commit moves it at the next read (Z9).
        try? await writeAnchor(
            RegistryAnchor(
                genesis: view.state.genesis, credential: credential.id, generation: updated.credentialGeneration,
                heads: [credential.id]),
            accountID: record.accountID)
        guard epoch == lockEpoch, let currentKeys = self.keys,
            currentKeys.keyset.accountID == oldKeys.keyset.accountID
        else { return }
        self.keys = UnlockedKeys(
            accountUnlockKey: newUnlockKey, keyset: currentKeys.keyset, vaultKeys: currentKeys.vaultKeys)
        installed = true
        oldKeys.accountUnlockKey.zeroise()
        try? await refreshQuickUnlock(after: await clock.now(), account: updated)
    }

    /// Erases the local store, this device's sealed records and every Keychain item after checking the password (PRD
    /// F10.3, local part), and says so if some stayed (`accountCleanupIncomplete`). The sharing store and the memory of
    /// which sync stores exist stay, and nothing says so yet (docs/02-architecture.md §13.8). It locks,
    /// and reports no `LockReason`: the screen that calls it must clear the clipboard as at a lock the person asked for
    /// (docs/02-architecture.md §10).
    public func deleteAccount(password: String) async throws {
        guard let record = try await loadAccount() else { throw VaultError.noAccount }
        let secretKey = try await storedSecretKey(accountID: record.accountID)
        defer { secretKey.zeroise() }
        let verified = try deriveUnlockKey(password: password, secretKey: secretKey, account: record)
        defer { verified.zeroise() }
        try Keyset.unwrap(
            record.wrappedKeyset, accountID: record.accountID, with: verified, recordVersion: record.keysetVersion
        ).zeroise()
        lock()
        try await writer(for: record).eraseAll()
        // Everything is attempted even if one part fails, so an error cannot leave the Secret Key behind just because
        // an earlier deletion threw; anything left over is reported.
        var deviceRecordsLeft = false
        do {
            try await eraseHygieneRecords()
        } catch {
            deviceRecordsLeft = true
        }
        // Only now: until it is forgotten no other account can be created, whose records the erasure would take.
        account = nil
        accountWrites &+= 1
        accountErasures &+= 1
        registryView = nil
        var leftovers: [KeychainItem] = []
        do {
            try await deviceKeys.delete(accountID: record.accountID)
        } catch {
            leftovers.append(.deviceSigningKey(accountID: record.accountID))
        }
        for item in KeychainItem.all(accountID: record.accountID) {
            do {
                try await keychain.delete(item)
            } catch {
                leftovers.append(item)
            }
        }
        if !leftovers.isEmpty || deviceRecordsLeft {
            throw VaultError.accountCleanupIncomplete(
                keychainItems: leftovers.count, deviceRecords: deviceRecordsLeft)
        }
    }

    func storedSecretKey(accountID: UUID) async throws -> SecretKey {
        guard let bytes = try await keychain.read(.secretKey(accountID: accountID), prompt: "") else {
            throw VaultError.secretKeyMissing
        }
        return try SecretKey(bytes: bytes)
    }

    // MARK: - Items (PRD F1)

    public var personalVaultID: UUID? {
        account?.personalVaultID
    }

    /// Every item in every vault of the account, trashed and archived ones included (the UI filters). That includes
    /// what a vault's deletion left behind: such an item is in the trash, its `vaultID` is not among `vaults()`, and
    /// it can be moved to another vault or deleted.
    public func items() async throws -> ItemListing {
        _ = try requireKeys()
        guard let record = try await loadAccount() else { throw VaultError.noAccount }
        return try await items(inVaults: Array(try await vaultDirectory(record).keys))
    }

    public func item(id: UUID) async throws -> Item {
        try await itemAndRow(id: id).item
    }

    /// `item(id:)` with the row it was opened from.
    private func itemAndRow(id: UUID) async throws -> (item: Item, row: StoredRecord) {
        let epoch = lockEpoch
        _ = try requireKeys()
        guard let row = try await store.record(RecordKey(recordID: id, kind: .item)) else {
            throw VaultError.itemNotFound(id)
        }
        var inDeletedVault = false
        if let account = try await loadAccount(), row.vaultID != account.personalVaultID {
            inDeletedVault = try await vaultDirectory(account)[row.vaultID]?.isDeleted ?? false
        }
        let item = try openItem(row, keys: try requireKeys(since: epoch))
        return (Self.presented(item, inDeletedVault: inDeletedVault), row)
    }

    /// Creates or updates an item. The vault owns `createdAt`, `modifiedAt`, `version`, `history`, `trashedAt` and
    /// `keptAfterDeletion`; whatever the caller put there is replaced. Scopes are checked against the scope policy here, the one place
    /// they can enter the vault from the UI (PRD F11.2).
    ///
    /// An update must be made from the item as it is stored: a draft whose `version` or `clock` is not the stored
    /// item's (a sync merged another device's edit while the editor was open, or a shared vault's take-out put another
    /// row of the same number in its place) is refused with `versionConflict`, and the editor reopens the item (Y29,
    /// Z285). The draft's clock is compared and nothing more: the item's own is what is stamped. A draft that has a
    /// version and whose item is stored no more, deleted or moved to another vault while the editor was open, is
    /// refused with `itemNotFound`: only a draft of version 0, one that was never stored, makes a new item.
    ///
    /// **A look-alike host is added only by name (PRD F11.7; review finding Z61).** Every host the draft adds to the
    /// item's scopes (all of them, for a new item) is judged against what is saved, as the gate would judge a page
    /// (`SavedSites`): one that resembles a saved site without being it, or that cannot be verified by eye, is
    /// refused with `VaultError.hostsNeedConfirmation` unless it is in `confirmingHosts`. Adding a host is the one
    /// way a refusal in the extension is ever turned into a fill, so the check is here, below every screen: the
    /// editor shows the confirmation the error describes (the site as it resolves, what it resembles, the item) and
    /// saves again naming the hosts the person confirmed.
    @discardableResult
    public func save(_ draft: Item, confirmingHosts: Set<String> = []) async throws -> Item {
        // A draft made from an earlier version than the stored one would be stamped as an edit that had seen
        // everything since, and replace it (Y29): refused, for the editor to reopen the item.
        try await save(draft, expecting: .draft(ShownItemVersion(draft)), confirmed: .hosts(confirmingHosts))
    }

    /// Who answers for the hosts a save adds.
    enum AddedHosts {
        /// The person confirmed these by name; any other look-alike refuses the save. The AutoFill model names the
        /// host its sheet warned about (`saveCredentialItem(_:replacing:confirmingHosts:)`); no caller answers
        /// for every host (review finding Z78).
        case hosts(Set<String>)
    }

    /// The hosts `draft` would add to its item's scopes that need the person's confirmation by name: empty when the
    /// save would go through as it is. What `save` refuses with, for an editor that asks before it saves.
    public func hostsNeedingConfirmation(in draft: Item) async throws -> [HostConfirmation] {
        let epoch = lockEpoch
        _ = try requireKeys()
        var held = Set<String>()
        if let row = try await store.record(RecordKey(recordID: draft.id, kind: .item)) {
            held = Set(try openItem(row, keys: try requireKeys(since: epoch)).scopes.map(\.host))
        }
        let added = draft.scopes.filter { !held.contains($0.host) }
        guard !added.isEmpty else { return [] }
        let sites = try await savedSites().prepared()
        _ = try requireKeys(since: epoch)
        let inSharedVault = sites.sites.sharedVaults.contains(draft.vaultID)
        var needed: [HostConfirmation] = []
        for scope in added {
            let others = draft.scopes.filter { $0.host != scope.host }
            if case .needsConfirmation(let resembles) = sites.standing(
                ofNewHost: scope.host, beside: others, inSharedVault: inSharedVault, inVault: draft.vaultID)
            {
                needed.append(HostConfirmation(host: scope.host, resembles: resembles))
            }
        }
        return needed
    }

    func save(
        _ draft: Item, expecting expectation: WriteExpectation, confirmed: AddedHosts = .hosts([])
    ) async throws -> Item {
        // An item that is gone is said to be before anything is asked about its websites: with nothing stored to
        // compare with, every one of them would count as added. The write itself decides.
        if case .draft(let edited) = expectation, !edited.isUnsaved {
            _ = try requireKeys()
            guard try await store.record(RecordKey(recordID: draft.id, kind: .item)) != nil else {
                throw VaultError.itemNotFound(draft.id)
            }
        }
        for scope in draft.scopes {
            do {
                try ScopePolicy.validate(scope)
            } catch let error as ScopeValidationError {
                throw VaultError.scopeRejected(error)
            }
        }
        if case .hosts(let confirmedHosts) = confirmed {
            let unconfirmed = try await hostsNeedingConfirmation(in: draft).filter {
                !confirmedHosts.contains($0.host)
            }
            guard unconfirmed.isEmpty else { throw VaultError.hostsNeedConfirmation(unconfirmed) }
        }
        return try await write(id: draft.id, vaultID: draft.vaultID, creating: draft, expecting: expectation) {
            item, existing, now in
            item = draft
            if let existing {
                item.createdAt = existing.createdAt
                item.trashedAt = existing.trashedAt
                item.keptAfterDeletion = existing.keptAfterDeletion
                item.history = existing.history
                if existing.fields != draft.fields {
                    item.history.insert(
                        ItemHistoryEntry(replacedAt: now, version: existing.version, fields: existing.fields), at: 0
                    )
                }
            } else {
                item.createdAt = now
                item.trashedAt = nil
                item.keptAfterDeletion = false
                item.history = []
            }
        }
    }

    /// Moves an item to the trash, the person's choice (confirmed in the UI) that starts the 30-day purge. One kept
    /// there after a deletion elsewhere becomes the person's from now. One already there with something in it that its
    /// trash had not seen stays as it is, and is not purged.
    ///
    /// Of the version they were shown, or not at all (`versionConflict`): the purge asks nobody, and deletes on every
    /// device all that this write knew of (`Item.isTrashedByPerson`), so an edit they had not seen must not be in it.
    public func trash(id: UUID, expecting shown: ShownItemVersion) async throws {
        try await write(id: id, expecting: .shown(shown)) { item, _, now in
            if item.trashedAt == nil || item.keptAfterDeletion { item.trashedAt = now }
            item.keptAfterDeletion = false
        }
    }

    /// Takes an item out of the trash, if it is still as the person was shown it (`versionConflict` otherwise): one
    /// restored or changed elsewhere since is for them to look at again.
    public func restore(id: UUID, expecting shown: ShownItemVersion) async throws {
        try await write(id: id, expecting: .shown(shown)) { item, _, _ in
            item.trashedAt = nil
            item.keptAfterDeletion = false
        }
    }

    /// Applies to the item as it is, whatever the person was shown: nothing is discarded by it, now or later, and it is
    /// undone the same way.
    public func setArchived(_ archived: Bool, id: UUID) async throws {
        try await write(id: id) { item, _, _ in item.archived = archived }
    }

    /// Marks a 2FA recovery code as spent, or as not (scenario S2). A new item version, so the change is in the
    /// history.
    ///
    /// Of the version the person was shown, or not at all (`versionConflict`): a code is named by its place in the
    /// list, and in a list edited elsewhere since, that place can be another code's, which would then be passed over
    /// when it is needed while the one that was used is offered again.
    ///
    /// Nor of a list two devices changed at the same time, before the person chose (`recoveryCodesInConflict`): a mark
    /// is an edit of the field, which would settle the conflict for the list shown and put the other where no screen
    /// shows it (`Item.retainedValues`; review finding Z296).
    public func markRecoveryCode(
        itemID: UUID, fieldID: UUID, index: Int, used: Bool, expecting shown: ShownItemVersion
    ) async throws {
        try await write(id: itemID, expecting: .shown(shown)) { item, existing, now in
            guard let position = item.fields.firstIndex(where: { $0.id == fieldID }) else { return }
            guard !item.groupsInConflict.contains(.field(fieldID)) else {
                throw VaultError.recoveryCodesInConflict(itemID: itemID)
            }
            item.fields[position].markRecoveryCode(at: index, used: used)
            if let existing, existing.fields != item.fields {
                item.history.insert(
                    ItemHistoryEntry(replacedAt: now, version: existing.version, fields: existing.fields), at: 0)
            }
        }
    }

    /// Permanently deletes a trashed item, in the version the person was shown and confirmed. Items not in the trash
    /// are refused, so one call cannot destroy data.
    ///
    /// **What is deleted is what was shown, or nothing** (PRD F7.7). A deletion covers everything its author had seen
    /// (`ItemErasure`), on every device and for good, so it must not find something newer than the person did: an item
    /// that is not `shown` any more, because a sync merged another device's edit while the question was on screen, is
    /// refused with `versionConflict`. The row that was compared is the one the commit names and the tombstone is made
    /// from (`DeletionRecordingStore`), so one that takes its place after the comparison is neither deleted nor signed
    /// for (`RecordStoreError.versionConflict`). There is no form of this call without `shown`.
    ///
    /// A deletion is a write: in a shared vault it needs `writePermission` like any other (F4.5), and in one with no
    /// ledger on this device it is refused (review findings Z41, Z44). A deletion made while this account may not
    /// write would take effect here, and wait, signed, to be published the day it may.
    public func deletePermanently(id: UUID, expecting shown: ShownItemVersion) async throws {
        try await asThisDevice { record, epoch in
            let (item, row) = try await itemAndRow(id: id)
            try shown.check(item)
            guard item.isTrashed else { throw VaultError.itemNotTrashed(id) }
            _ = try requireKeys(since: epoch)
            try await checkSharedWrite(item.vaultID, account: record)
            _ = try requireKeys(since: epoch)
            // The item's synced scan results go with it (§13.9).
            try await writer(for: record).commit(
                StoreChange(
                    deletions: try await scanStatusKeys(of: [id]),
                    conditionalDeletions: [row]))
        }
    }

    /// Deletes items that have been in the trash for 30 days (PRD F1.5). Run after every password unlock. Not a
    /// discard without consent (F7.7): only an item the person moved to the trash, confirmed in the UI, with
    /// everything in it on their screen (`trash(id:expecting:)`), is purged. Trash that sync left there (`Item.isTrashedByPerson`) stays until the person
    /// restores, trashes or deletes it. What is purged is the row that was opened to decide it (Z284): one put in its
    /// place meanwhile, which may never have been trashed, fails the purge, and the next unlock asks again.
    public func purgeExpiredTrash() async throws {
        let now = await clock.now()
        try await asThisDevice { record, _ in try await purgeTrash(expiredAt: now, account: record) }
    }

    private func purgeTrash(expiredAt now: Date, account record: AccountRecord) async throws {
        let expired = try await openedItems(inVaults: Array(try await vaultDirectory(record).keys)).opened.filter {
            guard let trashedAt = $0.item.trashedAt, $0.item.isTrashedByPerson else { return false }
            return now.timeIntervalSince(trashedAt) >= VaultConfiguration.trashRetention
        }
        guard !expired.isEmpty else { return }
        // Not in a shared vault this account may not write to now (not a member, a removal owed, a later format, no
        // ledger on this device): the purge is a deletion like any other (Z44), and there the trash is other
        // members' to empty.
        var writable: [UUID: Bool] = [:]
        for vaultID in Set(expired.map(\.row.vaultID)) {
            writable[vaultID] = (try? await checkSharedWrite(vaultID, account: record)) != nil
        }
        let purged = expired.map(\.row).filter { writable[$0.vaultID] == true }
        guard !purged.isEmpty else { return }
        _ = try requireKeys()
        try await writer(for: record).commit(
            StoreChange(
                deletions: try await scanStatusKeys(of: purged.map(\.recordID)), conditionalDeletions: purged))
    }

    /// Read-modify-write of one item: the version moves forward and the record is sealed under the vault's current
    /// key. History is never pruned (PRD F1.4: a full audit trail); an item whose payload would outgrow
    /// `ItemCodec.maximumPayloadLength` is refused with `ItemCodecError.payloadTooLarge`, leaving the stored
    /// version as it was.
    @discardableResult
    func write(
        id: UUID,
        vaultID: UUID? = nil,
        creating draft: Item? = nil,
        allowingDeletedVault: Bool = false,
        expecting expectation: WriteExpectation? = nil,
        _ mutate: (inout Item, Item?, Date) throws -> Void
    ) async throws -> Item {
        try await asThisDevice { record, epoch in
            try await write(
                id: id, vaultID: vaultID, creating: draft, allowingDeletedVault: allowingDeletedVault,
                expecting: expectation, as: record, since: epoch, mutate)
        }
    }

    /// One try at `write`, as `record`'s device.
    private func write(
        id: UUID, vaultID: UUID?, creating draft: Item?, allowingDeletedVault: Bool,
        expecting expectation: WriteExpectation?, as record: AccountRecord, since epoch: UInt64,
        _ mutate: (inout Item, Item?, Date) throws -> Void
    ) async throws -> Item {
        let now = await clock.now()
        let existingRow = try await store.record(RecordKey(recordID: id, kind: .item))
        let keys = try requireKeys(since: epoch)
        let existing = try existingRow.map { try openItem($0, keys: keys) }
        // Checked against the item this write replaces, and the commit is conditional on the row it came from:
        // together, a compare-and-swap.
        try expectation?.check(existing, id: id)
        guard var item = existing ?? draft else { throw VaultError.itemNotFound(id) }
        let targetVault = vaultID ?? item.vaultID
        if let existing, existing.vaultID != targetVault { throw VaultError.vaultChangeNotSupported }
        // The vault must be one of the account's, with a key this device holds, and not deleted. Shared vaults add
        // the member's role to this check (milestone 4).
        let vaultKey = try await writableVaultKey(
            targetVault, keys: keys, account: record, allowingDeleted: allowingDeletedVault)
        _ = try requireKeys(since: epoch)

        try mutate(&item, existing, now)
        item.id = id
        item.vaultID = targetVault
        item.modifiedAt = now
        let revision = try nextRevision(in: targetVault, above: existingRow, account: record)
        item.version = revision.version
        // The vault owns the sync metadata as it owns the version: every group the edit changed is stamped with
        // what this device has seen, the rest keep theirs (PRD F7.4, F7.6). The caller's stamps are ignored.
        item = ItemMerge.stamped(
            item, previous: existing, previousOrigin: existingRow.map(Self.origin), revision: revision)
        try await commitItem(item, replacing: existingRow, vaultKey: vaultKey, account: record)
        return item
    }

    /// The revision of the next write in `vaultID`: above every version this device has seen there, and above the
    /// row being replaced.
    func nextRevision(in vaultID: UUID, above row: StoredRecord?, account: AccountRecord) throws -> Revision {
        let base = max(highestVersionSeen[vaultID] ?? 0, row?.version ?? 0)
        guard base < UInt64.max else { throw VaultError.versionOverflow }
        return Revision(version: base + 1, device: account.deviceID)
    }

    /// Seals `item` as a row written by this device and commits it, conditional on the row it replaces still being
    /// the one read, bytes included (`RecordExpectation.row`): the actor is re-entrant, and a sync may have stored
    /// another version while this write was waiting.
    func commitItem(_ item: Item, replacing existing: StoredRecord?, vaultKey: VaultKey, account: AccountRecord)
        async throws
    {
        let sealed = try sealItem(item, vaultKey: vaultKey, account: account)
        var change = StoreChange(upserts: [sealed])
        change.expectations[sealed.key] = .asRead(existing)
        try await writer(for: account).commit(change)
        highestVersionSeen[item.vaultID] = max(highestVersionSeen[item.vaultID] ?? 0, item.version)
        await noteHygieneWrite(item)
    }

    func sealItem(_ item: Item, vaultKey: VaultKey, account: AccountRecord) throws -> StoredRecord {
        let plaintext = try ItemCodec.encode(item)
        defer { plaintext.zeroise() }
        var row = StoredRecord(
            recordID: item.id, kind: .item, vaultID: item.vaultID, keyID: vaultKey.key.keyID, version: item.version,
            deviceID: account.deviceID, envelope: [])
        row.envelope = try RecordCipher.seal(
            plaintext, context: Self.itemContext(row), key: vaultKey.key, using: &random)
        return row
    }

    static func origin(_ row: StoredRecord) -> Revision {
        Revision(version: row.version, device: row.deviceID)
    }

    func openItem(_ row: StoredRecord, keys: UnlockedKeys) throws -> Item {
        let vaultKey = try Self.vaultKey(opening: row, keys: keys)
        let plaintext = try RecordCipher.open(
            row.envelope, context: Self.itemContext(row), key: vaultKey.key,
            maximumLength: ItemCodec.maximumEnvelopeLength)
        defer { plaintext.zeroise() }
        // Decoded fields become Strings, which cannot be zeroised (PRD SEC4); the codec wipes its own buffers.
        let item = try ItemCodec.decode(plaintext)
        guard item.id == row.recordID, item.vaultID == row.vaultID, item.version == row.version else {
            throw VaultError.recordMismatch(row.recordID)
        }
        highestVersionSeen[row.vaultID] = max(highestVersionSeen[row.vaultID] ?? 0, item.version)
        // Sync metadata is a writer's claim (Y30): every reader, the UI included, gets the one reading every device
        // makes of it, never counts above the row's version or values under a group they do not belong to.
        return ItemMerge.canonical(item, origin: Self.origin(row))
    }

    /// The key that opens `row`, by the key ID it names, for the vault it was found in. A key this device does not hold
    /// is its own failure (`VaultError.unknownVault`: the key may yet arrive). A key it holds for another vault is the
    /// row's (`VaultError.recordMismatch`): S38 (`keyIDInUse`) never lets this vault's key in under that ID, so no
    /// retry here can open the record, and a band merger classes it as not opening (`VaultSyncAdapter.rowDoesNotOpen`)
    /// rather than fetching its band again at every sync (ADR 0011, review findings R10-2 and R11-3). The record may
    /// still be genuine: whoever introduces a key chooses its public ID, so a key ID can be squatted, and the version
    /// is kept aside, not judged junk; a device that holds the real key opens it.
    static func vaultKey(opening row: StoredRecord, keys: UnlockedKeys) throws -> VaultKey {
        guard let vaultKey = keys.vaultKeys[row.keyID] else { throw VaultError.unknownVault(row.vaultID) }
        guard vaultKey.vaultID == row.vaultID else { throw VaultError.recordMismatch(row.recordID) }
        return vaultKey
    }

    /// The context an item record must carry, built from its row: where it was found, never what it says.
    static func itemContext(_ row: StoredRecord) -> EnvelopeContext {
        EnvelopeContext(
            recordID: row.recordID,
            vaultID: row.vaultID,
            schemaVersion: ItemCodec.schemaVersion,
            kind: .item,
            keyID: row.keyID,
            recordVersion: row.version
        )
    }

    // MARK: - Helpers

    private func vaultKeyRecord(_ vaultKey: VaultKey, keyset: Keyset, deviceID: UUID) throws -> StoredRecord {
        StoredRecord(
            recordID: vaultKey.key.keyID,
            kind: .vaultKeyWrap,
            vaultID: vaultKey.vaultID,
            keyID: keyset.symmetricKey.keyID,
            version: 1,
            deviceID: deviceID,
            envelope: try vaultKey.wrap(for: keyset, using: &random)
        )
    }

    func kdfParameters() throws -> KDFParameters {
        try Self.kdfParameters(configuration.kdf, timedWith: calibrationClock)
    }

    /// Without the actor: calibrating takes a timed derivation.
    static func kdfParameters(
        _ choice: KDFStrategy, timedWith clock: any Clock<Duration>
    ) throws -> KDFParameters {
        let parameters: KDFParameters
        switch choice {
        case .calibrate: parameters = try KDFCalibration.calibrate(clock: clock)
        case .fixed(let fixed): parameters = fixed
        }
        try parameters.validate()
        return parameters
    }

    private func randomBytes(_ count: Int) -> [UInt8] {
        SecureBytes(randomCount: count, using: &random).unprotectedCopy()
    }
}

/// A concrete wrapper, because the crypto APIs take `inout some RandomNumberGenerator` and an existential cannot be
/// passed there directly.
struct InjectedGenerator: RandomNumberGenerator, Sendable {
    var base: any RandomNumberGenerator & Sendable

    mutating func next() -> UInt64 {
        base.next()
    }
}

extension UUID {
    /// A version-4 UUID from `generator`, so IDs are reproducible under a seeded test generator.
    static func random(using generator: inout some RandomNumberGenerator) -> UUID {
        var bytes = (0..<2).flatMap { _ in
            let word = generator.next()
            return (0..<8).map { UInt8(truncatingIfNeeded: word >> (8 * $0)) }
        }
        bytes[6] = (bytes[6] & 0x0F) | 0x40
        bytes[8] = (bytes[8] & 0x3F) | 0x80
        return UUID(
            uuid: (
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9],
                bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
            ))
    }
}
