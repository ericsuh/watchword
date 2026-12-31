import Foundation
import SecureMemory
import WatchwordCrypto
import WatchwordEnvelope
import WatchwordKit
import WatchwordStore
import WatchwordSync

/// A `VaultSession` wired to fakes, plus handles on each fake so a test can script or inspect it
/// (docs/04-test-plan.md §2, "Scenario builders").
public struct TestVault: Sendable {
    public static let password = "correct horse battery staple"
    public static let appVersion = "1.0 (1)"

    public let session: VaultSession
    public let store: any RecordStore
    public let keychain: FakeKeychain
    public let biometrics: FakeBiometricGate
    public let clock: FakeClock
    /// The sync settings the session was built with, if any.
    public let sync: SyncSettings?
    /// This device's signing key store. By default the production software store over `keychain`, so two vaults
    /// that share a Keychain (a relaunch) are the same device, as on a real one.
    public let deviceKeys: any DeviceKeyStore

    /// A session over fresh fakes. KDF parameters are the floor (`KDFParameters.baseline`), which is the cheapest
    /// derivation the policy accepts; there is no test-only weaker setting. With `hygiene`, the idle timeout is one no
    /// test reaches unless `autoLock` names another.
    public init(
        store: any RecordStore = InMemoryRecordStore(),
        keychain: FakeKeychain = FakeKeychain(),
        biometrics: FakeBiometricGate = FakeBiometricGate(),
        clock: FakeClock = FakeClock(),
        appVersion: String = TestVault.appVersion,
        sync: SyncSettings? = nil,
        seed: UInt64 = 7,
        deviceName: String = "",
        deviceKeys: (any DeviceKeyStore)? = nil,
        hygiene: HygieneSettings? = nil,
        autoLock: AutoLockSettings? = nil
    ) {
        // The nightly seed varies every vault's randomness without making them all the same: two devices built from
        // one seed would share a device key, which the registry refuses.
        let seed = TestEnvironment.seed(fallback: 0) &+ seed
        let deviceKeys =
            deviceKeys ?? KeychainDeviceKeyStore(keychain: keychain, random: SeededGenerator(seed: seed &+ 0x5EED))
        self.store = store
        self.keychain = keychain
        self.biometrics = biometrics
        self.clock = clock
        self.sync = sync
        self.deviceKeys = deviceKeys
        session = VaultSession(
            store: store,
            keychain: keychain,
            biometrics: biometrics,
            clock: clock,
            configuration: VaultConfiguration(
                appVersion: appVersion, kdf: .fixed(.baseline),
                autoLock: autoLock ?? (hygiene == nil ? .default(for: .mobile) : .neverIdle), deviceName: deviceName,
                hygiene: hygiene),
            sync: sync,
            deviceKeys: deviceKeys,
            random: SeededGenerator(seed: seed)
        )
    }

    /// A session that syncs over `transport`, with in-memory sync state.
    public static func syncing(
        over transport: any SyncTransport, clock: FakeClock = FakeClock(), seed: UInt64 = 7, name: String = "",
        hygiene: HygieneSettings? = nil
    ) -> TestVault {
        TestVault(
            clock: clock, sync: SyncSettings(state: InMemorySyncStateStore(), transport: transport), seed: seed,
            deviceName: name, hygiene: hygiene)
    }

    /// Another device of this vault's account, enrolled the way a real one is (PRD F5.2): this device publishes the
    /// account header, the device registry and the vault directory with a sync, and the new one joins from the
    /// transport alone, with the account password and the Secret Key off the Emergency Kit. Its ID commits to the
    /// account under its key, as every production device's does (`DeviceIdentifier`, Z157); `deviceID` names the new
    /// device instead, so a test can address its stream, and such a device counts for nothing in a shared vault.
    /// `syncState` is its sync state store (a test's hook over one); a fresh in-memory one by default.
    /// Returned locked, as a device is until someone unlocks it.
    public func enrolledDevice(
        deviceID: UUID? = nil, over transport: any SyncTransport, clock: FakeClock? = nil, seed: UInt64? = nil,
        password: String = TestVault.password, name: String = "", hygiene: HygieneSettings? = nil,
        syncState: (any SyncStateStore)? = nil
    ) async throws -> TestVault {
        try await session.sync()
        let kit = try await session.emergencyKit(password: password)
        // Each device its own randomness, and so its own signing key: the registry refuses one key for two devices.
        let ownSeed =
            seed ?? (deviceID ?? UUID()).uuidString.utf8.reduce(UInt64(13)) { ($0 &* 1_099_511_628_211) ^ UInt64($1) }
        let device = TestVault(
            clock: clock ?? self.clock,
            sync: SyncSettings(state: syncState ?? InMemorySyncStateStore(), transport: transport),
            seed: ownSeed, deviceName: name, hygiene: hygiene)
        try await device.session.enrol(
            password: password, secretKey: kit.secretKey, accountID: kit.accountID, assigningDeviceID: deviceID)
        await device.session.lock()
        return device
    }

    /// The same store, Keychain, biometrics and clock seen by a new session: a relaunch, or the app after an update
    /// when `appVersion` differs. `reading` is what that build's sync reads of each record kind, where it is not what
    /// this one does (`SyncConfiguration.schemaVersions`).
    public func relaunched(
        appVersion: String = TestVault.appVersion, seed: UInt64 = 11,
        reading schemaVersions: [EnvelopeKind: ClosedRange<UInt64>]? = nil
    ) -> TestVault {
        var sync = sync
        if let schemaVersions { sync?.configuration.schemaVersions = schemaVersions }
        return TestVault(
            store: store, keychain: keychain, biometrics: biometrics, clock: clock, appVersion: appVersion,
            sync: sync, seed: seed, deviceKeys: deviceKeys)
    }

    /// The biometric domain state every `autoFillSession` sees: another than the app's, as in another process of the
    /// same device (docs/02-architecture.md §10).
    public static let foreignEnrolment = BiometricEnrolment.enrolled(domainState: [0xE0, 0xE1])

    /// The AutoFill extension's session on this device: the same store, Keychain and clock from another process. By
    /// default the ports are the app's own and refuse nothing, so what a test sees is what the session's role does;
    /// `overItsPorts` puts it behind the refusing ones, as the extension runs.
    public func autoFillSession(
        overItsPorts: Bool = false, store: (any RecordStore)? = nil, appVersion: String = TestVault.appVersion,
        biometrics: BiometricEnrolment = TestVault.foreignEnrolment, hygiene: HygieneSettings? = nil,
        seed: UInt64 = 17
    ) -> VaultSession {
        let store = store ?? self.store
        return VaultSession(
            store: overItsPorts ? ReadOnlyRecordStore(store) : store,
            keychain: overItsPorts ? AutoFillKeychain(keychain) : keychain,
            biometrics: FakeBiometricGate(biometrics),
            clock: clock,
            configuration: VaultConfiguration(
                appVersion: appVersion, kdf: .fixed(.baseline), autoLock: .neverIdle, hygiene: hygiene,
                role: .autoFillExtension),
            random: SeededGenerator(seed: TestEnvironment.seed(fallback: 0) &+ seed)
        )
    }

    /// A copy of this device's record store and sync state as they are now, for a later restore onto other hardware
    /// (review of round 13): what a backup of the App Group container holds, and nothing of the Keychain. `nil` unless
    /// both are the in-memory ones.
    public func backup() async -> (store: InMemoryRecordStore, state: InMemorySyncStateStore)? {
        guard let records = store as? InMemoryRecordStore, let state = sync?.state as? InMemorySyncStateStore,
            let account = await records.loadAccount()
        else { return nil }
        let rows = await records.allRecords
        let store = InMemoryRecordStore()
        await store.tamper(account: account)
        for row in rows { await store.tamper(row) }
        let copy = InMemorySyncStateStore()
        let vaults = Set(rows.map(\.vaultID)).union([account.accountID, account.personalVaultID])
        for vaultID in vaults {
            if let saved = await state.loadState(vaultID: vaultID) { await copy.tamper(saved) }
            for deletion in await state.pendingDeletions(vaultID: vaultID).values {
                await copy.addPendingDeletion(deletion)
            }
            for entry in await state.quarantined(vaultID: vaultID) { await copy.quarantine(entry, vaultID: vaultID) }
            for object in await state.staged(vaultID: vaultID) { await copy.stage(object) }
            if let stash = await state.stash(vaultID: vaultID) { await copy.tamperStash(stash, vaultID: vaultID) }
        }
        return (store, copy)
    }

    /// Loses this device's signing key, as a store restored onto other hardware does (Keychain items never leave a
    /// device).
    public func forgetDeviceKey(accountID: UUID) async {
        await keychain.delete(.deviceSigningKey(accountID: accountID))
    }

    /// This device's software signing key: what someone who read its Keychain holds.
    public func extractedDeviceKey(accountID: UUID) async -> SoftwareDeviceKey? {
        guard let stored = await keychain.raw(.deviceSigningKey(accountID: accountID)), stored.count == 48 else {
            return nil
        }
        return try? SoftwareDeviceKey(seed: SecureBytes(copying: Array(stored[16...])))
    }

    /// Creates the account and returns its Emergency Kit; the vault is left unlocked.
    @discardableResult
    public func createAccount(password: String = TestVault.password) async throws -> EmergencyKit {
        try await session.createAccount(password: password)
    }
}

extension VaultSession {
    /// Deletes an item for good as it is now. For tests about something else than which version a person was shown,
    /// which is what production code has to say (`deletePermanently(id:expecting:)`).
    public func deletePermanently(id: UUID) async throws {
        try await deletePermanently(id: id, expecting: ShownItemVersion(try await item(id: id)))
    }

    /// Moves an item to the trash as it is now, for the same tests.
    public func trash(id: UUID) async throws {
        try await trash(id: id, expecting: ShownItemVersion(try await item(id: id)))
    }

    /// Restores an item as it is now, for the same tests.
    public func restore(id: UUID) async throws {
        try await restore(id: id, expecting: ShownItemVersion(try await item(id: id)))
    }
}
