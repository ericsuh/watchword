import Foundation
import SecureMemory
import Testing
import WatchwordCrypto
import WatchwordEnvelope
import WatchwordModel
import WatchwordSharing
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordKit

/// Two devices of one account, each a real `VaultSession`, and each session's `VaultBandKeyring` as the band engine's
/// keyring (docs/adr/0011-state-based-sync.md, "Phase 2 needs"; docs/02-architecture.md §7.11). The account's own
/// objects (registry, header, directory) travel through the log's transport, as in production.
struct BandKeyringPair {
    static let deviceB = UUID(uuidString: "D0000000-0000-4000-8000-0000000000B0")!
    static let deviceC = UUID(uuidString: "D0000000-0000-4000-8000-0000000000C0")!

    let transport: InMemorySyncTransport
    let a: TestVault
    let b: TestVault
    let vaultID: UUID

    var keyringA: VaultBandKeyring { VaultBandKeyring(session: a.session) }
    var keyringB: VaultBandKeyring { VaultBandKeyring(session: b.session) }

    /// A with an account and B enrolled from it, both unlocked, each knowing the other's registration.
    static func make() async throws -> BandKeyringPair {
        let transport = InMemorySyncTransport()
        let a = TestVault.syncing(over: transport)
        try await a.createAccount()
        let b = try await a.enrolledDevice(deviceID: deviceB, over: transport)
        try await b.session.unlock(password: TestVault.password)
        await configureSharing(a.session)
        await configureSharing(b.session)
        // B publishes its registration at its first sync; A learns of it at its next.
        try await b.session.sync()
        try await a.session.sync()
        let vaultID = try #require(await a.session.personalVaultID)
        return BandKeyringPair(transport: transport, a: a, b: b, vaultID: vaultID)
    }

    /// Sharing configured over empty stores. The band keyring refuses every vault but the Personal one until the
    /// session has configured sharing and loaded its state (review K2-2), so every fixture that uses another vault
    /// configures it, as the engine switch must.
    static func configureSharing(_ session: VaultSession, state: any SharingStateStore = InMemorySharingStateStore())
        async
    {
        await session.configureSharing(
            SharingSettings(
                state: state, contacts: InMemoryVerifiedContactStore(), directory: InMemoryKeyBundleDirectory()))
    }

    func location(_ device: UUID, index: Int = 3) -> BandLocation {
        BandLocation(vaultID: vaultID, device: device, index: index)
    }

    /// B's band at `index`, sealed and signed by B's keyring: the envelope, the context and the signature.
    func bandOfB(index: Int = 3, counter: UInt64 = 1, payload: [UInt8] = Array("band plaintext".utf8)) async throws
        -> (envelope: [UInt8], context: EnvelopeContext, message: [UInt8], signature: [UInt8])
    {
        let keyID = try await keyringB.currentKeyID(vaultID: vaultID)
        let location = location(Self.deviceB, index: index)
        let context = location.envelopeContext(keyID: keyID, bandCount: 32, counter: counter)
        let envelope = try await keyringB.sealBand(payload, context: context)
        let message = BandObject.signedMessage(name: location.name, envelope: envelope)
        return (envelope, context, message, try await keyringB.signBand(message, author: Self.deviceB))
    }
}

/// A record store that can refuse, or run a hook at, reads of the vault directory's rows: the read that loads the
/// account's shared-vault markers (`loadSharedMarkersIfNeeded`). The hook stands in for whatever runs on the actor
/// while a band operation waits on that read; no test sleeps.
actor DirectoryReadStore: RecordStore {
    struct Unreadable: Error {}

    let base = InMemoryRecordStore()
    private var failing = false
    private var hook: (@Sendable () async -> Void)?
    private var hookError: (any Error & Sendable)?

    func setFailing(_ failing: Bool) {
        self.failing = failing
    }

    /// Runs `hook` once, at the next read of the vault directory, before the rows are returned; with `error`, that read
    /// then throws it in place of the rows (merge gate r3 on PR #25, finding 1).
    func onNextDirectoryRead(
        _ hook: @escaping @Sendable () async -> Void, thenThrowing error: (any Error & Sendable)? = nil
    ) {
        self.hook = hook
        hookError = error
    }

    func loadAccount() async throws -> AccountRecord? { await base.loadAccount() }
    func record(_ key: RecordKey) async throws -> StoredRecord? { await base.record(key) }
    func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        if kind == .vaultDirectory {
            if failing { throw Unreadable() }
            if let hook {
                let error = hookError
                (self.hook, hookError) = (nil, nil)
                await hook()
                if let error { throw error }
            }
        }
        return await base.records(in: vaultID, kind: kind)
    }
    func commit(_ change: StoreChange) async throws { try await base.commit(change) }
    func eraseAll() async throws { await base.eraseAll() }
}

/// Where `KeyringReadStore` fails: the three reads of the record store `verifyBand` makes (review K8-2).
enum KeyringReadSite: String, CaseIterable, Sendable {
    /// `loadAccount()`, until the session holds the account.
    case account
    /// The registry's rows, until the session has evaluated it.
    case registry
    /// The vault directory's rows, at every call.
    case directory
}

/// A record store that throws, while armed, at one of the reads the band keyring's `verifyBand` makes: an adapter, or a
/// decorator over one, that answers outside the port's contract (review K8-2).
actor KeyringReadStore: RecordStore {
    struct Unnamed: Error, Sendable {}

    let base = InMemoryRecordStore()
    private var armed: (site: KeyringReadSite, error: any Error & Sendable)?
    private var accountHidden = false

    func arm(_ site: KeyringReadSite, _ error: any Error & Sendable) { armed = (site, error) }

    func disarm() { armed = nil }

    /// While hidden, the account's read answers no row, as after A8 deleted it (merge gate r2 on PR #25, finding 4).
    func hideAccount(_ hidden: Bool) { accountHidden = hidden }

    func loadAccount() async throws -> AccountRecord? {
        if let armed, armed.site == .account { throw armed.error }
        if accountHidden { return nil }
        return await base.loadAccount()
    }
    func record(_ key: RecordKey) async throws -> StoredRecord? { await base.record(key) }
    func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        let site: KeyringReadSite? =
            switch kind {
            case .deviceRegistry: .registry
            case .vaultDirectory: .directory
            default: nil
            }
        if let armed, armed.site == site { throw armed.error }
        return await base.records(in: vaultID, kind: kind)
    }
    func commit(_ change: StoreChange) async throws { try await base.commit(change) }
    func eraseAll() async throws { await base.eraseAll() }
}

extension VaultSession {
    /// As if this session had not read the account's markers yet: its state after an unlock whose read of them failed
    /// (an unlock fails outright when the directory cannot be read at all, so a test cannot reach it by the store).
    func forgetSharedMarkersForTesting() {
        sharing.markersLoaded = false
    }
}

/// A sharing state store that counts its listings (`sharedVaultIDs()`, the read every load of the sharing state starts
/// with), and can refuse them or run a hook at the next one. The hook stands in for whatever runs on the actor while a
/// band operation waits on that read; no test sleeps.
actor ProbedSharingState: SharingStateStore {
    struct Unreadable: Error {}

    let base = InMemorySharingStateStore()
    private(set) var listings = 0
    private var failing = false
    private var hook: (@Sendable () async -> Void)?

    func setFailing(_ failing: Bool) {
        self.failing = failing
    }

    /// Runs `hook` once, at the next listing, before it answers.
    func onNextListing(_ hook: @escaping @Sendable () async -> Void) {
        self.hook = hook
    }

    func sharedVaultIDs() async throws -> [UUID] {
        listings += 1
        if let hook {
            self.hook = nil
            await hook()
        }
        if failing { throw Unreadable() }
        return await base.sharedVaultIDs()
    }

    func value(_ key: SharingStateKey, vaultID: UUID) async throws -> [UInt8]? {
        await base.value(key, vaultID: vaultID)
    }

    func setValue(_ value: [UInt8]?, for key: SharingStateKey, vaultID: UUID) async throws {
        await base.setValue(value, for: key, vaultID: vaultID)
    }
}

/// A `DeviceKeyStore` over `FakeDeviceKeyStore` that can run a hook inside the next signature, before it answers, and
/// then throw in place of it (merge gate r3 on PR #25, finding 1): what `signBand` meets when something runs on the
/// session's actor while it waits on the device key. No test sleeps.
actor SignHookDeviceKeys: DeviceKeyStore {
    let base = FakeDeviceKeyStore()
    private var hook: (run: @Sendable () async -> Void, error: (any Error & Sendable)?)?

    /// Runs `hook` once, inside the next signature, before it answers; with `error`, that signature then throws it.
    func onNextSign(_ hook: @escaping @Sendable () async -> Void, thenThrowing error: (any Error & Sendable)? = nil) {
        self.hook = (hook, error)
    }

    func createDevice(accountID: UUID) async throws -> DeviceIdentity {
        try await base.createDevice(accountID: accountID)
    }
    func create(accountID: UUID, deviceID: UUID) async throws -> DevicePublicKey {
        try await base.create(accountID: accountID, deviceID: deviceID)
    }
    func publicKey(accountID: UUID, deviceID: UUID) async throws -> DevicePublicKey? {
        try await base.publicKey(accountID: accountID, deviceID: deviceID)
    }
    func sign(_ prepared: [UInt8], accountID: UUID, deviceID: UUID) async throws -> [UInt8] {
        let signature = try await base.sign(prepared, accountID: accountID, deviceID: deviceID)
        if let hook {
            self.hook = nil
            await hook.run()
            if let error = hook.error { throw error }
        }
        return signature
    }
    func delete(accountID: UUID) async throws { await base.delete(accountID: accountID) }
    func delete(accountID: UUID, deviceID: UUID) async throws {
        await base.delete(accountID: accountID, deviceID: deviceID)
    }
}

/// An account over a `DirectoryReadStore` with a second vault, "Work", relaunched and unlocked, whose session has not
/// read the account's markers. Its sharing is configured over `sharing` (none: never configured, review K2-2) and its
/// state loaded unless `loadingState` is false, so that by default the marker read is a band operation's one
/// suspension.
struct UnreadMarkers {
    let store: DirectoryReadStore
    let vault: TestVault
    let work: UUID
    let workKey: UUID
    let personal: UUID
    let deviceID: UUID

    static func make(sharing: (any SharingStateStore)? = InMemorySharingStateStore(), loadingState: Bool = true)
        async throws -> UnreadMarkers
    {
        let store = DirectoryReadStore()
        let first = TestVault(store: store)
        try await first.createAccount()
        let work = try await first.session.createVault(name: "Work").id
        let workKey = try #require(
            await first.session.keys?.vaultKeys.values.first { $0.vaultID == work }?.key.keyID)
        await first.session.lock()
        let vault = first.relaunched()
        try await vault.session.unlock(password: TestVault.password)
        if let sharing {
            await BandKeyringPair.configureSharing(vault.session, state: sharing)
            if loadingState {
                await vault.session.loadSharedVaultsIfNeeded()
                #expect(await vault.session.sharing.loaded)
            }
        }
        await vault.session.forgetSharedMarkersForTesting()
        return UnreadMarkers(
            store: store, vault: vault, work: work, workKey: workKey,
            personal: try #require(await vault.session.personalVaultID),
            deviceID: try #require(await vault.session.account?.deviceID))
    }

    var keyring: VaultBandKeyring { VaultBandKeyring(session: vault.session) }

    /// Every keyed operation of the band keyring on the Work vault, by name.
    func operations(of bound: (any BandKeyring)? = nil) -> [(String, @Sendable () async throws -> Void)] {
        let keyring: any BandKeyring = bound ?? self.keyring
        let location = BandLocation(vaultID: work, device: deviceID, index: 0)
        let context = location.envelopeContext(keyID: workKey, bandCount: 32, counter: 1)
        let message = BandObject.signedMessage(name: location.name, envelope: [1, 2, 3])
        let (work, deviceID) = (work, deviceID)
        return [
            ("currentKeyID", { _ = try await keyring.currentKeyID(vaultID: work) }),
            ("sealBand", { _ = try await keyring.sealBand([1, 2, 3], context: context) }),
            ("openBand", { _ = try await keyring.openBand([1, 2, 3], context: context) }),
            ("signBand", { _ = try await keyring.signBand(message, author: deviceID) }),
        ]
    }
}

@Suite("Vault session: the band keyring")
struct VaultBandKeyringTests {
    @Test("a band sealed by one device opens on the other, in the context of where it was found")
    func sealOpenRoundTrip() async throws {
        let pair = try await BandKeyringPair.make()
        let band = try await pair.bandOfB()
        #expect(try Envelope.parse(band.envelope, expecting: band.context).header.kind == .syncBand)
        #expect(try await pair.keyringA.openBand(band.envelope, context: band.context) == Array("band plaintext".utf8))
        #expect(try await pair.keyringB.openBand(band.envelope, context: band.context) == Array("band plaintext".utf8))
    }

    @Test("a band opened in any other context is refused as authenticationFailed")
    func contextMismatch() async throws {
        let pair = try await BandKeyringPair.make()
        let band = try await pair.bandOfB(index: 3, counter: 5)
        let keyID = band.context.keyID
        let elsewhere = [
            pair.location(BandKeyringPair.deviceB, index: 4).envelopeContext(keyID: keyID, bandCount: 32, counter: 5),
            pair.location(BandKeyringPair.deviceB, index: 3).envelopeContext(keyID: keyID, bandCount: 32, counter: 4),
            pair.location(BandKeyringPair.deviceB, index: 3).envelopeContext(keyID: keyID, bandCount: 64, counter: 5),
            pair.location(try #require(await pair.a.session.account?.deviceID), index: 3)
                .envelopeContext(keyID: keyID, bandCount: 32, counter: 5),
            EnvelopeContext(
                recordID: BandKeyringPair.deviceB, vaultID: pair.vaultID, schemaVersion: band.context.schemaVersion,
                kind: .item, keyID: keyID, recordVersion: 5),
        ]
        for context in elsewhere {
            await #expect(throws: SyncKeyringError.authenticationFailed) {
                try await pair.keyringA.openBand(band.envelope, context: context)
            }
        }
    }

    @Test("a band under any key but the vault's is refused: a guessed key ID opens nothing, and nothing seals under it")
    func wrongKey() async throws {
        let pair = try await BandKeyringPair.make()
        let keyID = try await pair.keyringA.currentKeyID(vaultID: pair.vaultID)
        let context = pair.location(BandKeyringPair.deviceB).envelopeContext(keyID: keyID, bandCount: 32, counter: 1)
        var generator = SeededGenerator(seed: 99)
        let impostor = try EncryptionKey(
            keyID: keyID, material: SecureBytes(randomCount: EncryptionKey.byteCount, using: &generator))
        let forged = try RecordCipher.seal(Array("forged".utf8), context: context, key: impostor, using: &generator)
        await #expect(throws: SyncKeyringError.authenticationFailed) {
            try await pair.keyringA.openBand(forged, context: context)
        }
        // A key held for no vault is unknown here (the key may yet arrive: a deferral). A key held for another vault is
        // the bytes' fault (review K5-1, R10-2's rule for records): key IDs are unique across a device's vaults (S38),
        // so no genuine band of this vault names one. Nothing seals under either.
        let work = try await pair.a.session.createVault(name: "Work").id
        let workKey = try await pair.keyringA.currentKeyID(vaultID: work)
        let unknown = UUID()
        for name in [workKey, unknown] {
            let other = pair.location(BandKeyringPair.deviceB).envelopeContext(keyID: name, bandCount: 32, counter: 1)
            let refusal = name == workKey ? SyncKeyringError.authenticationFailed : .unknownKey(name)
            await #expect(throws: refusal) {
                try await pair.keyringA.openBand(forged, context: other)
            }
            await #expect(throws: SyncKeyringError.unknownKey(name)) {
                try await pair.keyringA.sealBand([1], context: other)
            }
        }
        let item = EnvelopeContext(
            recordID: UUID(), vaultID: pair.vaultID, schemaVersion: 1, kind: .item, keyID: keyID, recordVersion: 1)
        await #expect(throws: BandKeyringError.notABand(.item)) { try await pair.keyringA.sealBand([1], context: item) }
    }

    @Test("a band signed by one device verifies on the other, for that band and that author only")
    func signVerifyRoundTrip() async throws {
        let pair = try await BandKeyringPair.make()
        let band = try await pair.bandOfB()
        try await pair.keyringA.verifyBand(
            band.signature, over: band.message, author: BandKeyringPair.deviceB, vaultID: pair.vaultID)
        let deviceA = try #require(await pair.a.session.account?.deviceID)
        // Not as A, not for another band or vault, not with a byte flipped. A vault the account's directory does not
        // list is not known yet to be served (`trustedKeyUnavailable`), never the band's fault (`untrustedAuthor`,
        // which the engine remembers for the bytes; merge gate r1 on PR #25, finding 2).
        let moved = BandObject.signedMessage(
            name: pair.location(BandKeyringPair.deviceB, index: 4).name, envelope: band.envelope)
        var flipped = band.signature
        flipped[10] ^= 1
        let refusals: [([UInt8], [UInt8], UUID, UUID, SyncKeyringError)] = [
            (band.signature, band.message, deviceA, pair.vaultID, .authenticationFailed),
            (band.signature, moved, BandKeyringPair.deviceB, pair.vaultID, .authenticationFailed),
            (flipped, band.message, BandKeyringPair.deviceB, pair.vaultID, .authenticationFailed),
            (band.signature, band.message, BandKeyringPair.deviceB, UUID(), .trustedKeyUnavailable),
        ]
        for (signature, message, author, vaultID, error) in refusals {
            await #expect(throws: error) {
                try await pair.keyringA.verifyBand(signature, over: message, author: author, vaultID: vaultID)
            }
        }
        // A keyring signs only its own device's bands.
        await #expect(throws: SyncKeyringError.untrustedAuthor(BandKeyringPair.deviceB)) {
            try await pair.keyringA.signBand(band.message, author: BandKeyringPair.deviceB)
        }
        await #expect(throws: SyncKeyringError.untrustedAuthor(deviceA)) {
            try await pair.keyringB.signBand(
                BandObject.signedMessage(name: pair.location(deviceA).name, envelope: band.envelope), author: deviceA)
        }
    }

    /// The engine decides an own band's size on its plaintext, under a bound on what sealing, signing and the container
    /// add (`BandSyncEngine.sealingOverhead`, review finding R7-1), which takes the signature to be at most
    /// `BandObject.maximumSignatureLength` (512 bytes). The production signature is a `DualSignature`: a version byte,
    /// the account key's Ed25519 signature and the device key's, 64 bytes for either device algorithm (Ed25519 or
    /// P-256 in its raw form), so 129 bytes; and nothing longer than `DualSignature.decode` reads can verify at all.
    @Test("the real band signature is a 129-byte DualSignature, within the bound the engine sizes bands under")
    func signatureWithinBound() async throws {
        let pair = try await BandKeyringPair.make()
        let deviceA = try #require(await pair.a.session.account?.deviceID)
        let keyID = try await pair.keyringA.currentKeyID(vaultID: pair.vaultID)
        let bands: [(Int, [UInt8])] = [
            (0, []), (3, Array("band plaintext".utf8)), (31, Array(repeating: 7, count: 4096)),
        ]
        for (index, payload) in bands {
            let band = try await pair.bandOfB(index: index, counter: UInt64(index) + 1, payload: payload)
            #expect(band.signature.count == 1 + 64 + 64 && band.signature[0] == DualSignature.version)
            let location = pair.location(deviceA, index: index)
            let envelope = try await pair.keyringA.sealBand(
                payload, context: location.envelopeContext(keyID: keyID, bandCount: 32, counter: .max))
            let own = try await pair.keyringA.signBand(
                BandObject.signedMessage(name: location.name, envelope: envelope), author: deviceA)
            #expect(own.count == 1 + 64 + 64)
        }
        // The longest dual signature `DualSignature.decode` accepts, so the longest that can verify.
        #expect(1 + 64 + 128 <= BandObject.maximumSignatureLength)
        #expect(DualSignature.decode([DualSignature.version] + [UInt8](repeating: 1, count: 64 + 129)) == nil)
    }

    /// Review finding R7-1's bound, through the real seal and signature: a plaintext of exactly the room the engine
    /// leaves (`maximumBandLength` less the container, the longest signature, the envelope header with the band's
    /// context at the highest counter, and the tag) seals at the default limit to an envelope of exactly
    /// `Envelope.maximumLength`, and the signed band is within `maximumBandLength`, parses, verifies and opens. One
    /// byte more is refused by the sealer (`EnvelopeError.tooLarge`), which the engine reports as a band too large.
    @Test("a band whose plaintext fills the engine's room seals at the envelope cap and fits; one byte more is refused")
    func bandAtTheLimit() async throws {
        let pair = try await BandKeyringPair.make()
        let keyID = try await pair.keyringB.currentKeyID(vaultID: pair.vaultID)
        let location = pair.location(BandKeyringPair.deviceB, index: 31)
        let context = location.envelopeContext(keyID: keyID, bandCount: 32, counter: .max)
        let limit = BandSyncConfiguration(schemaVersions: [.item: ItemCodec.schemaVersions]).maximumBandLength
        // The engine's bound from its parts, not through the engine.
        let overhead =
            BandObject.containerLength + BandObject.maximumSignatureLength + EnvelopeHeader.fixedPrefixLength
            + context.canonicalAAD().count + Envelope.tagLength
        var plaintext = [UInt8](repeating: 0x5A, count: limit - overhead)
        let envelope = try await pair.keyringB.sealBand(plaintext, context: context)
        #expect(envelope.count == Envelope.maximumLength)
        let message = BandObject.signedMessage(name: location.name, envelope: envelope)
        let signature = try await pair.keyringB.signBand(message, author: BandKeyringPair.deviceB)
        let bytes = BandObject(bandCount: 32, counter: .max, signature: signature, envelope: envelope).serialized()
        #expect(bytes.count == limit - (BandObject.maximumSignatureLength - signature.count))
        let object = try BandObject.parse(bytes)
        #expect(object.envelope == envelope && object.counter == .max)
        try await pair.keyringA.verifyBand(
            object.signature, over: message, author: BandKeyringPair.deviceB, vaultID: pair.vaultID)
        #expect(try await pair.keyringA.openBand(object.envelope, context: context) == plaintext)
        plaintext.append(0)
        await #expect(throws: EnvelopeError.tooLarge(Envelope.maximumLength + 1)) {
            try await pair.keyringB.sealBand(plaintext, context: context)
        }
    }

    /// Review K1-7: nothing a `String` reading would repair (invalid UTF-8, a combining mark after a slash, lower-case
    /// hex, trailing text) names a band. This pins the combined behaviour of `BandLocation(name:)` and the byte
    /// comparison after it (review K2-4): the parser alone refuses each variant here, so the comparison is defence in
    /// depth and dropping it alone fails nothing (an equivalent mutant while the alphabet holds no `K`, `;` or
    /// `` ` ``).
    @Test("a signed message names a band only by the canonical name's exact bytes")
    func bandNameBytes() throws {
        let location = BandLocation(vaultID: UUID(), device: BandKeyringPair.deviceB, index: 7)
        let name = Array(location.name.utf8)
        #expect(VaultSession.bandLocation(signedIn: name + [0, 1, 2]) == location)
        let slash = try #require(name.firstIndex(of: UInt8(ascii: "/")))
        var invalid = name
        invalid[name.count - 1] = 0xFF
        let variants: [[UInt8]] = [
            invalid,
            Array(name[...slash]) + [0xCC, 0x81] + Array(name[(slash + 1)...]),
            Array(location.name.lowercased().utf8),
            name + Array(" ".utf8),
            [UInt8](repeating: UInt8(ascii: "a"), count: 129),
        ]
        for variant in variants {
            #expect(VaultSession.bandLocation(signedIn: variant + [0, 1, 2]) == nil)
        }
        #expect(VaultSession.bandLocation(signedIn: name) == nil, "no terminating zero byte")
    }

    @Test("a revoked device's band signature is refused, and it does not count")
    func revokedAuthor() async throws {
        let pair = try await BandKeyringPair.make()
        let band = try await pair.bandOfB()
        #expect(try await pair.keyringA.trustedAuthors(vaultID: pair.vaultID).devices[BandKeyringPair.deviceB] != nil)
        try await pair.a.session.revokeDevice(
            BandKeyringPair.deviceB, password: .keepPassword(current: TestVault.password))
        await #expect(throws: SyncKeyringError.untrustedAuthor(BandKeyringPair.deviceB)) {
            try await pair.keyringA.verifyBand(
                band.signature, over: band.message, author: BandKeyringPair.deviceB, vaultID: pair.vaultID)
        }
        #expect(try await pair.keyringA.trustedAuthors(vaultID: pair.vaultID).devices[BandKeyringPair.deviceB] == nil)
    }

    @Test("every keyed operation of a locked session is refused as locked")
    func lockedRefusesKeyedOperations() async throws {
        let pair = try await BandKeyringPair.make()
        let band = try await pair.bandOfB()
        await pair.b.session.lock()
        let keyring = pair.keyringB
        await #expect(throws: SyncKeyringError.locked) { try await keyring.currentKeyID(vaultID: pair.vaultID) }
        await #expect(throws: SyncKeyringError.locked) { try await keyring.sealBand([1], context: band.context) }
        await #expect(throws: SyncKeyringError.locked) {
            try await keyring.openBand(band.envelope, context: band.context)
        }
        await #expect(throws: SyncKeyringError.locked) {
            try await keyring.signBand(band.message, author: BandKeyringPair.deviceB)
        }
    }

    @Test("a locked device verifies bands with the Keychain's copies, and refuses everything without them")
    func verifyWhileLocked() async throws {
        let pair = try await BandKeyringPair.make()
        let band = try await pair.bandOfB()
        await pair.a.session.lock()
        try await pair.keyringA.verifyBand(
            band.signature, over: band.message, author: BandKeyringPair.deviceB, vaultID: pair.vaultID)
        #expect(try await pair.keyringA.trustedAuthors(vaultID: pair.vaultID).devices[BandKeyringPair.deviceB] != nil)

        let accountID = try #require(await pair.a.store.loadAccount()?.accountID)
        await pair.a.keychain.delete(.accountSigningKey(accountID: accountID))
        let relaunched = pair.a.relaunched()
        await #expect(throws: SyncKeyringError.trustedKeyUnavailable) {
            try await VaultBandKeyring(session: relaunched.session).verifyBand(
                band.signature, over: band.message, author: BandKeyringPair.deviceB, vaultID: pair.vaultID)
        }
        // The registry cannot be evaluated: its reads throw, never "nobody" (review K10-1).
        let lapsed = VaultBandKeyring(session: relaunched.session)
        await #expect(throws: VaultError.deviceRegistryUnavailable) {
            try await lapsed.trustedAuthors(vaultID: pair.vaultID)
        }
        await #expect(throws: VaultError.deviceRegistryUnavailable) {
            try await lapsed.verificationEpoch(vaultID: pair.vaultID)
        }
    }

    /// Review K8-2: `verifyBand` reads the record store three times (the account until it is held, the registry's rows
    /// until it is evaluated, the vault directory at every call), and an error from any of them is a failure of local
    /// storage, never an answer about the band (§7.11). A relaunched, locked session holds none of them, so each read
    /// is made. An error of a type the engine reads as the band's bytes (`EnvelopeError`, `authenticationFailed`), a
    /// store's `locked` (the store holds no key, review K7-1) and one no port names all come back as
    /// `SyncKeyringError.other`, a stop; a `StorageFailure` comes back as itself, which stops the sync. Until K8-2 the
    /// account's and the directory's errors passed through as they were, and the registry's were all
    /// `trustedKeyUnavailable`. Healed, the band verifies; a registry the Keychain gives nothing to trust stays
    /// `trustedKeyUnavailable` (`verifyWhileLocked`).
    @Test(
        "verifyBand's reads of the record store are the reader's failure: a storage failure is thrown, else other",
        arguments: KeyringReadSite.allCases)
    func verifyBandStoreReadsAreTheReaders(site: KeyringReadSite) async throws {
        let store = KeyringReadStore()
        let vault = TestVault(store: store)
        try await vault.createAccount()
        let vaultID = try #require(await vault.session.personalVaultID)
        let deviceID = try #require(await vault.session.account?.deviceID)
        let keyring = VaultBandKeyring(session: vault.session)
        let keyID = try await keyring.currentKeyID(vaultID: vaultID)
        let location = BandLocation(vaultID: vaultID, device: deviceID, index: 3)
        let context = location.envelopeContext(keyID: keyID, bandCount: 32, counter: 1)
        let envelope = try await keyring.sealBand(Array("band plaintext".utf8), context: context)
        let message = BandObject.signedMessage(name: location.name, envelope: envelope)
        let signature = try await keyring.signBand(message, author: deviceID)
        await vault.session.lock()
        let verifier = VaultBandKeyring(session: vault.relaunched().session)
        @Sendable func verify() async throws {
            try await verifier.verifyBand(signature, over: message, author: deviceID, vaultID: vaultID)
        }

        let faults: [any Error & Sendable] = [
            EnvelopeError.truncated, SyncKeyringError.authenticationFailed, SyncKeyringError.locked,
            SyncKeyringError.notPermitted(vaultID), KeyringReadStore.Unnamed(),
        ]
        for fault in faults {
            await store.arm(site, fault)
            await #expect(throws: SyncKeyringError.other, "\(site): \(fault)") { try await verify() }
        }
        await store.arm(site, RecordStoreError.malformedRow("band keyring"))
        await #expect(throws: RecordStoreError.malformedRow("band keyring"), "\(site)") { try await verify() }
        await store.disarm()
        try await verify()
    }

    /// Merge gate r2 on PR #25, finding 4: with no account row (A8 deleted it), `verifyBand` has no registry and no
    /// account key to trust, and answers `trustedKeyUnavailable`, which the band engine defers and never remembers,
    /// as it answers a registry that cannot be evaluated. It answered `untrustedAuthor`, which the engine remembers
    /// for the band's bytes, though the account row is not in the verification epoch (r1's finding 2 for the
    /// directory). The engine cannot reach this today (its first question needs an unlocked session, which holds the
    /// account), so the keyring is asked directly, over a relaunched, locked session that has not read the account.
    @Test("with no account row, verifyBand answers trustedKeyUnavailable, never a refusal of the band's bytes")
    func verifyBandWithNoAccountRow() async throws {
        let store = KeyringReadStore()
        let vault = TestVault(store: store)
        try await vault.createAccount()
        let vaultID = try #require(await vault.session.personalVaultID)
        let deviceID = try #require(await vault.session.account?.deviceID)
        let keyring = VaultBandKeyring(session: vault.session)
        let keyID = try await keyring.currentKeyID(vaultID: vaultID)
        let location = BandLocation(vaultID: vaultID, device: deviceID, index: 3)
        let context = location.envelopeContext(keyID: keyID, bandCount: 32, counter: 1)
        let envelope = try await keyring.sealBand(Array("band plaintext".utf8), context: context)
        let message = BandObject.signedMessage(name: location.name, envelope: envelope)
        let signature = try await keyring.signBand(message, author: deviceID)
        await vault.session.lock()
        let relaunched = vault.relaunched()
        let verifier = VaultBandKeyring(session: relaunched.session)

        await store.hideAccount(true)
        await #expect(throws: SyncKeyringError.trustedKeyUnavailable) {
            try await verifier.verifyBand(signature, over: message, author: deviceID, vaultID: vaultID)
        }
        #expect(await relaunched.session.account == nil, "nothing cached from a read that found no row")
        // The answer was the row's, not the band's: with the row back, the same band verifies.
        await store.hideAccount(false)
        try await verifier.verifyBand(signature, over: message, author: deviceID, vaultID: vaultID)
    }

    @Test("the verification epoch is the same locked and unlocked, and moves when a device is added or revoked")
    func verificationEpoch() async throws {
        let pair = try await BandKeyringPair.make()
        let first = try await pair.keyringA.verificationEpoch(vaultID: pair.vaultID)
        #expect(first.count == 32)
        await pair.a.session.lock()
        #expect(try await pair.keyringA.verificationEpoch(vaultID: pair.vaultID) == first)
        try await pair.a.session.unlock(password: TestVault.password)
        #expect(try await pair.keyringA.verificationEpoch(vaultID: pair.vaultID) == first)
        #expect(try await pair.keyringB.verificationEpoch(vaultID: pair.vaultID) == first, "the same on both devices")
        let work = try await pair.a.session.createVault(name: "Work").id
        #expect(try await pair.keyringA.verificationEpoch(vaultID: work) != first, "bound to the vault")

        let c = try await pair.a.enrolledDevice(deviceID: BandKeyringPair.deviceC, over: pair.transport)
        try await c.session.unlock(password: TestVault.password)
        try await c.session.sync()
        try await pair.a.session.sync()
        #expect(try await pair.keyringA.trustedAuthors(vaultID: pair.vaultID).devices[BandKeyringPair.deviceC] != nil)
        let added = try await pair.keyringA.verificationEpoch(vaultID: pair.vaultID)
        #expect(added != first)
        try await pair.a.session.revokeDevice(
            BandKeyringPair.deviceB, password: .keepPassword(current: TestVault.password))
        let revoked = try await pair.keyringA.verificationEpoch(vaultID: pair.vaultID)
        #expect(revoked != added && revoked != first)
        await pair.a.session.lock()
        #expect(try await pair.keyringA.verificationEpoch(vaultID: pair.vaultID) == revoked)
    }

    /// Each keyed operation is asked separately (review K1-3): dropping the check from any one of them fails here.
    /// Review K1-3: with the markers unread, whether a vault other than the Personal one is shared is not known, and
    /// the answer is `trustedKeyUnavailable` (deferred by the engine), never `notPermitted` (a fact) or a key.
    @Test("until the account's markers can be read, every keyed operation on a vault but the Personal one is deferred")
    func markersUnread() async throws {
        let fixture = try await UnreadMarkers.make()
        await fixture.store.setFailing(true)
        for (name, operation) in fixture.operations() {
            await #expect(throws: SyncKeyringError.trustedKeyUnavailable, "\(name)") { try await operation() }
        }
        _ = try await fixture.keyring.currentKeyID(vaultID: fixture.personal)
        await fixture.store.setFailing(false)
        #expect(try await fixture.keyring.currentKeyID(vaultID: fixture.work) == fixture.workKey)
    }

    /// Review K1-3: a `lock()` that lands while a keyed operation waits (here, on the marker read: the operation's one
    /// real suspension once markers are loaded is the first call of a session) wins, as at every other suspension of
    /// the session (§7.6): the keys are read again after it, and the operation throws `locked`.
    @Test("a lock that lands while a keyed operation waits on the store wins: the operation throws locked")
    func lockDuringOperation() async throws {
        for index in 0..<4 {
            let fixture = try await UnreadMarkers.make()
            let (name, operation) = fixture.operations()[index]
            let session = fixture.vault.session
            await fixture.store.onNextDirectoryRead { await session.lock() }
            await #expect(throws: SyncKeyringError.locked, "\(name)") { try await operation() }
            #expect(await session.keys == nil, "\(name)")
        }
    }

    /// Merge gate r2 on PR #25, finding 5: `currentKeyID` reads the account's directory for a vault other than the
    /// Personal one (r1's finding 2), and a `lock()` that lands during that read wins as at every other suspension
    /// (§7.6, `bandKeys`' rule): with the vault unlisted, the operation throws `locked`, not the
    /// `trustedKeyUnavailable` of the listing it read. Without the lock the same unlisted vault is
    /// `trustedKeyUnavailable`, so the hook rides the listing check.
    @Test("a lock that lands while currentKeyID reads the directory for an unlisted vault wins: locked")
    func lockDuringDirectoryCheck() async throws {
        let fixture = try await UnreadMarkers.make()
        let session = fixture.vault.session
        // Markers and sharing state loaded, so the directory check is the operation's only read of the directory.
        #expect(try await fixture.keyring.currentKeyID(vaultID: fixture.work) == fixture.workKey)
        try await fixture.store.commit(
            StoreChange(deletions: [RecordKey(recordID: fixture.work, kind: .vaultDirectory)]))
        await #expect(throws: SyncKeyringError.trustedKeyUnavailable) {
            _ = try await fixture.keyring.currentKeyID(vaultID: fixture.work)
        }
        await fixture.store.onNextDirectoryRead { await session.lock() }
        await #expect(throws: SyncKeyringError.locked) {
            _ = try await fixture.keyring.currentKeyID(vaultID: fixture.work)
        }
        #expect(await session.keys == nil)
    }

    /// Merge gate r3 on PR #25, finding 1: a `lock()` that lands while `currentKeyID` reads the directory wins whatever
    /// the read then answers, an error included (§7.6, §7.11): a store error of a type the port does not name, which
    /// is otherwise `SyncKeyringError.other`, a stop, is `locked`. Until r3 only `trustedKeyUnavailable` read the keys
    /// again, and the pass was reported `stoppedBy == .other` with the session locked. A `StorageFailure` stays itself,
    /// lock or not: it stops the sync (the engine's `isFatal`, which it asks first). The threat is none: a lock (the
    /// person, or auto-lock) racing a sync, reported wrongly.
    @Test("a lock that lands while currentKeyID's directory read fails wins: locked; a storage failure stays fatal")
    func lockDuringFailedDirectoryCheck() async throws {
        do {
            let fixture = try await UnreadMarkers.make()
            let session = fixture.vault.session
            // Markers and sharing state loaded, so the next directory read is the listing check.
            #expect(try await fixture.keyring.currentKeyID(vaultID: fixture.work) == fixture.workKey)
            await fixture.store.onNextDirectoryRead({}, thenThrowing: DirectoryReadStore.Unreadable())
            await #expect(throws: SyncKeyringError.other) {
                _ = try await fixture.keyring.currentKeyID(vaultID: fixture.work)
            }
            #expect(await session.keys != nil)
            await fixture.store.onNextDirectoryRead(
                { await session.lock() }, thenThrowing: DirectoryReadStore.Unreadable())
            await #expect(throws: SyncKeyringError.locked) {
                _ = try await fixture.keyring.currentKeyID(vaultID: fixture.work)
            }
            #expect(await session.keys == nil)
        }
        do {
            let fixture = try await UnreadMarkers.make()
            let session = fixture.vault.session
            let failure = RecordStoreError.malformedRow("vault directory")
            #expect(try await fixture.keyring.currentKeyID(vaultID: fixture.work) == fixture.workKey)
            await fixture.store.onNextDirectoryRead({}, thenThrowing: failure)
            await #expect(throws: failure) { _ = try await fixture.keyring.currentKeyID(vaultID: fixture.work) }
            #expect(await session.keys != nil)
            await fixture.store.onNextDirectoryRead({ await session.lock() }, thenThrowing: failure)
            await #expect(throws: failure, "fatal, lock or not") {
                _ = try await fixture.keyring.currentKeyID(vaultID: fixture.work)
            }
            #expect(await session.keys == nil)
        }
    }

    /// Merge gate r3 on PR #25, finding 1, at the shared-vault check every keyed operation makes first (`bandKeys`): a
    /// `lock()` that lands while it reads the account's markers wins over the answer the check then gives from what
    /// was loaded before the lock (`lock()` clears neither the markers nor the sharing state). Here the sharing state
    /// lists Work (for bands, listed is shared), so the answer is `notPermitted`; with the lock it is `locked`. Until
    /// r3 only `trustedKeyUnavailable` read the keys again. The threat is none: a lock racing a sync, reported wrongly.
    @Test("a lock that lands during the shared-vault check wins over the check's own refusal: locked")
    func lockDuringSharingCheckThatRefuses() async throws {
        for index in 0..<4 {
            let state = InMemorySharingStateStore()
            let fixture = try await UnreadMarkers.make(sharing: state, loadingState: false)
            let session = fixture.vault.session
            await state.setValue([1, 2, 3], for: .ledger, vaultID: fixture.work)
            await session.loadSharedVaultsIfNeeded()
            #expect(await session.sharing.loaded)
            #expect(await session.sharing.listedVaults.contains(fixture.work))
            let (name, operation) = fixture.operations()[index]
            await session.forgetSharedMarkersForTesting()
            await #expect(throws: SyncKeyringError.notPermitted(fixture.work), "\(name)") { try await operation() }
            await session.forgetSharedMarkersForTesting()
            await fixture.store.onNextDirectoryRead { await session.lock() }
            await #expect(throws: SyncKeyringError.locked, "\(name)") { try await operation() }
            #expect(await session.keys == nil, "\(name)")
        }
    }

    /// Merge gate r3 on PR #25, finding 1, at `signBand`'s last suspension: the device key's signature, which the
    /// account key's precedes. A `lock()` that lands while the device key signs is `locked`, whether the device key
    /// then signed or answered that it is missing (otherwise `untrustedAuthor`), as §7.11 says of every key operation:
    /// the keys are read after its last suspension. Until r3 the signature came back, or `untrustedAuthor`. No key is
    /// touched after the lock either way; the report is what changes. The threat is none: a lock racing a publish.
    @Test("a lock that lands while signBand waits on the device key wins, whatever the device key answered: locked")
    func lockDuringDeviceSignature() async throws {
        let deviceKeys = SignHookDeviceKeys()
        let vault = TestVault(deviceKeys: deviceKeys)
        try await vault.createAccount()
        let session = vault.session
        let vaultID = try #require(await session.personalVaultID)
        let deviceID = try #require(await session.account?.deviceID)
        let keyring = VaultBandKeyring(session: session)
        let location = BandLocation(vaultID: vaultID, device: deviceID, index: 3)
        let message = BandObject.signedMessage(name: location.name, envelope: [1, 2, 3])

        // The device key's own answer, with no lock.
        await deviceKeys.onNextSign({}, thenThrowing: DeviceKeyError.keyMissing)
        await #expect(throws: SyncKeyringError.untrustedAuthor(deviceID)) {
            _ = try await keyring.signBand(message, author: deviceID)
        }
        // A lock while the device key signs: locked, whether it then signed...
        await deviceKeys.onNextSign({ await session.lock() })
        await #expect(throws: SyncKeyringError.locked) { _ = try await keyring.signBand(message, author: deviceID) }
        #expect(await session.keys == nil)
        // ...or answered that the key is missing.
        try await session.unlock(password: TestVault.password)
        await deviceKeys.onNextSign({ await session.lock() }, thenThrowing: DeviceKeyError.keyMissing)
        await #expect(throws: SyncKeyringError.locked) { _ = try await keyring.signBand(message, author: deviceID) }
        #expect(await session.keys == nil)
        // Unlocked and left alone, the band is signed and verifies.
        try await session.unlock(password: TestVault.password)
        let signature = try await keyring.signBand(message, author: deviceID)
        try await keyring.verifyBand(signature, over: message, author: deviceID, vaultID: vaultID)
    }

    /// A band is signed as one device ID, which is asked before the signature and again after it (§7.11, rule 7): this
    /// installation may be given another ID while its key signs, with no lock. What the old ID's key then answered is
    /// not handed out, or a band would be written that no device will ever write again.
    @Test("a registration that lands while signBand waits on the device key: the old ID's signature is not handed out")
    func registrationDuringDeviceSignature() async throws {
        let deviceKeys = SignHookDeviceKeys()
        let vault = TestVault(deviceKeys: deviceKeys)
        try await vault.createAccount()
        let session = vault.session
        let vaultID = try #require(await session.personalVaultID)
        let before = try #require(await session.account?.deviceID)
        let epoch = await session.lockEpoch
        let keyring = await VaultBandKeyring(session: session).bound()
        func message(_ device: UUID) -> [UInt8] {
            BandObject.signedMessage(
                name: BandLocation(vaultID: vaultID, device: device, index: 3).name, envelope: [1, 2, 3])
        }
        let accountID = try #require(await session.account?.accountID)
        // The key has signed when it goes, and the ID with it.
        await deviceKeys.onNextSign {
            do {
                try await deviceKeys.delete(accountID: accountID)
                try await session.registerInPlace()
            } catch { Issue.record(error) }
        }
        await #expect(throws: SyncKeyringError.untrustedAuthor(before)) {
            _ = try await keyring.signBand(message(before), author: before)
        }
        let after = try #require(await session.account?.deviceID)
        #expect(before != after, "no registration landed: nothing is tested")
        #expect(await session.lockEpoch == epoch)
        // The same pass may go on as nobody but the device there is now.
        await #expect(throws: SyncKeyringError.untrustedAuthor(before)) {
            _ = try await keyring.signBand(message(before), author: before)
        }
        let signature = try await keyring.signBand(message(after), author: after)
        try await keyring.verifyBand(signature, over: message(after), author: after, vaultID: vaultID)
    }

    /// A pass's keyring is bound to the unlock the pass began with (§7.11, rule 7): what the pass read, decided and is
    /// about to sign was read under that unlock, and after a lock and an unlock there are keys again for it. The lock
    /// and the unlock fall where each operation waits, one place after another; a keyring bound afterwards works.
    @Test(
        "a lock and an unlock while a bound operation waits, at each place it waits: locked, and so is every later one")
    func lockAndUnlockWhileBound() async throws {
        func relock(_ session: VaultSession) -> @Sendable () async -> Void {
            {
                await session.lock()
                try? await session.unlock(password: TestVault.password)
            }
        }
        // The shared-vault check, which each operation makes first.
        for index in 0..<4 {
            let fixture = try await UnreadMarkers.make()
            let session = fixture.vault.session
            let bound = await fixture.keyring.bound()
            let (name, operation) = fixture.operations(of: bound)[index]
            await fixture.store.onNextDirectoryRead(relock(session))
            await #expect(throws: SyncKeyringError.locked, "\(name)") { try await operation() }
            #expect(await session.keys != nil, "\(name)")
            for (later, operation) in fixture.operations(of: bound) {
                await #expect(throws: SyncKeyringError.locked, "\(later)") { try await operation() }
            }
            let again = await fixture.keyring.bound()
            #expect(try await again.currentKeyID(vaultID: fixture.work) == fixture.workKey)
        }
        // The directory read of `currentKeyID`, whether it answers or fails.
        for failure in [nil, DirectoryReadStore.Unreadable()] {
            let fixture = try await UnreadMarkers.make()
            let bound = await fixture.keyring.bound()
            #expect(try await bound.currentKeyID(vaultID: fixture.work) == fixture.workKey)
            await fixture.store.onNextDirectoryRead(relock(fixture.vault.session), thenThrowing: failure)
            await #expect(throws: SyncKeyringError.locked) {
                _ = try await bound.currentKeyID(vaultID: fixture.work)
            }
        }
        // The device key's signature, whether it signs or is missing.
        for failure in [nil, DeviceKeyError.keyMissing] {
            let deviceKeys = SignHookDeviceKeys()
            let vault = TestVault(deviceKeys: deviceKeys)
            try await vault.createAccount()
            let vaultID = try #require(await vault.session.personalVaultID)
            let deviceID = try #require(await vault.session.account?.deviceID)
            let bound = await VaultBandKeyring(session: vault.session).bound()
            let location = BandLocation(vaultID: vaultID, device: deviceID, index: 3)
            let message = BandObject.signedMessage(name: location.name, envelope: [1, 2, 3])
            _ = try await bound.signBand(message, author: deviceID)
            await deviceKeys.onNextSign(relock(vault.session), thenThrowing: failure)
            await #expect(throws: SyncKeyringError.locked) {
                _ = try await bound.signBand(message, author: deviceID)
            }
            #expect(await vault.session.keys != nil)
        }
    }

    /// Review K2-2: a session that has not configured sharing cannot read the sharing state, so with the markers
    /// deleted (A8) it could not tell an owner's shared vault that never rotated from a private one. Every vault but
    /// the Personal one is deferred until sharing is configured and its state loaded, never taken for private.
    @Test("until sharing is configured, every band operation on a vault but the Personal one is deferred")
    func sharingNotConfigured() async throws {
        let fixture = try await UnreadMarkers.make(sharing: nil)
        for (name, operation) in fixture.operations() {
            await #expect(throws: SyncKeyringError.trustedKeyUnavailable, "\(name)") { try await operation() }
        }
        let location = BandLocation(vaultID: fixture.work, device: fixture.deviceID, index: 0)
        let message = BandObject.signedMessage(name: location.name, envelope: [1, 2, 3])
        await #expect(throws: SyncKeyringError.trustedKeyUnavailable) {
            try await fixture.keyring.verifyBand([0], over: message, author: fixture.deviceID, vaultID: fixture.work)
        }
        // Who counts is not known, and is never answered as "nobody": that would take every device for lost (§7.11,
        // rule 3).
        await #expect(throws: SyncKeyringError.trustedKeyUnavailable) {
            try await fixture.keyring.trustedAuthors(vaultID: fixture.work)
        }
        // The markers were read meanwhile: what is missing is the sharing state alone.
        #expect(await fixture.vault.session.sharing.markersLoaded)
        // The Personal vault is never shared, configured or not.
        _ = try await fixture.keyring.currentKeyID(vaultID: fixture.personal)
        await BandKeyringPair.configureSharing(fixture.vault.session)
        #expect(try await fixture.keyring.currentKeyID(vaultID: fixture.work) == fixture.workKey)
        #expect(try await fixture.keyring.trustedAuthors(vaultID: fixture.work).devices[fixture.deviceID] != nil)
    }

    /// A `lock()` that lands while a keyed operation waits on the sharing state's listing wins as well (§7.6): the load
    /// it interrupted leaves the state unloaded, and the operation says `locked`, not the `trustedKeyUnavailable` of an
    /// unloaded state.
    @Test("a lock that lands while a keyed operation waits on the sharing state wins: the operation throws locked")
    func lockDuringStateLoad() async throws {
        for index in 0..<4 {
            let state = ProbedSharingState()
            let fixture = try await UnreadMarkers.make(sharing: state, loadingState: false)
            let (name, operation) = fixture.operations()[index]
            let session = fixture.vault.session
            #expect(!(await session.sharing.loaded), "\(name)")
            let before = await state.listings
            await state.onNextListing { await session.lock() }
            await #expect(throws: SyncKeyringError.locked, "\(name)") { try await operation() }
            #expect(await state.listings == before + 1, "\(name)")
            #expect(await session.keys == nil, "\(name)")
        }
    }

    /// Review K2-3: a sharing state that cannot be read is not read again by every band operation (one is made
    /// per band), only once per `bandSharingRetryInterval`. Every answer meanwhile is `trustedKeyUnavailable`,
    /// as for the read that failed: the vault is never taken for private.
    @Test("a sharing state that cannot be read is read again at most once per interval, and deferred meanwhile")
    func failedStateLoadIsRateLimited() async throws {
        let state = ProbedSharingState()
        let fixture = try await UnreadMarkers.make(sharing: state, loadingState: false)
        let (keyring, work) = (fixture.keyring, fixture.work)
        let asked = { _ = try await keyring.currentKeyID(vaultID: work) }
        await state.setFailing(true)
        let start = await state.listings
        for _ in 0..<5 {
            await #expect(throws: SyncKeyringError.trustedKeyUnavailable) { try await asked() }
        }
        #expect(await state.listings == start + 1, "one read for five operations")
        // Readable again, but within the interval: still deferred, and not read.
        await state.setFailing(false)
        await fixture.vault.clock.advance(by: VaultSession.bandSharingRetryInterval - 1)
        await #expect(throws: SyncKeyringError.trustedKeyUnavailable) { try await asked() }
        #expect(await state.listings == start + 1)
        // Once the interval has passed it is read again, and the vault is the account's own.
        await fixture.vault.clock.advance(by: 1)
        try await asked()
        #expect(await state.listings == start + 2)
    }

    /// Review K2-3: what moves the record of a failed read aside, each of which is read again at once: a lock and an
    /// unlock, a clock set back, sharing configured again, and a pin made (a new load generation).
    @Test("a failed sharing-state read is tried again at once after a relock, a clock set back, or a new configuration")
    func failedStateLoadRetried() async throws {
        let state = ProbedSharingState()
        let fixture = try await UnreadMarkers.make(sharing: state, loadingState: false)
        let (keyring, work) = (fixture.keyring, fixture.work)
        let session = fixture.vault.session
        await state.setFailing(true)
        /// How many times one band operation read the state; it is deferred whether or not it read it.
        func reads() async -> Int {
            let before = await state.listings
            await #expect(throws: SyncKeyringError.trustedKeyUnavailable) {
                _ = try await keyring.currentKeyID(vaultID: work)
            }
            return await state.listings - before
        }
        #expect(await reads() == 1)
        #expect(await reads() == 0)
        await session.lock()
        try await session.unlock(password: TestVault.password)
        #expect(await reads() == 1, "a new lock epoch")
        #expect(await reads() == 0)
        await fixture.vault.clock.advance(by: -1)
        #expect(await reads() == 1, "the clock set back")
        #expect(await reads() == 0)
        await BandKeyringPair.configureSharing(session, state: state)
        #expect(await reads() == 1, "sharing configured again")
        #expect(await reads() == 0)
        await session.retryUnrestoredVaults()
        #expect(await reads() == 1, "a new load generation")
        #expect(await reads() == 0)
    }

    static func settings(_ state: any SharingStateStore) -> SharingSettings {
        SharingSettings(state: state, contacts: InMemoryVerifiedContactStore(), directory: InMemoryKeyBundleDirectory())
    }

    /// Review K3-1: sharing configured again while a load of the earlier configuration's store is in flight. The
    /// earlier load settles nothing for the new configuration: it does not mark the state loaded, so the new store is
    /// read before any vault is served, and a vault it lists (Work, by a `.ledger` row: for bands, listed is shared)
    /// is refused. Before the fix the earlier store's load set `loaded`, and Work was served as private.
    @Test("a load of the earlier store in flight when sharing is configured again settles nothing for the new store")
    func reconfiguredDuringLoad() async throws {
        let old = ProbedSharingState()
        let fixture = try await UnreadMarkers.make(sharing: old, loadingState: false)
        let session = fixture.vault.session
        let new = ProbedSharingState()
        await new.base.setValue([1, 2, 3], for: .ledger, vaultID: fixture.work)
        await old.onNextListing { await session.configureSharing(Self.settings(new)) }
        await #expect(throws: SyncKeyringError.trustedKeyUnavailable) {
            try await fixture.keyring.currentKeyID(vaultID: fixture.work)
        }
        let loadedEarly = await session.sharing.loaded
        let recorded = await session.sharing.bandLoadFailure != nil
        #expect(await new.listings == 0 && !loadedEarly)
        #expect(!recorded, "the earlier store's load records nothing")
        await #expect(throws: SyncKeyringError.notPermitted(fixture.work)) {
            try await fixture.keyring.currentKeyID(vaultID: fixture.work)
        }
        let loaded = await session.sharing.loaded
        #expect(await new.listings == 1 && loaded)
    }

    /// Review K3-1, the back-off: the earlier store cannot be read, the new one can. Its failure is not recorded for
    /// the new configuration, which §7.11 says retries at once: the next band operation reads the new store, and the
    /// vault (private there) is served. Before the fix the new store was not read for `bandSharingRetryInterval`.
    @Test("a failed load of the earlier store in flight when sharing is configured again does not back off the new one")
    func reconfiguredDuringFailedLoad() async throws {
        let old = ProbedSharingState()
        let fixture = try await UnreadMarkers.make(sharing: old, loadingState: false)
        let session = fixture.vault.session
        await old.setFailing(true)
        let new = ProbedSharingState()
        await old.onNextListing { await session.configureSharing(Self.settings(new)) }
        await #expect(throws: SyncKeyringError.trustedKeyUnavailable) {
            try await fixture.keyring.currentKeyID(vaultID: fixture.work)
        }
        #expect(try await fixture.keyring.currentKeyID(vaultID: fixture.work) == fixture.workKey)
        #expect(await new.listings == 1)
    }

    /// Review K3-1: a failure is recorded only for the configuration whose load failed. Here the new store's load
    /// fails and is recorded while the earlier store's load is still in flight; the earlier load then fails too, and
    /// must not replace that record with its own, which would match no later call and let every band operation read the
    /// new store again within the interval.
    @Test("a failed load of the earlier store does not replace the new store's failure record")
    func staleFailureKeepsNewRecord() async throws {
        let old = ProbedSharingState()
        let fixture = try await UnreadMarkers.make(sharing: old, loadingState: false)
        let session = fixture.vault.session
        let (keyring, work) = (fixture.keyring, fixture.work)
        await old.setFailing(true)
        let new = ProbedSharingState()
        await new.setFailing(true)
        await old.onNextListing {
            await session.configureSharing(Self.settings(new))
            _ = try? await keyring.currentKeyID(vaultID: work)
        }
        await #expect(throws: SyncKeyringError.trustedKeyUnavailable) {
            try await keyring.currentKeyID(vaultID: work)
        }
        #expect(await new.listings == 1)
        await #expect(throws: SyncKeyringError.trustedKeyUnavailable) {
            try await keyring.currentKeyID(vaultID: work)
        }
        #expect(await new.listings == 1, "within the interval the new store is not read again")
    }

    /// Review K1-3: the registry is not what moves here; a rotation of a shared vault's key adds a key wrap, and that
    /// alone moves the epoch (whether a vault is shared does not enter it).
    @Test("the verification epoch moves when a key wrap is added for the vault")
    func verificationEpochKeyWraps() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, _) = try await household.household(roles: [.readWrite])
        let keyring = VaultBandKeyring(session: owner.session)
        let account = try #require(await owner.session.account)
        let registry = try await owner.session.registry(account).state.heads
        let wraps = try await owner.vault.store.records(in: vaultID, kind: .vaultKeyWrap).count
        let before = try await keyring.verificationEpoch(vaultID: vaultID)
        _ = try await owner.session.rotateVaultKey(vaultID)
        #expect(try await owner.vault.store.records(in: vaultID, kind: .vaultKeyWrap).count == wraps + 1)
        #expect(try await owner.session.registry(account).state.heads == registry, "the registry did not move")
        #expect(try await keyring.verificationEpoch(vaultID: vaultID) != before)
    }

    /// Review K1-3: every part of the epoch's documented encoding, rebuilt here from the registry as evaluated and the
    /// store's rows. A revocation moves the registry's heads as well as its revoked list, and a key wrap comes with no
    /// registry change, so only this shows the revoked IDs are in the epoch at all. Since PR #24's merge-gate round 3
    /// (item 12 of its merge checklist), the keyring's own refusal inputs follow the key wraps, rebuilt here from the
    /// constants themselves, and the label is v3.
    @Test("the verification epoch is the documented encoding of the registry, the key wraps and the refusal inputs")
    func verificationEpochEncoding() async throws {
        let pair = try await BandKeyringPair.make()
        try await pair.a.session.revokeDevice(
            BandKeyringPair.deviceB, password: .keepPassword(current: TestVault.password))
        let account = try #require(await pair.a.session.account)
        let state = try await pair.a.session.registry(account).state
        #expect(state.revoked.keys.contains(BandKeyringPair.deviceB))
        let wraps = try await pair.a.store.records(in: pair.vaultID, kind: .vaultKeyWrap).map(\.recordID)
        #expect(!wraps.isEmpty)
        func count(_ n: Int) -> [UInt8] {
            [UInt8(n >> 24 & 0xFF), UInt8(n >> 16 & 0xFF), UInt8(n >> 8 & 0xFF), UInt8(n & 0xFF)]
        }
        func ordered(_ parts: [[UInt8]]) -> [UInt8] {
            parts.sorted { $0.lexicographicallyPrecedes($1) }.flatMap { $0 }
        }
        var message = Array("WW-sync-band-epoch-v3".utf8) + pair.vaultID.byteArray
        message += [1] + state.genesis.bytes + state.credential.id.bytes
        message += count(state.heads.count) + ordered(state.heads.map(\.bytes))
        message += count(state.devices.count)
        message += ordered(
            state.devices.values.map {
                $0.id.byteArray + [$0.key.algorithm.rawValue, UInt8($0.key.rawRepresentation.count)]
                    + $0.key.rawRepresentation
            })
        message += count(state.revoked.count) + ordered(state.revoked.keys.map(\.byteArray))
        message += count(wraps.count) + ordered(wraps.map(\.byteArray))
        let inputs = [DualSignature.version, SignatureDomain.syncBand.rawValue] + count(64) + count(128)
        message += count(inputs.count) + inputs
        let epoch = try await pair.keyringA.verificationEpoch(vaultID: pair.vaultID)
        #expect(epoch == ObjectDigest(hashing: message).bytes)
    }

    /// Merge gate r3 on PR #24, item 12 of its merge checklist, at the production keyring. The threat is none: an
    /// honest upgrade among the account's devices (a reader older than the writer). The band engine remembers a band
    /// refused for its bytes until its token or its refusal epoch moves, and takes the keyring's `authenticationFailed`
    /// and `untrustedAuthor` for the bytes. Those depend on values of the keyring's own (what `DualSignature.decode`
    /// accepts, the band signature domain), so a later build that moved one, say a longer device signature let through,
    /// left a band refused under the old value unread after the upgrade, until its writer wrote it again, and never
    /// once the writer was revoked. Now each input moves the keyring's epoch: every variant encodes to bytes of its
    /// own, and the epoch over the same registry and key wraps differs under each.
    @Test("each of the band keyring's refusal inputs moves its verification epoch")
    func keyringRefusalInputsMoveTheEpoch() async throws {
        let pair = try await BandKeyringPair.make()
        let base = BandKeyringRefusalInputs()
        var variants: [BandKeyringRefusalInputs] = [base]
        func vary(_ change: (inout BandKeyringRefusalInputs) -> Void) {
            var inputs = base
            change(&inputs)
            variants.append(inputs)
        }
        vary { $0.dualSignatureVersion += 1 }
        vary { $0.accountSignatureLength += 1 }
        vary { $0.maximumDeviceSignatureLength += 1 }
        vary { $0.signatureDomain = SignatureDomain.logSegment.rawValue }
        // The same number under the other length.
        vary {
            ($0.accountSignatureLength, $0.maximumDeviceSignatureLength) =
                ($0.maximumDeviceSignatureLength, $0.accountSignatureLength)
        }
        #expect(Set(variants).count == variants.count, "two variants are the same inputs")
        #expect(Set(variants.map(\.bytes)).count == variants.count, "an input does not move the bytes")
        let session = pair.a.session
        var epochs: Set<[UInt8]> = []
        for inputs in variants {
            epochs.insert(try await session.bandVerificationEpoch(vaultID: pair.vaultID, inputs: inputs))
        }
        #expect(epochs.count == variants.count, "an input does not move the epoch")
        #expect(
            try await pair.keyringA.verificationEpoch(vaultID: pair.vaultID)
                == (try await session.bandVerificationEpoch(vaultID: pair.vaultID, inputs: base)),
            "the keyring's epoch is over the build's inputs")
    }

    /// Merge gate r3 on PR #24, item 12, the other half: the inputs are the values the keyring's checks enforce, read
    /// from the same constants, not copies beside them. A dual signature one byte over the device bound, or of the next
    /// version, or with no device signature at all, is refused by `DualSignature.decode`, and one at the bound is read;
    /// and a band signed under another domain is refused by `verifyBand`.
    @Test("the band keyring's refusal inputs are the values its checks enforce")
    func keyringRefusalInputsAreTheValuesEnforced() async throws {
        let inputs = BandKeyringRefusalInputs()
        #expect(inputs.dualSignatureVersion == DualSignature.version)
        #expect(inputs.signatureDomain == SignatureDomain.syncBand.rawValue)
        let account = [UInt8](repeating: 1, count: inputs.accountSignatureLength)
        let atBound =
            [inputs.dualSignatureVersion] + account
            + [UInt8](repeating: 2, count: inputs.maximumDeviceSignatureLength)
        let decoded = try #require(DualSignature.decode(atBound))
        #expect(decoded.account == account && decoded.device.count == inputs.maximumDeviceSignatureLength)
        #expect(DualSignature.decode(atBound + [2]) == nil, "one byte over the device bound")
        #expect(DualSignature.decode([inputs.dualSignatureVersion] + account) == nil, "no device signature")
        #expect(DualSignature.decode([inputs.dualSignatureVersion &+ 1] + Array(atBound.dropFirst())) == nil)

        let pair = try await BandKeyringPair.make()
        let band = try await pair.bandOfB()
        try await pair.keyringA.verifyBand(
            band.signature, over: band.message, author: BandKeyringPair.deviceB, vaultID: pair.vaultID)
        let accountB = try #require(await pair.b.session.account)
        let keys = try #require(await pair.b.session.keys)
        let other = try await pair.b.session.dualSignature(
            band.message, domain: .logSegment, keys: keys, account: accountB)
        await #expect(throws: SyncKeyringError.authenticationFailed) {
            try await pair.keyringA.verifyBand(
                other, over: band.message, author: BandKeyringPair.deviceB, vaultID: pair.vaultID)
        }
    }

    @Test("a shared vault is refused by name for every band operation; another own vault is not")
    func sharedVaultRefused() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, _) = try await household.household(roles: [.readWrite])
        let keyring = VaultBandKeyring(session: owner.session)
        await #expect(throws: SyncKeyringError.notPermitted(vaultID)) {
            try await keyring.currentKeyID(vaultID: vaultID)
        }
        let deviceID = try #require(await owner.session.account?.deviceID)
        let location = BandLocation(vaultID: vaultID, device: deviceID, index: 0)
        let keyID = try #require(await owner.session.keys?.vaultKeys.values.first { $0.vaultID == vaultID }?.key.keyID)
        let context = location.envelopeContext(keyID: keyID, bandCount: 32, counter: 1)
        await #expect(throws: SyncKeyringError.notPermitted(vaultID)) {
            try await keyring.sealBand([1, 2, 3], context: context)
        }
        await #expect(throws: SyncKeyringError.notPermitted(vaultID)) {
            try await keyring.openBand([1, 2, 3], context: context)
        }
        let message = BandObject.signedMessage(name: location.name, envelope: [1, 2, 3])
        await #expect(throws: SyncKeyringError.notPermitted(vaultID)) {
            try await keyring.signBand(message, author: deviceID)
        }
        await #expect(throws: SyncKeyringError.notPermitted(vaultID)) {
            try await keyring.verifyBand([0], over: message, author: deviceID, vaultID: vaultID)
        }
        await #expect(throws: SyncKeyringError.notPermitted(vaultID)) {
            try await keyring.trustedAuthors(vaultID: vaultID)
        }
        let own = try await owner.session.createVault(name: "Own").id
        _ = try await keyring.currentKeyID(vaultID: own)
    }
}

extension VaultSession {
    /// Gives this installation another device ID, as a sync does for one whose key is gone.
    fileprivate func registerInPlace() async throws {
        let account = try #require(try await store.loadAccount())
        try await registerThisDevice(account: account, keys: try requireKeys(), asNewDevice: true)
    }
}
