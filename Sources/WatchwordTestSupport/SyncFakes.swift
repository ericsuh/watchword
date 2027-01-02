import Foundation
import WatchwordEnvelope
import WatchwordKit
import WatchwordModel
import WatchwordStore
import WatchwordSync

/// A keyed checksum for the sync fakes: every byte of key and message changes the result, so tampering is caught in
/// tests the way AES-GCM and Ed25519 catch it in production. It is **not** cryptography — it exists so the whole sync
/// engine runs under `swift test` on Linux, where CryptoKit does not (docs/03-implementation-plan.md, rule 3). The
/// production adapters are milestone 3's Mac half.
public enum FakeMAC {
    public static func tag(key: [UInt8], message: [UInt8], length: Int = 16) -> [UInt8] {
        var output: [UInt8] = []
        var lane: UInt64 = 0
        while output.count < length {
            var state: UInt64 = 0xCBF2_9CE4_8422_2325 ^ (lane &* 0x9E37_79B9_7F4A_7C15)
            let input = key + [0xFF] + message
            var index = 0
            while index < input.count {
                state = mix((state ^ UInt64(input[index])) &* 0x0000_0100_0000_01B3)
                index += 1
            }
            state = mix(state ^ UInt64(message.count))
            output += (0..<8).map { UInt8(truncatingIfNeeded: state >> (8 * $0)) }
            lane += 1
        }
        return Array(output.prefix(length))
    }

    static func mix(_ value: UInt64) -> UInt64 {
        var z = value &+ 0x9E37_79B9_7F4A_7C15
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

/// Envelope sealing for the fakes: a real `EnvelopeHeader` and `Envelope.parse` (so every context check is the
/// production one), with the AEAD replaced by a keystream and a `FakeMAC` tag over the whole header and ciphertext.
public enum FakeCipher {
    public static func seal(_ plaintext: [UInt8], context: EnvelopeContext, key: [UInt8], nonce: [UInt8]) throws
        -> [UInt8]
    {
        let header = try EnvelopeHeader(
            kind: context.kind, keyID: context.keyID, nonce: nonce, aad: context.canonicalAAD())
        let ciphertext = masked(plaintext, key: key, nonce: nonce)
        let tag = FakeMAC.tag(key: key, message: header.serialized() + ciphertext)
        return try Envelope(header: header, ciphertext: ciphertext + tag).serialized()
    }

    public static func open(_ bytes: [UInt8], context: EnvelopeContext, key: [UInt8], maximumLength: Int) throws
        -> [UInt8]
    {
        let envelope = try Envelope.parse(bytes, expecting: context, maximumLength: maximumLength)
        let split = envelope.ciphertext.count - Envelope.tagLength
        let ciphertext = Array(envelope.ciphertext[..<split])
        guard
            FakeMAC.tag(key: key, message: envelope.authenticatedData + ciphertext)
                == Array(envelope.ciphertext[split...])
        else { throw SyncKeyringError.authenticationFailed }
        return masked(ciphertext, key: key, nonce: envelope.header.nonce)
    }

    /// `bytes` under the keystream of `key` and `nonce`; the same call takes it off again. One loop over the array in
    /// place: the suites run this unoptimised, over every byte of every band, and it is most of what they cost.
    static func masked(_ bytes: [UInt8], key: [UInt8], nonce: [UInt8]) -> [UInt8] {
        var generator = SeededGenerator(
            seed: FakeMAC.tag(key: key, message: nonce, length: 8).enumerated().reduce(0) {
                $0 | UInt64($1.element) << (8 * UInt64($1.offset))
            })
        var masked = bytes
        var word: UInt64 = 0
        var index = 0
        while index < masked.count {
            if index & 7 == 0 { word = generator.next() }
            masked[index] ^= UInt8(truncatingIfNeeded: word >> (8 * UInt64(index & 7)))
            index += 1
        }
        return masked
    }
}

/// The keys one account's devices share in the fakes: vault keys, and the directory of devices trusted to sign.
public actor FakeAccountKeys {
    private var vaultKeys: [UUID: [UUID: [UInt8]]] = [:]
    private var currentKey: [UUID: UUID] = [:]
    private var deviceSecrets: [UUID: [UInt8]] = [:]
    private var retired: Set<UUID> = []
    /// The account of each device that is not `ownAccount`'s (a shared vault's other members).
    private var accounts: [UUID: UUID] = [:]
    private var unreadAccounts: Set<UUID> = []
    private var disputedAccounts: Set<UUID> = []
    private var generator: SeededGenerator

    public init(seed: UInt64 = 1) {
        generator = SeededGenerator(seed: seed)
    }

    /// Creates a vault key and makes it the vault's current key.
    @discardableResult
    public func addVaultKey(vaultID: UUID) -> UUID {
        let keyID = randomUUID()
        vaultKeys[vaultID, default: [:]][keyID] = randomBytes(32)
        currentKey[vaultID] = keyID
        return keyID
    }

    /// Makes a key the vault already has its current one: what a device that has not heard of a later key goes by.
    public func useVaultKey(_ keyID: UUID, vaultID: UUID) {
        precondition(vaultKeys[vaultID]?[keyID] != nil, "a key of the vault")
        currentKey[vaultID] = keyID
    }

    /// Enrols a device: it can sign, and its signatures verify.
    public func trust(device: UUID) {
        if deviceSecrets[device] == nil { deviceSecrets[device] = randomBytes(32) }
    }

    /// Removes a device from the directory; its signatures stop verifying.
    public func revoke(device: UUID) {
        deviceSecrets[device] = nil
    }

    /// Revokes a device as the device registry does (docs/02-architecture.md §7.8): its signatures stop verifying,
    /// and every keyring reports it as retired, so engines stop reading and waiting for its stream.
    public func retire(device: UUID) {
        deviceSecrets[device] = nil
        retired.insert(device)
    }

    /// The account of every device a test gives none of its own.
    public static let ownAccount = UUID(uuidString: "ACC00000-0000-4000-8000-000000000001")!

    /// Enrols a device of another account, whose bands count as its own account's (`BandTrust`).
    public func trust(device: UUID, account: UUID) {
        trust(device: device)
        accounts[device] = account
    }

    /// The accounts whose device lists cannot be read from now on (`BandTrust.unread`): their devices do not count.
    public func setUnread(accounts: Set<UUID>) {
        unreadAccounts = accounts
    }

    /// The accounts whose device lists disagree from now on (`BandTrust.disputed`). Their devices count as before,
    /// unless the test also takes one away.
    public func setDisputed(accounts: Set<UUID>) {
        disputedAccounts = accounts
    }

    /// Whose bands count now.
    func bandTrust() -> BandTrust {
        let devices = deviceSecrets.keys.map { ($0, accounts[$0] ?? Self.ownAccount) }
        return BandTrust(
            devices: Dictionary(uniqueKeysWithValues: devices.filter { !unreadAccounts.contains($0.1) }),
            unread: unreadAccounts, disputed: disputedAccounts)
    }

    func retiredDevices() -> Set<UUID> {
        retired
    }

    /// The IDs of every key of `vaultID`.
    func keyIDs(vaultID: UUID) -> Set<UUID> {
        Set(vaultKeys[vaultID].map { Array($0.keys) } ?? [])
    }

    func key(vaultID: UUID, keyID: UUID) -> [UInt8]? {
        vaultKeys[vaultID]?[keyID]
    }

    /// Whether `keyID` is a key of some vault this device holds.
    func holds(keyID: UUID) -> Bool {
        vaultKeys.values.contains { $0[keyID] != nil }
    }

    func current(vaultID: UUID) -> (UUID, [UInt8])? {
        guard let keyID = currentKey[vaultID], let key = vaultKeys[vaultID]?[keyID] else { return nil }
        return (keyID, key)
    }

    func secret(device: UUID) -> [UInt8]? {
        deviceSecrets[device]
    }

    func nonce() -> [UInt8] {
        randomBytes(EnvelopeHeader.nonceLength)
    }

    private func randomBytes(_ count: Int) -> [UInt8] {
        (0..<count).map { _ in UInt8(truncatingIfNeeded: generator.next()) }
    }

    private func randomUUID() -> UUID {
        let b = randomBytes(16)
        return UUID(
            uuid: (
                b[0], b[1], b[2], b[3], b[4], b[5], b[6] & 0x0F | 0x40, b[7], b[8] & 0x3F | 0x80, b[9], b[10], b[11],
                b[12], b[13], b[14], b[15]
            ))
    }
}

/// `SyncKeyring` for one device over `FakeAccountKeys`, with a lock switch: locked, it still verifies signatures but
/// cannot seal, open or sign (§7.4).
public actor FakeSyncKeyring: SyncKeyring {
    public let deviceID: UUID
    public let keys: FakeAccountKeys
    public private(set) var isLocked = false
    /// How many times it has locked.
    public private(set) var lockCount = 0

    public init(deviceID: UUID, keys: FakeAccountKeys) {
        self.deviceID = deviceID
        self.keys = keys
    }

    public func lock() {
        isLocked = true
        lockCount += 1
    }

    public func unlock() {
        isLocked = false
    }

    public func seal(_ payload: [UInt8], at location: SyncObjectLocation) async throws -> [UInt8] {
        guard !isLocked else { throw SyncKeyringError.locked }
        guard let (keyID, key) = await keys.current(vaultID: location.vaultID) else {
            throw SyncKeyringError.unknownKey(location.vaultID)
        }
        return try FakeCipher.seal(
            payload, context: location.envelopeContext(keyID: keyID), key: key, nonce: await keys.nonce())
    }

    public func open(_ envelope: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        guard !isLocked else { throw SyncKeyringError.locked }
        guard let key = await keys.key(vaultID: context.vaultID, keyID: context.keyID) else {
            throw SyncKeyringError.unknownKey(context.keyID)
        }
        return try FakeCipher.open(envelope, context: context, key: key, maximumLength: Envelope.maximumLength)
    }

    public func sign(_ envelope: [UInt8], at location: SyncObjectLocation) async throws -> [UInt8] {
        guard !isLocked else { throw SyncKeyringError.locked }
        guard location.author == deviceID, let secret = await keys.secret(device: deviceID) else {
            throw SyncKeyringError.untrustedAuthor(location.author)
        }
        return FakeMAC.tag(key: secret, message: envelope, length: 64)
    }

    public func verify(_ signature: [UInt8], over envelope: [UInt8], at location: SyncObjectLocation) async throws {
        guard let secret = await keys.secret(device: location.author) else {
            throw SyncKeyringError.untrustedAuthor(location.author)
        }
        guard FakeMAC.tag(key: secret, message: envelope, length: 64) == signature else {
            throw SyncKeyringError.authenticationFailed
        }
    }

    public func retiredAuthors(vaultID: UUID) async -> Set<UUID> {
        await keys.retiredDevices()
    }

    // MARK: - Item records, as `VaultSession` seals them, for the fake merger and test clients.

    public static func itemContext(_ row: StoredRecord) -> EnvelopeContext {
        EnvelopeContext(
            recordID: row.recordID, vaultID: row.vaultID, schemaVersion: ItemCodec.schemaVersion, kind: .item,
            keyID: row.keyID, recordVersion: row.version)
    }

    /// Seals `item` as a row written by this device.
    public func sealItem(_ item: Item) async throws -> StoredRecord {
        guard !isLocked else { throw SyncKeyringError.locked }
        guard let (keyID, key) = await keys.current(vaultID: item.vaultID) else {
            throw SyncKeyringError.unknownKey(item.vaultID)
        }
        var row = StoredRecord(
            recordID: item.id, kind: .item, vaultID: item.vaultID, keyID: keyID, version: item.version,
            deviceID: deviceID, envelope: [])
        let plaintext = try ItemCodec.encode(item)
        defer { plaintext.zeroise() }
        row.envelope = try FakeCipher.seal(
            plaintext.unprotectedCopy(), context: Self.itemContext(row), key: key, nonce: await keys.nonce())
        return row
    }

    /// Seals `plaintext` as a row of `kind` written by this device: a record the fakes carry without reading it (scan
    /// results, a vault's description, a kind a later version adds), for `OpaqueRecordMerger`.
    public func sealRecord(
        _ plaintext: [UInt8], recordID: UUID, kind: EnvelopeKind, schemaVersion: UInt64, vaultID: UUID,
        version: UInt64
    ) async throws -> StoredRecord {
        guard !isLocked else { throw SyncKeyringError.locked }
        guard let (keyID, key) = await keys.current(vaultID: vaultID) else {
            throw SyncKeyringError.unknownKey(vaultID)
        }
        var row = StoredRecord(
            recordID: recordID, kind: kind, vaultID: vaultID, keyID: keyID, version: version, deviceID: deviceID,
            envelope: [])
        row.envelope = try FakeCipher.seal(
            plaintext, context: Self.recordContext(row, schemaVersion: schemaVersion), key: key,
            nonce: await keys.nonce())
        return row
    }

    /// Opens a row sealed by `sealRecord`, with `VaultSession`'s classification of the key it names (`rowKey`).
    public func openRecord(_ row: StoredRecord, schemaVersion: UInt64) async throws -> [UInt8] {
        guard !isLocked else { throw SyncKeyringError.locked }
        let key = try await rowKey(row)
        return try FakeCipher.open(
            row.envelope, context: Self.recordContext(row, schemaVersion: schemaVersion), key: key,
            maximumLength: Envelope.maximumLength)
    }

    /// The key that opens a stored row, failing as `VaultSession.vaultKey(opening:keys:)` fails, so that the engine
    /// suites run production's path (review finding R10-2): a key this device does not hold at all is the reader's
    /// own (`VaultError.unknownVault`), a key it holds for another vault is the row's (`VaultError.recordMismatch`).
    /// Never `SyncKeyringError.unknownKey`, a deferral production gives for a band, not for a record.
    func rowKey(_ row: StoredRecord) async throws -> [UInt8] {
        if let key = await keys.key(vaultID: row.vaultID, keyID: row.keyID) { return key }
        if await keys.holds(keyID: row.keyID) { throw VaultError.recordMismatch(row.recordID) }
        throw VaultError.unknownVault(row.vaultID)
    }

    public static func recordContext(_ row: StoredRecord, schemaVersion: UInt64) -> EnvelopeContext {
        EnvelopeContext(
            recordID: row.recordID, vaultID: row.vaultID, schemaVersion: schemaVersion, kind: row.kind,
            keyID: row.keyID, recordVersion: row.version)
    }

    /// Opens an item row, with `VaultSession`'s identity check against the row.
    public func openItem(_ row: StoredRecord) async throws -> Item {
        guard !isLocked else { throw SyncKeyringError.locked }
        let key = try await rowKey(row)
        let plaintext = try FakeCipher.open(
            row.envelope, context: Self.itemContext(row), key: key, maximumLength: ItemCodec.maximumEnvelopeLength
        )
        let item = try ItemCodec.decode(plaintext)
        guard item.id == row.recordID, item.vaultID == row.vaultID, item.version == row.version else {
            throw VaultError.recordMismatch(row.recordID)
        }
        return item
    }
}

/// `ItemRecordMerger` over the fake keyring: the production merger, with only the sealing faked.
public struct FakeItemMerger: BandRecordMerger {
    public let keyring: FakeSyncKeyring
    let base: ItemRecordMerger

    public init(keyring: FakeSyncKeyring) {
        self.keyring = keyring
        base = ItemRecordMerger(sealer: keyring, deviceID: keyring.deviceID)
    }

    public func merge(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
        try await base.merge(local: local, remote: remote)
    }

    public var admissionEpoch: [UInt8] { get async { await base.admissionEpoch } }

    public func admit(_ record: StoredRecord) async throws {
        try await base.admit(record)
    }

    public func known(of device: UUID, in record: StoredRecord) async throws -> UInt64 {
        try await base.known(of: device, in: record)
    }

    public func known(of device: UUID, inErasure summary: [UInt8], kind: EnvelopeKind) async throws -> UInt64 {
        try await base.known(of: device, inErasure: summary, kind: kind)
    }

    public func deleters(inErasure summary: [UInt8], kind: EnvelopeKind) async throws -> Set<UUID> {
        try await base.deleters(inErasure: summary, kind: kind)
    }

    public func erasureSummary(of record: StoredRecord) async throws -> [UInt8] {
        try await base.erasureSummary(of: record)
    }

    public func resolveErasure(_ summary: [UInt8], of record: StoredRecord, above version: UInt64) async throws
        -> ErasureDecision
    {
        try await base.resolveErasure(summary, of: record, above: version)
    }

    public func joinErasureSummaries(_ first: [UInt8], _ second: [UInt8], kind: EnvelopeKind) async throws -> [UInt8] {
        try await base.joinErasureSummaries(first, second, kind: kind)
    }
}

extension FakeSyncKeyring: ItemSealer {
    /// The production codec's admission: the fake opens items with `ItemCodec`, under its envelope cap.
    public nonisolated var admissionEpoch: [UInt8] { ItemCodec.admission.epoch }

    /// `openItem`: the fake keeps no write clock, so an admission has nothing to leave alone.
    public func admitItem(_ row: StoredRecord) async throws -> Item { try await openItem(row) }

    /// What `VaultSession`'s adapter names the row's, as far as the fake reaches: the envelope, the AEAD, the codec's
    /// refusal of a payload that opened, an item that is not the row's (review finding K4-1), and a key ID held for
    /// another vault (`VaultError.recordMismatch`, review finding R10-2).
    public nonisolated func rowDoesNotOpen(_ error: any Error) -> Bool {
        if ItemSealerFailure.rowDoesNotOpen(error) || error is ItemCodecError { return true }
        if case VaultError.recordMismatch = error { return true }
        return false
    }
}

/// A merger for records the fakes do not read (`FakeSyncKeyring.sealRecord`): the remote version must open, and the
/// higher (version, device) stamp stands, a last-writer-wins register. A deletion erases a version at or below its
/// stamp and keeps a later one; two erasure summaries join to the larger, so the join is commutative.
public struct OpaqueRecordMerger: RecordMerger {
    public let keyring: FakeSyncKeyring
    public let schemaVersion: UInt64
    public var admissionEpoch: [UInt8] { [] }

    public init(keyring: FakeSyncKeyring, schemaVersion: UInt64) {
        self.keyring = keyring
        self.schemaVersion = schemaVersion
    }

    public func merge(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
        _ = try await keyring.openRecord(remote, schemaVersion: schemaVersion)
        return RecordStamp(remote) > RecordStamp(local) && remote.version > local.version ? .adoptRemote : .keepLocal
    }

    public func erasureSummary(of record: StoredRecord) async throws -> [UInt8] {
        []
    }

    public func resolveErasure(_ summary: [UInt8], of record: StoredRecord, above version: UInt64) async throws
        -> ErasureDecision
    {
        record.version <= version ? .erase : .keep
    }

    public func joinErasureSummaries(_ first: [UInt8], _ second: [UInt8], kind: EnvelopeKind) async throws -> [UInt8] {
        first.lexicographicallyPrecedes(second) ? second : first
    }
}
