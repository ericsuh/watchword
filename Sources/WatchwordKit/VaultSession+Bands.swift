import Foundation
import SecureMemory
import WatchwordCrypto
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordSync

/// Why the production band keyring refuses something no other keyring error names (docs/adr/0011-state-based-sync.md,
/// phase 2; docs/02-architecture.md §7.11).
///
/// A shared vault is refused with the port's own `SyncKeyringError.notPermitted` (review K1-2), which the band engine
/// knows: bands are for the account's own vaults in this slice of phase 2. A shared vault's objects are judged write by
/// write against its membership chain (§8.10), and bands there need decision 3's write admission and P4, which are not
/// built: every key operation and every verification for a vault that is shared, or marked shared, is refused with
/// it, so that no band engine run against one can seal, sign or accept anything there, and the engine stops its pass
/// for the vault rather than refusing each band.
public enum BandKeyringError: Error, Equatable, Sendable {
    /// The keyring seals only bands: a context of another kind is refused before any key is touched.
    case notABand(EnvelopeKind)
}

/// Every value of the band keyring's own that a refusal the band engine takes for the bytes is checked against
/// (`BandSyncEngine.isIntrinsic`: `authenticationFailed`, `untrustedAuthor`, and `wrongBand`, which follows from the
/// keyring's digest), read from the constants the checks read, so that the keyring's verification epoch moves when one
/// of them does (merge gate r3 on PR #24, item 12 of its merge checklist: the engine's own values are
/// `BandRefusalInputs`, the keyring's are here). Without them a later build that, say, let a longer device signature
/// through would leave a band refused under the old bound unread after the upgrade, M1's failure at the keyring.
///
/// - `DualSignature.version`, `accountSignatureLength` and `maximumDeviceSignatureLength`: what `DualSignature.decode`
///   accepts (`verifyBand`'s `authenticationFailed`).
/// - `SignatureDomain.syncBand`'s raw value: the domain a band's signatures are checked under.
/// - `BandKeys.bandKeyInfo`: the band-key label, which names the band digest's derivation, so where a record falls
///   (`wrongBand`).
///
/// Not here, and why: the registry (who may write, their keys, the account key) and the vault's key wraps, which the
/// epoch holds as state (`bandVerificationEpoch`); the envelope cap `openBand` opens under (`RecordCipher.open`'s
/// default, `Envelope.maximumLength`) and the envelope version, which are the engine's (`BandRefusalInputs`); a band
/// name's grammar, the band format's (its version is the engine's); a key held for another vault, fixed for the key
/// (S38); and the signature primitives' own grammar (Ed25519, P-256 in low-S raw form, `DeviceSignatures`' prefix),
/// which a change would reach only as a new device key algorithm (in the registry's part) or a new
/// `DualSignature.version` (here). Nor whether the account's directory lists the vault, which the epoch does not hold
/// either: a vault it does not list is answered `trustedKeyUnavailable`, which the engine stops or defers on and never
/// remembers, so no refusal for the bytes rests on it (`requireBandDirectoryListing`; merge gate r1 on PR #25,
/// finding 2, where it was `untrustedAuthor`).
struct BandKeyringRefusalInputs: Hashable, Sendable {
    var dualSignatureVersion = DualSignature.version
    var accountSignatureLength = DualSignature.accountSignatureLength
    var maximumDeviceSignatureLength = DualSignature.maximumDeviceSignatureLength
    var signatureDomain = SignatureDomain.syncBand.rawValue
    var bandKeyInfo = BandKeys.bandKeyInfo

    /// The version and domain bytes, each length as four big-endian bytes, then the label preceded by its length: fixed
    /// widths and one length-prefixed field last, so two inputs that differ never give the same bytes.
    var bytes: [UInt8] {
        func count(_ n: Int) -> [UInt8] {
            (0..<4).map { UInt8(truncatingIfNeeded: n >> (24 - 8 * $0)) }
        }
        return [dualSignatureVersion, signatureDomain] + count(accountSignatureLength)
            + count(maximumDeviceSignatureLength) + count(bandKeyInfo.count) + bandKeyInfo
    }
}

// The session as the band engine's keyring (ADR 0011, "Phase 2 needs"; §7.11), called by `VaultBandKeyring`. The same
// rules as the log's keyring above (§7.6): every key operation reads the keys with `syncKeys()` *after* its last
// suspension, so a `lock()` that lands meanwhile wins (`SyncKeyringError.locked`); verification needs public keys only.
extension VaultSession {
    /// The label, and so the version, of the verification epoch's encoding (`bandVerificationEpoch`).
    static let bandEpochLabel = Array("WW-sync-band-epoch-v2".utf8)

    /// How long the band keyring waits before it reads a sharing state that did not load again (review K2-3).
    static let bandSharingRetryInterval: TimeInterval = 60

    /// Refuses a vault that is shared, or marked shared (`isMarkedShared`, Z41), with `SyncKeyringError.notPermitted`.
    /// Until the account's markers can be read every vault but the Personal one might be shared, and that is not yet
    /// known: `trustedKeyUnavailable`, which the band engine stops or defers on and never remembers.
    ///
    /// The markers are rows A8 can delete, so the signed sharing state is read as well, as the log's sync reads it
    /// before any log (`syncSharedVaultsBeforeLogs`; review K1-1). For bands every vault the state lists is shared,
    /// restored or not (`SharingRuntime.listedVaults`, review K2-1): with the markers deleted and the vault's `.owner`
    /// or `.ledger` row damaged, an owner's shared vault that never rotated (one key ID, not arrived by grant) is in
    /// neither the markers nor the restored vaults, and only the listing says it is shared. Which vaults are shared is
    /// known only once the state has loaded, and loading needs the keys, so every vault but the Personal one is
    /// `trustedKeyUnavailable` until it has: while sharing is not configured in this session (review K2-2: a keyring
    /// that cannot read the state cannot tell a shared vault from a private one), while locked after a relaunch, and
    /// after a read that failed. The last is retried at most once per `bandSharingRetryInterval` (review K2-3), so an
    /// engine asking per record does not read the state per record.
    ///
    /// `personalVaultID` is the caller's account row, which while locked after a relaunch is the store's (A8's to
    /// edit), as in `syncVerify`: harmless, since verifying applies nothing, opening needs an unlock, and an unlock
    /// refuses a row whose Personal vault the header does not bind (Z5; review K1-9).
    func refuseSharedBands(_ vaultID: UUID, personalVaultID: UUID) async throws {
        guard vaultID != personalVaultID else { return }
        await loadSharedMarkersIfNeeded()
        await loadSharingStateForBands()
        // `unrestored` is a subset of `listedVaults` (both are set by the same load), so its test is defence in depth
        // and dropping it changes no outcome (an equivalent mutant): it names the review's case on its own.
        if sharing.listedVaults.contains(vaultID) || sharing.unrestored[vaultID] != nil {
            throw SyncKeyringError.notPermitted(vaultID)
        }
        if isMarkedShared(vaultID, keys: keys, personalVaultID: personalVaultID) {
            throw sharing.markersLoaded
                ? SyncKeyringError.notPermitted(vaultID) : SyncKeyringError.trustedKeyUnavailable
        }
        guard sharing.settings != nil, sharing.loaded else { throw SyncKeyringError.trustedKeyUnavailable }
    }

    /// `loadSharedVaultsIfNeeded`, except that after a load that left the state unloaded it is not tried again for
    /// `bandSharingRetryInterval`, at the same lock epoch and load generation (review K2-3). A clock that moved back
    /// retries at once. Fail-closed either way: an unloaded state refuses every vault but the Personal one.
    func loadSharingStateForBands() async {
        guard !sharing.loaded, sharing.settings != nil, keys != nil else { return }
        let epoch = lockEpoch
        let generation = sharing.loadGeneration
        let now = await clock.now()
        if let failure = sharing.bandLoadFailure, failure.epoch == epoch, failure.generation == generation,
            failure.at <= now, now < failure.at + Self.bandSharingRetryInterval
        {
            return
        }
        await loadSharedVaultsIfNeeded()
        // Recorded under the epoch and generation the load began at, and only while the generation stands (review
        // K3-1): a new configuration or a pin moves it, and a load begun before must not replace the record of a later
        // load's failure. A record whose epoch moved meanwhile matches no later call, and the next one loads again.
        if !sharing.loaded, generation == sharing.loadGeneration {
            sharing.bandLoadFailure = BandSharingLoadFailure(epoch: epoch, generation: generation, at: now)
        }
    }

    /// The keys and the account after the shared-vault check, with no suspension between reading them and the caller's
    /// use of them. A lock that lands during the check is `locked`, whatever the check then answers
    /// (`bandAnswer(after:)`): not the `trustedKeyUnavailable` of the state it left unloaded, nor the `notPermitted` of
    /// markers or a sharing state loaded before the lock, which `lock()` clears neither of (merge gate r3 on PR #25,
    /// finding 1).
    private func bandKeys(_ vaultID: UUID) async throws -> (UnlockedKeys, AccountRecord) {
        let (_, account) = try syncKeys()
        do {
            try await refuseSharedBands(vaultID, personalVaultID: account.personalVaultID)
        } catch {
            throw bandAnswer(after: error)
        }
        return try syncKeys()
    }

    /// What a key operation of the band keyring throws when an await on its path threw `error` (§7.6; merge gate r3
    /// on PR #25, finding 1): the keys are read again, so a `lock()` that landed during the await is
    /// `SyncKeyringError.locked`, whatever the await answered (the keyring's own `trustedKeyUnavailable`,
    /// `notPermitted` or `untrustedAuthor`, or a store error mapped to `SyncKeyringError.other`). A lock always wins,
    /// as at every suspension of the session, and the engine reports it as `locked`, never as a stop. The one
    /// exception is a `StorageFailure`, thrown as it is: a failure of local storage stops the sync whatever else
    /// happened (the engine's `isFatal`, which it asks before anything else), and a lock does not turn it into a
    /// deferral.
    func bandAnswer(after error: any Error) -> any Error {
        if error is any StorageFailure { return error }
        return (try? syncKeys()) == nil ? SyncKeyringError.locked : error
    }

    /// The key bands of `vaultID` are sealed under now. A vault the account's directory does not list is
    /// `trustedKeyUnavailable` (`requireBandDirectoryListing`; merge gate r1 on PR #25, finding 2): the engine asks
    /// this before it lists anything, so its pass over such a vault stops there, reported, and a publish stops at it
    /// too. The directory is read after the shared-vault check, and the keys again after the read (§7.6), whatever it
    /// answered: a lock that lands during the read is `locked`, not the `trustedKeyUnavailable` of the listing it
    /// read (merge gate r2 on PR #25, finding 5) nor the `SyncKeyringError.other` of a store error the read then met
    /// (merge gate r3, finding 1), as in `bandKeys` (`bandAnswer(after:)`); a `StorageFailure` is thrown as it is. The
    /// Personal vault, which `vaultDirectory` always lists, is not read for.
    func bandCurrentKeyID(vaultID: UUID) async throws -> UUID {
        let (_, listing) = try await bandKeys(vaultID)
        if vaultID != listing.personalVaultID {
            do {
                try await requireBandDirectoryListing(vaultID, account: listing)
            } catch {
                throw bandAnswer(after: error)
            }
        }
        let (keys, account) = try syncKeys()
        guard let vaultKey = currentVaultKey(vaultID, keys: keys, account: account) else {
            throw SyncKeyringError.unknownKey(vaultID)
        }
        return vaultKey.key.keyID
    }

    /// `BandKeys.digest` under the vault key `keyID` of `vaultID`: any key of the vault this device holds, current or
    /// not, since a band is read under the key it was sealed with. The band key is derived and zeroised within the
    /// call. A key this device does not hold is `unknownKey` (it may arrive: the engine defers the band); a key it
    /// holds for another vault is `authenticationFailed` (review K5-1, as the record level's R10-2): key IDs are unique
    /// across vaults on a device (S38), so no grant can make that key this vault's. The engine reads that answer here
    /// as the keyring's failure, a stop (`checkedBand`, `placedBand`), never a refusal of the band it remembers: that
    /// refusal is `bandOpen`'s, where the bytes are (merge gate r2 on PR #25, finding 3).
    func bandDigest(of recordID: UUID, vaultID: UUID, keyID: UUID) async throws -> UInt64 {
        let (keys, _) = try await bandKeys(vaultID)
        guard let vaultKey = keys.vaultKeys[keyID] else { throw SyncKeyringError.unknownKey(keyID) }
        guard vaultKey.vaultID == vaultID else { throw SyncKeyringError.authenticationFailed }
        return BandKeys.digest(of: recordID, vaultKey: vaultKey)
    }

    /// Seals a band with `RecordCipher` under the vault's *current* key, in the context the engine derived from the
    /// band's location (`BandLocation.envelopeContext`). A context naming any other key is refused (`unknownKey`): a
    /// band is never written under a key a rotation has retired.
    func bandSeal(_ payload: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        guard context.kind == .syncBand else { throw BandKeyringError.notABand(context.kind) }
        let (keys, account) = try await bandKeys(context.vaultID)
        guard let vaultKey = currentVaultKey(context.vaultID, keys: keys, account: account),
            vaultKey.key.keyID == context.keyID
        else { throw SyncKeyringError.unknownKey(context.keyID) }
        return try RecordCipher.seal(payload, context: context, key: vaultKey.key, using: &random)
    }

    /// Opens a band under the key its context names. Every failure to open but a key this device does not hold, a
    /// context of another kind and a key held for another vault included, is `authenticationFailed` (§4: tampering is
    /// never told apart from a wrong key).
    func bandOpen(_ envelope: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        let (keys, _) = try await bandKeys(context.vaultID)
        // Defence in depth: the kind is in the envelope's header and its AAD, so `RecordCipher.open` refuses a context
        // of another kind anyway, and dropping this line changes no outcome (review K1-3, an equivalent mutant). It
        // keeps the refusal from depending on the cipher's checks, and refuses before a key is looked up.
        guard context.kind == .syncBand else { throw SyncKeyringError.authenticationFailed }
        // A key not held may arrive (`unknownKey`, deferred); one held for another vault never becomes this vault's
        // (S38), so the band's bytes name a key that cannot open them: `authenticationFailed` (review K5-1, R10-2).
        guard let vaultKey = keys.vaultKeys[context.keyID] else { throw SyncKeyringError.unknownKey(context.keyID) }
        guard vaultKey.vaultID == context.vaultID else { throw SyncKeyringError.authenticationFailed }
        let plaintext: SecureBytes
        do {
            // Under `RecordCipher.open`'s default cap, `Envelope.maximumLength`, which the engine's refusal epoch holds
            // (`BandRefusalInputs`), as it holds the header version: a refusal here moves with neither unseen.
            plaintext = try RecordCipher.open(envelope, context: context, key: vaultKey.key)
        } catch {
            throw SyncKeyringError.authenticationFailed
        }
        defer { plaintext.zeroise() }
        // A band's plaintext is storage locations and record envelopes, each sealed again on its own (ADR 0011).
        return plaintext.unprotectedCopy()
    }

    /// The band a signed message names: `BandObject.signedMessage` is `name ‖ 0x00 ‖ envelope`, and a band's name is
    /// ASCII, so the name ends at the first zero byte. The bytes must be the canonical name's bytes exactly, compared
    /// as bytes, not as `String`s, which compare by canonical equivalence and decode invalid UTF-8 lossily (review
    /// K1-7): a name is matched on bytes or scalars, never `Character`s. The signature covers the raw bytes.
    ///
    /// Defence in depth (review K2-4): `BandLocation(name:)` already refuses every variant found so far (invalid UTF-8
    /// decodes to U+FFFD, a combining mark after a slash fails the split, lower-case hex and trailing text fail its
    /// re-derived comparison), so dropping the byte comparison changes no outcome, an equivalent mutant as
    /// `bandOpen`'s kind check is. For `String` equality to admit other bytes, a non-ASCII scalar would have to
    /// normalise to an ASCII character of the name's alphabet; the only ones that do are U+212A KELVIN SIGN (`K`),
    /// U+037E GREEK QUESTION MARK (`;`) and U+1FEF GREEK VARIA (`` ` ``), none of which a band name holds. The
    /// comparison keeps the refusal from resting on that fact if the alphabet ever changes.
    static func bandLocation(signedIn message: [UInt8]) -> BandLocation? {
        guard let end = message.firstIndex(of: 0), end <= 128 else { return nil }
        let bytes = message[..<end]
        guard let location = BandLocation(name: String(decoding: bytes, as: UTF8.self)),
            location.name.utf8.elementsEqual(bytes)
        else { return nil }
        return location
    }

    /// Signs a band twice, the account's Ed25519 key and this device's own, under `SignatureDomain.syncBand` (§7.11).
    /// The keyring signs only a band named after this device, of a vault it holds a key for, and only as itself.
    ///
    /// The device key signs after the account key, across a suspension (`dualSignature`), and the keys are read again
    /// after it, whatever it answered (merge gate r3 on PR #25, finding 1): a `lock()` that lands while the device key
    /// signs is `locked`, whether the device key then signed or answered that it is missing (`untrustedAuthor`
    /// otherwise). No key is used after that suspension either way; what changes is the report.
    func bandSign(_ message: [UInt8], author: UUID) async throws -> [UInt8] {
        guard let location = Self.bandLocation(signedIn: message) else {
            throw SyncKeyringError.untrustedAuthor(author)
        }
        let (keys, account) = try await bandKeys(location.vaultID)
        guard author == account.deviceID, location.device == author,
            currentVaultKey(location.vaultID, keys: keys, account: account) != nil
        else { throw SyncKeyringError.untrustedAuthor(author) }
        let signature: [UInt8]
        do {
            signature = try await dualSignature(message, domain: .syncBand, keys: keys, account: account)
        } catch DeviceKeyError.keyMissing {
            throw bandAnswer(after: SyncKeyringError.untrustedAuthor(author))
        } catch {
            throw bandAnswer(after: error)
        }
        _ = try syncKeys()
        return signature
    }

    /// A store error met by a band call, as the band engine must read it (review K8-2; docs/02-architecture.md §7.11):
    /// a `StorageFailure` as it is, which stops the sync, and any other error `SyncKeyringError.other`, the reader's
    /// failure, which ends the pass with nothing refused. The record store's port throws `StorageFailure`s and nothing
    /// else, so any other error is outside its contract, and its type says nothing about the band: an `EnvelopeError`
    /// or `authenticationFailed` from the store is not the band's bytes, a store's `locked` is not this keyring's (the
    /// store holds no key, as for the engine's own store calls, review K7-1), a store's `notPermitted` does not say
    /// bands do not serve the vault. Passed through unmapped, the engine took such an error, met at `verifyBand`, for
    /// the band's bytes: an own band's copy was refused as junk and written over, losing a version only that copy held
    /// after a rollback (A8).
    static func bandStoreError(_ error: any Error) -> any Error {
        error is any StorageFailure ? error : SyncKeyringError.other
    }

    /// One read of this device's record store on a band call's path, its error mapped by `bandStoreError` (review
    /// K8-2). It encloses the store read and nothing else, so an answer the keyring gives itself (`syncKeys`'
    /// `locked`, a registry it cannot evaluate, a vault the directory does not list) keeps its meaning. `T` is
    /// `Sendable` as the band engine's `stored` is, for the reason given at its `keyed`.
    func bandStoreRead<T: Sendable>(_ read: () async throws -> T) async throws -> T {
        do {
            return try await read()
        } catch {
            throw Self.bandStoreError(error)
        }
    }

    /// Throws `SyncKeyringError.trustedKeyUnavailable` for a vault the account's directory does not list (merge gate r1
    /// on PR #25, finding 2; docs/02-architecture.md §7.11). The directory is rows A8 can delete and the log can bring
    /// back, and it is not in the verification epoch, so no answer resting on it may be one the band engine takes for a
    /// band's bytes and remembers (`untrustedAuthor`, which this was: after a rollback that also deleted the row, this
    /// device's own band's copy was refused as junk and written over, losing the versions only it held). It is "not
    /// known yet whether bands serve the vault", the answer `refuseSharedBands` gives while the markers or the sharing
    /// state are unknown: the engine stops a pass on it before listing (`currentKeyID`) or at a publish, defers the
    /// band part-way (`verifyBand`), and never remembers it.
    func requireBandDirectoryListing(_ vaultID: UUID, account: AccountRecord) async throws {
        guard try await bandStoreRead({ try await vaultDirectory(account) })[vaultID] != nil else {
            throw SyncKeyringError.trustedKeyUnavailable
        }
    }

    /// Whether `author` may write bands of `vaultID`, and whether the band carries its two signatures under
    /// `SignatureDomain.syncBand`, by `syncVerify`'s rules (§7.6): the author must be a device the registry holds as
    /// registered and not revoked (`untrustedAuthor` otherwise, locked as unlocked), the account key's signature is
    /// checked against the keyset's own key while unlocked and the Keychain's copy while locked, and with no registry
    /// or account key to trust nothing verifies (`trustedKeyUnavailable`). The message must name a band of `author` in
    /// `vaultID`, so a signature can be checked only for the band it was made for. A shared vault is refused
    /// (`SyncKeyringError.notPermitted`): `sharedVerify` has no band counterpart in this slice. A vault the account's
    /// directory does not list is `trustedKeyUnavailable` (`requireBandDirectoryListing`), never `untrustedAuthor`: the
    /// directory is not in the verification epoch, so its answer must not be one the engine remembers for the bytes
    /// (merge gate r1 on PR #25, finding 2).
    ///
    /// Its three reads of the record store (the account until it is cached, the registry's rows until it is evaluated,
    /// the vault directory at every call) go through `bandStoreRead` (review K8-2, §7.11): a failure of local storage
    /// stops the sync and is never an answer about the band, so a `StorageFailure` is thrown and any other store error
    /// is `SyncKeyringError.other`. The registry's own answer that it cannot be evaluated
    /// (`VaultError.deviceRegistryUnavailable`) stays `trustedKeyUnavailable`; until K8-2 every error there was. No
    /// account row is the same answer, nothing to trust (merge gate r2 on PR #25, finding 4): the row is A8's to delete
    /// and not in the verification epoch, so it must not be `untrustedAuthor`, which the engine remembers for the
    /// band's bytes, as it was. (`bandRegistry`'s `deviceRegistryUnavailable` is for the registry reads, which the
    /// engine classifies apart; here it would be an error the port does not name, a stop claiming the keyring failed.)
    func bandVerify(_ signature: [UInt8], over message: [UInt8], author: UUID, vaultID: UUID) async throws {
        guard let account = try await bandStoreRead({ try await loadAccount() }) else {
            throw SyncKeyringError.trustedKeyUnavailable
        }
        let view: RegistryView
        do {
            view = try await registry(account)
        } catch VaultError.deviceRegistryUnavailable {
            throw SyncKeyringError.trustedKeyUnavailable
        } catch {
            throw Self.bandStoreError(error)
        }
        try await requireBandDirectoryListing(vaultID, account: account)
        try await refuseSharedBands(vaultID, personalVaultID: account.personalVaultID)
        guard let location = Self.bandLocation(signedIn: message), location.vaultID == vaultID,
            location.device == author
        else { throw SyncKeyringError.authenticationFailed }
        try Self.verifyDual(signature, over: message, domain: .syncBand, author: author, view: view)
    }

    /// The account and its registry as the band keyring reads them (review K10-1; docs/02-architecture.md §7.11): the
    /// store's errors mapped (`bandStoreError`: a `StorageFailure` as it is, anything else `SyncKeyringError.other`),
    /// and no account, or a registry that cannot be evaluated (no anchor or account key to trust, a row the anchor
    /// names missing), `VaultError.deviceRegistryUnavailable`, thrown as it is. Never an empty answer for a registry
    /// that could not be read: until K10-1 the three registry reads answered through `try?`, and "nothing retired" made
    /// a retired carrier look live to the band engine's stash join. The engine takes every error from them but a
    /// `StorageFailure` for the keyring's failure, a stop. None of them is this keyring's own `locked`: the registry
    /// needs public state only, so a `locked` met here is the store's, which is not this keyring's (K7-1) and maps to
    /// `.other` like any store error. The keyring's own wait is the one exception, `bandRegistryWait`: a registry the
    /// Keychain withholds while the device is locked is `SyncKeyringError.locked`, which the engine reports as a wait
    /// (review R20-2, round 21 of PR #24).
    func bandRegistry() async throws -> (AccountRecord, RegistryView) {
        guard let account = try await bandStoreRead({ try await loadAccount() }) else {
            throw VaultError.deviceRegistryUnavailable
        }
        do {
            return (account, try await registry(account))
        } catch VaultError.deviceRegistryUnavailable {
            try await bandRegistryWait(accountID: account.accountID)
            throw VaultError.deviceRegistryUnavailable
        } catch {
            throw Self.bandStoreError(error)
        }
    }

    /// Throws `SyncKeyringError.locked` where a registry could not be evaluated because the Keychain refuses what it is
    /// evaluated from while the device is locked (`KeychainError.interactionNotAllowed`): the anchor, and with no keys
    /// resident the account signing key's copy; both are `WhenPasscodeSetThisDeviceOnly`, so the Keychain refuses them
    /// whenever the device is locked, the vault unlocked or not. That is a wait like the vault's own lock, so the band
    /// engine reports `locked` and saves nothing, never a keyring failure (`.other`) (review R20-2;
    /// docs/02-architecture.md §7.11). Returns otherwise, and the caller's `deviceRegistryUnavailable` stands. The
    /// session's `registry(_:)` reads both through `try?` and is shared with the log keyring, so the reason is asked
    /// again here rather than changed there.
    func bandRegistryWait(accountID: UUID) async throws {
        var items: [KeychainItem] = [.deviceRegistryAnchor(accountID: accountID)]
        if keys == nil { items.append(.accountSigningKey(accountID: accountID)) }
        for item in items {
            do {
                try await keychain.read(item, prompt: "")?.zeroise()
            } catch KeychainError.interactionNotAllowed {
                throw SyncKeyringError.locked
            } catch {
                continue
            }
        }
    }

    /// The devices revoked from the account (`syncRetiredAuthors`, a shared vault's by its own rule), read through
    /// `bandRegistry`'s mapping: a registry that cannot be read throws, never "nothing retired" (review K10-1), and one
    /// the Keychain withholds while the device is locked is `SyncKeyringError.locked` (`bandRegistryWait`).
    func bandRetiredAuthors(vaultID: UUID) async throws -> Set<UUID> {
        do {
            return try await syncRetiredAuthors(vaultID: vaultID)
        } catch VaultError.deviceRegistryUnavailable {
            if let account = try await bandStoreRead({ try await loadAccount() }) {
                try await bandRegistryWait(accountID: account.accountID)
            }
            throw VaultError.deviceRegistryUnavailable
        } catch {
            throw Self.bandStoreError(error)
        }
    }

    /// The registry's devices, registered and not revoked, for a vault of the account that is not shared. Throws where
    /// the registry or the vault directory cannot be read (`bandRegistry`, `bandStoreRead`; review K10-1): until then a
    /// failed read listed nobody. Two definite answers list nobody: a vault the directory does not list (no device
    /// writes bands of it here), and one `refuseSharedBands` refuses (a shared vault, `notPermitted`; or not yet known
    /// whether shared, `trustedKeyUnavailable`). Both fail closed (no other device's bands are listed; since round 21
    /// of PR #24 no entry leaves a stash slot on this answer either), and the pass's first question (`currentKeyID`)
    /// has already stopped the pass for the vault (`trustedKeyUnavailable` for an unlisted one since merge gate r1 on
    /// PR #25, finding 2), unless the answer changed in between.
    func bandTrustedAuthors(vaultID: UUID) async throws -> Set<UUID> {
        let (account, view) = try await bandRegistry()
        guard try await bandStoreRead({ try await vaultDirectory(account) })[vaultID] != nil else { return [] }
        do {
            try await refuseSharedBands(vaultID, personalVaultID: account.personalVaultID)
        } catch SyncKeyringError.notPermitted, SyncKeyringError.trustedKeyUnavailable {
            return []
        }
        return Set(view.state.devices.keys)
    }

    /// What a band of `vaultID` is checked against, as 32 opaque bytes (`BandKeyring.verificationEpoch`; review finding
    /// 2): SHA-256 over `bandEpochLabel ‖ vaultID`, then the registry as evaluated (its genesis entry, the credential
    /// entry followed, its heads sorted, every registered device's ID, algorithm and public key sorted by ID, and the
    /// revoked IDs sorted), then the IDs of the vault's key wraps in the local store, sorted, then the keyring's own
    /// refusal inputs (`BandKeyringRefusalInputs`; merge gate r3 on PR #24, which moved the label to v2). Each list,
    /// and the inputs, is preceded by its count. Every part is public and needs no key, so the epoch is the same locked
    /// and unlocked; it moves with every registry entry applied (a device added or revoked, a credential change), every
    /// key wrap added, and every build that changes an input, and with nothing else. A registry or key-wrap read that
    /// fails throws (`bandRegistry`, `bandStoreRead`; review K10-1): until then it gave a single zero byte in the
    /// registry's place, or no key wraps, an epoch that reset what the engine had refused for the bytes, from a read
    /// that said nothing. `inputs` is for tests; the keyring passes the build's.
    func bandVerificationEpoch(
        vaultID: UUID, inputs: BandKeyringRefusalInputs = BandKeyringRefusalInputs()
    ) async throws -> [UInt8] {
        var message = Self.bandEpochLabel + Self.bytes(vaultID)
        func count(_ n: Int) -> [UInt8] {
            (0..<4).map { UInt8(truncatingIfNeeded: n >> (24 - 8 * $0)) }
        }
        let (_, view) = try await bandRegistry()
        let state = view.state
        message += [1] + state.genesis.bytes + state.credential.id.bytes
        message += count(state.heads.count) + state.heads.sorted().flatMap(\.bytes)
        let devices = state.devices.values.sorted { $0.id.precedes($1.id) }
        message += count(devices.count)
        for device in devices {
            message +=
                Self.bytes(device.id) + [device.key.algorithm.rawValue, UInt8(device.key.rawRepresentation.count)]
                + device.key.rawRepresentation
        }
        message += count(state.revoked.count) + state.revoked.keys.sorted { $0.precedes($1) }.flatMap(Self.bytes)
        let keyIDs = try await bandStoreRead({ try await store.records(in: vaultID, kind: .vaultKeyWrap) })
            .map(\.recordID)
        message += count(keyIDs.count) + keyIDs.sorted { $0.precedes($1) }.flatMap(Self.bytes)
        let refusalInputs = inputs.bytes
        message += count(refusalInputs.count) + refusalInputs
        return ObjectDigest(hashing: message).bytes
    }
}

/// The session as the band engine's keyring (ADR 0011, "Phase 2 needs"; docs/02-architecture.md §7.11). Holds the
/// session, never a key, as `VaultSyncAdapter` does for the log. A type of its own since the merge of PR #24's round 20
/// (review K10-1): the band port's registry reads throw, the log's `SyncKeyring.retiredAuthors` does not, and one type
/// cannot witness both (Swift does not overload on `throws`).
struct VaultBandKeyring: BandKeyring {
    let session: VaultSession

    func currentKeyID(vaultID: UUID) async throws -> UUID {
        try await session.bandCurrentKeyID(vaultID: vaultID)
    }

    func bandDigest(of recordID: UUID, vaultID: UUID, keyID: UUID) async throws -> UInt64 {
        try await session.bandDigest(of: recordID, vaultID: vaultID, keyID: keyID)
    }

    func sealBand(_ payload: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try await session.bandSeal(payload, context: context)
    }

    func openBand(_ envelope: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try await session.bandOpen(envelope, context: context)
    }

    func signBand(_ message: [UInt8], author: UUID) async throws -> [UInt8] {
        try await session.bandSign(message, author: author)
    }

    func verifyBand(_ signature: [UInt8], over message: [UInt8], author: UUID, vaultID: UUID) async throws {
        try await session.bandVerify(signature, over: message, author: author, vaultID: vaultID)
    }

    func retiredAuthors(vaultID: UUID) async throws -> Set<UUID> {
        try await session.bandRetiredAuthors(vaultID: vaultID)
    }

    func trustedAuthors(vaultID: UUID) async throws -> Set<UUID> {
        try await session.bandTrustedAuthors(vaultID: vaultID)
    }

    func verificationEpoch(vaultID: UUID) async throws -> [UInt8] {
        try await session.bandVerificationEpoch(vaultID: vaultID)
    }
}
