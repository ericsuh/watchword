import Foundation
import SecureMemory
import Testing
import WatchwordCrypto
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordKit

/// Two devices of one account, each a real `VaultSession`, and each session's `VaultSyncAdapter` as the band engine's
/// keyring (docs/adr/0011-state-based-sync.md, "Phase 2 needs"; docs/02-architecture.md §7.11). The account's own
/// objects (registry, header, directory) travel through the log's transport, as in production.
struct BandKeyringPair {
    static let deviceB = UUID(uuidString: "D0000000-0000-4000-8000-0000000000B0")!
    static let deviceC = UUID(uuidString: "D0000000-0000-4000-8000-0000000000C0")!

    let transport: InMemorySyncTransport
    let a: TestVault
    let b: TestVault
    let vaultID: UUID

    var keyringA: VaultSyncAdapter { VaultSyncAdapter(session: a.session) }
    var keyringB: VaultSyncAdapter { VaultSyncAdapter(session: b.session) }

    /// A with an account and B enrolled from it, both unlocked, each knowing the other's registration.
    static func make() async throws -> BandKeyringPair {
        let transport = InMemorySyncTransport()
        let a = TestVault.syncing(over: transport)
        try await a.createAccount()
        let b = try await a.enrolledDevice(deviceID: deviceB, over: transport)
        try await b.session.unlock(password: TestVault.password)
        // B publishes its registration at its first sync; A learns of it at its next.
        try await b.session.sync()
        try await a.session.sync()
        let vaultID = try #require(await a.session.personalVaultID)
        return BandKeyringPair(transport: transport, a: a, b: b, vaultID: vaultID)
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
        // A key the vault does not hold, and a key of another vault, are unknown here.
        let work = try await pair.a.session.createVault(name: "Work").id
        let workKey = try await pair.keyringA.currentKeyID(vaultID: work)
        let unknown = UUID()
        for name in [workKey, unknown] {
            let other = pair.location(BandKeyringPair.deviceB).envelopeContext(keyID: name, bandCount: 32, counter: 1)
            await #expect(throws: SyncKeyringError.unknownKey(name)) {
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
        // Not as A, not for another band or vault, not with a byte flipped.
        let moved = BandObject.signedMessage(
            name: pair.location(BandKeyringPair.deviceB, index: 4).name, envelope: band.envelope)
        var flipped = band.signature
        flipped[10] ^= 1
        let refusals: [([UInt8], [UInt8], UUID, UUID, SyncKeyringError)] = [
            (band.signature, band.message, deviceA, pair.vaultID, .authenticationFailed),
            (band.signature, moved, BandKeyringPair.deviceB, pair.vaultID, .authenticationFailed),
            (flipped, band.message, BandKeyringPair.deviceB, pair.vaultID, .authenticationFailed),
            (band.signature, band.message, BandKeyringPair.deviceB, UUID(), .untrustedAuthor(BandKeyringPair.deviceB)),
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

    /// Review K1-7: the name a signed message carries is compared as bytes with the canonical name's, so nothing a
    /// `String` reading would repair (invalid UTF-8, a combining mark after a slash, lower-case hex) names a band.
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

    @Test("a revoked device's band signature is refused, and it is neither trusted nor listed")
    func revokedAuthor() async throws {
        let pair = try await BandKeyringPair.make()
        let band = try await pair.bandOfB()
        #expect(await pair.keyringA.trustedAuthors(vaultID: pair.vaultID).contains(BandKeyringPair.deviceB))
        try await pair.a.session.revokeDevice(
            BandKeyringPair.deviceB, password: .keepPassword(current: TestVault.password))
        await #expect(throws: SyncKeyringError.untrustedAuthor(BandKeyringPair.deviceB)) {
            try await pair.keyringA.verifyBand(
                band.signature, over: band.message, author: BandKeyringPair.deviceB, vaultID: pair.vaultID)
        }
        #expect(!(await pair.keyringA.trustedAuthors(vaultID: pair.vaultID).contains(BandKeyringPair.deviceB)))
        #expect(await pair.keyringA.retiredAuthors(vaultID: pair.vaultID) == [BandKeyringPair.deviceB])
    }

    @Test("every keyed operation of a locked session is refused as locked")
    func lockedRefusesKeyedOperations() async throws {
        let pair = try await BandKeyringPair.make()
        let band = try await pair.bandOfB()
        await pair.b.session.lock()
        let keyring = pair.keyringB
        await #expect(throws: SyncKeyringError.locked) { try await keyring.currentKeyID(vaultID: pair.vaultID) }
        await #expect(throws: SyncKeyringError.locked) {
            try await keyring.bandDigest(of: UUID(), vaultID: pair.vaultID, keyID: band.context.keyID)
        }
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
        #expect(await pair.keyringA.trustedAuthors(vaultID: pair.vaultID).contains(BandKeyringPair.deviceB))

        let accountID = try #require(await pair.a.store.loadAccount()?.accountID)
        await pair.a.keychain.delete(.accountSigningKey(accountID: accountID))
        let relaunched = pair.a.relaunched()
        await #expect(throws: SyncKeyringError.trustedKeyUnavailable) {
            try await VaultSyncAdapter(session: relaunched.session).verifyBand(
                band.signature, over: band.message, author: BandKeyringPair.deviceB, vaultID: pair.vaultID)
        }
        #expect(await VaultSyncAdapter(session: relaunched.session).trustedAuthors(vaultID: pair.vaultID).isEmpty)
    }

    /// The digest's known answers are pinned in `BandKeysTests` against Python; this checks the session hands the
    /// vault key it names to that function, and that both devices of the account assign a record to the same band.
    @Test("both devices compute the same band digest, the one BandKeys gives for the vault key named")
    func digestAgreement() async throws {
        let pair = try await BandKeyringPair.make()
        let keyID = try await pair.keyringA.currentKeyID(vaultID: pair.vaultID)
        #expect(try await pair.keyringB.currentKeyID(vaultID: pair.vaultID) == keyID)
        let vaultKey = try #require(await pair.a.session.keys?.vaultKeys[keyID])
        for recordID in [UUID(), UUID(), UUID(uuidString: "00000000-0000-0000-0000-000000000000")!] {
            let digest = try await pair.keyringA.bandDigest(of: recordID, vaultID: pair.vaultID, keyID: keyID)
            #expect(try await pair.keyringB.bandDigest(of: recordID, vaultID: pair.vaultID, keyID: keyID) == digest)
            #expect(digest == BandKeys.digest(of: recordID, vaultKey: vaultKey))
        }
        let unknown = UUID()
        await #expect(throws: SyncKeyringError.unknownKey(unknown)) {
            try await pair.keyringA.bandDigest(of: UUID(), vaultID: pair.vaultID, keyID: unknown)
        }
    }

    @Test("the verification epoch is the same locked and unlocked, and moves when a device is added or revoked")
    func verificationEpoch() async throws {
        let pair = try await BandKeyringPair.make()
        let first = await pair.keyringA.verificationEpoch(vaultID: pair.vaultID)
        #expect(first.count == 32)
        await pair.a.session.lock()
        #expect(await pair.keyringA.verificationEpoch(vaultID: pair.vaultID) == first)
        try await pair.a.session.unlock(password: TestVault.password)
        #expect(await pair.keyringA.verificationEpoch(vaultID: pair.vaultID) == first)
        #expect(await pair.keyringB.verificationEpoch(vaultID: pair.vaultID) == first, "the same on both devices")
        let work = try await pair.a.session.createVault(name: "Work").id
        #expect(await pair.keyringA.verificationEpoch(vaultID: work) != first, "bound to the vault")

        let c = try await pair.a.enrolledDevice(deviceID: BandKeyringPair.deviceC, over: pair.transport)
        try await c.session.unlock(password: TestVault.password)
        try await c.session.sync()
        try await pair.a.session.sync()
        #expect(await pair.keyringA.trustedAuthors(vaultID: pair.vaultID).contains(BandKeyringPair.deviceC))
        let added = await pair.keyringA.verificationEpoch(vaultID: pair.vaultID)
        #expect(added != first)
        try await pair.a.session.revokeDevice(
            BandKeyringPair.deviceB, password: .keepPassword(current: TestVault.password))
        let revoked = await pair.keyringA.verificationEpoch(vaultID: pair.vaultID)
        #expect(revoked != added && revoked != first)
        await pair.a.session.lock()
        #expect(await pair.keyringA.verificationEpoch(vaultID: pair.vaultID) == revoked)
    }

    @Test("a shared vault is refused by name for every band operation; another own vault is not")
    func sharedVaultRefused() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, _) = try await household.household(roles: [.readWrite])
        let keyring = VaultSyncAdapter(session: owner.session)
        await #expect(throws: BandKeyringError.sharedVault(vaultID)) {
            try await keyring.currentKeyID(vaultID: vaultID)
        }
        let deviceID = try #require(await owner.session.account?.deviceID)
        let location = BandLocation(vaultID: vaultID, device: deviceID, index: 0)
        let message = BandObject.signedMessage(name: location.name, envelope: [1, 2, 3])
        await #expect(throws: BandKeyringError.sharedVault(vaultID)) {
            try await keyring.signBand(message, author: deviceID)
        }
        await #expect(throws: BandKeyringError.sharedVault(vaultID)) {
            try await keyring.verifyBand([0], over: message, author: deviceID, vaultID: vaultID)
        }
        #expect(await keyring.trustedAuthors(vaultID: vaultID).isEmpty)
        let own = try await owner.session.createVault(name: "Own").id
        _ = try await keyring.currentKeyID(vaultID: own)
    }
}
