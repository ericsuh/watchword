import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordSharing
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordCrypto
@testable import WatchwordKit
@testable import WatchwordSync

// The band engine's threats against the production band keyring (docs/adr/0011-state-based-sync.md, "Phase 2 needs";
// docs/02-architecture.md §7.11): `VaultSession` sealing bands with AES-GCM under the vault key and signing them with
// the account's Ed25519 key and the device's own under `SignatureDomain.syncBand`. The band engine's own suites show it
// checks the right things over fakes; these show the real primitives are wired to those checks. In the suite "sync with
// real keys". Adversaries (§2): A1, the sync store, holding no key; A8, local malware that can change the record
// store's rows but not reach the Keychain; a revoked device, holding every key it ever had, its registered device key
// included; and a device of the account running a modified client, trusted and holding every key of the account. §2's
// table has no row for the account's own devices: the nearest is A4, a member with a vault's key and devices of their
// own, whom these checks face once bands carry shared vaults (review K1-12).
extension AdversarialVaultSyncTests {
    struct BandFixture {
        let transport: InMemorySyncTransport
        let bands: InMemoryBandTransport
        let a: TestVault
        let b: TestVault
        let vaultID: UUID
        let engineA: BandSyncEngine
        let engineB: BandSyncEngine

        var keyringA: VaultBandKeyring { VaultBandKeyring(session: a.session) }
        var keyringB: VaultBandKeyring { VaultBandKeyring(session: b.session) }

        func bandsOf(_ device: UUID) async -> [String: [UInt8]] {
            let prefix = BandLocation.prefix(vaultID, device: device)
            return await bands.allObjects.filter { $0.key.hasPrefix(prefix) }
        }
    }

    static func bandEngine(_ vault: TestVault, vaultID: UUID, bands: InMemoryBandTransport) async throws
        -> BandSyncEngine
    {
        let deviceID = try #require(await vault.store.loadAccount()?.deviceID)
        let adapter = VaultSyncAdapter(session: vault.session)
        return BandSyncEngine(
            vaultID: vaultID, deviceID: deviceID, store: vault.store, stateStore: InMemoryBandStateStore(),
            transport: bands, keyring: VaultBandKeyring(session: vault.session),
            merger: ItemRecordMerger(sealer: adapter, deviceID: deviceID),
            configuration: BandSyncConfiguration(schemaVersions: [.item: ItemCodec.schemaVersions]))
    }

    /// A creates the account; B, enrolled from it, is registered on both; each runs the band engine over the real
    /// keyring, and B's item "Bank" has reached A through B's bands.
    static func bandFixture() async throws -> (BandFixture, itemID: UUID) {
        let transport = InMemorySyncTransport()
        let a = TestVault.syncing(over: transport)
        try await a.createAccount()
        let b = try await a.enrolledDevice(deviceID: deviceB, over: transport)
        try await b.session.unlock(password: TestVault.password)
        try await b.session.sync()
        try await a.session.sync()
        let vaultID = try #require(await a.session.personalVaultID)
        let bands = InMemoryBandTransport()
        let f = BandFixture(
            transport: transport, bands: bands, a: a, b: b, vaultID: vaultID,
            engineA: try await bandEngine(a, vaultID: vaultID, bands: bands),
            engineB: try await bandEngine(b, vaultID: vaultID, bands: bands))
        let item = try await b.session.save(
            Item(
                vaultID: vaultID, title: "Bank", scopes: [ServiceScope(host: "firstbank.co.uk")],
                fields: [Field(kind: .password, label: "Password", value: "band-secret")]))
        try await f.engineB.sync()
        try await f.engineA.sync()
        #expect(try await a.session.item(id: item.id).title == "Bank")
        return (f, item.id)
    }

    /// The name of B's band that holds `itemID`: the one whose bytes change when B edits it.
    static func bandHolding(_ f: BandFixture, edit: () async throws -> Void) async throws -> String {
        let before = await f.bandsOf(deviceB)
        try await edit()
        try await f.engineB.sync()
        let after = await f.bandsOf(deviceB)
        let changed = after.filter { before[$0.key] != $0.value }.map(\.key)
        #expect(changed.count == 1)
        return try #require(changed.first)
    }

    /// Threat: A1 swaps genuine band files, between two bands of one device and between two devices, to move a
    /// record to a place where it means something else or to misattribute it. Each file is refused twice over, both
    /// before any key is needed: the envelope's authenticated context names the device and index it was written for,
    /// which the engine compares first, and the real signature covers the band's name, which the keyring refuses for
    /// any other name. Nothing changes.
    @Test("a band file moved to another band or another device's name is refused by its context and its signature")
    func swappedBands() async throws {
        let (f, itemID) = try await Self.bandFixture()
        let held = try await Self.bandHolding(f) {
            var item = try await f.b.session.item(id: itemID)
            item.title = "Bank (joint)"
            try await f.b.session.save(item)
        }
        let location = try #require(BandLocation(name: held))
        let otherIndex = (location.index + 1) % BandFormat.defaultBandCount
        let otherOfB = BandLocation(vaultID: f.vaultID, device: Self.deviceB, index: otherIndex).name
        let deviceA = try #require(await f.a.store.loadAccount()?.deviceID)
        let ofA = BandLocation(vaultID: f.vaultID, device: deviceA, index: location.index).name
        let objects = await f.bands.allObjects
        let (heldBytes, otherBytes) = (try #require(objects[held]), try #require(objects[otherOfB]))
        #expect(objects[ofA] != nil)
        await f.bands.tamper(held, contents: otherBytes)
        await f.bands.tamper(otherOfB, contents: heldBytes)
        await f.bands.tamper(ofA, contents: heldBytes)

        let report = try await f.engineA.pull()
        let refused = Dictionary(report.rejected.map { ($0.name, $0.reason) }, uniquingKeysWith: { first, _ in first })
        for name in [held, otherOfB, ofA] {
            #expect(refused[name] == .envelope(.contextMismatch), "\(name)")
            // Had the context been left out, the signature would refuse it: it was made for another name.
            let moved = try BandObject.parse(try #require(await f.bands.allObjects[name]))
            let author = try #require(BandLocation(name: name)).device
            await #expect(throws: SyncKeyringError.authenticationFailed) {
                try await f.keyringA.verifyBand(
                    moved.signature, over: BandObject.signedMessage(name: name, envelope: moved.envelope),
                    author: author, vaultID: f.vaultID)
            }
        }
        #expect(try await f.a.session.item(id: itemID).title == "Bank", "the edit in the moved band never arrives")
    }

    /// Threat: a device of the account running a modified client (trusted, holding every key of the account; outside
    /// §2's table, nearest A4) re-signs a genuine band of its own under another band's name, so the signature passes.
    /// The envelope's authenticated context binds the band's index, count, counter and device, so the copy is refused
    /// before decryption, and nothing changes.
    @Test("a band a modified client re-signed under another band's name is refused by its context")
    func resignedUnderAnotherName() async throws {
        let (f, itemID) = try await Self.bandFixture()
        let held = try await Self.bandHolding(f) {
            var item = try await f.b.session.item(id: itemID)
            item.title = "Bank (joint)"
            try await f.b.session.save(item)
        }
        let location = try #require(BandLocation(name: held))
        let target = BandLocation(
            vaultID: f.vaultID, device: Self.deviceB, index: (location.index + 1) % BandFormat.defaultBandCount)
        let genuine = try BandObject.parse(try #require(await f.bands.allObjects[held]))
        let signature = try await f.keyringB.signBand(
            BandObject.signedMessage(name: target.name, envelope: genuine.envelope), author: Self.deviceB)
        await f.bands.tamper(
            target.name,
            contents: BandObject(
                bandCount: genuine.bandCount, counter: genuine.counter, signature: signature,
                envelope: genuine.envelope
            ).serialized())
        await f.bands.rollBack(held)

        let report = try await f.engineA.pull()
        let rejection = try #require(report.rejected.first { $0.name == target.name })
        guard case .envelope = rejection.reason else {
            Issue.record("refused for \(rejection.reason), not by the envelope's context")
            return
        }
        #expect(try await f.a.session.item(id: itemID).title == "Bank")
    }

    /// Threat: A1 replays a device's earlier band, genuine and correctly signed, after a reader has joined a later one.
    /// The counter the envelope binds is below the reader's high-water mark, so the replay is reported as a rollback,
    /// and since bands are joined, never replaced, the reader keeps the later edit.
    @Test("a replayed earlier band is reported as a rollback and takes nothing back")
    func replayedBand() async throws {
        let (f, itemID) = try await Self.bandFixture()
        let held = try await Self.bandHolding(f) {
            var item = try await f.b.session.item(id: itemID)
            item.title = "Bank (joint)"
            try await f.b.session.save(item)
        }
        #expect(try await f.engineA.pull().applied == 1)
        #expect(try await f.a.session.item(id: itemID).title == "Bank (joint)")

        await f.bands.rollBack(held)
        let report = try await f.engineA.pull()
        #expect(report.rejected.isEmpty, "a genuine earlier band verifies")
        #expect(report.rollbacks.map(\.name) == [held])
        #expect(report.applied == 0)
        #expect(try await f.a.session.item(id: itemID).title == "Bank (joint)")
    }

    /// Threat: a device of the account running a modified client (trusted, holding every key of the account; outside
    /// §2's table, nearest A4) seals a band of the Personal vault under the key of another vault of the account (Work,
    /// whose key the reader received through the log) and signs it with its real dual signature. The band names a key
    /// ID the reader holds, for another vault; key IDs are unique across a device's vaults (S38, `keyIDInUse`), so no
    /// genuine band of this vault names one, and the band is the bytes' fault (review K5-1, R10-2's rule at the band
    /// level). The keyring refuses it as `authenticationFailed`, the engine remembers it refused under its token, and
    /// the next sync does not fetch it. Before the fix the keyring answered `unknownKey`, a deferral, and the band, up
    /// to 64 MiB, was fetched again at every sync.
    @Test("a band sealed under another vault's key is refused for its bytes, remembered, and not fetched again")
    func bandUnderAnotherVaultsKey() async throws {
        let (f, itemID) = try await Self.bandFixture()
        let work = try await f.b.session.createVault(name: "Work").id
        try await f.b.session.sync()
        try await f.a.session.sync()
        let workKeyID = try #require(await f.a.session.keys?.vaultKeys.values.first { $0.vaultID == work }?.key.keyID)
        let workKey = try #require(await f.b.session.keys?.vaultKeys[workKeyID])
        let bandCount = BandFormat.defaultBandCount
        let location = BandLocation(vaultID: f.vaultID, device: Self.deviceB, index: 3)
        let counter: UInt64 = 1 << 20
        var counters = [UInt64](repeating: 0, count: bandCount)
        counters[location.index] = counter
        let payload = BandPayload(
            vaultID: f.vaultID, device: Self.deviceB, index: location.index, bandCount: bandCount, counter: counter,
            counters: counters, records: [], passedOverRecords: [])
        let context = location.envelopeContext(keyID: workKeyID, bandCount: bandCount, counter: counter)
        var generator = SeededGenerator(seed: 0x5151)
        let envelope = try RecordCipher.seal(payload.encoded(), context: context, key: workKey.key, using: &generator)
        let message = BandObject.signedMessage(name: location.name, envelope: envelope)
        let signature = try await f.keyringB.signBand(message, author: Self.deviceB)
        // The signature is genuine: only the key the band names refuses it.
        try await f.keyringA.verifyBand(signature, over: message, author: Self.deviceB, vaultID: f.vaultID)
        await f.bands.tamper(
            location.name,
            contents: BandObject(bandCount: bandCount, counter: counter, signature: signature, envelope: envelope)
                .serialized())

        let first = try await f.engineA.pull()
        #expect(first.fetched == 1 && first.deferred.isEmpty)
        #expect(first.rejected == [BandRejection(name: location.name, reason: .keyring(.authenticationFailed))])
        #expect(try await f.engineA.currentState().refused[location.name] != nil)
        let second = try await f.engineA.pull()
        #expect(second.fetched == 0 && second.rejected.isEmpty && second.deferred.isEmpty)
        #expect(try await f.a.session.item(id: itemID).title == "Bank")
    }

    /// Threat: a device of the account running a modified client (trusted, holding every key of the account; outside
    /// §2's table, nearest A4, whom this check faces once bands carry shared vaults). It signs, under the band domain
    /// and with its own registered key, a message naming its band of another vault of the account, or another device's
    /// band, and presents it for this vault or as this band. The signature verifies; `verifyBand` refuses it because
    /// the signed name is not a band of that author in that vault, so a signature counts only for the band it was made
    /// for (review K1-3: no other test reaches this check, the signature refusing first in each).
    @Test("verifyBand refuses a modified client's band signature over a name for another vault or device")
    func bandSignatureForAnotherName() async throws {
        let (f, _) = try await Self.bandFixture()
        let keys = try #require(await f.b.session.keys)
        let account = try #require(await f.b.session.account)
        let deviceA = try #require(await f.a.session.account?.deviceID)
        let work = try await f.a.session.createVault(name: "Work").id
        let ofAnotherVault = BandObject.signedMessage(
            name: BandLocation(vaultID: work, device: Self.deviceB, index: 1).name, envelope: [9, 9, 9])
        let ofAnotherDevice = BandObject.signedMessage(
            name: BandLocation(vaultID: f.vaultID, device: deviceA, index: 1).name, envelope: [9, 9, 9])
        for message in [ofAnotherVault, ofAnotherDevice] {
            let signature = try await f.b.session.dualSignature(
                message, domain: .syncBand, keys: keys, account: account)
            await #expect(throws: SyncKeyringError.authenticationFailed) {
                try await f.keyringA.verifyBand(signature, over: message, author: Self.deviceB, vaultID: f.vaultID)
            }
        }
        // The same kind of signature over B's own band of this vault verifies, for contrast.
        let own = BandObject.signedMessage(
            name: BandLocation(vaultID: f.vaultID, device: Self.deviceB, index: 1).name, envelope: [9, 9, 9])
        try await f.keyringA.verifyBand(
            try await f.b.session.dualSignature(own, domain: .syncBand, keys: keys, account: account), over: own,
            author: Self.deviceB, vaultID: f.vaultID)
    }

    /// Threat: the same modified client asking its own keyring, which it does not control, to sign another device's
    /// band as itself, so that a band it planted under that device's name would carry its signatures. The keyring signs
    /// only a band named after its own device: `untrustedAuthor` (review K1-3: the check that the signed name is this
    /// device's is otherwise never the one that refuses).
    @Test("signBand refuses to sign another device's band name, even as this device")
    func signAnotherDevicesBand() async throws {
        let (f, _) = try await Self.bandFixture()
        let deviceA = try #require(await f.a.session.account?.deviceID)
        let ofA = BandObject.signedMessage(
            name: BandLocation(vaultID: f.vaultID, device: deviceA, index: 1).name, envelope: [9])
        await #expect(throws: SyncKeyringError.untrustedAuthor(Self.deviceB)) {
            try await f.keyringB.signBand(ofA, author: Self.deviceB)
        }
    }

    /// Threat: cross-protocol confusion, a signature made for one kind of sync object presented for another. A1 can
    /// present any genuine signature anywhere, but only a signer can make one over a message of the other kind's shape:
    /// a device of the account running a modified client (trusted, holding every key; outside §2's table, nearest A4).
    /// Bands and log objects sign messages of the same shape (`name ‖ 0x00 ‖ envelope`), so only the domain keeps them
    /// apart: a dual signature under `logSegment` over a band's message is no band signature, one under `syncBand` over
    /// a segment's message is no segment signature, and the band keyring signs no segment name.
    @Test("a band signed under the segment domain is refused as a band, and the reverse")
    func crossProtocol() async throws {
        let (f, _) = try await Self.bandFixture()
        let keys = try #require(await f.b.session.keys)
        let account = try #require(await f.b.session.account)
        let band = try #require(await f.bandsOf(Self.deviceB).first)
        let object = try BandObject.parse(band.value)
        let bandMessage = BandObject.signedMessage(name: band.key, envelope: object.envelope)
        let asSegment = try await f.b.session.dualSignature(
            bandMessage, domain: .logSegment, keys: keys, account: account)
        await #expect(throws: SyncKeyringError.authenticationFailed) {
            try await f.keyringA.verifyBand(asSegment, over: bandMessage, author: Self.deviceB, vaultID: f.vaultID)
        }

        let segment = SyncObjectLocation.segment(vaultID: f.vaultID, author: Self.deviceB, sequence: 1)
        let segmentEnvelope = try await f.b.session.syncSeal([1, 2, 3], at: segment)
        let segmentMessage = VaultSession.syncSignedMessage(segmentEnvelope, at: segment)
        let asBand = try await f.b.session.dualSignature(
            segmentMessage, domain: .syncBand, keys: keys, account: account)
        await #expect(throws: SyncKeyringError.authenticationFailed) {
            try await f.a.session.syncVerify(asBand, over: segmentEnvelope, at: segment)
        }
        await #expect(throws: SyncKeyringError.untrustedAuthor(Self.deviceB)) {
            try await f.keyringB.signBand(segmentMessage, author: Self.deviceB)
        }
        // The genuine signatures, for contrast.
        try await f.keyringA.verifyBand(object.signature, over: bandMessage, author: Self.deviceB, vaultID: f.vaultID)
        try await f.a.session.syncVerify(
            try await f.b.session.syncSign(segmentEnvelope, at: segment), over: segmentEnvelope, at: segment)
    }

    /// Threat: a revoked device — lost, stolen, sold — that still holds every key it ever had, its own registered
    /// device key included, keeps writing bands, validly sealed and signed. From the moment a device knows of the
    /// revocation it neither lists nor accepts them, locked or unlocked; what the revoked device wrote before stays.
    @Test("a revoked device's newly written bands are refused, locked or unlocked")
    func revokedDeviceBands() async throws {
        let (f, itemID) = try await Self.bandFixture()
        try await f.a.session.revokeDevice(Self.deviceB, password: .keepPassword(current: TestVault.password))
        try await f.b.session.save(Item(vaultID: f.vaultID, title: "Planted after revocation", scopes: [], fields: []))
        #expect(!(try await f.engineB.sync()).bandsWritten.isEmpty)

        let report = try await f.engineA.sync()
        #expect(report.rejected.isEmpty && report.applied == 0, "B's bands are not fetched")
        #expect(try await f.a.session.items().items.map(\.id) == [itemID])
        for locked in [false, true] {
            if locked { await f.a.session.lock() }
            #expect(!(try await f.keyringA.trustedAuthors(vaultID: f.vaultID).contains(Self.deviceB)))
            #expect(try await f.keyringA.retiredAuthors(vaultID: f.vaultID).contains(Self.deviceB))
            for (name, bytes) in await f.bandsOf(Self.deviceB) {
                let object = try BandObject.parse(bytes)
                await #expect(throws: SyncKeyringError.untrustedAuthor(Self.deviceB), "locked: \(locked)") {
                    try await f.keyringA.verifyBand(
                        object.signature, over: BandObject.signedMessage(name: name, envelope: object.envelope),
                        author: Self.deviceB, vaultID: f.vaultID)
                }
            }
        }
    }

    /// Threat: A8 (§2), malware with the person's file access on one of the owner's own devices: it can delete rows of
    /// the record store, not reach the Keychain (review K1-1). The owner shared vault V, which has never rotated, so it
    /// holds one key ID, the account's own, not one that arrived by grant. A8 deletes the account's shared-marker rows;
    /// after a relaunch nothing the markers say marks V, and a band keyring that read only them would seal, sign,
    /// digest and verify V's bands as a private vault's, so the owner's devices would exchange V's state outside the
    /// judge of §8.10. The keyring reads the signed sharing state too, as the log does before any log (§8.8): V is
    /// refused by every keyed operation and by verification. While sharing is configured and that state is not loaded
    /// (locked after the relaunch), every vault but the Personal one is `trustedKeyUnavailable`, which the engine
    /// defers.
    @Test("A8 deletes the shared-marker rows: the band keyring still refuses the owner's shared vault")
    func bandsMarkerRowsDeleted() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, _) = try await household.household(roles: [.readWrite])
        let deviceID = try #require(await owner.session.account?.deviceID)
        let personalVaultID = try #require(await owner.session.personalVaultID)
        // Genuine dual signatures under the band domain, made with the account's keys, for a band of V and one of the
        // Personal vault.
        let keys = try #require(await owner.session.keys)
        let account = try #require(await owner.session.account)
        let band = BandLocation(vaultID: vaultID, device: deviceID, index: 0)
        let message = BandObject.signedMessage(name: band.name, envelope: [1, 2, 3])
        let signature = try await owner.session.dualSignature(message, domain: .syncBand, keys: keys, account: account)
        let personalBand = BandLocation(vaultID: personalVaultID, device: deviceID, index: 0)
        let personalMessage = BandObject.signedMessage(name: personalBand.name, envelope: [1, 2, 3])
        let personalSignature = try await owner.session.dualSignature(
            personalMessage, domain: .syncBand, keys: keys, account: account)

        let store = try #require(owner.vault.store as? InMemoryRecordStore)
        let markers = await store.records(in: owner.accountID, kind: .vaultDirectory)
            .filter { $0.envelope.first == VaultSession.sharedMarkerTag }
        #expect(!markers.isEmpty)
        try await store.commit(StoreChange(deletions: markers.map(\.key)))

        let relaunched = owner.vault.relaunched()
        await relaunched.session.configureSharing(
            SharingSettings(
                state: owner.state, contacts: owner.contacts, directory: household.directory,
                shareAccess: owner.shareAccess, board: household.board))
        let keyring = VaultBandKeyring(session: relaunched.session)
        // Locked: the sharing state cannot be read, so V is not yet known to be private.
        await #expect(throws: SyncKeyringError.trustedKeyUnavailable) {
            try await keyring.verifyBand(signature, over: message, author: deviceID, vaultID: vaultID)
        }
        #expect(try await keyring.trustedAuthors(vaultID: vaultID).isEmpty)
        try await keyring.verifyBand(
            personalSignature, over: personalMessage, author: deviceID, vaultID: personalVaultID)

        try await relaunched.session.unlock(password: TestVault.password)
        let keyID = try #require(
            await relaunched.session.keys?.vaultKeys.values.first { $0.vaultID == vaultID }?.key.keyID)
        let context = band.envelopeContext(keyID: keyID, bandCount: 32, counter: 1)
        let refused = SyncKeyringError.notPermitted(vaultID)
        await #expect(throws: refused) { try await keyring.currentKeyID(vaultID: vaultID) }
        await #expect(throws: refused) { try await keyring.bandDigest(of: UUID(), vaultID: vaultID, keyID: keyID) }
        await #expect(throws: refused) { try await keyring.sealBand([1, 2, 3], context: context) }
        await #expect(throws: refused) { try await keyring.openBand([1, 2, 3], context: context) }
        await #expect(throws: refused) { try await keyring.signBand(message, author: deviceID) }
        await #expect(throws: refused) {
            try await keyring.verifyBand(signature, over: message, author: deviceID, vaultID: vaultID)
        }
        #expect(try await keyring.trustedAuthors(vaultID: vaultID).isEmpty)
        // The account's other vaults are bands' as before.
        #expect(try await keyring.trustedAuthors(vaultID: personalVaultID).contains(deviceID))
        let own = try await relaunched.session.createVault(name: "Own").id
        _ = try await keyring.currentKeyID(vaultID: own)
    }

    /// How A8 damages the owner's sharing state for V besides deleting the markers (review K2-1).
    enum SharingRowDamage: String, CaseIterable, Sendable {
        case ownerRowDeleted, ledgerRowFlipped
    }

    /// Threat: A8 (§2), malware with the person's file access on one of the owner's own devices: it deletes the
    /// account's shared-marker rows from the record store, as in K1-1, and also damages one row of the sharing state
    /// for V (deletes its `.owner` row, or flips one bit of its `.ledger` row). It cannot reach the Keychain. After a
    /// relaunch and an unlock the sharing state loads completely, but V's ledger does not restore, so V is in neither
    /// the markers nor the restored vaults; with one key ID that did not arrive by grant, nothing else marks it. A band
    /// keyring that asked only those would treat V as private and exchange its state outside §8.10's judge (review
    /// K2-1). The sharing state still lists V, and for bands that is enough: V is refused by every keyed operation and
    /// by verification, and stays refused for the session if A8 then deletes its `.ledger` row too and the state is
    /// read again. A row planted in the sharing state closes no vault to the log (Z50); a vault the band keyring
    /// refuses stays on the log.
    @Test(
        "A8 deletes the markers and damages one sharing row: the band keyring still refuses the owner's shared vault",
        arguments: SharingRowDamage.allCases)
    func bandsMarkersAndOneSharingRowDamaged(_ damage: SharingRowDamage) async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, _) = try await household.household(roles: [.readWrite])
        let deviceID = try #require(await owner.session.account?.deviceID)
        let store = try #require(owner.vault.store as? InMemoryRecordStore)
        let markers = await store.records(in: owner.accountID, kind: .vaultDirectory)
            .filter { $0.envelope.first == VaultSession.sharedMarkerTag }
        #expect(!markers.isEmpty)
        try await store.commit(StoreChange(deletions: markers.map(\.key)))
        switch damage {
        case .ownerRowDeleted:
            await owner.state.tamper(.owner, vaultID: vaultID, value: nil)
        case .ledgerRowFlipped:
            var bytes = try #require(await owner.state.value(.ledger, vaultID: vaultID))
            bytes[bytes.count - 1] ^= 1
            await owner.state.tamper(.ledger, vaultID: vaultID, value: bytes)
        }

        let relaunched = owner.vault.relaunched()
        await relaunched.session.configureSharing(
            SharingSettings(
                state: owner.state, contacts: owner.contacts, directory: household.directory,
                shareAccess: owner.shareAccess, board: household.board))
        try await relaunched.session.unlock(password: TestVault.password)
        let keyring = VaultBandKeyring(session: relaunched.session)
        let keyID = try #require(
            await relaunched.session.keys?.vaultKeys.values.first { $0.vaultID == vaultID }?.key.keyID)
        let band = BandLocation(vaultID: vaultID, device: deviceID, index: 0)
        let context = band.envelopeContext(keyID: keyID, bandCount: 32, counter: 1)
        let message = BandObject.signedMessage(name: band.name, envelope: [1, 2, 3])
        let keys = try #require(await relaunched.session.keys)
        let account = try #require(await relaunched.session.account)
        let signature = try await relaunched.session.dualSignature(
            message, domain: .syncBand, keys: keys, account: account)

        let refused = SyncKeyringError.notPermitted(vaultID)
        await #expect(throws: refused, "\(damage)") { try await keyring.currentKeyID(vaultID: vaultID) }
        await #expect(throws: refused, "\(damage)") {
            try await keyring.bandDigest(of: UUID(), vaultID: vaultID, keyID: keyID)
        }
        await #expect(throws: refused, "\(damage)") { try await keyring.sealBand([1, 2, 3], context: context) }
        await #expect(throws: refused, "\(damage)") { try await keyring.openBand([1, 2, 3], context: context) }
        await #expect(throws: refused, "\(damage)") { try await keyring.signBand(message, author: deviceID) }
        await #expect(throws: refused, "\(damage)") {
            try await keyring.verifyBand(signature, over: message, author: deviceID, vaultID: vaultID)
        }
        #expect(try await keyring.trustedAuthors(vaultID: vaultID).isEmpty, "\(damage)")
        // The damage is what the test says it is: the state loaded, and V did not restore.
        #expect(await relaunched.session.sharing.loaded, "\(damage)")
        #expect(await relaunched.session.sharing.vaults[vaultID] == nil, "\(damage)")
        #expect(await relaunched.session.sharing.unrestored[vaultID] != nil, "\(damage)")
        // A8 then deletes V's `.ledger` row as well, and the state is read again (a pin made, V36): V is no longer
        // listed, but a vault this session found listed stays refused for the session.
        await owner.state.tamper(.ledger, vaultID: vaultID, value: nil)
        await relaunched.session.retryUnrestoredVaults()
        await #expect(throws: refused, "\(damage)") { try await keyring.currentKeyID(vaultID: vaultID) }
        #expect(await relaunched.session.sharing.loaded, "\(damage)")
        #expect(await relaunched.session.sharing.unrestored[vaultID] == nil, "\(damage)")
        // The account's other vaults are bands' as before.
        let own = try await relaunched.session.createVault(name: "Own").id
        _ = try await keyring.currentKeyID(vaultID: own)
    }

    /// Threat: A8 (§2), malware with the person's file access on one of the owner's own devices, deletes the account's
    /// shared-marker rows as in K1-1, so that after a relaunch only the signed sharing state says the never-rotated
    /// vault V is shared. The session is then configured for sharing twice, the second time while a load of the first
    /// configuration's store (here an empty one: a store not yet moved into place, or another container) is in flight
    /// (review K3-1). Before the fix that load, finishing after the second configuration, marked the state loaded from
    /// the store that does not list V, and the band keyring served V as private for the session, outside §8.10's judge.
    /// Now the earlier load settles nothing: V is deferred while the new store is unread, and refused once it is read.
    @Test("A8 deletes the markers and sharing is configured again during a load: the band keyring still refuses V")
    func bandsReconfiguredDuringLoad() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, _) = try await household.household(roles: [.readWrite])
        let store = try #require(owner.vault.store as? InMemoryRecordStore)
        let markers = await store.records(in: owner.accountID, kind: .vaultDirectory)
            .filter { $0.envelope.first == VaultSession.sharedMarkerTag }
        #expect(!markers.isEmpty)
        try await store.commit(StoreChange(deletions: markers.map(\.key)))

        let relaunched = owner.vault.relaunched()
        try await relaunched.session.unlock(password: TestVault.password)
        let session = relaunched.session
        let real = SharingSettings(
            state: owner.state, contacts: owner.contacts, directory: household.directory,
            shareAccess: owner.shareAccess, board: household.board)
        let earlier = ListingHookSharingState(base: InMemorySharingStateStore())
        await earlier.onNextListing { await session.configureSharing(real) }
        await session.configureSharing(
            SharingSettings(state: earlier, contacts: owner.contacts, directory: household.directory))
        let keyring = VaultBandKeyring(session: session)
        await #expect(throws: SyncKeyringError.trustedKeyUnavailable) {
            try await keyring.currentKeyID(vaultID: vaultID)
        }
        let refused = SyncKeyringError.notPermitted(vaultID)
        await #expect(throws: refused) { try await keyring.currentKeyID(vaultID: vaultID) }
        let keyID = try #require(await session.keys?.vaultKeys.values.first { $0.vaultID == vaultID }?.key.keyID)
        await #expect(throws: refused) { try await keyring.bandDigest(of: UUID(), vaultID: vaultID, keyID: keyID) }
        #expect(try await keyring.trustedAuthors(vaultID: vaultID).isEmpty)
    }

    /// Threat: A1, holding no key, forges a band signature of the form that verifies for every message under a
    /// small-order Ed25519 key (R the identity, S = 0; review finding R4), hoping some key it is checked against is
    /// one. No device key can be small-order (`DevicePublicKey` refuses it), so against the keys the registry holds the
    /// forgery fails, locked or unlocked. That alone never reaches `Signatures.verify`'s own small-order rejection, the
    /// defence should a small-order account key ever reach a verification (review K1-12): so the band check itself,
    /// `verifyDual` under `syncBand`, is also given a registry whose account key is small-order, with B's genuine
    /// device signature beside the forged account half, and refuses it because the account key is refused.
    @Test("a universal forgery verifies as no band: no device key can be small-order, nor any account key a band uses")
    func smallOrderKeys() async throws {
        let (f, _) = try await Self.bandFixture()
        for key in Signatures.smallOrderEncodings {
            #expect(throws: CryptoError.weakSigningKey) {
                try DevicePublicKey(algorithm: .ed25519, rawRepresentation: key)
            }
        }
        let identity: [UInt8] = [1] + [UInt8](repeating: 0, count: 31)
        let universal = identity + [UInt8](repeating: 0, count: 32)
        let forged = [DualSignature.version] + universal + universal
        let band = try #require(await f.bandsOf(Self.deviceB).first)
        let object = try BandObject.parse(band.value)
        let message = BandObject.signedMessage(name: band.key, envelope: object.envelope)

        // The account half forged, the device half B's own.
        let genuine = try #require(DualSignature.decode(object.signature))
        let halfForged = [DualSignature.version] + universal + genuine.device
        let account = try #require(await f.a.session.account)
        var weak = try await f.a.session.registry(account)
        let device = try #require(weak.state.devices[Self.deviceB])
        try DeviceSignatures.verify(
            genuine.device, for: message, domain: .syncBand, deviceID: Self.deviceB, key: device.key)
        for key in Signatures.smallOrderEncodings {
            #expect(throws: CryptoError.weakSigningKey) {
                try Signatures.verify(universal, for: message, domain: .syncBand, signingKey: key)
            }
            weak.state.accountSigningKey = key
            #expect(throws: SyncKeyringError.authenticationFailed) {
                try VaultSession.verifyDual(
                    halfForged, over: message, domain: .syncBand, author: Self.deviceB, view: weak)
            }
        }

        for locked in [false, true] {
            if locked { await f.a.session.lock() }
            for signature in [forged, halfForged] {
                await #expect(throws: SyncKeyringError.authenticationFailed, "locked: \(locked)") {
                    try await f.keyringA.verifyBand(signature, over: message, author: Self.deviceB, vaultID: f.vaultID)
                }
            }
        }
    }
}

/// A sharing state store whose next listing (`sharedVaultIDs()`, the read every load of the sharing state starts with)
/// runs a hook before it answers: what runs on the session while a load waits on that read. No test sleeps.
actor ListingHookSharingState: SharingStateStore {
    let base: any SharingStateStore
    private var hook: (@Sendable () async -> Void)?

    init(base: any SharingStateStore) {
        self.base = base
    }

    func onNextListing(_ hook: @escaping @Sendable () async -> Void) {
        self.hook = hook
    }

    func sharedVaultIDs() async throws -> [UUID] {
        if let hook {
            self.hook = nil
            await hook()
        }
        return try await base.sharedVaultIDs()
    }

    func value(_ key: SharingStateKey, vaultID: UUID) async throws -> [UInt8]? {
        try await base.value(key, vaultID: vaultID)
    }

    func setValue(_ value: [UInt8]?, for key: SharingStateKey, vaultID: UUID) async throws {
        try await base.setValue(value, for: key, vaultID: vaultID)
    }
}

/// A record store whose reads of one kind throw while armed: an adapter, or a decorator over one, that answers outside
/// the port's contract (review K8-2). The production band keyring reads the store itself (the vault directory at every
/// `verifyBand`, the registry's rows until it is evaluated), so its reads meet the fault as the engine's own do.
private actor KeyringReadFaultStore: RecordStore {
    let base = InMemoryRecordStore()
    private var armed: (kind: EnvelopeKind, error: any Error & Sendable)?

    func arm(_ kind: EnvelopeKind, _ error: any Error & Sendable) { armed = (kind, error) }

    func disarm() { armed = nil }

    func loadAccount() async throws -> AccountRecord? { await base.loadAccount() }
    func record(_ key: RecordKey) async throws -> StoredRecord? { await base.record(key) }
    func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        if let armed, armed.kind == kind { throw armed.error }
        return await base.records(in: vaultID, kind: kind)
    }
    func commit(_ change: StoreChange) async throws { try await base.commit(change) }
    func eraseAll() async throws { await base.eraseAll() }
}

/// Review K8 of PR #25: K8-2, K7-1's rule at the production keyring's own reads of the record store. In the suite "sync
/// with real keys".
extension AdversarialVaultSyncTests {
    /// What the record store throws at the keyring's read (review K8-2): errors of types the engine reads as the band's
    /// bytes, as the keyring's answers, or not at all, and a failure of local storage.
    enum KeyringStoreFault: String, CaseIterable, Sendable {
        /// `EnvelopeError.truncated`: from `verifyBand`, the band's bytes.
        case envelope
        /// `SyncKeyringError.authenticationFailed`: from `verifyBand`, a bad signature.
        case authenticationFailed
        /// `SyncKeyringError.locked`: the keyring's lock, a deferral; a store holds no key (review K7-1).
        case locked
        /// `SyncKeyringError.notPermitted`: the keyring's answer that bands do not serve the vault.
        case notPermitted
        /// An error of a type no port names.
        case unknownType
        /// `RecordStoreError.malformedRow`: a `StorageFailure`, the one error the port throws, which stops the sync.
        case storageFailure

        struct Unnamed: Error, Sendable {}

        var error: any Error & Sendable {
            switch self {
            case .envelope: EnvelopeError.truncated
            case .authenticationFailed: SyncKeyringError.authenticationFailed
            case .locked: SyncKeyringError.locked
            case .notPermitted: SyncKeyringError.notPermitted(UUID())
            case .unknownType: Unnamed()
            case .storageFailure: RecordStoreError.malformedRow("deviceRegistry")
            }
        }
    }

    /// Threat: A8, local malware that edits the record store's rows, rolls the store back under X, so this device's own
    /// band is the one place X is, and the publish's join of that band's copy is what heals it (review finding R9-1).
    /// The store, phase 2's adapter or a decorator over it, answers a read outside its port's contract; the read is the
    /// production keyring's own, at `verifyBand` (the vault directory, at every call; the registry's rows, while the
    /// registry is not evaluated). Before review K8-2 the keyring passed the directory's error through, and the engine
    /// took an `EnvelopeError` or `authenticationFailed` for the copy's bytes: the own copy was refused as junk, band k
    /// was written over it with W and without X, and X was in neither the store nor the band (the PoC); a `locked` was
    /// reported as a lock, a `notPermitted` as bands not serving the vault, and the registry's every error deferred the
    /// band as if no key were trusted. The rule (K7-1, completed): a failure of local storage stops a sync and is never
    /// an answer about the band. Each error is a stop, `.other`, with no lock, nothing refused and band k on the
    /// transport as it was; a `StorageFailure` is thrown, as everywhere. Once the store reads, the next sync joins X
    /// from the copy and writes band k with X and W.
    @Test(
        "a store error at the band keyring's own read stops the sync, and never refuses the own band's copy",
        arguments: KeyringStoreFault.allCases)
    func storeErrorAtTheKeyringsReadNeverRefusesTheOwnBand(fault: KeyringStoreFault) async throws {
        for site in [EnvelopeKind.vaultDirectory, .deviceRegistry] {
            let store = KeyringReadFaultStore()
            let vault = TestVault(store: store)
            try await vault.createAccount()
            let vaultID = try #require(await vault.session.personalVaultID)
            let deviceID = try #require(await vault.session.account?.deviceID)
            let adapter = VaultBandKeyring(session: vault.session)
            let bands = InMemoryBandTransport()
            let engine = BandSyncEngine(
                vaultID: vaultID, deviceID: deviceID, store: store, stateStore: InMemoryBandStateStore(),
                transport: bands, keyring: adapter,
                merger: ItemRecordMerger(sealer: VaultSyncAdapter(session: vault.session), deviceID: deviceID),
                configuration: BandSyncConfiguration(schemaVersions: [.item: ItemCodec.schemaVersions]))
            func item(_ title: String) -> Item {
                Item(
                    vaultID: vaultID, title: title, scopes: [ServiceScope(host: "firstbank.co.uk")],
                    fields: [Field(kind: .password, label: "Password", value: "band-secret-\(title)")])
            }

            let x = try await vault.session.save(item("X"))
            try await engine.sync()
            let keyID = try await adapter.currentKeyID(vaultID: vaultID)
            func band(_ id: UUID) async throws -> Int {
                BandFormat.band(
                    ofDigest: try await adapter.bandDigest(of: id, vaultID: vaultID, keyID: keyID),
                    bandCount: BandFormat.defaultBandCount)
            }
            let location = BandLocation(vaultID: vaultID, device: deviceID, index: try await band(x.id))
            var w = item("W")
            while try await band(w.id) != location.index { w.id = UUID() }
            let xKey = RecordKey(recordID: x.id, kind: .item)
            try await store.base.commit(StoreChange(deletions: [xKey]))
            _ = try await vault.session.save(w)
            let copy = try #require(await bands.allObjects[location.name])
            await store.arm(site, fault.error)
            if site == .deviceRegistry { await vault.session.invalidateRegistry() }

            if fault == .storageFailure {
                await #expect(throws: RecordStoreError.self, "\(site)") { try await engine.sync() }
            } else {
                let report = try await engine.sync()
                #expect(report.stoppedBy == .other && !report.locked, "\(site)")
                #expect(report.rejected.isEmpty && report.recordsRefused.isEmpty, "\(site)")
                #expect(report.bandsWritten.isEmpty, "\(site)")
            }
            #expect(await bands.allObjects[location.name] == copy, "\(site)")
            #expect(await store.base.record(xKey) == nil, "\(site)")

            await store.disarm()
            let healed = try await engine.sync()
            #expect(healed.stoppedBy == nil && healed.rejected.isEmpty, "\(site)")
            #expect(healed.bandsWritten.contains(location.index), "\(site)")
            #expect(await store.base.record(xKey) != nil, "\(site): X is restored from the copy")
            let bytes = try #require(await bands.allObjects[location.name])
            let object = try BandObject.parse(bytes)
            let context = location.envelopeContext(keyID: keyID, bandCount: object.bandCount, counter: object.counter)
            let payload = try BandPayload.parse(
                try await adapter.openBand(object.envelope, context: context), allowedKinds: [.item])
            #expect(payload.records.contains { $0.key == xKey }, "\(site): X is on its band")
            #expect(payload.records.contains { $0.key.recordID == w.id }, "\(site): W is on its band")
        }
    }
}

/// Review K10 of PR #25: K10-1, a registry read that fails at the production band keyring. In the suite "sync with real
/// keys".
extension AdversarialVaultSyncTests {
    /// How the registry read fails while the band keyring is asked (review K10-1).
    enum RegistryLapse: String, CaseIterable, Sendable {
        /// Nothing fails: the control.
        case none
        /// The store's read of the registry's rows throws `RecordStoreError.malformedRow`, a `StorageFailure`.
        case storageFailure
        /// The store's read throws an error of a type no port names.
        case unnamedStoreError
        /// A8 deletes the registry's rows: the anchor names entries the store lacks, and the registry cannot be
        /// evaluated (`VaultError.deviceRegistryUnavailable`).
        case rowsDeleted
    }

    /// Threat: A8, local malware that edits the record store's rows (it deletes the registry's rows), or a transient
    /// failure of local storage, on a device holding a version that only a revoked device B's bands carried: B's slot
    /// of this device's stash, whose quarantine share for B is full (review K10-1). Until K10-1 the production keyring
    /// answered `retiredAuthors` and `trustedAuthors` through `try?`, so a registry that could not be read said
    /// "nobody retired": B looked live, and the stash join let the version go to B's bands, which nobody fetches again
    /// once B is revoked. Now each of the three registry reads throws instead (a `StorageFailure` as it is, A8's
    /// deletion as `deviceRegistryUnavailable`, any other store error as `SyncKeyringError.other`), the pull stops
    /// before its state changes (`.other`, or the `StorageFailure` thrown), and the version stays in B's slot. Once the
    /// registry reads again, the version is refused as it was before the lapse (`recordDoesNotOpen`: it names a key
    /// this device holds for another vault), not kept aside (the share is full), and kept in B's slot (`handsOn`). The
    /// engine's own live check (round 20) would keep the entry from an adapter that answered nothing, so the keyring's
    /// three reads are asked directly too.
    @Test(
        "a registry the band keyring cannot read stops the pull, and a revoked carrier's slot keeps its version",
        arguments: RegistryLapse.allCases)
    func registryLapseStopsThePullAndKeepsTheRetiredSlot(lapse: RegistryLapse) async throws {
        let transport = InMemorySyncTransport()
        let store = KeyringReadFaultStore()
        let a = TestVault(store: store, sync: SyncSettings(state: InMemorySyncStateStore(), transport: transport))
        try await a.createAccount()
        let b = try await a.enrolledDevice(deviceID: Self.deviceB, over: transport)
        try await b.session.unlock(password: TestVault.password)
        try await b.session.sync()
        try await a.session.sync()
        try await a.session.revokeDevice(Self.deviceB, password: .keepPassword(current: TestVault.password))
        let work = try await a.session.createVault(name: "Work").id
        let personal = try #require(await a.session.personalVaultID)
        let account = try #require(await a.session.account)
        let workKey = try #require(await a.session.keys?.vaultKeys.values.first { $0.vaultID == work })

        let keyring = VaultBandKeyring(session: a.session)
        let stateStore = InMemoryBandStateStore()
        var configuration = BandSyncConfiguration(schemaVersions: [.item: ItemCodec.schemaVersions])
        configuration.maximumQuarantinedPerDevice = 0
        let engine = BandSyncEngine(
            vaultID: personal, deviceID: account.deviceID, store: store, stateStore: stateStore,
            transport: InMemoryBandTransport(), keyring: keyring,
            merger: ItemRecordMerger(sealer: VaultSyncAdapter(session: a.session), deviceID: account.deviceID),
            configuration: configuration)
        #expect(try await engine.pull().stoppedBy == nil)
        #expect(try await keyring.retiredAuthors(vaultID: personal).contains(Self.deviceB))

        // B's version of x, kept in B's slot by an earlier build: an item of the Personal vault under the key ID this
        // device holds for Work, which no retry here opens (`VaultError.recordMismatch`, the row's).
        var x = Item(vaultID: personal, title: "Only B carried this", scopes: [], fields: [])
        x.version = 1
        var row = StoredRecord(
            recordID: x.id, kind: .item, vaultID: personal, keyID: workKey.key.keyID, version: x.version,
            deviceID: Self.deviceB, envelope: [])
        var generator = SeededGenerator(seed: 0x1010)
        row.envelope = try RecordCipher.seal(
            try ItemCodec.encode(x), context: VaultSession.itemContext(row), key: workKey.key, using: &generator)
        let entry = OpaqueBandRecord(BandRecord(key: RecordKey(recordID: x.id, kind: .item), row: row, erasure: nil))
        let slot = StashKey(recordID: x.id, rawKind: EnvelopeKind.item.rawValue, carriedBy: Self.deviceB)
        var planted = try await engine.currentState()
        planted.stash[slot] = StashedEntries(counter: 1, records: [entry])
        await stateStore.tamper(vaultID: personal, planted)

        let registryRows = await store.base.records(in: account.accountID, kind: .deviceRegistry)
        switch lapse {
        case .none: break
        case .storageFailure: await store.arm(.deviceRegistry, RecordStoreError.malformedRow("deviceRegistry"))
        case .unnamedStoreError: await store.arm(.deviceRegistry, KeyringStoreFault.Unnamed())
        case .rowsDeleted:
            try await store.base.commit(
                StoreChange(deletions: registryRows.map { RecordKey(recordID: $0.recordID, kind: .deviceRegistry) }))
        }
        await a.session.invalidateRegistry()

        // The keyring's three registry answers: thrown, never empty.
        let reads: [(String, @Sendable () async throws -> Void)] = [
            ("retiredAuthors", { _ = try await keyring.retiredAuthors(vaultID: personal) }),
            ("trustedAuthors", { _ = try await keyring.trustedAuthors(vaultID: personal) }),
            ("verificationEpoch", { _ = try await keyring.verificationEpoch(vaultID: personal) }),
        ]
        for (name, read) in reads {
            switch lapse {
            case .none: try await read()
            case .storageFailure: await #expect(throws: RecordStoreError.self, "\(name)") { try await read() }
            case .unnamedStoreError:
                await #expect(throws: SyncKeyringError.other, "\(name)") { try await read() }
            case .rowsDeleted:
                await #expect(throws: VaultError.deviceRegistryUnavailable, "\(name)") { try await read() }
            }
        }

        let refused = BandRejection(name: "stash/" + Self.deviceB.uuidString, reason: .recordDoesNotOpen(x.id))
        if lapse == .storageFailure {
            await #expect(throws: RecordStoreError.self) { try await engine.pull() }
        } else {
            let report = try await engine.pull()
            if lapse == .none {
                #expect(report.stoppedBy == nil && report.recordsRefused == [refused])
                #expect(report.quarantineFull == 1)
            } else {
                #expect(report.stoppedBy == .other && !report.locked)
                #expect(report.recordsRefused.isEmpty && report.rejected.isEmpty && report.quarantineFull == 0)
            }
        }
        let after = try await engine.currentState()
        #expect(after.stash[slot]?.records == [entry], "B's version stays in B's slot")
        #expect(after.quarantine.isEmpty)

        // The registry reads again: the version is refused as in the control, and still kept in B's slot.
        await store.disarm()
        if lapse == .rowsDeleted { try await store.base.commit(StoreChange(upserts: registryRows)) }
        await a.session.invalidateRegistry()
        let healed = try await engine.pull()
        #expect(healed.stoppedBy == nil)
        if lapse != .none {
            #expect(healed.recordsRefused == [refused] && healed.quarantineFull == 1)
        }
        #expect(try await engine.currentState().stash[slot]?.records == [entry])
        #expect(try await keyring.retiredAuthors(vaultID: personal).contains(Self.deviceB))
    }
}

/// Round 21 of PR #24 (review R20-2) at the production band keyring: a registry read the Keychain refuses because the
/// device is locked. In the suite "sync with real keys".
extension AdversarialVaultSyncTests {
    /// What the session holds when the Keychain withholds the registry's items (`KeychainError.interactionNotAllowed`:
    /// they are `WhenPasscodeSetThisDeviceOnly`, unreadable while the device is locked).
    enum KeychainWithheld: String, CaseIterable, Sendable {
        /// Relaunched and never unlocked: the anchor and the account signing key's copy are both refused.
        case neverUnlocked
        /// Unlocked, its keys resident, and the device locked since: the anchor is refused, and the account key comes
        /// from the keyset.
        case keysResident
    }

    /// Threat: none from an adversary; a device locked by its owner, which a background sync meets every night. The
    /// registry is evaluated from the Keychain's anchor and, with no keys resident, its copy of the account signing
    /// key, and the Keychain refuses both while the device is locked. The session's `registry(_:)` reads them through
    /// `try?` and answers `deviceRegistryUnavailable`, which the band engine takes for the keyring's failure: before
    /// this merge a locked device reported a stop (`.other`) at its registry reads, where round 21 says a wait must be
    /// reported as a wait (R20-2). The adapter asks the Keychain again (`bandRegistryWait`) and throws
    /// `SyncKeyringError.locked`: each of the three registry reads throws it, the pull and the sync report `locked`
    /// with nothing named, refused, written or saved, and once the device unlocks the same engine pulls. With the keys
    /// resident the pull reaches the registry reads (the current key is held), so this is the case that failed before:
    /// `stoppedBy == .other`. A registry that cannot be evaluated for any other reason stays a stop
    /// (`registryLapseStopsThePullAndKeepsTheRetiredSlot`).
    @Test(
        "a registry the Keychain withholds while the device is locked is a wait: reported locked, and nothing saved",
        arguments: KeychainWithheld.allCases)
    func registryTheKeychainWithholdsIsAWait(withheld: KeychainWithheld) async throws {
        let first = TestVault()
        try await first.createAccount()
        let personal = try #require(await first.session.personalVaultID)
        let account = try #require(await first.session.account)
        let stateStore = InMemoryBandStateStore()
        let bands = InMemoryBandTransport()
        func engine(_ vault: TestVault) -> BandSyncEngine {
            BandSyncEngine(
                vaultID: personal, deviceID: account.deviceID, store: vault.store, stateStore: stateStore,
                transport: bands, keyring: VaultBandKeyring(session: vault.session),
                merger: ItemRecordMerger(sealer: VaultSyncAdapter(session: vault.session), deviceID: account.deviceID),
                configuration: BandSyncConfiguration(schemaVersions: [.item: ItemCodec.schemaVersions]))
        }
        _ = try await first.session.save(Item(vaultID: personal, title: "X", scopes: [], fields: []))
        let published = try await engine(first).sync()
        #expect(published.stoppedBy == nil && !published.bandsWritten.isEmpty)
        _ = try await first.session.save(Item(vaultID: personal, title: "W", scopes: [], fields: []))
        await first.session.lock()

        let vault = first.relaunched()
        if withheld == .keysResident { try await vault.session.unlock(password: TestVault.password) }
        let keyring = VaultBandKeyring(session: vault.session)
        let synced = engine(vault)
        await vault.keychain.refuseWhileLocked([
            .deviceRegistryAnchor(accountID: account.accountID), .accountSigningKey(accountID: account.accountID),
        ])
        await vault.session.invalidateRegistry()
        let state = try await synced.currentState()
        let objects = await bands.allObjects

        let reads: [(String, @Sendable () async throws -> Void)] = [
            ("retiredAuthors", { _ = try await keyring.retiredAuthors(vaultID: personal) }),
            ("trustedAuthors", { _ = try await keyring.trustedAuthors(vaultID: personal) }),
            ("verificationEpoch", { _ = try await keyring.verificationEpoch(vaultID: personal) }),
        ]
        for (name, read) in reads {
            await #expect(throws: SyncKeyringError.locked, "\(name)") { try await read() }
        }
        for report in [try await synced.pull(), try await synced.sync()] {
            #expect(report.locked && report.stoppedBy == nil)
            #expect(report.rejected.isEmpty && report.recordsRefused.isEmpty && report.bandsWritten.isEmpty)
        }
        #expect(try await synced.currentState() == state, "nothing is saved after the wait")
        #expect(await bands.allObjects == objects)

        // The device unlocks: the Keychain reads again, and the same engine pulls and publishes W.
        await vault.keychain.refuseWhileLocked([])
        if withheld == .neverUnlocked { try await vault.session.unlock(password: TestVault.password) }
        for (_, read) in reads { try await read() }
        let resumed = try await synced.sync()
        #expect(resumed.stoppedBy == nil && !resumed.locked)
        #expect(!resumed.bandsWritten.isEmpty)
    }
}

/// The merge gate's review of PR #24, finding M1, on the production band keyring. In the suite "sync with real keys".
extension AdversarialVaultSyncTests {
    /// Merge-gate finding M1. The threat is none: an honest upgrade. A band refused for a version that did not open is
    /// read again only once the reader's refusal epoch moves, and the epoch holds the merger's admission. The band
    /// engine built over the production keyring (`bandEngine`: `VaultBandKeyring`, and `ItemRecordMerger` over
    /// `VaultSyncAdapter`) saves the item codec's admission, `ItemCodec.admission.epoch`, as the last part of its
    /// refusal epoch, so a build whose codec admits more reads those bands again; and that merger refuses an envelope
    /// one byte over the cap the epoch holds as not opening (`doesNotOpen`), the row's failure, never the reader's own.
    @Test("the band engine over the production keyring holds the item codec's admission in its refusal epoch")
    func bandAdapterAdmissionEpochIsTheCodecs() async throws {
        let (f, itemID) = try await Self.bandFixture()
        let deviceID = try #require(await f.a.store.loadAccount()?.deviceID)
        let merger = ItemRecordMerger(sealer: VaultSyncAdapter(session: f.a.session), deviceID: deviceID)
        let states = InMemoryBandStateStore()
        let engine = BandSyncEngine(
            vaultID: f.vaultID, deviceID: deviceID, store: f.a.store, stateStore: states, transport: f.bands,
            keyring: f.keyringA, merger: merger,
            configuration: BandSyncConfiguration(schemaVersions: [.item: ItemCodec.schemaVersions]))
        let report = try await engine.sync()
        #expect(report.stoppedBy == nil && !report.locked)
        let codec = ItemCodec.admission.epoch
        #expect(await merger.admissionEpoch == codec)
        let state = try #require(await states.loadBandState(vaultID: f.vaultID))
        #expect(Array(state.refusalEpoch.suffix(codec.count + 1)) == [0xFC] + codec, "the epoch ends with the codec's")
        // The whole layout, built as "sync state (prototype)"'s `refusalEpochHoldsEveryInput` builds it (merge gate r3,
        // item 12): the production keyring's epoch (which holds its own refusal inputs) after its length as eight
        // little-endian bytes (merge gate r1 on PR #25, finding 3), 0xFE, the engine's `BandRefusalInputs`, 0xFC, the
        // admission.
        let configuration = BandSyncConfiguration(schemaVersions: [.item: ItemCodec.schemaVersions])
        let keyringEpoch = try await f.keyringA.verificationEpoch(vaultID: f.vaultID)
        #expect(keyringEpoch == (try await f.a.session.bandVerificationEpoch(vaultID: f.vaultID)))
        let length: [UInt8] = [32, 0, 0, 0, 0, 0, 0, 0]
        #expect(keyringEpoch.count == 32)
        // Built in typed steps: as one `+` chain of array literals, Swift 6.1 (Xcode 16.4, no longer supported) could
        // not type-check it.
        var expected = length
        expected.append(contentsOf: keyringEpoch)
        expected.append(0xFE)
        expected.append(contentsOf: BandRefusalInputs(configuration: configuration).bytes)
        expected.append(0xFC)
        expected.append(contentsOf: codec)
        #expect(state.refusalEpoch == expected)

        let rows = try await f.a.store.records(in: f.vaultID, kind: .item)
        var over = try #require(rows.first { $0.recordID == itemID })
        over.envelope += [UInt8](repeating: 0, count: ItemCodec.maximumEnvelopeLength + 1 - over.envelope.count)
        await #expect(throws: BandAdmissionError.doesNotOpen(itemID)) { try await merger.admit(over) }
    }
}

/// The merge gate's review of PR #24, round 3 (S62's failure in the band merger), on the production band keyring. In
/// the suite "sync with real keys".
extension AdversarialVaultSyncTests {
    /// Merge gate r3 on PR #24, item 11 of its merge checklist, through the band engine over the production keyring and
    /// merger. The threat: whoever can write one of this device's bands with its own keys (a device of the account
    /// running a modified client that holds them, or this device's own earlier copy restored from elsewhere) puts in it
    /// a version far above anything held, here 2^40. A pull keeps it aside as out of reach (U5), and its retry leaves
    /// it there; an own band's version that stays out of reach is then admitted, before it is parked for the band, so
    /// that only a version that opens is carried on (decision 7, review finding R18-3). Admission opened it through the
    /// session's `openItem`, which raises the write clock (`highestVersionSeen`) to the version opened: this device's
    /// next edit would have been 2^40 + 1, out of every other device's reach, for a version it stored nowhere. Now
    /// `ItemRecordMerger.admit` opens through `ItemSealer.admitItem`, in production under `withoutRaisingWriteClock`:
    /// the version is opened and parked, nothing is stored, the clock stays, and the next save is one above the last.
    @Test("a version the band engine admits out of reach, at the parking of an own band's versions, leaves the clock")
    func bandAdmissionLeavesTheWriteClock() async throws {
        let (f, _) = try await Self.bandFixture()
        let deviceA = try #require(await f.a.store.loadAccount()?.deviceID)
        let before = try await f.a.session.save(Item(vaultID: f.vaultID, title: "Before", scopes: [], fields: []))
        try await f.engineA.sync()
        let clock = try #require(await f.a.session.highestVersionSeen[f.vaultID])
        #expect(clock == before.version)

        // One of A's own bands, as A wrote it, and a record ID that falls in it.
        let ownBands = await f.bandsOf(deviceA)
        let (name, bytes) = try #require(ownBands.min { $0.key < $1.key })
        let location = try #require(BandLocation(name: name))
        let object = try BandObject.parse(bytes)
        let header = try EnvelopeHeader.parse(object.envelope, expecting: .syncBand).header
        let context = location.envelopeContext(
            keyID: header.keyID, bandCount: object.bandCount, counter: object.counter)
        var payload = try BandPayload.parse(
            try await f.keyringA.openBand(object.envelope, context: context), allowedKinds: [.item])
        var generator = SeededGenerator(seed: 0x24E3_0011)
        var plantedID = UUID()
        repeat {
            plantedID = BandHousehold.randomID(using: &generator)
        } while BandFormat.band(
            ofDigest: try await f.keyringA.bandDigest(of: plantedID, vaultID: f.vaultID, keyID: header.keyID),
            bandCount: object.bandCount) != location.index

        // The version at 2^40, sealed by B's session (the same vault key), so that nothing A does before the pull
        // moves A's clock.
        let planted = Item(
            id: plantedID, vaultID: f.vaultID, title: "Planted", scopes: [], fields: [], version: 1 << 40)
        let row = try await VaultSyncAdapter(session: f.b.session).sealItem(planted)
        payload.records.append(BandRecord(key: row.key, row: row, erasure: nil))
        payload.counter = object.counter + 1
        payload.counters[location.index] = payload.counter
        let forged = location.envelopeContext(
            keyID: header.keyID, bandCount: object.bandCount, counter: payload.counter)
        let envelope = try await f.keyringA.sealBand(payload.encoded(), context: forged)
        let signature = try await f.keyringA.signBand(
            BandObject.signedMessage(name: name, envelope: envelope), author: deviceA)
        await f.bands.tamper(
            name,
            contents: BandObject(
                bandCount: object.bandCount, counter: payload.counter, signature: signature, envelope: envelope
            ).serialized())

        let report = try await f.engineA.pull()
        #expect(report.stoppedBy == nil && !report.locked)
        #expect(report.recordsRefused.contains(BandRejection(name: name, reason: .versionOutOfReach(plantedID))))
        #expect(try await f.a.store.record(row.key) == nil, "the planted version was stored")
        let stash = try #require(
            try await f.engineA.currentState().stash[
                StashKey(recordID: plantedID, rawKind: EnvelopeKind.item.rawValue, carriedBy: deviceA)])
        #expect(!stash.opened.isEmpty, "the version was not admitted at the parking")
        #expect(await f.a.session.highestVersionSeen[f.vaultID] == clock)
        let after = try await f.a.session.save(Item(vaultID: f.vaultID, title: "After", scopes: [], fields: []))
        #expect(after.version == before.version + 1)
    }
}

/// A band transport that runs a hook once, at the next fetch, before it answers: where a test lands a change to the
/// record store between the engine's first question and its reading of a band. No test sleeps.
private actor FetchHookBandTransport: BandTransport {
    let base = InMemoryBandTransport()
    private var hook: (@Sendable () async throws -> Void)?

    func onNextFetch(_ hook: @escaping @Sendable () async throws -> Void) { self.hook = hook }

    func list(prefix: String) async throws -> [BandListingEntry] { await base.list(prefix: prefix) }

    func fetch(_ name: String, maximumLength: Int, maximumCopies: Int) async throws -> BandFetch? {
        if let hook {
            self.hook = nil
            try await hook()
        }
        return await base.fetch(name, maximumLength: maximumLength, maximumCopies: maximumCopies)
    }

    func put(_ name: String, contents: [UInt8], expecting: BandChangeToken?) async throws -> BandChangeToken {
        try await base.put(name, contents: contents, expecting: expecting)
    }
}

/// Merge gate r1 on PR #25, finding 2: a vault the account's directory does not list, at the production band keyring.
/// In the suite "sync with real keys".
extension AdversarialVaultSyncTests {
    /// Threat: A8, local malware that edits the record store's rows. It rolls the store back under X, a version of the
    /// vault Work, so this device's own band k is the one place X is, and deletes Work's row of the account's vault
    /// directory. The directory is not in the keyring's verification epoch, yet `verifyBand` answered such a vault
    /// `untrustedAuthor`, which the band engine takes for the band's bytes: this device's own copy of band k was
    /// refused as junk and remembered refused, and the publish wrote band k over it with W and without X, losing X (the
    /// review's scenario; the engine was meant not to run for such a vault, a wiring rule nothing enforced). Now the
    /// keyring answers `trustedKeyUnavailable`, "not known yet whether bands serve the vault": at the engine's first
    /// question (`currentKeyID`) the pass stops before anything is listed, reported; met part-way (the row deleted
    /// after the pass began, here as the publish fetches band k to join its own copy, so `verifyBand` meets it) the
    /// band is deferred and held, named in `ownBandsNotJoined`. Either way nothing is refused, rejected, remembered or
    /// written, and band k is on the transport as it was. Once the row is back (the log brings it again, or the person
    /// restores the store), the next sync joins X from the copy and writes band k with X and W.
    @Test("a vault the directory does not list stops the band sync, and never refuses or overwrites the own band")
    func unlistedVaultStopsAndNeverRefusesTheOwnBand() async throws {
        let store = InMemoryRecordStore()
        let vault = TestVault(store: store)
        try await vault.createAccount()
        let work = try await vault.session.createVault(name: "Work").id
        await vault.session.configureSharing(
            SharingSettings(
                state: InMemorySharingStateStore(), contacts: InMemoryVerifiedContactStore(),
                directory: InMemoryKeyBundleDirectory()))
        await vault.session.loadSharedVaultsIfNeeded()
        #expect(await vault.session.sharing.loaded)
        let account = try #require(await vault.session.account)
        let keyring = VaultBandKeyring(session: vault.session)
        let bands = FetchHookBandTransport()
        let states = InMemoryBandStateStore()
        let engine = BandSyncEngine(
            vaultID: work, deviceID: account.deviceID, store: store, stateStore: states, transport: bands,
            keyring: keyring,
            merger: ItemRecordMerger(sealer: VaultSyncAdapter(session: vault.session), deviceID: account.deviceID),
            configuration: BandSyncConfiguration(schemaVersions: [.item: ItemCodec.schemaVersions]))
        func item(_ title: String) -> Item {
            Item(
                vaultID: work, title: title, scopes: [ServiceScope(host: "firstbank.co.uk")],
                fields: [Field(kind: .password, label: "Password", value: "band-secret-\(title)")])
        }

        let x = try await vault.session.save(item("X"))
        #expect(try await engine.sync().stoppedBy == nil)
        let keyID = try await keyring.currentKeyID(vaultID: work)
        func band(_ id: UUID) async throws -> Int {
            BandFormat.band(
                ofDigest: try await keyring.bandDigest(of: id, vaultID: work, keyID: keyID),
                bandCount: BandFormat.defaultBandCount)
        }
        let location = BandLocation(vaultID: work, device: account.deviceID, index: try await band(x.id))
        var w = item("W")
        while try await band(w.id) != location.index { w.id = UUID() }
        let xKey = RecordKey(recordID: x.id, kind: .item)
        try await store.commit(StoreChange(deletions: [xKey]))
        _ = try await vault.session.save(w)
        let copy = try #require(await bands.base.allObjects[location.name])
        let directoryRow = try #require(
            await store.records(in: account.accountID, kind: .vaultDirectory).first { $0.recordID == work })
        let deleteRow: @Sendable () async throws -> Void = {
            try await store.commit(StoreChange(deletions: [RecordKey(recordID: work, kind: .vaultDirectory)]))
        }

        // Unlisted before the pass: the keyring's answers, then the engine's first question stops it.
        try await deleteRow()
        let message = BandObject.signedMessage(name: location.name, envelope: try BandObject.parse(copy).envelope)
        await #expect(throws: SyncKeyringError.trustedKeyUnavailable) {
            try await keyring.verifyBand(
                try BandObject.parse(copy).signature, over: message, author: account.deviceID, vaultID: work)
        }
        await #expect(throws: SyncKeyringError.trustedKeyUnavailable) {
            _ = try await keyring.currentKeyID(vaultID: work)
        }
        let before = try await engine.sync()
        #expect(before.stoppedBy == .trustedKeyUnavailable && !before.locked)
        #expect(before.fetched == 0 && before.rejected.isEmpty && before.recordsRefused.isEmpty)
        #expect(before.bandsWritten.isEmpty)

        // Unlisted part-way: listed for the first question, deleted as band k is fetched (by the publish, to join its
        // own copy: the pull does not fetch an own band whose token is unchanged), so `verifyBand` meets it.
        try await store.commit(StoreChange(upserts: [directoryRow]))
        await bands.onNextFetch(deleteRow)
        let partWay = try await engine.sync()
        #expect(partWay.fetched == 1 && partWay.deferred == [location.name])
        #expect(partWay.ownBandsNotJoined == [location], "the own band is held, named")
        #expect(partWay.stoppedBy == nil && !partWay.locked)
        #expect(partWay.rejected.isEmpty && partWay.recordsRefused.isEmpty && partWay.bandsWritten.isEmpty)

        let state = try #require(await states.loadBandState(vaultID: work))
        #expect(state.refused.isEmpty, "nothing is remembered refused for state the epoch does not hold")
        #expect(await bands.base.allObjects[location.name] == copy)
        #expect(await store.record(xKey) == nil)

        // The row is back: the copy is read, X joins from it, and band k is written with X and W.
        try await store.commit(StoreChange(upserts: [directoryRow]))
        let healed = try await engine.sync()
        #expect(healed.stoppedBy == nil && healed.rejected.isEmpty && healed.recordsRefused.isEmpty)
        #expect(healed.bandsWritten.contains(location.index))
        #expect(await store.record(xKey) != nil, "X is restored from the copy")
        let bytes = try #require(await bands.base.allObjects[location.name])
        let object = try BandObject.parse(bytes)
        let context = location.envelopeContext(keyID: keyID, bandCount: object.bandCount, counter: object.counter)
        let payload = try BandPayload.parse(
            try await keyring.openBand(object.envelope, context: context), allowedKinds: [.item])
        #expect(payload.records.contains { $0.key == xKey }, "X is on its band")
        #expect(payload.records.contains { $0.key.recordID == w.id }, "W is on its band")
    }
}
