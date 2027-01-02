import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordKit

extension BandKeyringPair {
    /// The band engine as phase 1 left it, over this device's own store and the session as its keyring and sealer:
    /// what phase 2's engine switch will build (docs/adr/0011-state-based-sync.md, "Phase 2 needs").
    static func bandEngine(_ vault: TestVault, vaultID: UUID, transport: any BandTransport) async throws
        -> BandSyncEngine
    {
        let deviceID = try #require(await vault.store.loadAccount()?.deviceID)
        let adapter = VaultSyncAdapter(session: vault.session)
        return BandSyncEngine(
            vaultID: vaultID, deviceID: deviceID, store: vault.store, stateStore: InMemoryBandStateStore(),
            transport: transport, keyring: VaultBandKeyring(session: vault.session),
            merger: ItemRecordMerger(sealer: adapter, deviceID: deviceID),
            configuration: BandSyncConfiguration(schemaVersions: [.item: ItemCodec.schemaVersions]))
    }
}

@Suite("Vault session: band sync over the real keyring")
struct VaultBandSyncTests {
    static func item(_ vaultID: UUID, _ title: String) -> Item {
        Item(
            vaultID: vaultID, title: title, scopes: [ServiceScope(host: "firstbank.co.uk")],
            fields: [Field(kind: .password, label: "Password", value: "band-secret-\(title.count)")])
    }

    @Test("an edit on one device arrives on the other through real sealed and signed bands, and back")
    func editsArrive() async throws {
        let pair = try await BandKeyringPair.make()
        let bands = InMemoryBandTransport()
        let engineA = try await BandKeyringPair.bandEngine(pair.a, vaultID: pair.vaultID, transport: bands)
        let engineB = try await BandKeyringPair.bandEngine(pair.b, vaultID: pair.vaultID, transport: bands)

        let saved = try await pair.a.session.save(Self.item(pair.vaultID, "Bank"))
        let written = try await engineA.sync()
        #expect(!written.bandsWritten.isEmpty && written.rejected.isEmpty)
        let received = try await engineB.sync()
        #expect(received.rejected.isEmpty && received.recordsRefused.isEmpty)
        #expect(received.applied == 1)
        var onB = try await pair.b.session.item(id: saved.id)
        #expect(onB.title == "Bank")

        onB.title = "Bank (joint)"
        try await pair.b.session.save(onB)
        try await engineB.sync()
        let back = try await engineA.sync()
        #expect(back.rejected.isEmpty && back.applied == 1)
        #expect(try await pair.a.session.item(id: saved.id).title == "Bank (joint)")

        // Nothing on the transport is plaintext: neither the title nor the password appears in any band.
        for bytes in await bands.allObjects.values {
            let object = try BandObject.parse(bytes)
            #expect(try EnvelopeHeader.parse(object.envelope, expecting: .syncBand).header.kind == .syncBand)
            for needle in ["Bank (joint)", "band-secret-"] {
                #expect(bytes.firstRange(of: Array(needle.utf8)) == nil)
            }
        }
    }

    /// Review finding R7-1's bound, through the engine with the real keyring: the band holding an item is written when
    /// its plaintext exactly fills the room the engine leaves under `maximumBandLength` (the limit less the container,
    /// the longest signature, the envelope header with the band's context at the highest counter, and the tag), and
    /// reported too large, unwritten, with one byte less room. The written band is within the limit, verifies on the
    /// other device and opens to the plaintext measured.
    @Test("an own band whose plaintext exactly fills the engine's room is written, sealed and signed for real")
    func ownBandAtTheLimit() async throws {
        let pair = try await BandKeyringPair.make()
        let deviceA = try #require(await pair.a.session.account?.deviceID)
        let measuring = InMemoryBandTransport()
        let engine = try await BandKeyringPair.bandEngine(pair.a, vaultID: pair.vaultID, transport: measuring)
        let saved = try await pair.a.session.save(Self.item(pair.vaultID, "Bank"))
        try await engine.sync()
        let keyID = try await pair.keyringA.currentKeyID(vaultID: pair.vaultID)
        let index = BandFormat.band(
            of: saved.id, vaultID: pair.vaultID, bandCount: BandFormat.defaultBandCount)
        let location = BandLocation(vaultID: pair.vaultID, device: deviceA, index: index)
        /// The band at `location` as `transport` holds it, verified by B and opened: its length and its plaintext.
        func read(_ transport: InMemoryBandTransport) async throws -> (length: Int, plaintext: [UInt8]) {
            let bytes = try #require(await transport.allObjects[location.name])
            let object = try BandObject.parse(bytes)
            try await pair.keyringB.verifyBand(
                object.signature, over: BandObject.signedMessage(name: location.name, envelope: object.envelope),
                author: deviceA, vaultID: pair.vaultID)
            let context = location.envelopeContext(
                keyID: keyID, bandCount: object.bandCount, counter: object.counter)
            return (bytes.count, try await pair.keyringB.openBand(object.envelope, context: context))
        }
        // What the band holds, without the zero bytes up to the next step: at the limit there is no room for those.
        let allowed: Set<EnvelopeKind> = [.item]
        let measured = try BandPayload.parse(try await read(measuring).plaintext, allowedKinds: allowed).encoded()
        let atMax = location.envelopeContext(keyID: keyID, bandCount: BandFormat.defaultBandCount, counter: .max)
        let overhead =
            BandObject.containerLength + BandObject.maximumSignatureLength + EnvelopeHeader.fixedPrefixLength
            + atMax.canonicalAAD().count + Envelope.tagLength

        for limit in [measured.count + overhead, measured.count + overhead - 1] {
            var configuration = BandSyncConfiguration(schemaVersions: [.item: ItemCodec.schemaVersions])
            configuration.maximumBandLength = limit
            let transport = InMemoryBandTransport()
            let fresh = BandSyncEngine(
                vaultID: pair.vaultID, deviceID: deviceA, store: pair.a.store, stateStore: InMemoryBandStateStore(),
                transport: transport, keyring: pair.keyringA,
                merger: ItemRecordMerger(sealer: VaultSyncAdapter(session: pair.a.session), deviceID: deviceA),
                configuration: configuration)
            let report = try await fresh.sync()
            if limit == measured.count + overhead {
                #expect(report.bandsWritten.contains(index) && report.ownBandsTooLarge.isEmpty)
                let written = try await read(transport)
                #expect(written.length <= limit && written.plaintext.count == measured.count)
            } else {
                #expect(!report.bandsWritten.contains(index) && report.ownBandsTooLarge == [location])
                #expect(await transport.allObjects[location.name] == nil)
            }
        }
    }

    /// `row` one version on, as a build that writes the next schema version would have named it. It does not decrypt,
    /// which no reader gets to find out: the context is compared first.
    private static func rowOfALaterBuild(_ row: StoredRecord) throws -> StoredRecord {
        let (header, offset) = try EnvelopeHeader.parse(row.envelope, expecting: row.kind)
        let context = EnvelopeContext(
            recordID: row.recordID, vaultID: row.vaultID, schemaVersion: 2, kind: row.kind, keyID: row.keyID,
            recordVersion: row.version + 1)
        var later = row
        later.version = context.recordVersion
        later.envelope = try Envelope(
            header: EnvelopeHeader(
                kind: row.kind, keyID: row.keyID, nonce: header.nonce, aad: context.canonicalAAD()),
            ciphertext: Array(row.envelope[offset...])
        ).serialized()
        return later
    }

    /// The app was put back to an older version (docs/02-architecture.md §7.5): a newer one wrote the row in the store.
    @Test("a stored row of a later version is neither merged over nor erased, and the report asks for an update")
    func laterRow() async throws {
        for deleting in [false, true] {
            let pair = try await BandKeyringPair.make()
            let bands = InMemoryBandTransport()
            let engineA = try await BandKeyringPair.bandEngine(pair.a, vaultID: pair.vaultID, transport: bands)
            let engineB = try await BandKeyringPair.bandEngine(pair.b, vaultID: pair.vaultID, transport: bands)
            let saved = try await pair.a.session.save(Self.item(pair.vaultID, "Bank"))
            try await engineA.sync()
            try await engineB.sync()
            let key = RecordKey(recordID: saved.id, kind: .item)
            let row = try #require(try await pair.b.store.record(key))
            let later = try Self.rowOfALaterBuild(row)
            try await pair.b.store.commit(StoreChange(upserts: [later]))

            if deleting {
                try await engineA.erase(key)
            } else {
                var edited = saved
                edited.title = "Bank (joint)"
                try await pair.a.session.save(edited)
            }
            try await engineA.sync()
            let report = try await engineB.sync()
            #expect(report.requiresNewerVersion && report.applied == 0, "\(deleting)")
            #expect(try await pair.b.store.record(key) == later, "\(deleting)")
        }
    }

    @Test("a revoked device's bands are not read: what it writes after the revocation never arrives")
    func revokedDeviceRefused() async throws {
        let pair = try await BandKeyringPair.make()
        let bands = InMemoryBandTransport()
        let engineA = try await BandKeyringPair.bandEngine(pair.a, vaultID: pair.vaultID, transport: bands)
        let engineB = try await BandKeyringPair.bandEngine(pair.b, vaultID: pair.vaultID, transport: bands)
        try await pair.b.session.save(Self.item(pair.vaultID, "Before"))
        try await engineB.sync()
        try await engineA.sync()

        try await pair.a.session.revokeDevice(
            BandKeyringPair.deviceB, password: .keepPassword(current: TestVault.password))
        // B has not heard, and writes on.
        try await pair.b.session.save(Self.item(pair.vaultID, "Planted after revocation"))
        #expect(!(try await engineB.sync()).bandsWritten.isEmpty)

        let report = try await engineA.sync()
        #expect(report.rejected.isEmpty, "B's bands are not even fetched")
        #expect(try await pair.a.session.items().items.map(\.title) == ["Before"])
        // And the keyring itself refuses every band B wrote, whoever asks.
        let prefix = BandLocation.prefix(pair.vaultID, device: BandKeyringPair.deviceB)
        let ofB = await bands.allObjects.filter { $0.key.hasPrefix(prefix) }
        #expect(!ofB.isEmpty)
        for (name, bytes) in ofB {
            let object = try BandObject.parse(bytes)
            await #expect(throws: SyncKeyringError.untrustedAuthor(BandKeyringPair.deviceB)) {
                try await pair.keyringA.verifyBand(
                    object.signature, over: BandObject.signedMessage(name: name, envelope: object.envelope),
                    author: BandKeyringPair.deviceB, vaultID: pair.vaultID)
            }
        }
    }

    /// Review K1-2: the band engine ran on a vault, which was then shared. A reader with fresh band state used to fetch
    /// every one of its own bands, have each refused as a "malformed entry", remember nothing and fetch them all again
    /// at every pull, and its publish threw. The keyring now says, before anything is listed, that bands do not serve
    /// the vault (`SyncKeyringError.notPermitted`): one stop, nothing fetched, refused, kept aside or remembered.
    @Test("a vault shared after its bands were written stops the pass: nothing fetched, refused or kept aside")
    func sharedVaultStopsThePass() async throws {
        let household = SharedVaultHousehold()
        let owner = try await household.account(seed: 300)
        let vaultID = try await owner.session.createVault(name: "Work").id
        let bands = InMemoryBandTransport()
        let first = try await BandKeyringPair.bandEngine(owner.vault, vaultID: vaultID, transport: bands)
        try await owner.session.save(Self.item(vaultID, "Payroll"))
        let written = try await first.sync()
        #expect(written.bandsWritten.count == BandFormat.defaultBandCount)
        try await owner.session.shareVault(vaultID)

        let fresh = try await BandKeyringPair.bandEngine(owner.vault, vaultID: vaultID, transport: bands)
        for pull in 0..<2 {
            let report = try await fresh.pull()
            #expect(report.stoppedBy == .notPermitted(vaultID), "pull \(pull)")
            #expect(report.listed == 0 && report.fetched == 0, "pull \(pull): nothing listed or fetched")
            #expect(report.rejected.isEmpty && report.recordsRefused.isEmpty, "pull \(pull)")
        }
        let state = try await fresh.currentState()
        #expect(state.quarantine.isEmpty && state.accepted.isEmpty && state.refused.isEmpty)
        let synced = try await fresh.sync()
        #expect(synced.stoppedBy == .notPermitted(vaultID) && synced.bandsWritten.isEmpty)
        #expect(try await first.sync().stoppedBy == .notPermitted(vaultID), "the engine that wrote the bands too")
    }
}
