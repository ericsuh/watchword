import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// The state-based sync prototype's kind and context checks (docs/adr/0011-state-based-sync.md, phase 1), for the two
/// envelope kinds it adds (`syncBand`, `syncRetirement`). Not yet in `mise-tasks/test/adversarial-suites.txt`: the ADR
/// is proposed and the engine is a prototype beside `SyncEngine`, so the suite runs with the rest but is not one of
/// the areas CI requires.
///
/// The adversary throughout is A1 (docs/02-architecture.md §2): the sync store, which can copy, move and rename any
/// object it holds, and holds no key. Signatures and encryption are the fakes of `WatchwordTestSupport`, so what these
/// show is that each check is made, in the right order, against the right expectation.
@Suite("Adversarial: sync state (prototype)", .tags(.adversarial))
struct AdversarialBandSyncTests {
    static let vault = UUID(uuidString: "0A0A0A0A-0000-4000-8000-00000000000A")!
    static let otherVault = UUID(uuidString: "0B0B0B0B-0000-4000-8000-00000000000B")!
    static let a = UUID(uuidString: "D0000000-0000-4000-8000-0000000000A0")!
    static let b = UUID(uuidString: "D0000000-0000-4000-8000-0000000000B0")!
    static let c = UUID(uuidString: "D0000000-0000-4000-8000-0000000000C0")!

    /// A fixed record ID, so that which band a record falls in is the same at every run.
    static func record(_ n: UInt8) -> UUID {
        UUID(uuid: (0x5E, n, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, n))
    }

    static func login(_ id: UUID, title: String) -> Item {
        Item(
            id: id, vaultID: vault, title: title, scopes: [ServiceScope(host: "example.com")],
            fields: [Field(kind: .password, label: "Password", value: "pw-\(title)")])
    }

    static func household(_ keys: FakeAccountKeys, transport: InMemoryBandTransport) async -> (
        BandTestClient, BandTestClient
    ) {
        await keys.addVaultKey(vaultID: vault)
        await keys.addVaultKey(vaultID: otherVault)
        await keys.trust(device: a)
        await keys.trust(device: b)
        return (
            BandTestClient(deviceID: a, vaultID: vault, keys: keys, transport: transport),
            BandTestClient(deviceID: b, vaultID: vault, keys: keys, transport: transport)
        )
    }

    /// A device of the account (an insider: a buggy client, or one whose holder plants objects) takes its own band's
    /// envelope and signs it as a segment of its log, so that its signature verifies there. The log engine reads the
    /// envelope's kind before decrypting and refuses it: a band can never be merged as a segment. Where A1 alone moves
    /// a band there, the signature (made over the band's name) fails first.
    @Test("a band presented as a log segment is refused by the log engine on its kind")
    func bandAsSegment() async throws {
        let keys = FakeAccountKeys(seed: 1)
        let (writer, _) = await Self.household(keys, transport: InMemoryBandTransport())
        try await writer.save(Self.login(UUID(), title: "band"))
        let band = try BandObject.parse(try await writer.signedBand(index: 0, counter: 1, records: []))
        let log = InMemorySyncTransport()
        let location = SyncObjectLocation.segment(vaultID: Self.vault, author: Self.a, sequence: 1)
        let resigned = try await writer.keyring.sign(band.envelope, at: location)
        await log.tamper(
            location.name, contents: SignedObject(signature: resigned, envelope: band.envelope).serialized())
        await log.tamper(
            SyncObjectLocation.segment(vaultID: Self.vault, author: Self.a, sequence: 2).name,
            contents: SignedObject(signature: band.signature, envelope: band.envelope).serialized())
        let reader = SyncTestClient(deviceID: Self.b, vaultID: Self.vault, keys: keys, transport: log)
        let report = try await reader.sync()
        #expect(
            report.rejected.contains {
                $0.name == location.name
                    && $0.reason == .envelope(.kindMismatch(expected: .logSegment, actual: .syncBand))
            })
        #expect(report.applied == 0)
    }

    /// The reverse: A1 wraps a genuine log segment's envelope in a band container under a band name. The band engine
    /// checks the kind before the context, the signature or the AEAD, and ignores the band whole.
    @Test("a log segment presented as a band is refused by the band engine on its kind")
    func segmentAsBand() async throws {
        let keys = FakeAccountKeys(seed: 2)
        let transport = InMemoryBandTransport()
        let (_, reader) = await Self.household(keys, transport: transport)
        let log = InMemorySyncTransport()
        let writer = SyncTestClient(deviceID: Self.a, vaultID: Self.vault, keys: keys, transport: log)
        try await writer.save(Self.login(UUID(), title: "segment"))
        try await writer.sync()
        let segmentName = SyncObjectLocation.segment(vaultID: Self.vault, author: Self.a, sequence: 1).name
        let segment = try SignedObject.parse(await log.allObjects[segmentName]!)
        let name = BandLocation(vaultID: Self.vault, device: Self.a, index: 0).name
        await transport.tamper(
            name,
            contents: BandObject(bandCount: 32, counter: 1, signature: segment.signature, envelope: segment.envelope)
                .serialized())
        let report = try await reader.pull()
        #expect(
            report.rejected == [
                BandRejection(name: name, reason: .envelope(.kindMismatch(expected: .syncBand, actual: .logSegment)))
            ])
        let items = try await reader.items()
        #expect(report.joined == 0 && items.isEmpty)
    }

    /// A1 files a genuine retirement record under a band name, and a genuine band under a retirement record's name:
    /// neither is read as the other, so a store cannot make a device act on a clean-up nobody signed as one, or join a
    /// record of the wrong kind.
    @Test("a retirement record and a band cannot stand in for each other")
    func retirementAndBandKinds() async throws {
        let keys = FakeAccountKeys(seed: 3)
        let transport = InMemoryBandTransport()
        let (writer, reader) = await Self.household(keys, transport: transport)
        let retirement = RetirementLocation(vaultID: Self.vault, retired: Self.b, cleaner: Self.a)
        let keyID = try await writer.keyring.currentKeyID(vaultID: Self.vault)
        let payload = RetirementPayload(
            vaultID: Self.vault, retired: Self.b, cleaner: Self.a, bandCount: 32,
            counters: Array(repeating: 0, count: 32))
        let envelope = try await writer.keyring.sealBand(
            payload.encoded(), context: retirement.envelopeContext(keyID: keyID))
        let signature = try await writer.keyring.signBand(
            BandObject.signedMessage(name: retirement.name, envelope: envelope), author: Self.a)
        let record = BandObject(bandCount: 32, counter: 0, signature: signature, envelope: envelope).serialized()
        let bandName = BandLocation(vaultID: Self.vault, device: Self.a, index: 3).name
        await transport.tamper(bandName, contents: record)
        let asBand = try await reader.pull()
        #expect(
            asBand.rejected.map(\.reason) == [.envelope(.kindMismatch(expected: .syncBand, actual: .syncRetirement))])

        let band = try await writer.signedBand(index: 3, counter: 1, records: [])
        let otherRetirement = RetirementLocation(vaultID: Self.vault, retired: Self.a, cleaner: Self.b)
        await transport.tamper(otherRetirement.name, contents: band)
        let asRecord = try await reader.pull()
        #expect(asRecord.retired.isEmpty && asRecord.retirementsHeld.isEmpty)
        #expect(
            asRecord.rejected.map(\.reason) == [.envelope(.kindMismatch(expected: .syncRetirement, actual: .syncBand))])
    }

    /// A1, or a provider that cannot serve one file (a damaged download, a coordination timeout), makes an object
    /// under `retired/` unreadable: any file A1 creates at a retirement name will do. It costs that object alone, as a
    /// broken object does in the log engine: the sync goes on, and this device's own edit is published (review
    /// finding 4).
    @Test("an unreadable object under retired/ is refused alone, and the device still publishes its own edit")
    func unreadableRetirementObject() async throws {
        let keys = FakeAccountKeys(seed: 5)
        let transport = InMemoryBandTransport()
        let (writer, _) = await Self.household(keys, transport: transport)
        let view = HostileBandTransport(base: transport)
        let reader = BandTestClient(deviceID: Self.b, vaultID: Self.vault, keys: keys, transport: view)
        let junk = RetirementLocation(vaultID: Self.vault, retired: Self.c, cleaner: Self.a).name
        try await transport.create(junk, contents: [1, 2, 3])
        await view.makeUnreadable(prefix: RetirementLocation.prefix(Self.vault))
        try await reader.save(Self.login(Self.record(1), title: "B's edit"))
        let report = try await reader.sync()
        #expect(report.deferred == [junk])
        #expect(report.bandsWritten.count == 32)
        try await writer.pull()
        #expect(try await writer.item(Self.record(1)).title == "B's edit")
    }

    /// A1 takes a genuine retirement record and rewrites its container's counter, which the signature does not cover
    /// (the envelope's context binds a band's counter, and a retirement record's is fixed at 0). A record has one
    /// encoding: the rewritten one is refused, so the store cannot make two objects of one record (review finding 17).
    @Test("a retirement record whose container counter is not 0 is refused")
    func retirementCounterIsFixed() async throws {
        let keys = FakeAccountKeys(seed: 6)
        let transport = InMemoryBandTransport()
        let (writer, reader) = await Self.household(keys, transport: transport)
        let retirement = RetirementLocation(vaultID: Self.vault, retired: Self.c, cleaner: Self.a)
        let keyID = try await writer.keyring.currentKeyID(vaultID: Self.vault)
        let payload = RetirementPayload(
            vaultID: Self.vault, retired: Self.c, cleaner: Self.a, bandCount: 32,
            counters: Array(repeating: 0, count: 32))
        let envelope = try await writer.keyring.sealBand(
            payload.encoded(), context: retirement.envelopeContext(keyID: keyID))
        let signature = try await writer.keyring.signBand(
            BandObject.signedMessage(name: retirement.name, envelope: envelope), author: Self.a)
        let relabelled = BandObject(bandCount: 32, counter: 7, signature: signature, envelope: envelope).serialized()
        try await transport.create(retirement.name, contents: relabelled)
        let report = try await reader.pull()
        #expect(report.rejected == [BandRejection(name: retirement.name, reason: .locationMismatch)])
        #expect(report.retirementsHeld.isEmpty && report.retired.isEmpty)
    }

    /// A1 copies a genuine band of one vault into another vault's folder, under the same device and index. The context
    /// a reader expects names the vault where it found the band, so the band fails before decryption, even where the
    /// reader holds both vaults' keys.
    @Test("a band copied into another vault fails its context before decryption")
    func bandMovedToAnotherVault() async throws {
        let keys = FakeAccountKeys(seed: 4)
        let transport = InMemoryBandTransport()
        let (writer, _) = await Self.household(keys, transport: transport)
        try await writer.save(Self.login(UUID(), title: "vault one"))
        try await writer.sync()
        let other = BandTestClient(deviceID: Self.b, vaultID: Self.otherVault, keys: keys, transport: transport)
        let name = BandLocation(vaultID: Self.vault, device: Self.a, index: 0).name
        let moved = BandLocation(vaultID: Self.otherVault, device: Self.a, index: 0).name
        await transport.tamper(moved, contents: await transport.allObjects[name]!)
        let report = try await other.pull()
        #expect(report.rejected.map(\.name) == [moved])
        #expect(report.opened == 0 && report.joined == 0)
        guard case .envelope = report.rejected.first?.reason else {
            Issue.record("refused for \(String(describing: report.rejected.first?.reason)), not its context")
            return
        }
    }
}
