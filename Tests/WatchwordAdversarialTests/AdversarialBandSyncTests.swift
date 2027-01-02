import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// The state-based sync prototype's checks against hostile stores and signers (docs/adr/0011-state-based-sync.md, phase
/// 1): the envelope kind it adds (`syncBand`), bands moved, relabelled, replayed or tampered with, unreadable bands,
/// a revoked device's bands written again after the revocation, and records a signed band should not carry (P6).
///
/// Listed in `mise-tasks/test/adversarial-suites.txt` (review finding 19), though the ADR is proposed and the engine a
/// prototype beside `SyncEngine`: a rename, a disabled test or a skip then fails CI instead of passing silently.
///
/// Each test names its adversary (docs/02-architecture.md §2): mostly A1, the sync store, which can copy, move,
/// rename, replay, withhold and create any object it holds, and holds no key; and a device of the account whose client
/// is buggy or whose holder plants objects under its own name, the one source of a band that verifies and still
/// misbehaves (in phase 2, any member). Signatures and encryption are the fakes of `WatchwordTestSupport`, so what
/// these show is that each check is made, in the right order, against the right expectation.
@Suite("Adversarial: sync state (prototype)", .tags(.adversarial))
struct AdversarialBandSyncTests {
    typealias H = BandHousehold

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
        try await writer.save(Self.login(Self.record(2), title: "band"))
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
        try await writer.save(Self.login(Self.record(3), title: "segment"))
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

    /// A1, or a provider that cannot serve a file (a damaged download, a coordination timeout), makes another device's
    /// bands unreadable. Each costs that band alone, as a broken object does in the log engine: the sync goes on, and
    /// this device's own edit is published (review finding 4).
    @Test("an unreadable band of another device is left for later alone, and the device still publishes its own edit")
    func unreadableBand() async throws {
        let keys = FakeAccountKeys(seed: 5)
        let transport = InMemoryBandTransport()
        let (writer, _) = await Self.household(keys, transport: transport)
        try await writer.sync()
        let view = HostileBandTransport(base: transport)
        let reader = BandTestClient(deviceID: Self.b, vaultID: Self.vault, keys: keys, transport: view)
        await view.makeUnreadable(prefix: BandLocation.prefix(Self.vault, device: Self.a))
        try await reader.save(Self.login(Self.record(1), title: "B's edit"))
        let report = try await reader.sync()
        #expect(report.deferred == (0..<32).map { BandLocation(vaultID: Self.vault, device: Self.a, index: $0).name })
        #expect(report.bandsWritten.count == 32)
        try await writer.pull()
        #expect(try await writer.item(Self.record(1)).title == "B's edit")
    }

    /// A1 replays an old genuine band of another device, under a moved token (a rollback, or a deleted file served
    /// again), or under the token the reader last accepted. A band below the high-water mark is joined and reported,
    /// never trusted to take anything away, and under a held token it is not even fetched: neither loses anything.
    @Test("a replayed old band is joined and reported, and takes nothing away")
    func replayedBand() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        var generator = SeededGenerator(seed: 0xA1_01)
        let id = H.randomID(using: &generator)
        try await a.save(H.login(id, title: "v1"))
        try await household.settle()
        try await a.edit(id) { $0.title = "v2" }
        try await a.sync()
        try await b.sync()
        let location = BandLocation(vaultID: H.vault, device: a.deviceID, index: try await a.band(of: id))
        await household.base.rollBack(location.name, keepingToken: true)
        #expect(try await b.pull().fetched == 0)
        await household.base.moveToken(location.name)
        let report = try await b.pull()
        #expect(report.rollbacks == [location] && report.joined == 1 && report.rejected.isEmpty)
        #expect(try await b.item(id).title == "v2")
    }

    /// The second review's PoC-N4 (and I5). Anyone who can create a file in the vault's folder (A1, or in phase 2 a
    /// member on a file provider, A4) adds band names under device IDs no registry lists, each a well-formed container
    /// and envelope (the context is public) with any signature. A reader lists only its registry's devices, so these
    /// are never listed or fetched, at any sync or change of registry: they cost nothing (ADR 0011, "Retired bands").
    @Test("names under device IDs no registry lists are never listed or fetched")
    func unknownAuthorsRememberedUnderTheEpoch() async throws {
        let household = await H.make(2)
        let b = household.devices[1]
        try await household.settle()
        var generator = SeededGenerator(seed: 0xD44)
        let stranger = H.randomID(using: &generator)
        let otherKeys = FakeAccountKeys(seed: 4242)
        await otherKeys.addVaultKey(vaultID: H.vault)
        await otherKeys.trust(device: stranger)
        let forger = BandTestClient(deviceID: stranger, vaultID: H.vault, keys: otherKeys, transport: household.base)
        let names = (0..<4).map { BandLocation(vaultID: H.vault, device: stranger, index: $0).name }
        for (index, name) in names.enumerated() {
            await household.base.tamper(
                name, contents: try await forger.signedBand(index: index, counter: 1, records: []))
        }

        let first = try await b.pull()
        #expect(first.fetched == 0 && first.rejected.isEmpty && first.listed == 64)
        for _ in 0..<3 { #expect(try await b.pull().fetched == 0) }
        // The registry moves: still nothing of the stranger's is listed.
        await household.keys.trust(device: H.randomID(using: &generator))
        let moved = try await b.pull()
        #expect(moved.fetched == 0 && moved.listed == 64)
    }

    /// The second review's PoC-N3. Anyone who can create a file under an own band's name (A1, or in phase 2 a member
    /// on a file provider, A4, who can add files and cannot delete them) plants one copy over `maximumBandLength`
    /// beside it. No reader can ever read it, and nothing but the owner's own `put` removes it. The owner never writes
    /// a band that large, so the copy is not its own: it is reported and replaced by the band's next write, which still
    /// joins every copy it can read first (here a second installation's genuine version), so nothing genuine is lost,
    /// the owner's edit reaches the other device, and no band is left dirty. An own band's copy over the limit is
    /// reported apart and never as a rejection, which would remember the band refused (review finding R9-5).
    @Test("an oversized copy planted beside an own band is replaced, after every readable copy is joined")
    func oversizedOwnCopyIsReplaced() async throws {
        let household = await H.make(2, conflicts: .keepBoth)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0xC33)
        let z = H.randomID(using: &generator)
        let index = try await a.band(of: z)
        let location = BandLocation(vaultID: H.vault, device: a.deviceID, index: index)
        let limit = BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions).maximumBandLength
        await household.base.plantCopy(location.name, contents: [UInt8](repeating: 0x57, count: limit + 1))
        let other = try await H.id(inBand: index, of: a, using: &generator)
        let row = try await a.keyring.sealItem(
            H.stampedLogin(other, title: "second installation", version: 40, device: a.deviceID))
        await household.base.plantCopy(
            location.name,
            contents: try await a.signedBand(
                index: index, counter: 500, records: [BandRecord(key: row.key, row: row, erasure: nil)]))
        await household.wroteItself(a.deviceID, in: a.stateStore)
        try await a.save(H.login(z, title: "A's edit"))
        let report = try await a.sync()
        #expect(Set(report.ownCopiesOversized) == [location])
        #expect(report.rejected.isEmpty)
        #expect(report.bandsWritten.contains(index) && report.ownBandsNotJoined.isEmpty)
        #expect(await household.base.copies(of: location.name).isEmpty)
        #expect(try await a.state().dirtyBands.isEmpty)
        try await b.sync()
        #expect(try await b.item(z).title == "A's edit")
        #expect(try await b.item(other).title == "second installation")
    }

    /// Review finding R8-4. Two sources of a band over a reader's `maximumBandLength`: a writer whose limit is higher
    /// (a later version that raised it, or changed the signature allowance or the container it is derived from: a
    /// version skew among the account's own devices), and A1, the sync store, which can put a copy that large under any
    /// name. The reader cannot read it, and used to accept the band unread under its token, silently: nothing rejected
    /// or reported, the writer's items absent, and the band not fetched again until its writer wrote it again, so an
    /// upgrade of the reader did not read it either. Now the copy is refused (`overLengthLimit`) and the band is held
    /// by its token as a refusal for its bytes is: a quiet sync does not fetch it again, and a reader whose limit rises
    /// (part of the refusal epoch) reads it and joins what it holds.
    @Test("a band over the reader's limit is refused and reported, never fetched again, and read once the limit rises")
    func bandOverTheReadersLimitIsRefusedAndHeld() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x8E04)
        let engine = { (client: BandTestClient, limit: Int) in
            H.engine(of: client, transport: household.base) { $0.maximumBandLength = limit }
        }
        let writer = engine(b, 64 << 10)
        var ids: [UUID] = []
        for n in 0..<3 {
            let id = try await H.id(inBand: 7, of: b, using: &generator)
            try await b.save(H.login(id, title: String(repeating: "T", count: 8 << 10) + "\(n)"))
            ids.append(id)
        }
        #expect(try await writer.sync().bandsWritten.contains(7))
        let name = BandLocation(vaultID: H.vault, device: b.deviceID, index: 7).name
        let reader = engine(a, H.oneStepLimit)
        let first = try await reader.pull()
        #expect(first.fetched == 1)
        #expect(first.rejected.map(\.reason) == [.overLengthLimit] && first.rejected.map(\.name) == [name])
        let state = try await reader.currentState()
        #expect(state.accepted[name] == nil && state.refused[name] != nil)
        #expect(await a.store.record(RecordKey(recordID: ids[0], kind: .item)) == nil)
        // No fetch at every sync while nothing changed.
        let quiet = try await reader.pull()
        #expect(quiet.fetched == 0 && quiet.rejected.isEmpty)
        // The reader upgrades to the writer's limit: the refusal epoch moves, and the band is read and joined.
        let upgraded = try await engine(a, 64 << 10).pull()
        #expect(upgraded.fetched >= 1 && upgraded.rejected.isEmpty)
        for id in ids { #expect(await a.store.record(RecordKey(recordID: id, kind: .item)) != nil) }
        #expect(try await a.state().accepted[name] != nil)
    }

    /// Merge gate r3 on PR #24, M1's shape for the band's own checks. The threat is none: an honest upgrade among the
    /// account's devices (a reader older than the writer). A band refused for its bytes is remembered under its token
    /// and the refusal epoch, and read again only when one moves; the epoch held the band format, the kinds, the band
    /// limit and the merger's admission, but not every value such a refusal is checked against: not the envelope
    /// header version, the caps of an entry's envelope and erasure summary, the signature allowance or the kind ranges,
    /// and U5's ceiling only by the convention that it moves with the band format. A later build that moved one of
    /// those left the band unread after the upgrade until its writer wrote it again, and never once the writer was
    /// revoked, losing a version the reader's quarantine had no room for (R8-1's residual). Now the stored epoch is
    /// exactly the keyring's, every input (`BandRefusalInputs`) and the merger's admission, and a reader whose ceiling
    /// rises reads again the band it refused for a version above the old one.
    @Test(
        "the refusal epoch holds every value a refusal is checked against, and a band refused under one is read again")
    func refusalEpochHoldsEveryInput() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x24E3)
        let id = H.randomID(using: &generator)
        let saved = try await b.save(H.login(id, title: "B's item"))
        try await b.sync()
        let engine = { (ceiling: UInt64) in
            H.engine(of: a, transport: household.base) { $0.maximumVersion = ceiling }
        }
        // A reader whose ceiling is below the version refuses it for its bytes, and remembers the band refused.
        let older = engine(saved.version - 1)
        let first = try await older.pull()
        #expect(first.recordsRefused.map(\.reason) == [.versionAboveCeiling(id)])
        let name = try #require(first.recordsRefused.first?.name)
        var state = try await older.currentState()
        #expect(state.refused[name] != nil && state.accepted[name] == nil)
        #expect(await a.store.record(RecordKey(recordID: id, kind: .item)) == nil)
        var configuration = BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions, bandCount: a.bandCount)
        configuration.maximumVersion = saved.version - 1
        let admission = await FakeItemMerger(keyring: a.keyring).admissionEpoch
        let keyringEpoch = await a.keyring.verificationEpoch(vaultID: H.vault)
        // The keyring's epoch after its length, eight little-endian bytes (merge gate r1 on PR #25, finding 3).
        let length = (0..<8).map { UInt8(truncatingIfNeeded: keyringEpoch.count >> (8 * $0)) }
        // Built in typed steps: as one `+` chain of array literals, Swift 6.1 (Xcode 16.4, no longer supported) could
        // not type-check it.
        func expectedEpoch(_ configuration: BandSyncConfiguration) -> [UInt8] {
            var epoch: [UInt8] = length
            epoch.append(contentsOf: keyringEpoch)
            epoch.append(0xFE)
            epoch.append(contentsOf: BandRefusalInputs(configuration: configuration).bytes)
            epoch.append(0xFC)
            epoch.append(contentsOf: admission)
            return epoch
        }
        #expect(state.refusalEpoch == expectedEpoch(configuration))
        #expect(try await older.pull().fetched == 0)

        // The reader's build raises the ceiling: the epoch moves, the band is read again, and the version joins.
        let newer = engine(1 << 62)
        let upgraded = try await newer.pull()
        #expect(upgraded.fetched >= 1 && upgraded.recordsRefused.isEmpty)
        #expect(try await a.store.record(RecordKey(recordID: id, kind: .item))?.version == saved.version)
        state = try await newer.currentState()
        #expect(state.accepted[name] != nil && state.refused[name] == nil)
        configuration.maximumVersion = 1 << 62
        #expect(state.refusalEpoch == expectedEpoch(configuration))
    }

    /// The review's PoC7 (finding 8). A device of the account (a buggy client) signs a band holding a record entry for
    /// one ID with the envelope sealed for another, of a record the reader does not hold, so no merge would open it.
    /// The entry's own context check refuses it, and the test names that reason, so that removing the check (which the
    /// opening on arrival would otherwise mask) fails it.
    @Test("a swapped record envelope of a record the reader does not hold is refused for its context")
    func swappedEnvelopeOfAnUnheldRecord() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x5A9)
        let sealedFor = H.randomID(using: &generator)
        let index = try await a.band(of: sealedFor)
        let claimed = try await H.id(inBand: index, of: a, using: &generator)
        var row = try await a.keyring.sealItem(
            H.stampedLogin(sealedFor, title: "sealed for another record", version: 5, device: a.deviceID))
        row.recordID = claimed
        let band = try await a.signedBand(
            index: index, counter: 700, records: [BandRecord(key: row.key, row: row, erasure: nil)])
        let name = BandLocation(vaultID: H.vault, device: a.deviceID, index: index).name
        await household.base.tamper(name, contents: band)
        let report = try await b.pull()
        #expect(report.recordsRefused == [BandRejection(name: name, reason: .recordContextMismatch(claimed))])
        #expect(await b.store.record(row.key) == nil)
    }

    /// A1 copies a genuine band of one vault into another vault's folder, under the same device and index. The context
    /// a reader expects names the vault where it found the band, so the band fails before decryption, even where the
    /// reader holds both vaults' keys.
    @Test("a band copied into another vault fails its context before decryption")
    func bandMovedToAnotherVault() async throws {
        let keys = FakeAccountKeys(seed: 4)
        let transport = InMemoryBandTransport()
        let (writer, _) = await Self.household(keys, transport: transport)
        try await writer.save(Self.login(Self.record(4), title: "vault one"))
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

/// Band checks (P6) against A1 and insiders, moved here from the band engine's own suites (review finding 19).
extension AdversarialBandSyncTests {
    enum Tamper: String, CaseIterable, Sendable {
        case flippedByte, movedToAnotherIndex, movedToAnotherDevice, laterFormat, counterDisagrees
    }

    /// A1, which can write any file and holds no key, presents a genuine band where it is not (another index, another
    /// device), relabels its container's counter, flips a byte of it, or relabels its format. Each fails a check of the
    /// band itself before anything is joined (the context before decryption, then the signature over the name), so the
    /// copy is ignored whole: it removes nothing and adds nothing (P6). The format is no exception (§7.11, rule 6):
    /// nobody signed the relabelled one, so it is damage and asks for no update. Refused for its bytes, it is fetched
    /// again only when its token moves, and the genuine band is joined as ever.
    @Test(
        "a tampered or malformed band is ignored whole and leaves the join exactly as it was",
        arguments: Tamper.allCases)
    func ignoredWhole(_ tamper: Tamper) async throws {
        let household = await H.make(3)
        let (a, b, c) = (household.devices[0], household.devices[1], household.devices[2])
        var generator = SeededGenerator(seed: 0x9_6)
        let ids = (0..<8).map { _ in H.randomID(using: &generator) }
        for id in ids { try await a.save(H.login(id, title: "original")) }
        try await household.settle()
        let index = try await a.band(of: ids[0])
        let name = BandLocation(vaultID: H.vault, device: a.deviceID, index: index).name
        let genuine = await household.base.allObjects[name]!
        let reference = try await H.current(b)
        let erasuresBefore = try await b.state().erasures

        let bad: [UInt8]
        var at = name
        let expected: BandRejectionReason
        switch tamper {
        case .flippedByte:
            var bytes = genuine
            bytes[bytes.count - 5] ^= 0x40
            bad = bytes
            expected = .keyring(.authenticationFailed)
        case .movedToAnotherIndex:
            bad = genuine
            at = BandLocation(vaultID: H.vault, device: a.deviceID, index: (index + 1) % 32).name
            expected = .envelope(.contextMismatch)
        case .movedToAnotherDevice:
            bad = genuine
            at = BandLocation(vaultID: H.vault, device: c.deviceID, index: index).name
            expected = .envelope(.contextMismatch)
        case .laterFormat:
            var bytes = genuine
            bytes[4] = 2
            bad = bytes
            expected = .envelope(.contextMismatch)
        case .counterDisagrees:
            var object = try BandObject.parse(genuine)
            object.counter += 1
            bad = object.serialized()
            expected = .envelope(.contextMismatch)
        }
        await household.base.tamper(at, contents: bad)
        let report = try await b.pull()
        #expect(report.rejected == [BandRejection(name: at, reason: expected)], "\(tamper)")
        #expect(report.joined == 0 && report.applied == 0, "\(tamper): \(report.joined) joined")
        #expect(try await H.current(b) == reference, "\(tamper) changed the join")
        #expect(try await b.state().erasures == erasuresBefore)
        #expect(!report.requiresNewerVersion)
        // Ignored for its bytes, it is looked at again only when its token moves (review finding 2).
        #expect(try await b.pull().fetched == 0)
        // The genuine band, written again by its author, is joined as ever.
        if at == name {
            await household.base.tamper(name, contents: genuine)
            #expect(try await b.pull().rejected.isEmpty)
            #expect(try await H.current(b) == reference)
        }
    }

    enum RecordTamper: String, CaseIterable, Sendable {
        case inTheWrongBand, swappedEnvelope, doesNotOpen, aboveTheCeiling
    }

    /// A device of the account whose client is buggy, or whose holder plants junk under its own name (an insider that
    /// can sign its own bands; A1 cannot), signs a band holding one bad record beside a genuine one: a record in
    /// another band, an envelope swapped in from another record, a version that does not open, or one above U5's
    /// ceiling. The band's signature and AEAD vouch for every other record, so that record alone is kept aside, never
    /// stored, and the rest is joined; it removes nothing and adds nothing (P6, per record). Refused for its bytes, the
    /// band is not fetched again until its token moves.
    @Test(
        "a record that fails its own checks is kept aside alone, and the rest of its band is joined",
        arguments: RecordTamper.allCases)
    func refusedAlone(_ tamper: RecordTamper) async throws {
        let household = await H.make(3)
        let (a, b) = (household.devices[0], household.devices[1])
        var generator = SeededGenerator(seed: 0x9_7)
        let ids = (0..<8).map { _ in H.randomID(using: &generator) }
        for id in ids { try await a.save(H.login(id, title: "original")) }
        try await household.settle()
        let target = ids[0]
        let index = try await a.band(of: target)
        let name = BandLocation(vaultID: H.vault, device: a.deviceID, index: index).name
        // What the band also carries, genuinely: a new item.
        let newcomer = try await H.id(inBand: index, of: a, using: &generator)
        let planted = try await a.keyring.sealItem(
            H.stampedLogin(newcomer, title: "planted", version: 50, device: a.deviceID))
        let existing = await a.store.record(RecordKey(recordID: target, kind: .item))!
        let held = await b.store.record(RecordKey(recordID: target, kind: .item))

        let bad: StoredRecord
        let expected: BandRejectionReason
        switch tamper {
        case .inTheWrongBand:
            let elsewhere = try await H.id(notIn: [index], of: a, using: &generator)
            bad = try await a.keyring.sealItem(
                H.stampedLogin(elsewhere, title: "misfiled", version: 60, device: a.deviceID))
            expected = .wrongBand(elsewhere)
        case .swappedEnvelope:
            let sealedFor = try await H.id(inBand: index, of: a, using: &generator)
            var swapped = try await a.keyring.sealItem(
                H.stampedLogin(sealedFor, title: "swapped", version: 55, device: a.deviceID))
            swapped.recordID = target
            bad = swapped
            expected = .recordContextMismatch(target)
        case .doesNotOpen:
            var broken = existing
            broken.version = existing.version + 10
            broken.envelope = try await a.keyring.sealRecord(
                [1, 2, 3], recordID: target, kind: .item,
                schemaVersion: BandTestClient.schemaVersions[.item]!.upperBound,
                vaultID: H.vault, version: broken.version
            ).envelope
            bad = broken
            expected = .recordDoesNotOpen(target)
        case .aboveTheCeiling:
            bad = try await a.keyring.sealItem(
                H.stampedLogin(target, title: "too high", version: (1 << 62) + 1, device: a.deviceID))
            expected = .versionAboveCeiling(target)
        }
        let band = try await a.signedBand(
            index: index, counter: 1_000,
            records: [
                BandRecord(key: planted.key, row: planted, erasure: nil),
                BandRecord(key: bad.key, row: bad, erasure: nil),
            ])
        await household.base.tamper(name, contents: band)
        let report = try await b.pull()
        #expect(report.rejected.isEmpty, "\(tamper)")
        #expect(report.recordsRefused == [BandRejection(name: name, reason: expected)], "\(tamper)")
        #expect(report.joined == 1, "\(tamper)")
        #expect(try await b.item(newcomer).title == "planted")
        #expect(await b.store.record(RecordKey(recordID: target, kind: .item)) == held, "\(tamper) changed the target")
        #expect(await b.store.record(bad.key) != bad, "\(tamper): the refused version was stored")
        let quarantined = QuarantinedRecord(
            record: BandRecord(key: bad.key, row: bad, erasure: nil), carriedBy: a.deviceID)
        #expect(try await b.state().quarantine.contains(quarantined))
        // Refused for its bytes: looked at again only when its token moves.
        #expect(try await b.pull().fetched == 0)
    }

    /// Review finding N5's checks. A signer of the vault (a buggy client of the account in phase 1, any member in
    /// phase 2) puts a record of a kind the reader passes over into its band, misfiled in another band or above U5's
    /// ceiling. The reader cannot open it, but checks what it can unread: the record is refused alone, for its bytes,
    /// and never kept or written on under the reader's own signature, where every reader would have to refuse it.
    @Test(
        "a passed-over record in the wrong band or above the ceiling is refused, and never kept",
        arguments: [false, true])
    func passedOverRecordChecked(_ aboveCeiling: Bool) async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x05E_A5 &+ (aboveCeiling ? 1 : 0))
        let index = 3
        let recordID =
            aboveCeiling
            ? try await H.id(inBand: index, of: a, using: &generator)
            : try await H.id(notIn: [index], of: a, using: &generator)
        let status = try await a.keyring.sealRecord(
            [5], recordID: recordID, kind: .scanStatus, schemaVersion: 1, vaultID: H.vault,
            version: aboveCeiling ? (1 << 62) + 1 : 1)
        let name = BandLocation(vaultID: H.vault, device: a.deviceID, index: index).name
        await household.base.tamper(
            name,
            contents: try await a.signedBand(
                index: index, counter: 1_000, records: [BandRecord(key: status.key, row: status, erasure: nil)]))
        let report = try await b.pull()
        let expected: BandRejectionReason = aboveCeiling ? .versionAboveCeiling(recordID) : .wrongBand(recordID)
        #expect(report.rejected.isEmpty && report.passedOver == 1)
        #expect(report.recordsRefused == [BandRejection(name: name, reason: expected)])
        #expect(try await b.state().stash.isEmpty)
        #expect(try await b.pull().fetched == 0)
    }

    /// Review finding NEW-6 (PoC-NEW6 `craftedHigherVersion`). The threat is a signer of the vault (a device of the
    /// account, later revoked; in phase 2 any member) that seals, in its own band, an entry for a record of a kind the
    /// reader passes over, at a version of its choosing, to displace the genuine version the reader carries on for a
    /// revoked device. Before the fix the stash checked only U5's ceiling and the reader's band kept the latest entry
    /// per slot, so after both carriers were revoked a newer device found the crafted version and the genuine one on no
    /// band at all. Now a passed-over entry more than `maximumVersionJump` above what the reader holds is out of reach,
    /// never kept and tried again only while its carrier is trusted, and nothing the reader keeps is ever displaced.
    /// The second half holds by the side-by-side entries alone (review Info A): what the bound still checks is that the
    /// crafted version is not kept and written on in every reader's hand-on.
    @Test("a crafted passed-over version beyond U5's jump is never kept, nor written on in a reader's hand-on")
    func craftedPassedOverVersionRefused() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9061)
        try await a.save(H.login(H.randomID(using: &generator)))
        try await a.sync()
        let recordID = H.randomID(using: &generator)
        let key = RecordKey(recordID: recordID, kind: .scanStatus)
        let (g, r) = (H.randomID(using: &generator), H.randomID(using: &generator))
        var genuine: StoredRecord?
        for (device, version) in [(g, UInt64(1)), (r, UInt64(1) << 40)] {
            let writer = await household.statusDevice(device)
            let row = try await writer.keyring.sealRecord(
                [device == g ? 1 : 2], recordID: recordID, kind: .scanStatus, schemaVersion: 1, vaultID: H.vault,
                version: version)
            if device == g { genuine = row }
            try await writer.store.commit(StoreChange(upserts: [row]))
            try await writer.engine.publish()
        }
        let index = try await a.band(of: recordID)
        let crafted = BandLocation(vaultID: H.vault, device: r, index: index).name
        let first = try await a.sync()
        #expect(first.recordsRefused.contains(BandRejection(name: crafted, reason: .versionOutOfReach(recordID))))
        #expect(try await a.state().stash.keys.map(\.carriedBy) == [g])
        // Out of reach is this reader's own reason: the band is fetched again while R is trusted, and refused again.
        #expect(
            try await a.sync().recordsRefused.contains(
                BandRejection(name: crafted, reason: .versionOutOfReach(recordID))))
        for retired in [g, r] {
            await household.keys.retire(device: retired)
            try await a.sync()
        }
        #expect(try await a.state().stash.keys.allSatisfy { $0.carriedBy != r })
        let late = await household.statusDevice(H.randomID(using: &generator))
        try await late.engine.pull()
        #expect(await late.store.record(key) == genuine)
    }

    /// The review's PoC5 (finding 3). The threat is any signer of the vault (in phase 1 a buggy device of the account,
    /// in phase 2 any member): a signer (a buggy client of the account) puts a version of a record that does not
    /// decode, or one at the top version, into its band. A reader that holds nothing of the record keeps it aside and
    /// never stores it, so it neither shows an unreadable item nor carries the row on in a band of its own, and a later
    /// genuine band carrying that record and an unrelated one is joined as ever.
    @Test(
        "a record that does not open, or sits at the top version, never poisons the record or its band",
        arguments: [7, UInt64.max])
    func poisonRow(_ version: UInt64) async throws {
        let household = await H.make(3)
        let (a, b, c) = (household.devices[0], household.devices[1], household.devices[2])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9015)
        let x = H.randomID(using: &generator)
        let index = try await a.band(of: x)
        let w = try await H.id(inBand: index, of: a, using: &generator)
        let junk = try await a.keyring.sealRecord(
            [1, 2, 3], recordID: x, kind: .item, schemaVersion: BandTestClient.schemaVersions[.item]!.upperBound,
            vaultID: H.vault, version: version)
        let band = try await a.signedBand(
            index: index, counter: 900, records: [BandRecord(key: junk.key, row: junk, erasure: nil)])
        await household.base.tamper(
            BandLocation(vaultID: H.vault, device: a.deviceID, index: index).name, contents: band)
        await household.wroteItself(a.deviceID, in: a.stateStore)
        let first = try await c.pull()
        #expect(
            first.recordsRefused.map(\.reason) == [version == .max ? .versionAboveCeiling(x) : .recordDoesNotOpen(x)])
        #expect(await c.store.record(junk.key) == nil)
        try await b.save(H.login(x, title: "genuine X"))
        try await b.save(H.login(w, title: "W, unrelated"))
        try await b.sync()
        try await c.pull()
        try await b.edit(w) { $0.title = "W, edited" }
        try await b.edit(x) { $0.title = "X, edited" }
        try await b.sync()
        let second = try await c.pull()
        #expect(second.rejected.isEmpty)
        #expect(try await c.item(w).title == "W, edited")
        #expect(try await c.item(x).title == "X, edited")
        // C's own band never carries the junk.
        try await c.edit(x) { $0.title = "X, from C" }
        try await c.sync()
        try await a.sync()
        #expect(try await a.item(x).title == "X, from C")
    }

    /// U5's jump bound (review finding 3), against a signer that writes an implausible version (a buggy client, or in
    /// phase 2 a member) to freeze a record or to pass every later version: a version far above anything this device
    /// holds is kept aside, not stored; versions met before the ones that bring it within reach are tried again, lowest
    /// first, once the rest of the pull is joined, as the log engine does (Z25); one still out of reach stays aside and
    /// its band is fetched again.
    @Test("a version beyond the jump bound is kept aside; versions brought within reach by the pull are joined")
    func versionJump() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        var generator = SeededGenerator(seed: 0x05_5)
        try await a.save(H.login(H.randomID(using: &generator), title: "held"))
        try await household.settle()
        var configuration = BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions)
        configuration.maximumVersionJump = 10
        let reader = BandSyncEngine(
            vaultID: H.vault, deviceID: b.deviceID, store: b.store, stateStore: b.stateStore,
            transport: household.base, keyring: b.keyring, merger: FakeItemMerger(keyring: b.keyring),
            configuration: configuration)
        let index = 4
        var rows: [UInt64: StoredRecord] = [:]
        for version: UInt64 in [5, 14, 23, 1_000] {
            let id = try await H.id(inBand: index, of: a, using: &generator)
            rows[version] = try await a.keyring.sealItem(
                H.stampedLogin(id, title: "at \(version)", version: version, device: a.deviceID))
        }
        let band = try await a.signedBand(
            index: index, counter: 2_000, records: rows.values.map { BandRecord(key: $0.key, row: $0, erasure: nil) })
        let name = BandLocation(vaultID: H.vault, device: a.deviceID, index: index).name
        await household.base.tamper(name, contents: band)
        let report = try await reader.pull()
        #expect(report.recordsRefused == [BandRejection(name: name, reason: .versionOutOfReach(rows[1_000]!.recordID))])
        for version: UInt64 in [5, 14, 23] { #expect(await b.store.record(rows[version]!.key) == rows[version]) }
        #expect(await b.store.record(rows[1_000]!.key) == nil)
        #expect(
            try await reader.currentState().quarantine.contains(
                QuarantinedRecord(
                    record: BandRecord(key: rows[1_000]!.key, row: rows[1_000], erasure: nil), carriedBy: a.deviceID)))
        // Out of reach is the reader's state, not the band's: it is fetched again at the next sync.
        #expect(try await reader.pull().fetched == 1)
    }

    /// A1, or a member on a file provider that can plant copies (A4), plants junk beside a genuine band. Each copy is
    /// checked alone: the junk costs itself, and the genuine copy is joined.
    @Test("a copy that fails beside one that passes costs the failing copy alone")
    func failingCopyBesideAGoodOne() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9_8)
        let id = H.randomID(using: &generator)
        try await a.save(H.login(id, title: "genuine"))
        try await a.sync()
        let name = BandLocation(vaultID: H.vault, device: a.deviceID, index: try await a.band(of: id)).name
        await household.base.plantCopy(name, contents: [0x57, 0x57, 0x42, 0x4F, 1, 0, 0])
        let report = try await b.pull()
        #expect(report.joined == 1 && report.rejected.count == 1)
        #expect(try await b.item(id).title == "genuine")
    }
}

/// Bands that others rely on, taken away (docs/02-architecture.md §7.11, rule 3).
extension AdversarialBandSyncTests {
    private static let oversizedJunk = [UInt8](repeating: 0x57, count: BandFormat.maximumBandLength + 1)

    /// A1 takes away the bands of a phone that was lost and never revoked: it deletes some and writes junk over the
    /// others, for some of them more than any reader takes. Nobody will write them again but the devices that had read
    /// them, and a device that enrols later must not find an emptier vault with only a report to say so. New junk at
    /// every sync costs no further upload.
    @Test("a lost device's bands, deleted or overwritten, are made good by whoever had read them")
    func lostDevicesBandsTakenAway() async throws {
        let household = await H.make(2)
        let (lost, device) = (household.devices[0], household.devices[1])
        try await household.settle()
        let ids = try await H.idsInDistinctBands(6, of: lost, seed: 0xA1_60)
        for id in ids { try await lost.save(H.login(id)) }
        try await lost.sync()
        #expect(try await device.sync().bandsWritten.isEmpty)
        for index in 0..<32 {
            let name = BandLocation(vaultID: H.vault, device: lost.deviceID, index: index).name
            switch index % 4 {
            case 1: await household.base.tamper(name, contents: [0x57, 0x57, UInt8(index)])
            case 3: await household.base.tamper(name, contents: Self.oversizedJunk)
            default: await household.base.delete(name)
            }
        }
        let report = try await device.sync()
        var expected: Set<Int> = []
        for id in ids { expected.insert(try await device.band(of: id)) }
        #expect(Set(report.bandsWritten) == expected && report.missing.count == 16)
        #expect(try await Set(household.newcomer().items.keys) == Set(ids))
        for round in 0..<3 {
            let name = BandLocation(vaultID: H.vault, device: lost.deviceID, index: 1).name
            await household.base.tamper(name, contents: round == 1 ? Self.oversizedJunk : [0x57, UInt8(round)])
            #expect(try await device.sync().bandsSettled.isEmpty)
        }
    }

    /// A1 puts an older band of a phone that was lost back in its place, under as many junk copies as a reader takes.
    /// The older one is genuine, so the band is there, and only what it lacks shows that it went back. Other junk at
    /// every sync has it read again, and costs no further upload.
    @Test("an older band put back under more junk than is read does not hide what its author wrote since")
    func olderBandBuriedInJunk() async throws {
        let household = await H.make(2)
        let (lost, device) = (household.devices[0], household.devices[1])
        var generator = SeededGenerator(seed: 0xA1_63)
        let id = H.randomID(using: &generator)
        try await lost.save(H.login(id, title: "first"))
        try await household.settle()
        try await lost.edit(id) { $0.title = "second" }
        try await lost.sync()
        try await device.sync()
        let band = try await device.band(of: id)
        let location = BandLocation(vaultID: H.vault, device: lost.deviceID, index: band)
        await household.base.rollBack(location.name)
        for n in 0..<BandSyncConfiguration(schemaVersions: [:]).maximumCopiesPerBand {
            await household.base.plantCopy(location.name, contents: [0x57, UInt8(n)])
        }
        let report = try await device.sync()
        #expect(report.bandsWritten == [band])
        #expect(report.rejected.contains(BandRejection(name: location.name, reason: .copiesLeftUnread)))
        #expect(try await device.sync().bandsSettled.isEmpty)
        #expect(try await household.newcomer().items[id]?.title == "second")
        for round in 0..<3 {
            await household.base.plantCopy(location.name, contents: [0x58, UInt8(round)])
            #expect(try await device.sync().bandsWritten.isEmpty)
        }
    }

    /// A1 refuses one band of a new device from its first upload on, so that the device never counts as enrolled, and
    /// then deletes the others. Expected only of an enrolled device, they went unnoticed: nothing was written again,
    /// reported or asked, and a device that enrolled later found no item. One deleted is written again, and all of them
    /// deleted is a reset, which A1 must not be able to turn into a whole vault uploaded unasked (§7.10).
    @Test("a store that keeps a device from enrolling cannot take its bands away unnoticed")
    func bandsTakenFromADeviceNeverEnrolled() async throws {
        let household = await H.make(1)
        let hostile = HostileBandTransport(base: household.base)
        let device = await household.device(household.devices[0].deviceID, transport: hostile)
        let ids = try await H.idsInDistinctBands(4, of: device, seed: 0xA1_62)
        for id in ids { try await device.save(H.login(id)) }
        let index = try await device.band(of: ids[0])
        let refused = BandLocation(vaultID: H.vault, device: device.deviceID, index: (index + 1) % 32)
        await hostile.refusePuts(of: [refused.name])
        try await device.sync()
        let taken = BandLocation(vaultID: H.vault, device: device.deviceID, index: index)
        await household.base.delete(taken.name)
        let report = try await device.sync()
        #expect(report.missing == [taken] && report.bandsWritten == [index])
        #expect(try await household.newcomer().items[ids[0]] != nil)
        for name in await household.base.allObjects.keys { await household.base.delete(name) }
        for _ in 0..<2 { await #expect(throws: BandSyncError.resetSuspected) { try await device.sync() } }
        #expect(await household.base.allObjects.isEmpty)
    }

    /// A1 writes junk over every band of a device that goes on syncing. It reads nothing of its own there, and must not
    /// take that for nothing to do: it writes them all again, as it does deleted ones. Junk one byte over the limit is
    /// not even read, which must not pass for a band found whole.
    @Test("a device whose own bands are all overwritten with junk writes them again", arguments: [false, true])
    func ownBandsOverwritten(_ oversized: Bool) async throws {
        let household = await H.make(2)
        let device = household.devices[0]
        var generator = SeededGenerator(seed: 0xA1_61)
        let id = H.randomID(using: &generator)
        try await device.save(H.login(id))
        try await household.settle()
        for index in 0..<32 {
            let name = BandLocation(vaultID: H.vault, device: device.deviceID, index: index).name
            await household.base.tamper(name, contents: oversized ? Self.oversizedJunk : [0x57, 0x57, UInt8(index)])
        }
        #expect(try await device.sync().bandsWritten == Array(0..<32))
        #expect(try await household.devices[1].sync().rejected.isEmpty)
        #expect(try await household.newcomer().items[id] != nil)
    }
}

/// A revoked device's bands after the revocation (ADR 0011, decision 3; third review of phase 1, finding NEW-4, which
/// clean-up's deferral leaves as a test that nothing is fetched and nothing is lost).
extension AdversarialBandSyncTests {
    /// Review finding NEW-1 (PoC-NEW1), without clean-up, and review Info C. A8, which can replace A's record store
    /// with an older file and leaves its band state alone, rolls A's store back to before record X; R, a device that
    /// never saw A's later version of X, edits X and is then revoked. A stores R's version, and its merge of R's
    /// version with its own published one fails (their join does not fit one record, F1.4 and SEC9). R's bands are
    /// never fetched again, so A's store is where R's edit lives. A's band used to carry its published version on in
    /// X's place and hold R's back, unreported (a row of another device's was assumed to be in that device's bands,
    /// which R's no longer are). Now A's band carries its published version beside R's (review finding R5-1), which the
    /// report names, so a device joining afterwards gets both versions at once, and once the
    /// merge succeeds, from A's join.
    @Test("a revoked device's version beside a version a band carries on reaches a later device at once")
    func heldBackRetiredVersionReachesALaterDevice() async throws {
        let household = await H.make(2)
        let (a, r) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9041)
        let x = H.randomID(using: &generator)
        let key = RecordKey(recordID: x, kind: .item)
        try await a.save(H.login(x, title: "A v1"))
        try await household.settle()
        for n in 2...4 { try await a.edit(x) { $0.title = "A v\(n)" } }
        try await a.sync()
        try await a.store.commit(StoreChange(deletions: [key]))
        try await r.edit(x) { $0.title = "edit by R" }
        try await r.publish()
        try await a.pull()
        #expect(try await a.item(x).title == "edit by R")
        await household.keys.retire(device: r.deviceID)
        let switchboard = MergeSwitch(failing: [x])
        let engine = BandSyncEngine(
            vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore,
            transport: household.base, keyring: a.keyring,
            merger: SwitchableBandMerger(base: FakeItemMerger(keyring: a.keyring), switchboard: switchboard),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        // Another edit in X's band writes it: R's row goes beside A's published version.
        let beside = try await H.id(inBand: try await a.band(of: x), of: a, using: &generator)
        try await a.save(H.login(beside, title: "beside X"))
        let written = try await engine.sync()
        #expect(written.bandsWritten.contains(try await a.band(of: x)))
        #expect(
            await household.base.allObjects.keys.filter { BandLocation(name: $0)?.device == r.deviceID }.count == 32)
        let early = await household.device(H.randomID(using: &generator))
        try await early.pull()
        let both = String(reflecting: try await early.item(x))
        #expect(both.contains("A v4") && both.contains("edit by R"))
        await switchboard.heal()
        try await engine.sync()
        let late = await household.device(H.randomID(using: &generator))
        try await late.pull()
        let seen = String(reflecting: try await late.item(x))
        #expect(seen.contains("A v4") && seen.contains("edit by R"))
    }

    enum TokenMove: String, CaseIterable, Sendable {
        /// The provider moved every token without a change (iCloud Drive's token is a date and a size).
        case sameBytes
        /// A revoked installation still running wrote a new version of its band after the revocation.
        case writtenAfterTheRevocation
        /// A1 replaced the band with bytes that are no band.
        case junk
        /// A1, or a revoked installation on a file provider, put the late version behind more unchanged copies than a
        /// fetch reads.
        case copiesLeftUnread
    }

    /// Review finding NEW-4 (PoC-NEW4), without clean-up. After R's revocation a token of R's bands moves: the provider
    /// (A1, or a provider that rewrites metadata, here every token), a revoked installation of R that still holds the
    /// vault key and writes once more (it signs as R, which no longer verifies), or A1 putting junk there. A revoked
    /// device's bands are never fetched again, whatever their tokens (decision 3), so nothing R wrote after the
    /// revocation reaches any store; and since nothing deletes them, R's bands stay, and what A and B joined of R
    /// before the revocation stays joined and is handed on.
    @Test(
        "a revoked device's band whose token moved after the revocation is never fetched, and nothing is lost",
        arguments: TokenMove.allCases)
    func movedRetiredBand(_ move: TokenMove) async throws {
        let household = await H.make(3)
        let (a, b, r) = (household.devices[0], household.devices[1], household.devices[2])
        var generator = SeededGenerator(seed: 0x9044)
        let y = H.randomID(using: &generator)
        try await r.save(H.login(y, title: "from R"))
        try await household.settle()
        try await a.edit(y) { $0.title = "A's edit of R's item" }
        try await household.settle()
        let index = try await r.band(of: y)
        let late = try await H.id(inBand: index, of: r, using: &generator)
        let lateRow = try await r.keyring.sealItem(
            H.stampedLogin(late, title: "written after the revocation", version: 1, device: r.deviceID))
        let afterRevocation = try await r.signedBand(
            index: index, counter: try await r.state().counter + 1,
            records: [BandRecord(key: lateRow.key, row: lateRow, erasure: nil)])
        await household.keys.retire(device: r.deviceID)
        let name = BandLocation(vaultID: H.vault, device: r.deviceID, index: index).name
        switch move {
        case .sameBytes:
            for other in 0..<32 {
                await household.base.moveToken(BandLocation(vaultID: H.vault, device: r.deviceID, index: other).name)
            }
        case .writtenAfterTheRevocation:
            await household.base.tamper(name, contents: afterRevocation)
        case .junk:
            await household.base.tamper(name, contents: [UInt8](repeating: 0x4A, count: 300))
        case .copiesLeftUnread:
            let current = try #require(await household.base.allObjects[name])
            for _ in 0..<BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions).maximumCopiesPerBand {
                await household.base.plantCopy(name, contents: current)
            }
            await household.base.plantCopy(name, contents: afterRevocation)
        }
        for _ in 0..<2 {
            for device in [a, b] {
                let report = try await device.sync()
                #expect(report.rejected.isEmpty, "\(move)")
                #expect(await device.store.record(lateRow.key) == nil, "\(move)")
                #expect(try await device.item(y).title == "A's edit of R's item", "\(move)")
            }
        }
        #expect(
            await household.base.allObjects.keys.filter { BandLocation(name: $0)?.device == r.deviceID }.count == 32)
        let fresh = await household.device(H.randomID(using: &generator))
        try await fresh.pull()
        #expect(try await fresh.item(y).title == "A's edit of R's item")
        #expect(await fresh.store.record(lateRow.key) == nil)
    }

    /// Review Info I. A1 plants enough names under this device's own prefix that the transport refuses to list it
    /// (`listingTooLarge`). A device writes nothing without its own listing (open question 4), so no edit of its
    /// reaches anyone for as long as the names stay: a stop A1 can make for good, which used to be reported only as one
    /// device among `listingsDeferred`. It is reported on its own now (`ownBandsUnlisted`), at every sync, with the
    /// transport's error, so the person can be told their changes are not leaving the device; nothing is written over
    /// bands this device could not list.
    @Test("an own prefix that cannot be listed is reported as such at every sync, and nothing is written")
    func ownPrefixUnlistedIsReported() async throws {
        let household = await H.make(2)
        try await household.settle()
        let hostile = HostileBandTransport(base: household.base)
        let a = BandTestClient(
            deviceID: household.devices[0].deviceID, vaultID: H.vault, keys: household.keys, transport: hostile,
            store: household.devices[0].store, stateStore: household.devices[0].stateStore)
        var generator = SeededGenerator(seed: 0xA605)
        let id = H.randomID(using: &generator)
        try await a.save(H.login(id, title: "not published while the prefix cannot be listed"))
        let prefix = BandLocation.prefix(H.vault, device: a.deviceID)
        await hostile.makeUnlistable(prefix: prefix, error: .listingTooLarge(prefix))
        #expect(try await a.pull().ownBandsUnlisted == .listingTooLarge(prefix))
        for _ in 0..<3 {
            let report = try await a.sync()
            #expect(report.ownBandsUnlisted == .listingTooLarge(prefix))
            #expect(report.bandsWritten.isEmpty)
        }
        #expect(try await a.publish().ownBandsUnlisted == .listingTooLarge(prefix))
        try await household.devices[1].pull()
        #expect(await household.devices[1].store.record(RecordKey(recordID: id, kind: .item)) == nil)
        // Once the names are gone the edit is published, and nothing is reported.
        await hostile.heal()
        let healed = try await a.sync()
        #expect(healed.ownBandsUnlisted == nil && !healed.bandsWritten.isEmpty)
        try await household.devices[1].pull()
        #expect(try await household.devices[1].item(id).title == "not published while the prefix cannot be listed")
    }
}
