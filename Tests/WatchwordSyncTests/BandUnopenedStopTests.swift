import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// Where PR #24's round 12 meets this branch's stop and lock reporting (the merge of round 12; docs/02-architecture.md
/// §7.11, "Where a lock is met, and which answers stop"). Review finding R12-1 keeps an own band's version this device
/// has not opened in the stash under this device, unmarked, and writes the band without it; review finding R12-3
/// classified an error the keyring's port does not name where the band digest is asked, as a thrown
/// `BandSyncError.keyringFailure`. On this branch such an error is a stop, reported (`stoppedBy == .other`) at the
/// catch that meets it, and a lock is reported wherever it is met (review K5-2). R12-1 adds keyring calls this branch
/// never made for such a version (its placement at every write, to hold it out, and at the pull where it opens), and
/// new outcomes beside a lock (a version stashed, then the pass locked): each is pinned here.
@Suite("Band sync engine: an own band's unopened version beside a stop or a lock")
struct BandUnopenedStopTests {
    typealias H = BandHousehold

    /// This device (`a`) holds Y, which a second installation of it wrote into its band 5, and Z, its own edit there,
    /// not yet published; `stop` decides what Y's `admit` answers.
    struct Fixture {
        let household: H
        let a: BandTestClient
        let stop: MergerStop
        let y: UUID
        let z: UUID
        let location: BandLocation
        var generator: SeededGenerator

        var slotOfY: StashKey { StashKey(recordID: y, rawKind: EnvelopeKind.item.rawValue, carriedBy: a.deviceID) }

        /// An engine over `a`'s stores, as a relaunch makes one: no band digest cached.
        func engine(
            keyring: any BandKeyring, configure: (inout BandSyncConfiguration) -> Void = { _ in }
        ) -> BandSyncEngine {
            var configuration = BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions)
            configure(&configuration)
            return BandSyncEngine(
                vaultID: H.vault, deviceID: a.deviceID, store: a.store, stateStore: a.stateStore,
                transport: household.base, keyring: keyring,
                merger: StoppingMerger(base: FakeItemMerger(keyring: a.keyring), stop: stop),
                configuration: configuration)
        }

        func band() async throws -> BandPayload {
            try #require(try await household.publishedBand(of: a, index: location.index))
        }
    }

    static func secondInstallation(seed: UInt64) async throws -> Fixture {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: seed)
        try await a.sync()
        let second = await household.device(a.deviceID)
        try await second.pull()
        let y = try await H.id(inBand: 5, of: a, using: &generator)
        try await second.save(H.login(y, title: "the second installation's"))
        #expect(try await second.sync().bandsWritten.contains(5))
        let z = try await H.id(inBand: 5, of: a, using: &generator)
        try await a.save(H.login(z, title: "this installation's"))
        return Fixture(
            household: household, a: a, stop: MergerStop(), y: y, z: z,
            location: BandLocation(vaultID: H.vault, device: a.deviceID, index: 5), generator: generator)
    }

    /// Y does not open here (its `admit` fails for a reason of this device's own), so the first sync stashes it unmarked
    /// and writes band 5 with Z and without it (review finding R12-1).
    static func stashedUnopened(seed: UInt64) async throws -> Fixture {
        let f = try await secondInstallation(seed: seed)
        await f.stop.arm([f.y], with: ForeignKeyringFailure())
        let first = try await f.engine(keyring: f.a.keyring).sync()
        #expect(first.bandsWritten.contains(5) && first.unopenedHeld == [RecordKey(recordID: f.y, kind: .item)])
        let slot = try #require(try await f.a.state().stash[f.slotOfY])
        #expect(slot.records.count == 1 && slot.opened.isEmpty)
        #expect(!(try await f.band()).records.contains { $0.key.recordID == f.y })
        return f
    }

    /// M8-R1 and M8-R4: the write's placement of a stashed unopened version (`handOn`, through `keyed`). The threat is a
    /// phase 2 keyring failing outside its port's contract (a Keychain read, a store's error passed on) when asked for
    /// the band of a version this device keeps unopened, which it asks at every write to hold the version out. Merged
    /// as text, round 12's `band(of:)` made that a thrown `keyringFailure` out of `sync()`, after the pull was saved,
    /// at every sync while the keyring fails; this branch's rule makes it the keyring's stop: reported, nothing written,
    /// nothing reserved or lost, and the version still kept, unmarked.
    @Test("an unknown keyring error placing a stashed unopened version at the write is a reported stop")
    func stopPlacingAStashedUnopenedVersionAtTheWrite() async throws {
        var f = try await Self.stashedUnopened(seed: 0x8C01)
        let keyring = DigestTripKeyring(base: f.a.keyring)
        await keyring.arm(f.y, .unclassified)
        let relaunched = f.engine(keyring: keyring)
        let later = try await H.id(inBand: 5, of: f.a, using: &f.generator)
        try await f.a.save(H.login(later, title: "later"))
        let objects = await f.household.base.allObjects

        let stopped = try await relaunched.sync()
        #expect(stopped.stoppedBy == .other && !stopped.locked)
        #expect(stopped.bandsWritten.isEmpty)
        #expect(await f.household.base.allObjects == objects)
        let slot = try #require(try await f.a.state().stash[f.slotOfY])
        #expect(slot.records.count == 1 && slot.opened.isEmpty)

        let again = try await relaunched.sync()
        #expect(again.stoppedBy == nil && again.bandsWritten.contains(5))
        #expect(again.unopenedHeld == [RecordKey(recordID: f.y, kind: .item)])
        let band = try await f.band()
        #expect(band.records.contains { $0.key.recordID == later } && band.records.contains { $0.key.recordID == f.z })
        #expect(!band.records.contains { $0.key.recordID == f.y })
    }

    /// M8-R4: the stash join's placement of a stashed version that opens now (review finding R11-1's dirty-on-open,
    /// reached by R12-1's own entries). The threat is the same keyring failure, met as the version opens after a
    /// relaunch. Merged as text it was thrown out of the pull; here it ends the pull with a report and nothing of the
    /// stash join committed: the version stays unmarked and its band is not marked, so the next pull opens and places
    /// it again, and the band is written holding it.
    @Test("an unknown keyring error placing a stashed version as it opens ends the pull, reported, nothing marked")
    func stopPlacingAStashedVersionThatOpened() async throws {
        let f = try await Self.stashedUnopened(seed: 0x8C02)
        await f.stop.arm([], with: nil)
        let keyring = DigestTripKeyring(base: f.a.keyring)
        await keyring.arm(f.y, .unclassified)
        let relaunched = f.engine(keyring: keyring)
        let dirty = try await f.a.state().dirtyBands

        let pulled = try await relaunched.pull()
        #expect(pulled.stoppedBy == .other && pulled.applied == 0)
        let state = try await f.a.state()
        let slot = try #require(state.stash[f.slotOfY])
        #expect(slot.records.count == 1 && slot.opened.isEmpty)
        #expect(state.dirtyBands == dirty)
        #expect(await f.a.store.record(RecordKey(recordID: f.y, kind: .item)) == nil)

        let again = try await relaunched.sync()
        #expect(again.stoppedBy == nil && again.bandsWritten.contains(5))
        #expect(try await f.a.item(f.y).title == "the second installation's")
        let band = try await f.band()
        #expect(band.records.contains { $0.key.recordID == f.y } && band.records.contains { $0.key.recordID == f.z })
        #expect(try await f.a.state().stash[f.slotOfY] == nil)
    }

    /// M8-R3, path 8: a lock at the write that leaves the version out. The threat is the vault locking as the band
    /// written without Y is sealed. R12-1 frees the band from Y, not from the lock: the lock is reported, nothing is
    /// written (the copy on the transport still holds Y, and not Z), and Y stays in the stash, saved with the join that
    /// put it there. Unlocked, the band is written with Z and without Y; once Y opens, with both.
    @Test("a lock writing an own band without its unopened version is reported, and the band waits whole")
    func lockWritingTheBandWithoutTheVersion() async throws {
        let f = try await Self.secondInstallation(seed: 0x8C03)
        await f.stop.arm([f.y], with: ForeignKeyringFailure())
        let keyring = SwitchingBandKeyring(base: f.a.keyring)
        await keyring.arm(.seal, with: SyncKeyringError.locked)
        let engine = f.engine(keyring: keyring)
        let copy = await f.household.base.allObjects[f.location.name]

        let locked = try await engine.sync()
        #expect(locked.locked && locked.stoppedBy == nil)
        #expect(locked.bandsWritten.isEmpty)
        #expect(locked.recordsRefused.contains(BandRejection(name: f.location.name, reason: .admissionFailed(f.y))))
        #expect(await f.household.base.allObjects[f.location.name] == copy)
        let slot = try #require(try await f.a.state().stash[f.slotOfY])
        #expect(slot.records.count == 1 && slot.opened.isEmpty)

        await keyring.arm(nil)
        let unlocked = try await engine.sync()
        #expect(!unlocked.locked && unlocked.bandsWritten.contains(5))
        #expect(unlocked.unopenedHeld == [RecordKey(recordID: f.y, kind: .item)])
        let without = try await f.band()
        #expect(without.records.contains { $0.key.recordID == f.z })
        #expect(!without.records.contains { $0.key.recordID == f.y })

        await f.stop.arm([], with: nil)
        #expect(try await engine.sync().bandsWritten.contains(5))
        let both = try await f.band()
        #expect(both.records.contains { $0.key.recordID == f.y } && both.records.contains { $0.key.recordID == f.z })
    }

    /// M8-R3, the record loop's lock arm: only a lock still holds an own band back. The threat is the vault locking as
    /// Y, in this device's own band, is admitted (the merger opens it through the session). Unlike a failure of the
    /// merger's own (R12-1), a lock ends the pass: the band is not joined or written, Y is not stashed (the copy holds
    /// it), and the lock is reported. Unlocked, band 5 is written with both.
    @Test("a lock admitting an own band's version holds the band, reported, and stashes nothing")
    func lockAtAnOwnVersionsAdmissionHoldsTheBand() async throws {
        let f = try await Self.secondInstallation(seed: 0x8C04)
        await f.stop.arm([f.y], with: SyncKeyringError.locked)
        let engine = f.engine(keyring: f.a.keyring)
        let copy = await f.household.base.allObjects[f.location.name]

        let locked = try await engine.sync()
        #expect(locked.locked && locked.stoppedBy == nil)
        #expect(locked.bandsWritten.isEmpty && locked.unopenedHeld.isEmpty)
        #expect(await f.household.base.allObjects[f.location.name] == copy)
        #expect(try await f.a.state().stash[f.slotOfY] == nil)

        await f.stop.arm([], with: nil)
        #expect(try await engine.sync().bandsWritten.contains(5))
        let both = try await f.band()
        #expect(both.records.contains { $0.key.recordID == f.y } && both.records.contains { $0.key.recordID == f.z })
    }

    /// M8-R3 with review K5-2, paths 4 and 5: the parking of an own band's versions out of reach, where R12-1 stashes a
    /// version that does not open and K5-2 ends the parking at a lock. The threat is A8 rolling this device's store
    /// back (its own band holds versions far above the store), with `beyond`'s admission failing for a reason of the
    /// reader's own and the vault locking at `other`'s. `beyond` is stashed under the reader, unmarked, and saved with
    /// the pass (merged as text it was written into a state the loop then overwrote, and lost); the lock is reported and
    /// `other` is neither parked nor stashed. Lifted, both are carried in the band.
    @Test("parking stashes a version that does not open, then a lock ends it: the stashed version is kept")
    func parkingStashesThenLocks() async throws {
        let (household, reader, seeded) = try await BandKeyringStopTests.readerOfOne(seed: 0x8C05)
        var generator = seeded
        let index = try await household.device(reader.deviceID).band(of: H.randomID(using: &generator))
        let planted = try await BandKeyringStopTests.plantOutOfReach(
            household, reader: reader, index: index, using: &generator)
        await reader.stop.arm(each: [planted.beyond: ForeignKeyringFailure(), planted.other: SyncKeyringError.locked])

        let pulled = try await reader.engine.pull()
        #expect(pulled.locked && pulled.stoppedBy == nil)
        #expect(
            pulled.recordsRefused.contains(
                BandRejection(name: planted.location.name, reason: .admissionFailed(planted.beyond))))
        let state = try await reader.engine.currentState()
        let slot = try #require(
            state.stash[
                StashKey(recordID: planted.beyond, rawKind: EnvelopeKind.item.rawValue, carriedBy: reader.deviceID)])
        #expect(slot.records.count == 1 && slot.opened.isEmpty)
        #expect(state.stash.keys.allSatisfy { $0.recordID != planted.other })
        #expect(await household.base.allObjects[planted.location.name] == planted.bytes)

        await reader.stop.arm([], with: nil)
        let again = try await reader.engine.sync()
        #expect(!again.locked && again.bandsWritten.contains(index))
        let stash = try await reader.engine.currentState().stash
        for id in [planted.beyond, planted.other] {
            let kept = try #require(
                stash[StashKey(recordID: id, rawKind: EnvelopeKind.item.rawValue, carriedBy: reader.deviceID)])
            #expect(kept.records.count == 1 && kept.opened == kept.records)
        }
    }
}

/// Where PR #24's round 13 meets this branch's stop and lock reporting (the merge of round 13; docs/02-architecture.md
/// §7.11). Review finding R13-2 gives an own band's versions this device has not opened a share of the stash; past it a
/// version is not stashed, it is named (`ownStashFull`), and its band is held (K4-1). The share is asked only where the
/// version would be stashed, after every lock and stop arm, and makes no keyring call; these tests pin what a lock or a
/// stop met after it, in the same pass, leaves: never the version stashed, never the band written, the copy that holds
/// the version as it was, and, lifted, the band written with everything. Each runs with a share of none
/// (`maximumStashedPerDevice = 0`), so the first unopened version is past it.
@Suite("Band sync engine: the own share of unopened versions beside a stop or a lock")
struct BandUnopenedShareStopTests {
    typealias H = BandHousehold

    static func noShare(_ configuration: inout BandSyncConfiguration) { configuration.maximumStashedPerDevice = 0 }

    /// The second-installation fixture of `BandUnopenedStopTests`, with two versions of the second installation's in
    /// band 5, `first` and `second` in the order the band holds them (the record loop meets `first` first), and `z`,
    /// this installation's edit there, not yet published.
    struct TwoVersions {
        let f: BandUnopenedStopTests.Fixture
        let first: UUID
        let second: UUID
        let copy: [UInt8]?

        var location: BandLocation { f.location }

        func stashed(_ id: UUID) async throws -> Bool {
            try await f.a.state().stash.keys.contains { $0.recordID == id }
        }
    }

    static func twoVersions(seed: UInt64) async throws -> TwoVersions {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: seed)
        try await a.sync()
        let second = await household.device(a.deviceID)
        try await second.pull()
        let y = try await H.id(inBand: 5, of: a, using: &generator)
        let w = try await H.id(inBand: 5, of: a, using: &generator)
        try await second.save(H.login(y, title: "the second installation's Y"))
        try await second.save(H.login(w, title: "the second installation's W"))
        #expect(try await second.sync().bandsWritten.contains(5))
        let z = try await H.id(inBand: 5, of: a, using: &generator)
        try await a.save(H.login(z, title: "this installation's"))
        let location = BandLocation(vaultID: H.vault, device: a.deviceID, index: 5)
        let f = BandUnopenedStopTests.Fixture(
            household: household, a: a, stop: MergerStop(), y: y, z: z, location: location, generator: generator)
        let order = try await f.band().records.map(\.key.recordID).filter { $0 == y || $0 == w }
        #expect(order.count == 2)
        return TwoVersions(
            f: f, first: order[0], second: order[1], copy: await household.base.allObjects[location.name])
    }

    /// Path 7 of the merge's plan: the record loop. The threat is a second installation under this device's ID writing
    /// versions this one cannot open, with the share full, and the vault locking at the admission of the next version
    /// in the same band. `first` is past the share: named, not stashed, its band held. The lock then ends the pass,
    /// reported: nothing is stashed for either version, the band is not written over the copy that holds them, and
    /// `sync()` publishes nothing. Lifted, both open (no share is needed) and the band is written with all three.
    @Test("past the share in an own band, then a lock in the same band: reported, nothing stashed, nothing written")
    func pastTheShareThenLockInTheBand() async throws {
        let t = try await Self.twoVersions(seed: 0x9D01)
        await t.f.stop.arm(each: [t.first: ForeignKeyringFailure(), t.second: SyncKeyringError.locked])
        let engine = t.f.engine(keyring: t.f.a.keyring, configure: Self.noShare)

        let locked = try await engine.sync()
        #expect(locked.locked && locked.stoppedBy == nil)
        #expect(locked.ownStashFull == [RecordKey(recordID: t.first, kind: .item)])
        #expect(locked.bandsWritten.isEmpty && locked.unopenedHeld.isEmpty)
        #expect(await t.f.household.base.allObjects[t.location.name] == t.copy)
        let (first, second) = (try await t.stashed(t.first), try await t.stashed(t.second))
        #expect(!first && !second)

        await t.f.stop.arm([], with: nil)
        let lifted = try await engine.sync()
        #expect(!lifted.locked && lifted.bandsWritten.contains(5) && lifted.ownStashFull.isEmpty)
        let band = try await t.f.band()
        for id in [t.first, t.second, t.f.z] { #expect(band.records.contains { $0.key.recordID == id }) }
    }

    /// Path 6 of the merge's plan: the record loop, with a stop after the share's hold. The threat is the same second
    /// installation, and the keyring answering, through the merger, that bands no longer serve the vault (`notPermitted`,
    /// review K1-2) at the next version in the same band. The stop ends the pass: the band's join is dropped with what
    /// the share counted for it, nothing is stashed, nothing written; the report names the stop and, as found before it,
    /// the version past the share. Lifted, the band is written with all three.
    @Test("past the share in an own band, then a stop in the same band: reported, nothing stashed, nothing written")
    func pastTheShareThenStopInTheBand() async throws {
        let t = try await Self.twoVersions(seed: 0x9D02)
        await t.f.stop.arm(each: [t.first: ForeignKeyringFailure(), t.second: SyncKeyringError.notPermitted(H.vault)])
        let engine = t.f.engine(keyring: t.f.a.keyring, configure: Self.noShare)

        let stopped = try await engine.sync()
        #expect(stopped.stoppedBy == .notPermitted(H.vault) && !stopped.locked)
        #expect(stopped.ownStashFull == [RecordKey(recordID: t.first, kind: .item)])
        #expect(stopped.bandsWritten.isEmpty)
        #expect(await t.f.household.base.allObjects[t.location.name] == t.copy)
        let (first, second) = (try await t.stashed(t.first), try await t.stashed(t.second))
        #expect(!first && !second)
        #expect(try await t.f.a.state().quarantine.isEmpty)

        // A held band is never remembered under a stop (the merge of PR #24's round 14, review finding R14-1): with the
        // stop lifted and `first` still past the share, a pull alone, with no publish to read the band, fetches it
        // again, holds it again and joins `second`.
        await t.f.stop.arm(each: [t.first: ForeignKeyringFailure()])
        let pulled = try await engine.pull()
        #expect(pulled.stoppedBy == nil && pulled.ownStashFull == [RecordKey(recordID: t.first, kind: .item)])
        let items = try await t.f.a.items()
        #expect(items[t.second] != nil && items[t.first] == nil)

        await t.f.stop.arm([], with: nil)
        let lifted = try await engine.sync()
        #expect(lifted.stoppedBy == nil && lifted.bandsWritten.contains(5))
        let band = try await t.f.band()
        for id in [t.first, t.second, t.f.z] { #expect(band.records.contains { $0.key.recordID == id }) }
    }

    /// Paths 9 and 10 of the merge's plan: the parking loop. The threat is A8 rolling this device's store back (its own
    /// band holds versions far above the store), with the share full, `beyond`'s admission failing for a reason of the
    /// reader's own and the vault locking at `other`'s. `beyond` is past the share: named, not stashed, the band held;
    /// the lock is then reported and ends the parking, with nothing stashed for either. Lifted, both open and are
    /// carried in the band, marked.
    @Test("past the share while parking, then a lock: reported, nothing stashed, the band not written")
    func pastTheShareThenLockWhileParking() async throws {
        let (household, reader, seeded) = try await BandKeyringStopTests.readerOfOne(
            seed: 0x9D03, configure: Self.noShare)
        var generator = seeded
        let index = try await household.device(reader.deviceID).band(of: H.randomID(using: &generator))
        let planted = try await BandKeyringStopTests.plantOutOfReach(
            household, reader: reader, index: index, using: &generator)
        await reader.stop.arm(each: [planted.beyond: ForeignKeyringFailure(), planted.other: SyncKeyringError.locked])

        let pulled = try await reader.engine.pull()
        #expect(pulled.locked && pulled.stoppedBy == nil)
        #expect(pulled.ownStashFull == [RecordKey(recordID: planted.beyond, kind: .item)])
        #expect(pulled.deferred.contains(planted.location.name))
        let stash = try await reader.engine.currentState().stash
        #expect(stash.keys.allSatisfy { $0.recordID != planted.beyond && $0.recordID != planted.other })
        let synced = try await reader.engine.sync()
        #expect(synced.locked && synced.bandsWritten.isEmpty)
        #expect(await household.base.allObjects[planted.location.name] == planted.bytes)

        await reader.stop.arm([], with: nil)
        let lifted = try await reader.engine.sync()
        #expect(!lifted.locked && lifted.bandsWritten.contains(index) && lifted.ownStashFull.isEmpty)
        let kept = try await reader.engine.currentState().stash
        for id in [planted.beyond, planted.other] {
            let slot = try #require(
                kept[StashKey(recordID: id, rawKind: EnvelopeKind.item.rawValue, carriedBy: reader.deviceID)])
            #expect(slot.records.count == 1 && slot.opened == slot.records)
        }
    }

    /// Paths 9 and 11 of the merge's plan: the parking loop, with a stop after the share's hold. The threat is A8 as
    /// above, and the keyring answering `notPermitted` through the merger at `other`'s admission. The stop ends the pass
    /// (review K3-2): nothing is parked or stashed, the band is not written, and the versions stay in the copy and the
    /// quarantine. Lifted, both are carried in the band.
    @Test("past the share while parking, then a stop: reported, nothing stashed, the band not written")
    func pastTheShareThenStopWhileParking() async throws {
        let (household, reader, seeded) = try await BandKeyringStopTests.readerOfOne(
            seed: 0x9D04, configure: Self.noShare)
        var generator = seeded
        let index = try await household.device(reader.deviceID).band(of: H.randomID(using: &generator))
        let planted = try await BandKeyringStopTests.plantOutOfReach(
            household, reader: reader, index: index, using: &generator)
        await reader.stop.arm(each: [
            planted.beyond: ForeignKeyringFailure(), planted.other: SyncKeyringError.notPermitted(H.vault),
        ])

        let stopped = try await reader.engine.sync()
        #expect(stopped.stoppedBy == .notPermitted(H.vault) && !stopped.locked)
        #expect(stopped.ownStashFull == [RecordKey(recordID: planted.beyond, kind: .item)])
        #expect(stopped.bandsWritten.isEmpty)
        #expect(try await reader.engine.currentState().stash.isEmpty)
        #expect(await household.base.allObjects[planted.location.name] == planted.bytes)

        await reader.stop.arm([], with: nil)
        let lifted = try await reader.engine.sync()
        #expect(lifted.stoppedBy == nil && lifted.bandsWritten.contains(index))
        let stashed = Set(try await reader.engine.currentState().stash.keys.map(\.recordID))
        #expect(stashed.isSuperset(of: [planted.beyond, planted.other]))
    }

    /// Paths 4 and 5 of the merge of PR #24's round 14 (followups/band-keyring-fix10-plan.md): a band held past the share
    /// of unopened versions, then a lock (`locking`) or a stop in a later band of the same pass. The threat is a second
    /// installation under this device's ID, of the later version, writing Y (which this installation cannot open) and
    /// scan status K (which it passes over) in band 5, and Q in band 6, whose admission meets the vault locking or the
    /// keyring answering that bands no longer serve the vault (`notPermitted`). Band 5's join is committed before band 6
    /// is fetched, so it stands as review finding R14-1 makes it: read whole, its passed-over entry of K replaces the
    /// earlier one, and it is not written, not joined whole and not remembered; the lock or stop is reported and the
    /// sync publishes nothing. With the lock or stop lifted and Y still past the share, a pull alone fetches band 5 again
    /// and joins Q; healed, band 5 is written with Y.
    @Test(
        "a band held past the share, then a lock or a stop in a later band: replaced, not remembered, not written",
        arguments: [true, false])
    func heldBandThenLaterBand(locking: Bool) async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: locking ? 0x9E01 : 0x9E02)
        try await a.sync()
        let second = await household.device(a.deviceID)
        await second.upgrade()
        try await second.pull()
        let y = try await H.id(inBand: 5, of: a, using: &generator)
        let k = try await H.id(inBand: 5, of: a, using: &generator)
        let q = try await H.id(inBand: 6, of: a, using: &generator)
        let location = BandLocation(vaultID: H.vault, device: a.deviceID, index: 5)
        let f = BandUnopenedStopTests.Fixture(
            household: household, a: a, stop: MergerStop(), y: y, z: k, location: location, generator: generator)
        let engine = f.engine(keyring: a.keyring, configure: Self.noShare)
        let keyOfY = RecordKey(recordID: y, kind: .item)
        let slotOfK = StashKey(recordID: k, rawKind: EnvelopeKind.scanStatus.rawValue, carriedBy: a.deviceID)
        await f.stop.arm(each: [y: ForeignKeyringFailure()])

        try await second.save(H.login(y, title: "the second installation's Y"))
        try await second.observe(1, of: k)
        try await second.sync()
        let first = try await engine.sync()
        #expect(first.ownStashFull == [keyOfY] && !first.bandsWritten.contains(5))
        #expect(try await a.state().stash[slotOfK]?.records.count == 1)

        try await second.observe(2, of: k)
        try await second.save(H.login(q, title: "the second installation's Q"))
        #expect(Set(try await second.sync().bandsWritten).isSuperset(of: [5, 6]))
        let copy = await household.base.allObjects[location.name]
        let failure: any Error = locking ? SyncKeyringError.locked : SyncKeyringError.notPermitted(H.vault)
        await f.stop.arm(each: [y: ForeignKeyringFailure(), q: failure])

        let met = try await engine.sync()
        if locking {
            #expect(met.locked && met.stoppedBy == nil)
        } else {
            #expect(met.stoppedBy == .notPermitted(H.vault) && !met.locked)
        }
        #expect(met.ownStashFull == [keyOfY] && met.deferred.contains(location.name))
        #expect(met.bandsWritten.isEmpty)
        #expect(await household.base.allObjects[location.name] == copy)
        // Replaced, not added: the slot holds the entry of the copy on the transport, the second installation's latest.
        let published = try #require(try await household.publishedBand(of: a, index: 5, kinds: [.item]))
        let state = try await a.state()
        #expect(state.stash[slotOfK]?.records == Set(published.passedOverRecords.filter { $0.recordID == k }))
        #expect(state.stash[slotOfK]?.records.count == 1)
        #expect(state.stash.keys.allSatisfy { $0.recordID != y })
        #expect(try await a.items()[q] == nil)

        await f.stop.arm(each: [y: ForeignKeyringFailure()])
        let pulled = try await engine.pull()
        #expect(!pulled.locked && pulled.stoppedBy == nil)
        #expect(pulled.ownStashFull == [keyOfY] && pulled.deferred.contains(location.name))
        #expect(try await a.item(q).title == "the second installation's Q")

        await f.stop.arm([], with: nil)
        let healed = try await engine.sync()
        #expect(healed.bandsWritten.contains(5) && healed.ownStashFull.isEmpty)
        let band = try #require(try await household.publishedBand(of: a, index: 5, kinds: [.item]))
        #expect(band.records.contains { $0.key.recordID == y })
    }
}
