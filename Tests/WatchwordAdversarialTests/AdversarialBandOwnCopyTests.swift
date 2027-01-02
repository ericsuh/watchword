import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// The ninth review of ADR 0011's phase 1 (finding R9-1, and R9-4's boundary): when a publish may decide an own band
/// too large from the store alone, without joining the band's own copy first. Part of "Adversarial: sync state
/// (prototype)".
///
/// A8 is local storage rolled back or lost (docs/02-architecture.md §2): here the record store restored from a backup
/// while the band state stays. "Decision 3's adversary" M is a device of the account that signs while trusted (in
/// phase 2 any member, A4).
extension AdversarialBandSyncTests {
    static let ownCopyLimit = 64 << 10

    /// Items R and S in band 5 of `a`, of about 28 KiB and 40 KiB: together over `ownCopyLimit`, each alone within it.
    static func largePair(
        _ a: BandTestClient, using generator: inout SeededGenerator
    ) async throws -> (r: UUID, s: UUID) {
        let r = try await H.id(inBand: 5, of: a, using: &generator)
        let s = try await H.id(inBand: 5, of: a, using: &generator)
        try await a.save(H.login(r, title: String(repeating: "R", count: 28 << 10)))
        try await a.save(H.login(s, title: String(repeating: "S", count: 40 << 10)))
        return (r, s)
    }

    /// Restores `client`'s record store to `backup`, as a restore of the database alone does (A8 on the store, the band
    /// state intact).
    static func restore(_ client: BandTestClient, to backup: [StoredRecord]) async throws {
        let now = await client.store.records(in: H.vault, kind: .item)
        try await client.store.commit(StoreChange(deletions: now.map(\.key)))
        try await client.store.commit(StoreChange(upserts: backup))
    }

    /// Review finding R9-1. The threat is A8 on the record store alone: a backup taken while band 5 was too large is
    /// restored after the person shrank an item there and band 5 was written. The restored older version is this
    /// device's row and not the one published, so the band is dirty, and its store records alone are too large again.
    /// The publish's join of the band's own copy is what heals a rolled-back store (the copy holds the shrunk version,
    /// which contains the restored one), and the pull does not fetch an own band whose token holds still. Since R8-2's
    /// store-only decision, the band was decided too large at every sync with no fetch: the restored version stayed,
    /// and every edit of this device's in band 5 reached nobody. Now the first publish joins the own copy, the store
    /// takes the shrunk version, and the band is written.
    @Test("a store restored to a too-large band joins the band's own copy and is healed")
    func rolledBackStoreJoinsItsOwnCopy() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9E11)
        let engine = H.engine(of: a, transport: household.base) { $0.maximumBandLength = Self.ownCopyLimit }
        try await engine.sync()
        let (_, s) = try await Self.largePair(a, using: &generator)
        #expect(try await engine.sync().ownBandsTooLarge.map(\.index) == [5])
        let backup = await a.store.records(in: H.vault, kind: .item)
        try await a.edit(s) { $0.title = "short" }
        #expect(try await engine.sync().bandsWritten == [5])
        try await Self.restore(a, to: backup)
        #expect(try await a.item(s).title.hasPrefix("SSSS"))
        let healed = try await engine.sync()
        #expect(healed.fetched == 1)
        #expect(healed.bandsSettled == [5] && healed.ownBandsTooLarge.isEmpty)
        #expect(try await a.item(s).title == "short")
    }

    /// Review finding R9-1, while the band stays too large. The threat is A8 on the record store alone, restored to an
    /// earlier state at which band 5 was too large as well. This engine had joined the band's own copy and decided it
    /// too large since, so a token check alone would skip the fetch; but the store's records changed by something that
    /// was not this engine's join, so the join could add something, and the copy is fetched and joined.
    @Test("a store restored while its band stays too large joins the band's own copy again")
    func rollbackWhileTooLargeJoinsItsOwnCopy() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9E12)
        let engine = H.engine(of: a, transport: household.base) { $0.maximumBandLength = Self.ownCopyLimit }
        try await engine.sync()
        let (_, s) = try await Self.largePair(a, using: &generator)
        #expect(try await engine.sync().ownBandsTooLarge.map(\.index) == [5])
        let backup = await a.store.records(in: H.vault, kind: .item)
        try await a.edit(s) { $0.title = "short" }
        #expect(try await engine.sync().bandsWritten == [5])
        try await a.edit(s) { $0.title = String(repeating: "T", count: 40 << 10) }
        let decided = try await engine.sync()
        #expect(decided.ownBandsTooLarge.map(\.index) == [5] && decided.fetched == 1)
        let quiet = try await engine.sync()
        #expect(quiet.ownBandsTooLarge.map(\.index) == [5] && quiet.fetched == 0)
        try await Self.restore(a, to: backup)
        let healed = try await engine.sync()
        #expect(healed.fetched == 1)
        #expect(healed.bandsSettled == [5] && healed.ownBandsTooLarge.isEmpty)
        #expect(try await a.item(s).title == "short")
    }

    /// Review finding R9-1, the token. The threat is a second installation of this device (a restore onto a second
    /// phone while the first still runs), which deletes R and writes band 5 again. A publish on its own, with no pull
    /// before it, must not decide the band too large from the store while the listing names a copy this engine has not
    /// joined: it fetches it, the deletion makes the band fit, and the band is written.
    @Test("a publish alone joins an own band's copy that moved before deciding it too large")
    func movedOwnCopyIsJoinedByAPublishAlone() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9E13)
        let engine = H.engine(of: a, transport: household.base) { $0.maximumBandLength = Self.ownCopyLimit }
        try await engine.sync()
        let r = try await H.id(inBand: 5, of: a, using: &generator)
        let s = try await H.id(inBand: 5, of: a, using: &generator)
        try await a.save(H.login(r, title: String(repeating: "R", count: 28 << 10)))
        try await a.save(H.login(s, title: String(repeating: "S", count: 20 << 10)))
        #expect(try await engine.sync().bandsWritten == [5])
        try await a.edit(s) { $0.title = String(repeating: "S", count: 40 << 10) }
        #expect(try await engine.sync().ownBandsTooLarge.map(\.index) == [5])
        let second = await household.device(a.deviceID)
        try await household.pullAsItself(second)
        try await second.delete(r)
        #expect(try await household.syncAsItself(second, of: a).bandsWritten.contains(5))
        let report = try await engine.publish()
        #expect(report.fetched == 1)
        #expect(report.bandsWritten == [5] && report.ownBandsTooLarge.isEmpty)
        await #expect(throws: (any Error).self) { try await a.item(r) }
    }

    /// Review finding R9-1's cost. The threat is decision 3's adversary M (a trusted device; in phase 2 any member,
    /// A4) editing an item in a band that is too large on this device at every sync, as an honest household editing
    /// there would: each such merge changes the band's records, and were a merge reason enough to join the own copy
    /// again, each would cost this device a download of up to 64 MiB. A join this engine commits only adds, so it moves
    /// the remembered fingerprint with it, and the own copy is not fetched.
    @Test("another device's edit merged into a too-large band costs no fetch of the own copy")
    func mergedEditInATooLargeBandCostsNoOwnFetch() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9E14)
        let engine = H.engine(of: a, transport: household.base) { $0.maximumBandLength = Self.ownCopyLimit }
        try await engine.sync()
        let x = try await H.id(inBand: 5, of: a, using: &generator)
        try await b.save(H.login(x, title: "b's"))
        try await b.sync()
        _ = try await Self.largePair(a, using: &generator)
        #expect(try await engine.sync().ownBandsTooLarge.map(\.index) == [5])
        #expect(try await engine.sync().fetched == 0)
        try await b.edit(x) { $0.title = "b's, edited" }
        try await b.sync()
        let merged = try await engine.sync()
        #expect(merged.fetched == 1 && merged.applied == 1)
        #expect(merged.ownBandsTooLarge.map(\.index) == [5])
        #expect(try await a.item(x).title == "b's, edited")
    }

    /// Review finding R9-4. The threat is decision 3's adversary M, or a household, whose records bring a band's
    /// plaintext to exactly the room, with an erasure beside a row (a version kept after a deletion): the publish's
    /// store-only measure counted a record's row and erasure as two entries' prefixes under one mutant that survived
    /// every suite, leaving a band that fits unwritten. Now the measure is the encoder's own
    /// (`BandPayload.measuredLength`): exactly the room is written, one byte more is too large.
    @Test("a row with an erasure beside it at exactly the room is written, and one byte more is not")
    func erasureBesideRowAtTheRoom() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x9E04)
        let engine = H.engine(of: a, transport: household.base) { $0.maximumBandLength = Self.ownCopyLimit }
        try await engine.sync()
        let keyID = try await a.keyring.currentKeyID(vaultID: H.vault)
        let index = 5
        let id = try await H.id(inBand: index, of: a, using: &generator)
        let erasure = Erasure(
            stamp: RecordStamp(version: 1, device: H.deviceIDs[1], deleted: true), summary: [1, 2, 3])
        var state = try await a.state()
        state.erasures[RecordKey(recordID: id, kind: .item)] = erasure
        await a.stateStore.tamper(vaultID: H.vault, state)
        let room =
            Self.ownCopyLimit
            - BandSyncEngine.sealingOverhead(
                at: BandLocation(vaultID: H.vault, device: a.deviceID, index: index), keyID: keyID,
                bandCount: a.bandCount)
        func row(version: UInt64, envelope: Int) -> StoredRecord {
            StoredRecord(
                recordID: id, kind: .item, vaultID: H.vault, keyID: keyID, version: version, deviceID: a.deviceID,
                envelope: Array(repeating: 0x5A, count: envelope))
        }
        let exact =
            room - BandPayload.headerLength(bandCount: a.bandCount) - BandPayload.entryPrefixLength
            - BandPayload.encodedLength(of: row(version: 2, envelope: 0)) - BandPayload.encodedLength(of: erasure)
        try await a.store.commit(StoreChange(upserts: [row(version: 2, envelope: exact)]))
        let fits = try await engine.sync()
        #expect(fits.bandsWritten == [index] && fits.ownBandsTooLarge.isEmpty)
        try await a.store.commit(StoreChange(upserts: [row(version: 3, envelope: exact + 1)]))
        let over = try await engine.sync()
        #expect(over.bandsWritten.isEmpty && over.ownBandsTooLarge.map(\.index) == [index])
    }

    /// Review finding R10-7 (review PoC P18-4): R9-1's tracking of erasures. The threat is decision 3's adversary M (a
    /// trusted device; in phase 2 any member, A4) deleting an item in a band that is too large on this device, as an
    /// honest household deleting there would: the merge removes the row and adds an erasure, and were the remembered
    /// fingerprint moved by rows alone, each such deletion would cost this device a download of its own copy (up to 64
    /// MiB). A join this engine commits moves it by the erasure too, so the deletion costs B's band alone.
    @Test("another device's deletion merged into a too-large band costs no fetch of the own copy")
    func mergedDeletionInATooLargeBandCostsNoOwnFetch() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x1821)
        let engine = H.engine(of: a, transport: household.base) { $0.maximumBandLength = Self.ownCopyLimit }
        try await engine.sync()
        let x = try await H.id(inBand: 5, of: a, using: &generator)
        try await b.save(H.login(x, title: "b's"))
        try await b.sync()
        _ = try await Self.largePair(a, using: &generator)
        #expect(try await engine.sync().ownBandsTooLarge.map(\.index) == [5])
        #expect(try await engine.sync().fetched == 0)
        try await b.delete(x)
        try await b.sync()
        let merged = try await engine.sync()
        #expect(merged.fetched == 1)
        #expect(merged.ownBandsTooLarge.map(\.index) == [5])
        await #expect(throws: (any Error).self) { try await a.item(x) }
        #expect(try await engine.sync().fetched == 0)
    }

    /// Review finding R10-7 (review PoC P18-5): R9-4's measure where it decides something. The threat is decision 3's
    /// adversary M, or a household, shrinking an item in a band remembered too large so that its records come to
    /// exactly the room, with an erasure beside a row. The merge is tracked (`JoinedOwnCopy`), so no fetch measures the
    /// encoding: the scan's store-only measure alone decides whether the band is written. A measure that counted the
    /// erasure as an entry of its own (`erasureApart`) skipped a band that fits, at every sync, until something the
    /// engine did not make changed the band.
    @Test("a band remembered too large that a merged edit brings to exactly the room is written")
    func mergedShrinkToTheRoomIsWritten() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x1822)
        let engine = H.engine(of: a, transport: household.base) { $0.maximumBandLength = Self.ownCopyLimit }
        try await engine.sync()
        let index = 5
        let x = try await H.id(inBand: index, of: a, using: &generator)
        try await b.save(H.login(x, title: String(repeating: "X", count: 20 << 10)))
        try await b.sync()
        try await engine.sync()
        // B shrinks x; its new row's length is known before this device decides anything.
        try await b.edit(x) { $0.title = "short" }
        let newX = try #require(await b.store.record(RecordKey(recordID: x, kind: .item)))
        let keyID = try await a.keyring.currentKeyID(vaultID: H.vault)
        let e = try await H.id(inBand: index, of: a, using: &generator)
        let erasure = Erasure(
            stamp: RecordStamp(version: 1, device: H.deviceIDs[1], deleted: true), summary: [1, 2, 3])
        var state = try await a.state()
        state.erasures[RecordKey(recordID: e, kind: .item)] = erasure
        await a.stateStore.tamper(vaultID: H.vault, state)
        let room =
            Self.ownCopyLimit
            - BandSyncEngine.sealingOverhead(
                at: BandLocation(vaultID: H.vault, device: a.deviceID, index: index), keyID: keyID,
                bandCount: a.bandCount)
        // The room less the header, x's shrunk row, and e's row with its erasure beside it (44 bytes of e's row
        // without its envelope): what e's envelope may take for the band to fit exactly once x is merged.
        let eLength =
            room - BandPayload.headerLength(bandCount: a.bandCount)
            - (BandPayload.entryPrefixLength + BandPayload.encodedLength(of: newX))
            - (BandPayload.entryPrefixLength + 44 + BandPayload.encodedLength(of: erasure))
        try await a.store.commit(
            StoreChange(upserts: [
                StoredRecord(
                    recordID: e, kind: .item, vaultID: H.vault, keyID: keyID, version: 2, deviceID: a.deviceID,
                    envelope: Array(repeating: 0x5A, count: eLength))
            ]))
        let decided = try await engine.sync()
        #expect(decided.ownBandsTooLarge.map(\.index) == [index] && decided.fetched == 1)
        #expect(try await engine.sync().fetched == 0)
        try await b.sync()
        let merged = try await engine.sync()
        #expect(merged.bandsWritten == [index] && merged.ownBandsTooLarge.isEmpty)
    }
}
