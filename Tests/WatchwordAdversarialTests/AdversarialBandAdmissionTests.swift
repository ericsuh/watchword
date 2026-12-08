import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// `FakeItemMerger` whose `admit` of the records a `MergeSwitch` names fails for a reason of the reader's own: an error
/// of a type the engine does not know, as a later kind's merger, or a sealer failing for want of something local, would
/// throw. Merges are untouched.
private struct ForeignAdmitMerger: BandRecordMerger {
    struct ReadersOwnFailure: Error {}

    let base: FakeItemMerger
    let switchboard: MergeSwitch

    func merge(local: StoredRecord, remote: StoredRecord) async throws -> MergeDecision {
        try await base.merge(local: local, remote: remote)
    }

    func admit(_ record: StoredRecord) async throws {
        if await switchboard.fails(record.recordID) { throw ReadersOwnFailure() }
        try await base.admit(record)
    }

    func erasureSummary(of record: StoredRecord) async throws -> [UInt8] { try await base.erasureSummary(of: record) }

    func resolveErasure(_ summary: [UInt8], of record: StoredRecord, above version: UInt64) async throws
        -> ErasureDecision
    {
        try await base.resolveErasure(summary, of: record, above: version)
    }

    func joinErasureSummaries(_ first: [UInt8], _ second: [UInt8], kind: EnvelopeKind) async throws -> [UInt8] {
        try await base.joinErasureSummaries(first, second, kind: kind)
    }
}

/// The ninth review of ADR 0011's phase 1, finding K4-1: only the merger's verdict on a version's bytes
/// (`BandAdmissionError.doesNotOpen`) refuses a band for its bytes. Part of "Adversarial: sync state (prototype)".
///
/// The adversary is the reader's own circumstances rather than a party: a merger or sealer that fails for want of
/// something local (a key, a later kind's code) while a genuine band is read. Taken as the bytes', that failure made
/// the band remembered refused under its token and the verification epoch, so a genuine edit stayed unjoined until its
/// carrier happened to write the band again: a delay any device could be held in by its own momentary failure.
extension AdversarialBandSyncTests {
    private static func admittingEngine(
        of client: BandTestClient, household: BandHousehold, switchboard: MergeSwitch
    ) -> BandSyncEngine {
        BandSyncEngine(
            vaultID: H.vault, deviceID: client.deviceID, store: client.store, stateStore: client.stateStore,
            transport: household.base, keyring: client.keyring,
            merger: ForeignAdmitMerger(base: FakeItemMerger(keyring: client.keyring), switchboard: switchboard),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
    }

    /// Review finding K4-1, another device's band. Trusted device B writes a genuine edit; this reader's merger fails
    /// to admit it for a reason of its own. The version is kept aside and the band is not remembered refused for its
    /// bytes: once the merger works again, the next pull fetches the band and joins the edit.
    @Test("a version the merger fails to admit for a reason of its own leaves another device's band to be read again")
    func foreignAdmissionFailureIsNotTheBytes() async throws {
        let household = await H.make(2)
        let (a, b) = (household.devices[0], household.devices[1])
        try await household.settle()
        var generator = SeededGenerator(seed: 0x4B41)
        let switchboard = MergeSwitch(failing: [])
        let engine = Self.admittingEngine(of: a, household: household, switchboard: switchboard)
        try await engine.sync()
        let x = UUID.seeded(using: &generator)
        try await b.save(H.login(x, title: "B's"))
        try await b.sync()
        let name = BandLocation(vaultID: H.vault, device: b.deviceID, index: try await b.band(of: x)).name
        await switchboard.fail([x])

        let report = try await engine.pull()
        #expect(report.recordsRefused.map(\.reason) == [.admissionFailed(x)])
        let state = try await a.state()
        #expect(state.refused[name] == nil)
        #expect(state.quarantine.contains { $0.record.key.recordID == x && $0.carriedBy == b.deviceID })
        await #expect(throws: (any Error).self) { try await a.item(x) }

        await switchboard.heal()
        let healed = try await engine.pull()
        #expect(healed.fetched == 1)
        #expect(try await a.item(x).title == "B's")
        #expect(try await a.state().quarantine.allSatisfy { $0.record.key.recordID != x })
    }

    /// Review finding K4-1, an own band. A second installation of this device (a restore onto a second phone while
    /// the first still runs) writes Y into band 5; this installation's merger fails to admit Y for a reason of its own
    /// while it has an edit of its own in band 5 to publish. A version that has not opened is never carried on under
    /// this device's signature (decision 7), and the band must contain the copy it replaces (the invariant): so band 5
    /// is not written, and Y stays in its copy until the merger works again.
    @Test("an own band holding a version the merger fails to admit for a reason of its own is not written over")
    func foreignAdmissionFailureKeepsAnOwnBandUnwritten() async throws {
        let household = await H.make(1)
        let a = household.devices[0]
        try await household.settle()
        var generator = SeededGenerator(seed: 0x4B42)
        let switchboard = MergeSwitch(failing: [])
        let engine = Self.admittingEngine(of: a, household: household, switchboard: switchboard)
        try await engine.sync()
        let second = await household.device(a.deviceID)
        try await second.pull()
        let y = try await H.id(inBand: 5, of: a, using: &generator)
        try await second.save(H.login(y, title: "the second installation's"))
        #expect(try await second.sync().bandsWritten.contains(5))
        let location = BandLocation(vaultID: H.vault, device: a.deviceID, index: 5)
        let copy = await household.base.allObjects[location.name]
        await switchboard.fail([y])
        let z = try await H.id(inBand: 5, of: a, using: &generator)
        try await a.save(H.login(z, title: "this installation's"))

        let report = try await engine.sync()
        #expect(!report.bandsWritten.contains(5))
        #expect(report.ownBandsNotJoined.contains(location))
        // The version holding the band back is named (review finding R10-4), not only the band deferred.
        #expect(report.recordsRefused.contains(BandRejection(name: location.name, reason: .admissionFailed(y))))
        #expect(await household.base.allObjects[location.name] == copy)
        let state = try await a.state()
        #expect(H.stashed(y, from: a.deviceID, in: state).isEmpty)
        #expect(state.quarantine.allSatisfy { $0.record.key.recordID != y })

        await switchboard.heal()
        let healed = try await engine.sync()
        #expect(healed.bandsWritten.contains(5))
        #expect(try await a.item(y).title == "the second installation's")
        #expect(try await a.item(z).title == "this installation's")
    }
}
