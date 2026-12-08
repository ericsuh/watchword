import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// A band keyring whose answer about the vault changes part-way: `currentKeyID`, which the engine asks before it lists
/// anything, answers `atStart` if set, and the one operation `armed` names answers `error`, as if the vault had become
/// shared (or the keyring had failed) between the engine's first question and that call (review K1-2).
actor SwitchingBandKeyring: BandKeyring {
    enum Operation: String, Sendable, CaseIterable {
        case verify, open, digest
    }

    let base: FakeSyncKeyring
    private(set) var atStart: (any Error)?
    private(set) var armed: Operation?
    private(set) var error: (any Error)?

    init(base: FakeSyncKeyring) {
        self.base = base
    }

    func answerAtStart(_ error: (any Error)?) {
        atStart = error
    }

    func arm(_ operation: Operation?, with error: (any Error)? = nil) {
        armed = operation
        self.error = error
    }

    private func check(_ operation: Operation) throws {
        if armed == operation, let error { throw error }
    }

    func currentKeyID(vaultID: UUID) async throws -> UUID {
        if let atStart { throw atStart }
        return try await base.currentKeyID(vaultID: vaultID)
    }

    func bandDigest(of recordID: UUID, vaultID: UUID, keyID: UUID) async throws -> UInt64 {
        try check(.digest)
        return try await base.bandDigest(of: recordID, vaultID: vaultID, keyID: keyID)
    }

    func sealBand(_ payload: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try await base.sealBand(payload, context: context)
    }

    func openBand(_ envelope: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try check(.open)
        return try await base.openBand(envelope, context: context)
    }

    func signBand(_ message: [UInt8], author: UUID) async throws -> [UInt8] {
        try await base.signBand(message, author: author)
    }

    func verifyBand(_ signature: [UInt8], over message: [UInt8], author: UUID, vaultID: UUID) async throws {
        try check(.verify)
        try await base.verifyBand(signature, over: message, author: author, vaultID: vaultID)
    }

    func retiredAuthors(vaultID: UUID) async -> Set<UUID> {
        await base.retiredAuthors(vaultID: vaultID)
    }

    func trustedAuthors(vaultID: UUID) async -> Set<UUID> {
        await base.trustedAuthors(vaultID: vaultID)
    }

    func verificationEpoch(vaultID: UUID) async -> [UInt8] {
        await base.verificationEpoch(vaultID: vaultID)
    }
}

/// A failure of a type the band engine does not know, as a production keyring could let one through (a store read).
struct ForeignKeyringFailure: Error {}

/// A reader of `BandHousehold`'s vault over a `SwitchingBandKeyring`.
struct SwitchingReader {
    let keyring: SwitchingBandKeyring
    let store: InMemoryRecordStore
    let engine: BandSyncEngine

    static func make(_ household: BandHousehold) async -> SwitchingReader {
        let deviceID = BandHousehold.deviceIDs[1]
        await household.keys.trust(device: deviceID)
        let base = FakeSyncKeyring(deviceID: deviceID, keys: household.keys)
        let keyring = SwitchingBandKeyring(base: base)
        let store = InMemoryRecordStore()
        let engine = BandSyncEngine(
            vaultID: BandHousehold.vault, deviceID: deviceID, store: store, stateStore: InMemoryBandStateStore(),
            transport: household.base, keyring: keyring, merger: FakeItemMerger(keyring: base),
            configuration: BandSyncConfiguration(schemaVersions: BandTestClient.schemaVersions))
        return SwitchingReader(keyring: keyring, store: store, engine: engine)
    }
}

@Suite("Band sync engine: the keyring's answer about the vault")
struct BandKeyringStopTests {
    typealias H = BandHousehold

    /// A household of one writer that has published one item.
    static func written(seed: UInt64) async throws -> (H, UUID) {
        let household = await H.make(1)
        var generator = SeededGenerator(seed: seed)
        let id = UUID.random(using: &generator)
        try await household.devices[0].save(Household.login(id, title: "Bank"))
        try await household.devices[0].sync()
        return (household, id)
    }

    /// Review K1-2: the engine asks once, before it lists anything. A vault the keyring does not serve, or cannot yet
    /// say it serves, is left whole: nothing listed, fetched, refused or remembered, and no publish.
    @Test(
        "an answer about the vault before listing stops the pass, and nothing is listed, fetched or remembered",
        arguments: [SyncKeyringError.notPermitted(H.vault), .trustedKeyUnavailable])
    func stopBeforeListing(_ answer: SyncKeyringError) async throws {
        let (household, id) = try await Self.written(seed: 0xA1)
        let reader = await SwitchingReader.make(household)
        await reader.keyring.answerAtStart(answer)
        for _ in 0..<2 {
            let report = try await reader.engine.sync()
            #expect(report.stoppedBy == answer)
            #expect(report.listed == 0 && report.fetched == 0 && report.verified == 0)
            #expect(report.rejected.isEmpty && report.recordsRefused.isEmpty && report.bandsWritten.isEmpty)
        }
        let state = try await reader.engine.currentState()
        #expect(state.accepted.isEmpty && state.refused.isEmpty && state.quarantine.isEmpty && !state.enrolled)
        let readerID = BandHousehold.deviceIDs[1]
        #expect(await household.base.allObjects.keys.allSatisfy { BandLocation(name: $0)?.device != readerID })
        await reader.keyring.answerAtStart(nil)
        let report = try await reader.engine.sync()
        #expect(report.stoppedBy == nil && report.applied == 1)
        #expect(await reader.store.record(RecordKey(recordID: id, kind: .item)) != nil)
    }

    /// Review K1-2: a vault that becomes one the keyring does not serve between the engine's first question and a
    /// later call (a marker loaded by a concurrent call on the session) ends the pass where it stands. Nothing of the
    /// band in hand is refused, kept aside in the quarantine or remembered, so the next pass reads it again.
    @Test(
        "a vault not served from part-way through a pass defers the band: no refusal, quarantine or memory",
        arguments: SwitchingBandKeyring.Operation.allCases)
    func stopPartWay(_ operation: SwitchingBandKeyring.Operation) async throws {
        let (household, id) = try await Self.written(seed: 0xA2)
        let reader = await SwitchingReader.make(household)
        await reader.keyring.arm(operation, with: SyncKeyringError.notPermitted(H.vault))
        let report = try await reader.engine.sync()
        #expect(report.stoppedBy == .notPermitted(H.vault), "\(operation)")
        #expect(report.rejected.isEmpty && report.recordsRefused.isEmpty, "\(operation)")
        #expect(report.applied == 0 && report.bandsWritten.isEmpty, "\(operation)")
        // Bands before the one in hand were joined and remembered (the empty ones, for the digest: only a band holding
        // a record asks for one); the one in hand was not, and nothing is refused or kept aside.
        let writer = household.devices[0]
        let held = BandLocation(vaultID: H.vault, device: writer.deviceID, index: try await writer.band(of: id)).name
        let state = try await reader.engine.currentState()
        #expect(state.quarantine.isEmpty && state.refused.isEmpty, "\(operation)")
        #expect(state.accepted[held] == nil, "\(operation)")
        if operation != .digest { #expect(state.accepted.isEmpty && report.joined == 0, "\(operation)") }
        #expect(await reader.store.record(RecordKey(recordID: id, kind: .item)) == nil)

        await reader.keyring.arm(nil)
        let again = try await reader.engine.sync()
        #expect(again.stoppedBy == nil && again.applied == 1, "\(operation)")
        #expect(await reader.store.record(RecordKey(recordID: id, kind: .item)) != nil)
    }

    /// Review K1-2: an error of a type the port does not name is the keyring's failure, never the bytes'. It is
    /// reported as `.keyring(.other)`, not as a malformed band, ends the pass, and keeps nothing aside.
    @Test("an unknown keyring error is keyring(.other), not intrinsic, and keeps no record aside")
    func unknownKeyringError() async throws {
        #expect(BandSyncEngine.reason(ForeignKeyringFailure()) == .keyring(.other))
        #expect(!BandSyncEngine.isIntrinsic(ForeignKeyringFailure()))
        #expect(BandSyncEngine.endsPass(ForeignKeyringFailure()))
        #expect(!BandSyncEngine.endsPass(SyncKeyringError.locked))
        #expect(!BandSyncEngine.endsPass(RecordStoreError.versionConflict(recordID: H.vault)))

        let (household, id) = try await Self.written(seed: 0xA3)
        let reader = await SwitchingReader.make(household)
        await reader.keyring.arm(.digest, with: ForeignKeyringFailure())
        let report = try await reader.engine.sync()
        #expect(report.stoppedBy == .other)
        #expect(report.rejected.isEmpty && report.recordsRefused.isEmpty && report.applied == 0)
        #expect(try await reader.engine.currentState().quarantine.isEmpty)
        await reader.keyring.arm(nil)
        #expect(try await reader.engine.sync().applied == 1)
        #expect(await reader.store.record(RecordKey(recordID: id, kind: .item)) != nil)
    }
}
