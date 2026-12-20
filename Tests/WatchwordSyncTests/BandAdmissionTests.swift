import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// A sealer whose `openItem` gives one answer, for the merger's classification of it.
private struct AnsweringSealer: ItemSealer {
    struct ReadersOwnFailure: Error {}

    let answer: Result<Item, any Error>
    var admissionEpoch: [UInt8] { [0x5A] }

    func openItem(_ row: StoredRecord) async throws -> Item { try answer.get() }

    func admitItem(_ row: StoredRecord) async throws -> Item { try answer.get() }

    func sealItem(_ item: Item) async throws -> StoredRecord { throw ReadersOwnFailure() }
}

extension BandSyncEngineTests {
    /// `ItemRecordMerger.admit` says a version does not open only where the sealer names the failure the row's, or the
    /// row opens to another item; every other failure passes through unchanged, for the engine to treat as the
    /// reader's own (review finding K4-1).
    @Test("the item merger names only the row's own failures as not opening")
    func itemMergerAdmitClassifiesOnlyTheRowsFailures() async throws {
        var generator = SeededGenerator(seed: 0x4B43)
        let id = UUID.random(using: &generator)
        let row = StoredRecord(
            recordID: id, kind: .item, vaultID: H.vault, keyID: UUID.random(using: &generator), version: 1,
            deviceID: H.deviceIDs[0], envelope: [1, 2, 3])
        func merger(_ answer: Result<Item, any Error>) -> ItemRecordMerger {
            ItemRecordMerger(sealer: AnsweringSealer(answer: answer), deviceID: H.deviceIDs[0])
        }
        var item = H.login(id)
        item.vaultID = H.vault
        try await merger(.success(item)).admit(row)
        let theRows: [any Error] = [EnvelopeError.truncated, SyncKeyringError.authenticationFailed]
        for error in theRows {
            await #expect(throws: BandAdmissionError.doesNotOpen(id)) { try await merger(.failure(error)).admit(row) }
        }
        var another = item
        another.id = UUID.random(using: &generator)
        await #expect(throws: BandAdmissionError.doesNotOpen(id)) { try await merger(.success(another)).admit(row) }
        var elsewhere = item
        elsewhere.vaultID = UUID.random(using: &generator)
        await #expect(throws: BandAdmissionError.doesNotOpen(id)) { try await merger(.success(elsewhere)).admit(row) }
        await #expect(throws: SyncKeyringError.locked) {
            try await merger(.failure(SyncKeyringError.locked)).admit(row)
        }
        let untrusted = SyncKeyringError.untrustedAuthor(H.deviceIDs[1])
        await #expect(throws: untrusted) { try await merger(.failure(untrusted)).admit(row) }
        await #expect(throws: AnsweringSealer.ReadersOwnFailure.self) {
            try await merger(.failure(AnsweringSealer.ReadersOwnFailure())).admit(row)
        }
    }
}
