import Foundation
import Testing
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// Exit criterion 4 of docs/adr/0011-state-based-sync.md, measured on Linux over the fakes: band sizes, upload per
/// edit, listing and first download at N = 16, 32 and 64, against the log engine's segment and snapshot for the same
/// vault. A measurement, printed: it asserts only what the measurement needs to mean something (all N bands written,
/// one band per edit). Ordinary runs measure 200 items; the nightly (`WATCHWORD_LONG_TESTS=1`) 1,000 and 5,000, the
/// figures recorded in the ADR's prototype section.
///
/// The fakes' envelope is the production header and AAD with a keystream and a 16-byte tag in place of AES-GCM, so a
/// sealed record's size is the production size; the signature (64 bytes here) is about what one Ed25519 signature
/// costs, and a production band carries two (the account's and the device's), 64 bytes more.
@Suite("Band size measurement")
struct LongRunningBandSizeTests {
    static let vault = BandHousehold.vault

    /// An item about the size ADR 0007 takes for a sealed item with modest history (about 4 KiB): a login with four
    /// fields, a short note, and one earlier version of its fields in history. The sync metadata `ItemMerge.stamped`
    /// adds (a stamp per group, a clock, note-line IDs) is a good part of it.
    static func realisticItem(_ id: UUID, number: Int, device: UUID, version: UInt64) -> Item {
        let fields = [
            Field(
                id: MergeFixtures.fieldID(1), kind: .username, label: "Username", value: "person\(number)@example.com"),
            Field(
                id: MergeFixtures.fieldID(2), kind: .password, label: "Password", value: "Kq7#vR2!mZ9$pL4&wT6^\(number)"
            ),
            Field(
                id: MergeFixtures.fieldID(3), kind: .url, label: "Website",
                value: "https://login.service\(number).example.com/"),
            Field(
                id: MergeFixtures.fieldID(4), kind: .text, label: "Security question",
                value: "First school: Riverside \(number)"),
        ]
        var item = Item(
            id: id, vaultID: vault, title: "Service account \(number)",
            scopes: [ServiceScope(host: "service\(number).example.com")], fields: fields, tags: ["work", "finance"],
            notes: (1...2).map { "Line \($0) of the notes for account \(number): recovery codes kept in the safe." }
                .joined(separator: "\n"),
            createdAt: Date(timeIntervalSince1970: 1_800_000_000),
            modifiedAt: Date(timeIntervalSince1970: 1_800_000_000 + Double(number)), version: version)
        item.history = (1...1).map { back in
            var earlier = fields
            earlier[1].value = "Earlier-password-\(back)-\(number)!"
            return ItemHistoryEntry(
                replacedAt: Date(timeIntervalSince1970: 1_700_000_000 + Double(back * 86_400)), version: UInt64(back),
                fields: earlier)
        }
        return ItemMerge.stamped(item, previous: nil, revision: Revision(version: version, device: device))
    }

    struct Measurement {
        var bandCount: Int
        var items: Int
        var recordBytes: Double
        var stateBytes: Int
        var averageBand: Double
        var largestBand: Int
        var uploadPerEdit: Double
        var segmentPerEdit: Int
        var snapshotBytes: Int
    }

    func measure(bandCount: Int, items: Int, seed: UInt64) async throws -> Measurement {
        var generator = SeededGenerator(seed: seed)
        let keys = FakeAccountKeys(seed: seed)
        await keys.addVaultKey(vaultID: Self.vault)
        let transport = InMemoryBandTransport()
        let device = UUID.random(using: &generator)
        await keys.trust(device: device)
        let client = BandTestClient(
            deviceID: device, vaultID: Self.vault, keys: keys, transport: transport, bandCount: bandCount)
        var rows: [StoredRecord] = []
        var ids: [UUID] = []
        for number in 0..<items {
            let id = UUID.random(using: &generator)
            ids.append(id)
            rows.append(
                try await client.keyring.sealItem(
                    Self.realisticItem(id, number: number, device: device, version: UInt64(number + 1))))
        }
        try await client.store.commit(StoreChange(upserts: rows))
        let enrolment = try await client.publish()
        #expect(enrolment.bandsWritten.count == bandCount)
        let bands = await transport.allObjects.values.map(\.count)
        var uploads: [Int] = []
        for _ in 0..<20 {
            let id = ids[Int.random(in: 0..<ids.count, using: &generator)]
            let changed = "Changed-" + UUID.random(using: &generator).uuidString
            try await client.edit(id) { $0.fields[1].value = changed }
            let report = try await client.publish()
            #expect(report.bandsWritten.count == 1)
            uploads.append(report.uploadedBytes)
        }
        // The log engine on the same vault: a segment carrying one edited version, and a snapshot of everything.
        let edited = await client.store.record(RecordKey(recordID: ids[0], kind: .item))!
        let segmentLocation = SyncObjectLocation.segment(vaultID: Self.vault, author: device, sequence: 1)
        let segment = SyncPayload(
            kind: .segment, vaultID: Self.vault, author: device, number: 1, vector: [device: 1],
            entries: [SyncEntry(edited)])
        let segmentEnvelope = try await client.keyring.seal(segment.encoded(), at: segmentLocation)
        let snapshotLocation = SyncObjectLocation.snapshot(vaultID: Self.vault, author: device, lamport: 1)
        let all = await client.store.records(in: Self.vault, kind: .item)
        let snapshot = SyncPayload(
            kind: .snapshot, vaultID: Self.vault, author: device, number: 1, vector: [device: 1],
            entries: all.map(SyncEntry.init))
        let snapshotEnvelope = try await client.keyring.seal(snapshot.encoded(), at: snapshotLocation)
        return Measurement(
            bandCount: bandCount, items: items,
            recordBytes: Double(rows.map(\.envelope.count).reduce(0, +)) / Double(items),
            stateBytes: bands.reduce(0, +), averageBand: Double(bands.reduce(0, +)) / Double(bands.count),
            largestBand: bands.max() ?? 0, uploadPerEdit: Double(uploads.reduce(0, +)) / Double(uploads.count),
            segmentPerEdit: segmentEnvelope.count + 7 + 128, snapshotBytes: snapshotEnvelope.count + 7 + 128)
    }

    static func kib(_ bytes: Double) -> String {
        String(Int((bytes / 1024).rounded())) + " KiB"
    }

    @Test("band and upload sizes at N = 16, 32 and 64")
    func sizes() async throws {
        let itemCounts = TestEnvironment.isLongRun ? [1_000, 5_000] : [200]
        var lines = [
            "| N | items | sealed item | device state | average band | largest band | upload per edit | names, 2 / 6 "
                + "devices | listing pages (400), 6 devices | first download, 6 devices | log: segment per edit | log: "
                + "snapshot |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for items in itemCounts {
            for bandCount in [16, 32, 64] {
                let m = try await measure(bandCount: bandCount, items: items, seed: 0x5_12E &+ UInt64(bandCount))
                let pages = (bandCount * 6 + 399) / 400
                lines.append(
                    "| \(bandCount) | \(items) | \(Int(m.recordBytes)) B | \(Self.kib(Double(m.stateBytes))) | "
                        + "\(Self.kib(m.averageBand)) | \(Self.kib(Double(m.largestBand))) | "
                        + "\(Self.kib(m.uploadPerEdit)) | \(bandCount * 2) / \(bandCount * 6) | \(pages) | "
                        + "\(Self.kib(Double(m.stateBytes * 6))) | \(Self.kib(Double(m.segmentPerEdit))) | "
                        + "\(Self.kib(Double(m.snapshotBytes))) |")
                // An edit uploads one band: the state over N, give or take the luck of the assignment.
                #expect(m.uploadPerEdit < Double(m.stateBytes) / Double(bandCount) * 2)
            }
        }
        print(
            (["Band sizes (fake sealing; production adds about 64 bytes of signature per band):"] + lines).joined(
                separator: "\n"))
    }
}
