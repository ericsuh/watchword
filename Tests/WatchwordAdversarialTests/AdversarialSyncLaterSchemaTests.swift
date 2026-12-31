import Foundation
import Testing
import WatchwordCrypto
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordKit
@testable import WatchwordSync

/// Records of a later schema version than a reader reads (docs/02-architecture.md §7.5): what somebody who only claims
/// one can do with it. The readers here read version 1 of items.
extension AdversarialSyncTests {
    /// A row `device` could have written, at a schema version no build has.
    static func later(
        _ recordID: UUID, by device: SyncTestClient, version: UInt64 = 1, schema: UInt64 = 2
    ) async throws -> StoredRecord {
        try await device.keyring.sealRecord(
            Array("from a later version".utf8), recordID: recordID, kind: .item, schemaVersion: schema, vaultID: vault,
            version: version)
    }

    /// Where the schema version sits in the sealed envelope of segment `name`, which carries `row` alone, and the
    /// segment's object.
    static func schemaByteOffset(of name: String, carrying row: StoredRecord, in f: Fixture) async throws
        -> (SignedObject, Int)
    {
        let object = try SignedObject.parse(try #require(await f.transport.allObjects[name]))
        let location = try #require(SyncObjectLocation(name: name))
        let (header, payloadOffset) = try EnvelopeHeader.parse(object.envelope, expecting: .logSegment)
        let plaintext = try await f.writer.keyring.open(
            object.envelope, context: location.envelopeContext(keyID: header.keyID))
        let record = try #require(
            (0...(plaintext.count - row.envelope.count)).first {
                plaintext[$0..<($0 + row.envelope.count)].elementsEqual(row.envelope)
            })
        // The record's fixed prefix, then its context: a map head, two identifiers with their keys, the third key.
        let offset = record + EnvelopeHeader.fixedPrefixLength + 38
        #expect(plaintext[offset] == 1, "version 1, in one byte")
        return (object, payloadOffset + offset)
    }

    /// Threat: A1, with write access to the store and no key, wants a person told to update for nothing, or a device to
    /// stop at a stream for good while believing itself out of date. The ciphertext is malleable bit for bit, so A1
    /// turns an item's schema version from 1 into 3 or 21 inside the sealed segment, or writes a segment of its own
    /// that claims a later version. The signature and the AEAD cover the claim, and it is read only once both have
    /// held: each is refused as any tampering is, nothing asks for an update, and the genuine bytes, put back, merge.
    @Test("the store cannot make a schema claim: flipped or forged, it fails authentication", arguments: [2, 20])
    func flippedClaim(_ bits: UInt8) async throws {
        let f = try await Self.fixture()
        let item = try await f.writer.save(Self.login("Bank", password: "schema-flip"))
        try await f.writer.sync()
        let row = try #require(await f.writer.store.record(RecordKey(recordID: item.id, kind: .item)))
        let name = f.segmentName(1)
        let genuine = try #require(await f.transport.allObjects[name])
        let (object, position) = try await Self.schemaByteOffset(of: name, carrying: row, in: f)
        var envelope = object.envelope
        envelope[position] ^= bits
        await f.transport.tamper(
            name, contents: SignedObject(signature: object.signature, envelope: envelope).serialized())
        let reader = await f.reader()
        let flipped = try await reader.sync()
        #expect(flipped.rejected == [SyncRejection(name: name, reason: .keyring(.authenticationFailed))])
        #expect(flipped.applied == 0 && !flipped.requiresNewerVersion)
        #expect(!flipped.rejected.contains { $0.reason.requiresNewerVersion }, "the headline goes by the reason")

        // A segment sealed and signed with keys of A1's own, under the same name.
        let own = try await Self.fixture()
        let forged = Self.payload([try await Self.later(item.id, by: own.writer)])
        let sealed = try await own.writer.keyring.seal(forged.encoded(), at: forged.location)
        await f.transport.tamper(
            name,
            contents: SignedObject(
                signature: Array(repeating: 7, count: object.signature.count), envelope: sealed
            ).serialized())
        let refused = try await reader.sync()
        #expect(refused.rejected.map(\.name) == [name])
        #expect(refused.applied == 0 && !refused.requiresNewerVersion, "\(refused.rejected)")

        await f.transport.tamper(name, contents: genuine)
        #expect(try await reader.sync().applied == 1)
        #expect(try await reader.item(item.id) == item)
    }

    /// Threat: an insider device (or A4 in a shared vault), with the vault key and a trusted signing key, claims a
    /// later schema version over a record another device wrote, to have every reader stop syncing, drop the record, or
    /// skip what it cannot read. It holds back its own stream from that segment on and nothing else, as an entry of an
    /// unknown critical kind does, and as publishing nothing would: every other stream merges, the reader publishes,
    /// the record keeps the version it had, the insider's later segment waits rather than being merged past the claim,
    /// and nothing is downloaded again. Revoking the device ends it, warning included.
    @Test("an insider's claim holds back that device's stream alone, skips nothing, and ends when it is revoked")
    func claimStopsOneStream() async throws {
        let f = try await Self.fixture()
        let insiderID = UUID(uuidString: "D0000000-0000-4000-8000-000000000010")!
        await f.keys.trust(device: insiderID)
        let insider = SyncTestClient(deviceID: insiderID, vaultID: Self.vault, keys: f.keys, transport: f.transport)
        let target = try await f.writer.save(Self.login("Bank", password: "kept"))
        try await f.writer.sync()

        let before = try await insider.keyring.sealItem(
            {
                var item = Self.login("Before", password: "before")
                item.version = 1
                return item
            }())
        try await f.plant(Self.payload([before], author: insiderID), signedBy: insider.keyring)
        let claim = try await Self.later(target.id, by: insider, version: target.version + 1, schema: .max)
        try await f.plant(Self.payload([claim], author: insiderID, sequence: 2), signedBy: insider.keyring)
        let after = try await insider.keyring.sealItem(
            {
                var item = Self.login("After", password: "after")
                item.version = 1
                return item
            }())
        try await f.plant(Self.payload([after], author: insiderID, sequence: 3), signedBy: insider.keyring)

        let reader = await f.reader()
        let mine = try await reader.save(Self.login("Mine", password: "mine"))
        let report = try await reader.sync()
        #expect(report.requiresNewerVersion)
        #expect(
            report.rejected == [
                SyncRejection(name: f.segmentName(2, author: insiderID), reason: .laterSchemaVersion(target.id))
            ])
        #expect(report.waiting == [insiderID: 2], "the claim, and what follows it, are waited for")
        #expect(report.segmentsWritten == 1 && report.quarantined.isEmpty)
        #expect(try await reader.item(target.id) == target, "the claimed record is as its writer left it")
        #expect(Set(try await reader.items().keys) == [target.id, before.recordID, mine.id])
        let later = try await f.writer.save(Self.login("Later", password: "later"))
        try await f.writer.sync()
        let again = try await reader.sync()
        #expect(again.requiresNewerVersion && again.fetched == 1, "the honest device's new segment, and no other")
        #expect(try await reader.item(later.id) == later)

        await f.keys.retire(device: insiderID)
        let ended = try await reader.sync()
        #expect(!ended.requiresNewerVersion && ended.rejected.isEmpty && ended.waiting.isEmpty)
        #expect(try await reader.item(target.id) == target)
    }

    /// Threat: the same insider (or A4) hides a damaged or swapped record behind a later-version claim, in the same
    /// segment or in the same record, so that devices keep it and ask the person to update for something no version
    /// could ever read. A mismatch wins wherever it is: the segment is a mismatch, is not kept, and asks for no update.
    @Test("a later-version claim beside a swapped record, or on one, is a mismatch and asks for no update")
    func claimHidesNoMismatch() async throws {
        let f = try await Self.fixture()
        // A segment lists its records by ID, so the IDs decide which of the two is met first.
        let low = UUID(uuidString: "00000000-0000-4000-8000-000000000001")!
        let high = UUID(uuidString: "F0000000-0000-4000-8000-000000000001")!
        let other = try await Self.later(UUID(), by: f.writer, schema: 1)
        var cases: [(rows: [StoredRecord], blamed: StoredRecord)] = []
        for (claimed, damaged) in [(low, high), (high, low)] {
            var swapped = try await Self.later(damaged, by: f.writer, schema: 1)
            swapped.envelope = other.envelope
            cases.append(([try await Self.later(claimed, by: f.writer), swapped], swapped))
        }
        var both = try await Self.later(UUID(), by: f.writer)
        both.envelope = try await Self.later(UUID(), by: f.writer).envelope
        cases.append(([both], both))
        for (rows, blamed) in cases {
            try await f.plant(Self.payload(rows), signedBy: f.writer.keyring)
            let reader = await f.reader()
            for _ in 0..<2 {
                let report = try await reader.sync()
                #expect(report.rejected.map(\.reason) == [.recordContextMismatch(blamed.recordID)])
                #expect(!report.requiresNewerVersion && report.applied == 0)
                #expect(report.fetched == 1, "not kept, so fetched again")
            }
        }
    }
}

extension AdversarialSharedVaultTests {
    /// Threat: a current member who may write (A4), with a client of their own, publishes an item of the shared vault
    /// that claims a schema version no build has, over a version the owner wrote, and then an ordinary item, with real
    /// keys and through real sessions. The household goes on without that member's stream: the owner's and the other
    /// member's edits reach each other, the owner's item is not replaced, what follows the claim is not merged past it,
    /// and every device is told an update is needed, which is all the claim buys. Removing the member stops nobody
    /// either.
    @Test("a member's claim of a later schema version stops that member's stream and nobody else's work")
    func laterSchemaByAMember() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, members) = try await household.household(roles: [.readWrite, .readWrite], seed: 5_900)
        let (hostile, bystander) = (members[0], members[1])
        let bank = try await owner.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([owner, hostile, bystander, owner])

        let device = try #require(await hostile.session.deviceIDForTest())
        let stream = SyncObjectLocation.vaultPrefix(vaultID) + "log/\(device.uuidString)/"
        let next = UInt64(await household.transport.list(prefix: stream).count) + 1
        let claim = try await hostile.session.sealAsALaterVersion(bank, version: bank.version + 1, schemaVersion: 2)
        try await hostile.session.publishSegmentAsAModifiedClient(vaultID, rows: [claim], sequence: next)
        var item = Self.bank(in: vaultID)
        item.version = 1
        let after = try await hostile.session.sealAsALaterVersion(item, version: 1, schemaVersion: 1)
        try await hostile.session.publishSegmentAsAModifiedClient(vaultID, rows: [after], sequence: next + 1)

        let owners = try await owner.session.save(Self.bank(in: vaultID))
        let bystanders = try await bystander.session.save(Self.bank(in: vaultID))
        for account in [owner, bystander, owner] {
            let report = try #require(try await account.session.syncAll().vaults[vaultID])
            #expect(report.requiresNewerVersion && report.waiting == [device: next])
            #expect(report.rejected.map(\.reason) == [.laterSchemaVersion(bank.id)])
        }
        for account in [owner, bystander] {
            #expect(try await account.session.item(id: bank.id) == bank)
            #expect(try await account.session.item(id: owners.id) == owners)
            #expect(try await account.session.item(id: bystanders.id) == bystanders)
            #expect((try? await account.session.item(id: item.id)) == nil, "merged past the claim")
        }

        #expect(try await owner.session.removeMember(hostile.accountID, from: vaultID) == .complete)
        try await Self.syncAll([owner, bystander, owner])
        let last = try await owner.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([owner, bystander])
        #expect(try await bystander.session.item(id: last.id) == last)
        // Sealed again under the new key, so its row's version moves and nothing else does.
        #expect(try await bystander.session.item(id: bank.id).fields == bank.fields)
        // Open (§7.5): the claim was made with permission, before the removal, so the removal's cut takes it in like
        // honest work the owner's device could not read yet, and the devices go on asking for an update.
        #expect(try await bystander.session.syncAll().vaults[vaultID]?.waiting == [device: next])
    }

    /// Threat: a member who may only read (A4), and one removed since (A5), each with a client of their own that still
    /// publishes, claim a later schema version to stop their stream and leave every device asking for an update that
    /// does not exist. What a segment holds is not what decides whether it counts: neither may write, so the first is
    /// passed over and the second, outside the removal's cut, held aside, both unread, and nobody is told to update.
    @Test("a claim by an account whose work does not count stops nothing and asks for no update")
    func laterSchemaWithoutPermission() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, members) = try await household.household(
            roles: [.readOnly, .readWrite, .readWrite], seed: 5_950)
        let (reader, removed, bystander) = (members[0], members[1], members[2])
        let bank = try await owner.session.save(Self.bank(in: vaultID))
        let kept = try await removed.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([owner, removed, reader, bystander, owner])
        #expect(try await owner.session.removeMember(removed.accountID, from: vaultID) == .complete)

        for account in [reader, removed] {
            let device = try #require(await account.session.deviceIDForTest())
            let stream = SyncObjectLocation.vaultPrefix(vaultID) + "log/\(device.uuidString)/"
            let next = UInt64(await household.transport.list(prefix: stream).count) + 1
            let claim = try await account.session.sealAsALaterVersion(
                bank, version: bank.version + 1, schemaVersion: 2)
            try await account.session.publishSegmentAsAModifiedClient(vaultID, rows: [claim], sequence: next)
        }
        for account in [owner, bystander, owner, bystander] {
            let report = try #require(try await account.session.syncAll().vaults[vaultID])
            #expect(!report.requiresNewerVersion && report.waiting.isEmpty)
            #expect(report.rejected.isEmpty, "\(report.rejected)")
        }
        for account in [owner, bystander] {
            #expect(try await account.session.item(id: bank.id).fields == bank.fields)
            // Inside the cut: what the removed member had written counts as before.
            #expect(try await account.session.item(id: kept.id).fields == kept.fields)
        }
    }
}

extension VaultSession {
    /// Seals `item` as this device's row at `version`, its envelope claiming `schemaVersion`, and stores nothing.
    func sealAsALaterVersion(_ item: Item, version: UInt64, schemaVersion: UInt64) async throws -> StoredRecord {
        guard let account = try await loadAccount(), let keys,
            let vaultKey = currentVaultKey(item.vaultID, keys: keys, account: account)
        else { throw VaultError.noAccount }
        var written = item
        written.version = version
        let plaintext = try ItemCodec.encode(written)
        defer { plaintext.zeroise() }
        var row = StoredRecord(
            recordID: item.id, kind: .item, vaultID: item.vaultID, keyID: vaultKey.key.keyID, version: version,
            deviceID: account.deviceID, envelope: [])
        var context = Self.itemContext(row)
        context.schemaVersion = schemaVersion
        row.envelope = try RecordCipher.seal(plaintext, context: context, key: vaultKey.key, using: &random)
        return row
    }
}
