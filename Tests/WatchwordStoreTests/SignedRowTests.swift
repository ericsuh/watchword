import Foundation
import Testing
import WatchwordEnvelope
import WatchwordStore
import WatchwordTestSupport

/// The two signed rows of the record store as bytes (docs/02-architecture.md §6.1). The signature is the test's own
/// (`FixtureSignature`); what the account's does is in "Adversarial: signed rows of the record store".
@Suite("Signed rows of the record store")
struct SignedRowTests {
    static let deletion = JournalledDeletion(
        vaultID: StoreFixtures.vaultA, kind: .item, recordID: StoreFixtures.vaultB, version: 0x0102_0304_0506_0708,
        deviceID: StoreFixtures.device, erasureSummary: [9, 8, 7])

    static func variants() -> [JournalledDeletion] {
        var (moved, shared, both, empty) = (deletion, deletion, deletion, deletion)
        moved.after = .init(vaultID: StoreFixtures.vaultB, recordID: StoreFixtures.device)
        shared.membershipHead = Array(0..<32)
        (both.after, both.membershipHead) = (moved.after, shared.membershipHead)
        (empty.erasureSummary, empty.version) = ([], .max)
        return [deletion, moved, shared, both, empty]
    }

    private static func row(_ key: DeletionJournalRow.Key, _ message: [UInt8]) -> DeletionJournalRow {
        DeletionJournalRow(key: key, bytes: message + FixtureSignature.of(message))
    }

    private static func read(_ row: DeletionJournalRow) -> SignedRow<JournalledDeletion> {
        JournalledDeletion.read(row, isSigned: FixtureSignature.verifies)
    }

    @Test("a journalled deletion reads back as it was written", arguments: Self.variants())
    func deletionRoundTrip(_ deletion: JournalledDeletion) throws {
        #expect(Self.read(Self.row(deletion.key, try deletion.signedBytes())) == .verified(deletion))
    }

    /// The layout itself, written out by hand: another version, and the other half of this change, read these bytes.
    @Test("a journalled deletion's bytes are the ones documented")
    func deletionLayout() throws {
        var deletion = Self.deletion
        deletion.after = .init(vaultID: StoreFixtures.vaultB, recordID: StoreFixtures.device)
        deletion.membershipHead = Array(repeating: 0xEE, count: 32)
        let fields: [[UInt8]] = [
            [0x57, 0x57, 0x42, 0x4A, 1], Self.hexBytes(StoreFixtures.vaultA), [EnvelopeKind.item.rawValue],
            Self.hexBytes(StoreFixtures.vaultB), [1, 2, 3, 4, 5, 6, 7, 8], Self.hexBytes(StoreFixtures.device),
            [0, 0, 0, 3, 9, 8, 7, 3], Self.hexBytes(StoreFixtures.vaultB), Self.hexBytes(StoreFixtures.device),
            Array(repeating: 0xEE, count: 32),
        ]
        let expected = Array(fields.joined())
        #expect(try deletion.signedBytes() == expected)
    }

    @Test("a deletion no row may hold is not written")
    func refusedDeletions() {
        var long = Self.deletion
        long.erasureSummary = Array(repeating: 0, count: JournalledDeletion.maximumSummaryLength + 1)
        #expect(throws: JournalledDeletion.EncodingError.summaryTooLong(long.erasureSummary.count)) {
            _ = try long.signedBytes()
        }
        var short = Self.deletion
        short.membershipHead = [1]
        #expect(throws: JournalledDeletion.EncodingError.membershipHeadLength(1)) { _ = try short.signedBytes() }
    }

    /// Signed bytes this version does not read are kept and reported, whatever is wrong with them, and only those: each
    /// is one change of a row that reads, signed again.
    @Test("a signed row of another form is held, and an unsigned one is no row")
    func heldDeletions() throws {
        var deletion = Self.deletion
        deletion.after = .init(vaultID: StoreFixtures.vaultB, recordID: StoreFixtures.device)
        let message = try deletion.signedBytes()
        let summaryLength = 4 + 1 + 57
        var (later, longer, shorter, summary, flag, unknown) = (message, message, message, message, message, message)
        later[4] = 2
        longer.append(0)
        shorter.removeLast()
        summary[summaryLength] = 0xFF
        flag[summaryLength + 4 + 3] = 5
        unknown[4 + 1 + 16] = 200
        var unknownKey = deletion.key
        unknownKey.kind = 200
        for (key, changed) in [
            (deletion.key, later), (deletion.key, longer), (deletion.key, shorter), (deletion.key, summary),
            (deletion.key, flag), (unknownKey, unknown), (deletion.key, Array(message[..<summaryLength])),
        ] {
            #expect(Self.read(Self.row(key, changed)) == .held)
            #expect(
                Self.read(DeletionJournalRow(key: key, bytes: changed + Array(repeating: 0, count: 64))) == .notSigned)
        }
    }

    /// A version that does not know a format cannot know how long its rows are. Were a longer one no row, whoever
    /// writes the next one would replace it.
    @Test("a later version's row is held at any length up to the bound every format has, and past it nobody wrote it")
    func heldAtEveryLength() throws {
        let deletion = Self.deletion
        let (record, _) = Self.record(GivenUpDevices.maximumCount)
        let (longest, signature) = (try #require(record).signedBytes(), 64)
        for (length, held) in [
            (longest.count, true), (longest.count + 1, true), (GivenUpDevices.maximumLength - signature, true),
            (GivenUpDevices.maximumLength - signature + 1, false),
        ] {
            let row = Self.later(longest, length: length)
            #expect(Self.read(row) == (held ? .held : .notSigned), "a record of \(length) bytes")
        }
        // One of this format that is longer than its IDs is held as well.
        #expect(Self.read(longest + Array(repeating: 0, count: 1000)) == .held)

        let message = try deletion.signedBytes()
        for (length, held) in [
            (JournalledDeletion.maximumSummaryLength + message.count, true),
            (JournalledDeletion.maximumLength - signature, true),
            (JournalledDeletion.maximumLength - signature + 1, false),
        ] {
            let row = Self.row(deletion.key, Self.later(message, length: length))
            #expect(Self.read(row) == (held ? .held : .notSigned), "a journal row of \(length) bytes")
        }
    }

    /// This format's longest rows are within the bounds.
    @Test("the largest summary and the most IDs are read")
    func longestRows() throws {
        var deletion = Self.deletion
        deletion.erasureSummary = Array(repeating: 7, count: JournalledDeletion.maximumSummaryLength)
        deletion.after = .init(vaultID: StoreFixtures.vaultB, recordID: StoreFixtures.device)
        deletion.membershipHead = Array(repeating: 1, count: JournalledDeletion.membershipHeadLength)
        #expect(Self.read(Self.row(deletion.key, try deletion.signedBytes())) == .verified(deletion))
    }

    /// `message` as a later format's, of `length` bytes before its signature.
    private static func later(_ message: [UInt8], length: Int) -> [UInt8] {
        var later = message + Array(repeating: 0xA5, count: length - message.count)
        later[4] = 2
        return later
    }

    private static let (account, present) = (UUID(), UUID())

    private static func record(_ count: Int) -> (record: GivenUpDevices?, ids: [UUID]) {
        let ids = (0..<count).map { _ in UUID() }
        let record = ids.indices.reduce(nil as GivenUpDevices?) { earlier, index in
            GivenUpDevices(
                givingUp: ids[index], for: index + 1 < ids.count ? ids[index + 1] : present, accountID: account,
                after: earlier)
        }
        return (record, ids)
    }

    private static func read(_ message: [UInt8], present: UUID = present) -> SignedRow<GivenUpDevices> {
        GivenUpDevices.read(
            message + FixtureSignature.of(message), accountID: account, presentID: present,
            isSigned: FixtureSignature.verifies)
    }

    @Test("each ID given up is added to those before it, oldest first, and past 32 the oldest goes")
    func givenUpIDsAdd() throws {
        for count in [1, 2, 32, 33] {
            let (made, ids) = Self.record(count)
            let record = try #require(made)
            #expect(record.deviceIDs == ids.suffix(32))
            #expect(Self.read(record.signedBytes()) == .verified(record))
        }
    }

    /// An installation that gets an earlier ID back (only a test's store gives one out twice) writes under it again.
    @Test("the present ID is never among those given up, and none is there twice")
    func givenUpIDsOnce() throws {
        let (a, b) = (UUID(), UUID())
        #expect(GivenUpDevices(givingUp: a, for: a, accountID: Self.account, after: nil) == nil)
        let first = try #require(GivenUpDevices(givingUp: a, for: b, accountID: Self.account, after: nil))
        let back = try #require(GivenUpDevices(givingUp: b, for: a, accountID: Self.account, after: first))
        #expect(back.deviceIDs == [b])
        let again = try #require(GivenUpDevices(givingUp: a, for: Self.present, accountID: Self.account, after: back))
        let twice = try #require(GivenUpDevices(givingUp: b, for: Self.present, accountID: Self.account, after: again))
        #expect(twice.deviceIDs == [a, b])
    }

    @Test("a record of given-up IDs is the bytes documented, and a signed one of another form is held")
    func givenUpLayout() throws {
        let record = try #require(Self.record(2).record)
        let message = record.signedBytes()
        let bytes = Self.hexBytes
        let fields = [[0x57, 0x57, 0x47, 0x55, 1], bytes(Self.account), bytes(Self.present), [2]]
        #expect(message == Array((fields + record.deviceIDs.map(bytes)).joined()))
        var (later, longer, more, none, twice, own) = (message, message, message, message, message, message)
        later[4] = 2
        longer.append(0)
        more[37] = 3
        none = Array(message[..<37]) + [0]
        twice.replaceSubrange(38..<54, with: message[54..<70])
        own.replaceSubrange(38..<54, with: bytes(Self.present))
        for changed in [later, longer, more, none, twice, own, Array(message[..<37])] {
            #expect(Self.read(changed) == .held)
        }
    }

    /// An ID's bytes by way of its text, so that the layout is not compared with the code that writes it.
    private static func hexBytes(_ id: UUID) -> [UInt8] {
        let digits = id.uuidString.filter { $0 != "-" }.compactMap(\.hexDigitValue)
        return stride(from: 0, to: digits.count, by: 2).map { UInt8(digits[$0] * 16 + digits[$0 + 1]) }
    }
}

/// A checksum that stands for a signature where a test is about bytes: anyone can make one.
private enum FixtureSignature {
    static func of(_ message: [UInt8]) -> [UInt8] {
        var hash: UInt64 = 0xCBF2_9CE4_8422_2325
        for byte in message { hash = (hash ^ UInt64(byte)) &* 0x0000_0100_0000_01B3 }
        return (0..<64).map { UInt8(truncatingIfNeeded: hash >> UInt64($0 % 8 * 8)) }
    }

    static func verifies(_ message: [UInt8], _ signature: [UInt8]) -> Bool { signature == of(message) }
}
