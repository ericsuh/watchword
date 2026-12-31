import Foundation
import Testing
import WatchwordStore
import WatchwordTestSupport

/// What a change does, decided on values (docs/02-architecture.md §6): each store's contract run shows that the store
/// asks and writes the answer, and this suite what the answer is.
@Suite("Plan of a store change")
struct StoreChangePlanTests {
    static let account = StoreFixtures.account(keysetVersion: 3)
    static let next = StoreFixtures.account(keysetVersion: 4)
    static let move = DeviceMigration(previousDeviceID: StoreFixtures.vaultB, authenticator: [1])
    static let otherMove = DeviceMigration(previousDeviceID: StoreFixtures.device, authenticator: [2])

    static func with(_ migration: DeviceMigration?, _ account: AccountRecord) -> AccountRecord {
        var account = account
        account.migration = migration
        return account
    }

    static func id(_ number: UInt8) -> UUID {
        UUID(uuid: (number, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, number))
    }

    @Test("a change of nothing writes nothing, with an account or without")
    func nothing() throws {
        for current in [nil, Self.account] {
            let plan = try StoreChange().plan(currentAccount: current) { _ in nil }
            #expect(plan.account == nil && plan.deletions.isEmpty && plan.upserts.isEmpty)
        }
    }

    /// The migration of the row written: the stored one wherever the change does not say, whatever the record given
    /// says (Z186); for a new account, which replaces none, the one given.
    @Test("the account row is the one written, with the migration the change names or else the stored one")
    func accountRow() throws {
        typealias Row = (AccountWrite?, MigrationWrite, stored: DeviceMigration?, expected: AccountRecord?)
        let update = AccountWrite.update(Self.with(Self.otherMove, Self.next), expectedKeysetVersion: 3)
        let rows: [Row] = [
            (update, .keep, Self.move, Self.with(Self.move, Self.next)),
            (update, .keep, nil, Self.with(nil, Self.next)),
            (update, .set(Self.otherMove), Self.move, Self.with(Self.otherMove, Self.next)),
            (update, .clear, Self.move, Self.with(nil, Self.next)),
            (nil, .keep, Self.move, nil),
            (nil, .set(Self.otherMove), Self.move, Self.with(Self.otherMove, Self.account)),
            (nil, .clear, Self.move, Self.with(nil, Self.account)),
        ]
        for (write, migration, stored, expected) in rows {
            let plan = try StoreChange(account: write, migration: migration)
                .plan(currentAccount: Self.with(stored, Self.account)) { _ in nil }
            #expect(plan.account == expected, "\(migration)")
        }
        let given = Self.with(Self.move, Self.account)
        for (migration, expected) in [
            (.keep, given), (.set(Self.otherMove), Self.with(Self.otherMove, Self.account)), (.clear, Self.account),
        ] as [(MigrationWrite, AccountRecord)] {
            let plan = try StoreChange(account: .create(given), migration: migration)
                .plan(currentAccount: nil) { _ in nil }
            #expect(plan.account == expected, "\(migration)")
        }
    }

    @Test("the plan names every deletion and every row, in the order given")
    func rows() throws {
        let rows = (1...4).map { StoreFixtures.record(Self.id($0)) }
        let change = StoreChange(
            upserts: [rows[3], rows[2]], deletions: [rows[1].key, rows[2].key], conditionalDeletions: [rows[0]])
        let plan = try change.plan(currentAccount: nil) { $0 == rows[0].key ? rows[0] : nil }
        #expect(plan.deletions == [rows[1].key, rows[2].key, rows[0].key])
        #expect(plan.upserts == [rows[3], rows[2]])
    }

    /// A change with every fault is refused for the first, and each mended in turn shows the next.
    @Test("the first fault found is the one reported: account, device, deletions, expectations, versions")
    func order() throws {
        let rows = (1...3).map { StoreFixtures.record(Self.id($0), version: 5) }
        var change = StoreChange(
            account: .create(Self.next), upserts: [rows[2]], conditionalDeletions: [StoreFixtures.record(Self.id(1))],
            expectations: [rows[1].key: .absent], expectedDeviceID: StoreFixtures.vaultB)
        func refusal() -> RecordStoreError? {
            do {
                _ = try change.plan(currentAccount: Self.account) { key in rows.first { $0.key == key } }
                return nil
            } catch {
                return error as? RecordStoreError
            }
        }
        #expect(refusal() == .accountAlreadyExists)
        change.account = .update(Self.next, expectedKeysetVersion: 3)
        #expect(refusal() == .accountVersionConflict)
        change.expectedDeviceID = StoreFixtures.device
        #expect(refusal() == .versionConflict(recordID: Self.id(1)))
        change.conditionalDeletions = [rows[0]]
        #expect(refusal() == .versionConflict(recordID: Self.id(2)))
        change.expectations = [rows[1].key: .row(rows[1])]
        #expect(refusal() == .versionRegression(recordID: Self.id(3), stored: 5, attempted: 5))
        change.upserts[0].version = 6
        #expect(refusal() == nil)
    }

    /// In twenty dictionaries, since each may well give its smallest key first or last.
    @Test("of several rows that are not the ones expected, the conflict names the one that sorts first")
    func conflictNamesTheFirst() {
        let ids = (1...30).map { Self.id($0) }
        for first in 0..<20 {
            let change = StoreChange(
                expectations: Dictionary(
                    uniqueKeysWithValues: ids[first...].map {
                        (RecordKey(recordID: $0, kind: .item), .row(StoreFixtures.record($0)))
                    }))
            #expect(throws: RecordStoreError.versionConflict(recordID: ids[first])) {
                _ = try change.plan(currentAccount: nil) { _ in nil }
            }
        }
    }

    /// Whichever of the two sorts first, however many are met beside them.
    @Test("a row that cannot be read is not met, and is the reason only where it sorts first")
    func unreadableBesideAConflict() {
        let ids = (1...20).map { Self.id($0) }
        let malformed = RecordStoreError.malformedRow("records")
        var change = StoreChange(
            expectations: Dictionary(
                uniqueKeysWithValues: ids.map { (RecordKey(recordID: $0, kind: .item), .absent) }))
        for (unreadable, other) in ids.indices.flatMap({ first in ids.indices.map { (first, $0) } })
        where unreadable != other {
            let conflicting = RecordKey(recordID: ids[other], kind: .item)
            change.expectations[conflicting] = .row(StoreFixtures.record(ids[other]))
            #expect(throws: unreadable < other ? malformed : .versionConflict(recordID: ids[other])) {
                _ = try change.plan(currentAccount: nil) { key in
                    if key.recordID == ids[unreadable] { throw malformed }
                    return nil
                }
            }
            change.expectations[conflicting] = .absent
        }
    }

    @Test("a row that cannot be read ends the plan with the store's own error")
    func unreadable() {
        let change = StoreChange(upserts: [StoreFixtures.record()])
        #expect(throws: RecordStoreError.malformedRow("records")) {
            _ = try change.plan(currentAccount: nil) { _ in throw RecordStoreError.malformedRow("records") }
        }
    }

    @Test("what was read is what is expected")
    func asRead() {
        let row = StoreFixtures.record()
        #expect(RecordExpectation.asRead(nil) == .absent && RecordExpectation.asRead(row) == .row(row))
    }
}
