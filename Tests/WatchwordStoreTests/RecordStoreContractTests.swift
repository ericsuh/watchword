import Foundation
import Testing
import WatchwordCommonServices
import WatchwordCommonServicesTestSupport
import WatchwordEnvelope
import WatchwordLinuxServices
import WatchwordStore
import WatchwordTestSupport

/// One contract, every store: everything the vault relies on from a store holds for the in-memory store and for the
/// SQLite database alike (docs/02-architecture.md §6). `DeletionRecordingStore`'s run is with its suites.
@Suite("Record store contract")
struct RecordStoreContractTests {
    @Test("the in-memory store meets the contract")
    func inMemory() async throws {
        let found = try await RecordStoreContract.violations {
            let store = InMemoryRecordStore()
            return .init(store: store, second: store, reader: ReadOnlyRecordStore(store), files: .inMemory)
        }
        #expect(found == [])
    }

    /// Two connections that write, as two of the app's processes might, and the one the AutoFill extension opens.
    @Test("the database meets the contract, across connections")
    func sqlite() async throws {
        let found = try await RecordStoreContract.violations {
            let directory = try AuditedDirectory(
                for: .vault, over: NoFileAttributePolicy(), database: "Watchword.sqlite")
            let url = directory.root.appendingPathComponent("Library/Watchword/Watchword.sqlite")
            return .init(
                store: try SQLiteRecordStore(url: url, attributes: directory.policy),
                second: try SQLiteRecordStore(url: url, attributes: directory.policy),
                reader: try SQLiteRecordStore(readingExisting: url),
                files: directory.files)
        }
        #expect(found == [])
    }

    @Test("a store that breaks one obligation is found by it", arguments: BrokenRecordStore.Flaw.allCases)
    func brokenImplementations(_ flaw: BrokenRecordStore.Flaw) async throws {
        let sound = try await findings(of: nil)
        #expect(sound == [])
        let found = try await findings(of: flaw)
        #expect(found.contains { $0.contains(flaw.rawValue) }, "\(found)")
    }

    private func findings(of flaw: BrokenRecordStore.Flaw?) async throws -> [String] {
        try await RecordStoreContract.findings {
            let storage = BrokenRecordStore.Storage()
            return .init(
                store: BrokenRecordStore(flaw: flaw, storage: storage),
                second: BrokenRecordStore(flaw: flaw, storage: storage),
                reader: BrokenRecordStore(flaw: flaw, storage: storage),
                files: flaw == .createsUnannounced ? try .unannounced() : .inMemory)
        }
    }
}

/// A store that is right but for one thing. Each value is a handle on its `Storage`.
actor BrokenRecordStore: RecordStore {
    /// Each with a finding that flaw leads to.
    enum Flaw: String, CaseIterable, Sendable {
        case forgetsTheKind = "a row was found under another kind"
        case listsEveryKind = "a vault's rows of a kind were not the ones listed"
        case listsInNoOrder = "rows were not listed in the order of their IDs"
        case cutsEnvelopes = "a row does not read back as it was given"
        case dropsTheConfirmation = "the account is not what it should be after an account was updated"
        case createsOver = "took an account over another"
        case ignoresTheKeysetVersion = "took an update of another keyset version"
        case ignoresTheDevice = "took a change over another device ID"
        case writesTheCallersMigration = "the account is not what it should be after an update held a cleared one"
        case ignoresTheMigration = "the account is not what it should be after one was set alone"
        case writesTheCallersGivenUp = "the account is not what it should be after an update held other given-up IDs"
        case ignoresTheGivenUp = "the account is not what it should be after given-up IDs were set alone"
        case writesTheCallersConfirmation =
            "the account is not what it should be after an update held a confirmation"
        case ignoresTheConfirmation = "the account is not what it should be after the kit was confirmed alone"
        case takesOlderVersions = "took a version that is not later"
        case ignoresExpectations = "took a write over another row"
        case deletesWhatIsThere = "took a deletion of another row"
        case writesBeforePlanning = "the account is not what it should be after a refused change"
        case createsBeforePlanning = "the account is not what it should be after a refused creation"
        case forgetsDeletions = "the rows are not what they should be after a deletion of the row read"
        case deletesLast = "the rows are not what they should be after a change of every part"
        case leavesHalf = "the rows are not what they should be after a write that failed"
        case plansOnWhatTheWriterRead = "2 of two writers of one row wrote it"
        case failsWhereItsRowWriteLost = "a writer of one row failed for another reason than losing: WriteFailed()"
        case failsWhereItsUpdateLost = "a writer of the account failed for another reason than losing: WriteFailed()"
        case listsRowsOfTwoMoments = "half of a change was seen"
        case readsTheMigrationOfAnotherMoment = "an account was read with the migration of another moment"
        case readsTheGivenUpOfAnotherMoment = "an account was read with the given-up IDs of another moment"
        case remembersWhatItRead = ", by another handle"
        case erasesTheRowsOnly = "the account is not what it should be after an erase"
        case createsUnannounced = "file existed before it was announced for vault"
    }

    /// What is stored, and the rows and the migration as they were before the last change. A flaw that shows between
    /// two handles is made of these and of what a handle remembers, never of who comes first, so that each run finds
    /// it.
    actor Storage {
        var account: AccountRecord?
        var rows: [RecordKey: StoredRecord] = [:]
        var earlier: [RecordKey: StoredRecord] = [:]
        var earlierMigration: DeviceMigration?
        var earlierGivenUp: [UInt8]?

        func row(_ key: RecordKey) -> StoredRecord? { rows[key] }

        func listed() -> [StoredRecord] { Array(rows.values) }

        /// In one step.
        func perform<R: Sendable>(_ body: @Sendable (isolated Storage) throws -> R) rethrows -> R { try body(self) }
    }

    private struct WriteFailed: Error {}

    private let flaw: Flaw?
    private let storage: Storage
    private var remembered: [UUID: [StoredRecord]] = [:]

    init(flaw: Flaw?, storage: Storage) {
        self.flaw = flaw
        self.storage = storage
    }

    func loadAccount() async -> AccountRecord? {
        var account = await storage.account
        if flaw == .readsTheMigrationOfAnotherMoment { account?.migration = await storage.earlierMigration }
        if flaw == .readsTheGivenUpOfAnotherMoment { account?.givenUp = await storage.earlierGivenUp }
        return account
    }

    func record(_ key: RecordKey) async -> StoredRecord? {
        if flaw == .forgetsTheKind { return await storage.listed().first { $0.recordID == key.recordID } }
        return await storage.row(key)
    }

    func records(in vaultID: UUID, kind: EnvelopeKind) async -> [StoredRecord] {
        if flaw == .remembersWhatItRead, let rows = remembered[vaultID] { return rows }
        let rows = await storage.listed().filter {
            $0.vaultID == vaultID && (flaw == .listsEveryKind || $0.kind == kind)
        }.sorted {
            ($0.recordID.uuidString < $1.recordID.uuidString) != (flaw == .listsInNoOrder)
        }
        remembered[vaultID] = rows
        if flaw == .listsRowsOfTwoMoments, let first = rows.first, let earlier = await storage.earlier[first.key] {
            return [earlier] + rows.dropFirst()
        }
        return rows
    }

    func commit(_ change: StoreChange) async throws {
        remembered = [:]
        var change = change
        weaken(&change, account: await storage.account)
        try await storage.perform { [change, flaw] storage in
            if flaw == .writesBeforePlanning, case .update(let account, _) = change.account {
                storage.account = account
            }
            let current = storage.account
            if flaw == .createsBeforePlanning, current == nil, case .create(let account) = change.account {
                storage.account = account
            }
            let plan: StoreChange.Plan
            do {
                plan = try change.plan(currentAccount: current) { key in
                    switch (flaw, change.expectations[key]) {
                    case (.plansOnWhatTheWriterRead, .row(let row)): row
                    case (.takesOlderVersions, nil) where change.upserts.contains { $0.key == key },
                        (.plansOnWhatTheWriterRead, nil) where change.upserts.contains { $0.key == key }:
                        nil
                    default: storage.rows[key]
                    }
                }
            } catch RecordStoreError.versionConflict where flaw == .failsWhereItsRowWriteLost {
                throw WriteFailed()
            } catch RecordStoreError.accountVersionConflict where flaw == .failsWhereItsUpdateLost {
                throw WriteFailed()
            }
            (storage.earlier, storage.earlierMigration) = (storage.rows, storage.account?.migration)
            storage.earlierGivenUp = storage.account?.givenUp
            try Self.write(plan, to: storage, flaw: flaw)
        }
    }

    /// Takes out of the change what the flaw does not look at.
    private func weaken(_ change: inout StoreChange, account: AccountRecord?) {
        switch (flaw, change.account) {
        case (.createsOver, .create(let written)):
            if let account {
                change.account = .update(written, expectedKeysetVersion: account.keysetVersion)
            }
        case (.ignoresTheKeysetVersion, .update(let written, _)):
            if let account { change.account = .update(written, expectedKeysetVersion: account.keysetVersion) }
        case (.dropsTheConfirmation, .update): change.kitConfirmation = .keep
        case (.writesTheCallersConfirmation, .update(let written, _)):
            if change.kitConfirmation == .keep, let confirmed = written.emergencyKitConfirmedAt {
                change.kitConfirmation = .set(confirmed)
            }
        case (.ignoresTheConfirmation, nil): change.kitConfirmation = .keep
        case (.writesTheCallersMigration, .update(let written, _)):
            if change.migration == .keep { change.migration = written.migration.map { .set($0) } ?? .clear }
        case (.ignoresTheMigration, nil): change.migration = .keep
        case (.writesTheCallersGivenUp, .update(let written, _)):
            if change.givenUp == .keep { change.givenUp = written.givenUp.map { .set($0) } ?? .clear }
        case (.ignoresTheGivenUp, nil): change.givenUp = .keep
        case (.ignoresTheDevice, _): change.expectedDeviceID = nil
        case (.ignoresExpectations, _): change.expectations = [:]
        case (.deletesWhatIsThere, _):
            change.deletions += change.conditionalDeletions.map(\.key)
            change.conditionalDeletions = []
        case (.cutsEnvelopes, _):
            for index in change.upserts.indices where change.upserts[index].envelope.count > 1000 {
                change.upserts[index].envelope.removeLast()
            }
        default: break
        }
    }

    private static func write(_ plan: StoreChange.Plan, to storage: isolated Storage, flaw: Flaw?) throws {
        let before = (storage.account, storage.rows)
        if let account = plan.account { storage.account = account }
        if flaw != .deletesLast, flaw != .forgetsDeletions {
            for key in plan.deletions { storage.rows[key] = nil }
        }
        for row in plan.upserts {
            // As a database refuses a value past its length.
            guard row.envelope.count <= Envelope.maximumLength else {
                if flaw != .leavesHalf { (storage.account, storage.rows) = before }
                throw WriteFailed()
            }
            storage.rows[row.key] = row
        }
        if flaw == .deletesLast { for key in plan.deletions { storage.rows[key] = nil } }
    }

    func eraseAll() async {
        remembered = [:]
        await storage.perform { [flaw] in
            $0.rows = [:]
            if flaw != .erasesTheRowsOnly { $0.account = nil }
        }
    }
}
