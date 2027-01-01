import Foundation
import Testing
import WatchwordCommonServices
import WatchwordEnvelope
import WatchwordLinuxServices
import WatchwordStore
import WatchwordTestSupport

/// One contract, both stores: what the band engine will rely on from the rows kept beside the records
/// (docs/02-architecture.md §6.1).
@Suite("Band state rows contract")
struct BandStateRowsContractTests {
    @Test("the in-memory store meets the contract")
    func inMemory() async throws {
        let found = try await BandStateRowsContract.violations {
            let store = InMemoryRecordStore()
            return .init(store: store, second: store, reader: store)
        }
        #expect(found == [])
    }

    @Test("the database meets the contract, across connections")
    func sqlite() async throws {
        let found = try await BandStateRowsContract.violations {
            let url = StoreFixtures.temporaryDatabaseURL()
            return .init(
                store: try SQLiteRecordStore(url: url, attributes: NoFileAttributePolicy()),
                second: try SQLiteRecordStore(url: url, attributes: NoFileAttributePolicy()),
                reader: try SQLiteRecordStore(readingExisting: url))
        }
        #expect(found == [])
    }

    @Test("a store that breaks one obligation is found by it", arguments: BrokenBandStateRows.Flaw.allCases)
    func brokenImplementations(_ flaw: BrokenBandStateRows.Flaw) async throws {
        let sound = try await findings(of: nil)
        #expect(sound == [])
        let found = try await findings(of: flaw)
        #expect(found.contains { $0.contains(flaw.rawValue) }, "\(found)")
    }

    private func findings(of flaw: BrokenBandStateRows.Flaw?) async throws -> [String] {
        try await BandStateRowsContract.findings {
            let store = BrokenBandStateRows(flaw: flaw)
            return .init(store: store, second: store, reader: store)
        }
    }
}

/// A store that is right but for one thing it does with the journal or the states.
actor BrokenBandStateRows: BandStateRows {
    /// Each with a finding that flaw leads to.
    enum Flaw: String, CaseIterable, Sendable {
        case mixesTheSets = "the states are not what they should be after states were saved"
        case replacesTheWholeSet = "the states are not what they should be after one part was saved again"
        case removesLast = "the states are not what they should be after a set was removed and saved again"
        case cutsVersions = "the journal is not what it should be after deletions were journalled"
        case keepsOneDeletionARecord = "the journal is not what it should be after deletions were journalled, by"
        case listsInNoOrder = "the journal is not what it should be after a journal row was put again"
        case refusesTheSameRow = "refused a journal row it holds"
        case replacesADeletion = "took a deletion over another on record"
        case removesByKey = "the journal is not what it should be after a removal of other bytes"
        case refusesASecondRemoval = "refused a second removal"
        case journalsBeforePlanning = "the journal is not what it should be after a refused change"
        case savesBeforePlanning = "the states are not what they should be after a refused change"
        case forgetsTheJournal = "the journal is not what it should be after a change of every part"
        case leavesTheRecords = "the records are not what they should be after a write that failed"
        case leavesTheJournal = "the journal is not what it should be after a write that failed"
        case leavesTheStates = "the states are not what they should be after a write that failed"
        case readsTwoMoments = "the parts of two saves were read together"
        case keepsTheJournalAtAnErase = "the journal is not what it should be after an erase"
        case keepsTheStatesAtAnErase = "the states are not what they should be after an erase"
    }

    private struct WriteFailed: Error {}

    private let flaw: Flaw?
    private var account: AccountRecord?
    private var rows: [RecordKey: StoredRecord] = [:]
    private var journal: [DeletionJournalRow.Key: [UInt8]] = [:]
    private var states: [BandStateSet: [UInt32: [UInt8]]] = [:]
    private var earlier: [BandStateSet: [UInt32: [UInt8]]] = [:]

    init(flaw: Flaw?) {
        self.flaw = flaw
    }

    func loadAccount() -> AccountRecord? { account }
    func record(_ key: RecordKey) -> StoredRecord? { rows[key] }
    func records(in vaultID: UUID, kind: EnvelopeKind) -> [StoredRecord] {
        rows.values.filter { $0.vaultID == vaultID && $0.kind == kind }
    }

    func bandState(_ set: BandStateSet) -> [UInt32: [UInt8]] {
        var parts = states[set] ?? [:]
        if flaw == .readsTwoMoments, let before = earlier[set]?[0], parts[0] != nil { parts[0] = before }
        return parts
    }

    func deletionJournal(in vaultID: UUID) -> [DeletionJournalRow] {
        let listed = journal.filter { $0.key.vaultID == vaultID }.map {
            DeletionJournalRow(key: $0.key, bytes: $0.value)
        }
        .sorted { order($0.key) < order($1.key) }
        return flaw == .listsInNoOrder ? listed.reversed() : listed
    }

    private func order(_ key: DeletionJournalRow.Key) -> (String, UInt64, UInt64, String) {
        (key.recordID.uuidString, UInt64(key.kind), key.version, key.deviceID.uuidString)
    }

    func commit(_ change: StoreChange) throws { try commit(change, saving: BandStateChange()) }

    func commit(_ change: StoreChange, saving state: BandStateChange) throws {
        let before = (account, rows, journal, states)
        if flaw == .journalsBeforePlanning { put(change.journal) }
        if flaw == .savesBeforePlanning { save(state) }
        let plan = try change.plan(
            currentAccount: account, existing: { rows[$0] },
            journalled: { key in
                if flaw == .refusesTheSameRow, journal[key] != nil { return [0xFF] }
                return flaw == .replacesADeletion ? nil : journal[key]
            })
        if let written = plan.account { account = written }
        for key in plan.deletions { rows[key] = nil }
        for row in plan.upserts { rows[row.key] = row }
        for row in plan.journalRemovals {
            if flaw == .refusesASecondRemoval, journal[row.key] == nil {
                (account, rows, journal, states) = before
                throw WriteFailed()
            }
            if flaw == .removesByKey || journal[row.key] == row.bytes { journal[row.key] = nil }
        }
        if flaw != .forgetsTheJournal { put(plan.journal) }
        save(state)
        // As a database refuses a value past its length.
        if (plan.journal.map(\.bytes) + state.rows.map(\.bytes)).contains(where: { $0.count > Envelope.maximumLength })
        {
            account = before.0
            if flaw != .leavesTheRecords { rows = before.1 }
            if flaw != .leavesTheJournal { journal = before.2 }
            if flaw != .leavesTheStates { states = before.3 }
            throw WriteFailed()
        }
        earlier = before.3
    }

    private func put(_ added: [DeletionJournalRow]) {
        for var row in added {
            if flaw == .cutsVersions { row.key.version = min(row.key.version, UInt64(Int64.max)) }
            if flaw == .keepsOneDeletionARecord {
                journal = journal.filter { $0.key.recordID != row.key.recordID || $0.key.vaultID != row.key.vaultID }
            }
            journal[row.key] = row.bytes
        }
    }

    private func save(_ change: BandStateChange) {
        if flaw != .removesLast { for set in change.removals { states[set] = nil } }
        for var row in change.rows {
            if flaw == .mixesTheSets { row.set.set = 0 }
            if flaw == .replacesTheWholeSet, row.part == 0 { states[row.set] = nil }
            states[row.set, default: [:]][row.part] = row.bytes
        }
        if flaw == .removesLast { for set in change.removals { states[set] = nil } }
    }

    func eraseAll() {
        (account, rows) = (nil, [:])
        if flaw != .keepsTheJournalAtAnErase { journal = [:] }
        if flaw != .keepsTheStatesAtAnErase { states = [:] }
    }
}
