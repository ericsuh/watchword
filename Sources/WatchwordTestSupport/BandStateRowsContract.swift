import Foundation
import WatchwordEnvelope
import WatchwordStore

/// The `BandStateRows` contract (docs/02-architecture.md §6.1; ADR 0012, D2): what the band engine keeps in the record
/// store comes back as it was given, no deletion on record is replaced or taken out but by name, and a change of the
/// records, its journal rows and the saved states are written together or not at all. What the store does with records
/// alone is `RecordStoreContract`'s. Each check returns what it found wrong.
package enum BandStateRowsContract {
    package static let port = "BandStateRows"

    /// One empty storage, and its handles, as `RecordStoreContract.Subject` has them.
    package struct Subject<Store: BandStateRows> {
        package let store: Store
        package let second: any BandStateRows
        package let reader: any BandStateRows

        package init(store: Store, second: any BandStateRows, reader: any BandStateRows) {
            self.store = store
            self.second = second
            self.reader = reader
        }
    }

    package typealias Factory<Store: BandStateRows> = () async throws -> Subject<Store>

    /// The run of the contract over one implementation, with the line that says it ran.
    package static func violations<Store: BandStateRows>(_ make: Factory<Store>) async throws -> [String] {
        try ContractRun.began(port, by: Store.self)
        return try await findings(make)
    }

    /// `violations` without the line, for a test of the contract itself.
    package static func findings<Store: BandStateRows>(_ make: Factory<Store>) async throws -> [String] {
        var found: [String] = []
        found += try await keepsStatesAsGiven(try await make())
        found += try await keepsTheJournalAsGiven(try await make())
        found += try await replacesNoDeletion(try await make())
        found += try await takesOutTheRowNamed(try await make())
        found += try await refusedChangeWritesNothing(try await make())
        found += try await appliesAllOrNothing(try await make())
        found += try await readsAStateOfOneMoment(try await make())
        found += try await erasesEverything(try await make())
        return found
    }

    /// Each part under its vault, set and number, whatever the numbers; a part that is put replaces that part and no
    /// other; and a set that is removed goes with every part of it, before the parts of the same commit are put.
    package static func keepsStatesAsGiven<Store: BandStateRows>(_ subject: Subject<Store>) async throws -> [String] {
        let sets = [
            BandStateSet(vaultID: StoreFixtures.vaultA, set: 0), BandStateSet(vaultID: StoreFixtures.vaultA, set: 255),
            BandStateSet(vaultID: StoreFixtures.vaultB, set: 0),
        ]
        var expected = State()
        for (index, set) in sets.enumerated() {
            expected.states[set] = [0: [UInt8(index)], 1: [], .max: Array(repeating: UInt8(index), count: 5_000)]
        }
        try await subject.store.commit(StoreChange(), saving: BandStateChange(rows: expected.rows))
        var found = try await differences(from: expected, of: subject, after: "states were saved")

        expected.states[sets[0]]?[0] = [9]
        let (earlier, later) = (row(sets[0], 0, [8]), row(sets[0], 0, [9]))
        try await subject.store.commit(StoreChange(), saving: BandStateChange(rows: [earlier, later]))
        found += try await differences(from: expected, of: subject, after: "one part was saved again")

        expected.states[sets[0]] = [1: [4]]
        let again = BandStateChange(removals: [sets[0]], rows: [row(sets[0], 1, [4])])
        try await subject.store.commit(StoreChange(), saving: again)
        found += try await differences(from: expected, of: subject, after: "a set was removed and saved again")
        return found
    }

    /// A journal row comes back with its whole key, whatever the numbers, under its own vault; one record may have
    /// several; and the same row again changes nothing.
    package static func keepsTheJournalAsGiven<Store: BandStateRows>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        let rows = [
            deletion(id(1), version: 2, bytes: []), deletion(id(1), version: UInt64(Int64.max) + 1),
            deletion(id(1), version: .max, bytes: Array(repeating: 3, count: 5_000)),
            deletion(id(1), version: .max, device: StoreFixtures.vaultB), deletion(id(1), kind: 255, version: 1),
            deletion(id(2), kind: 0, version: 0),
        ]
        let elsewhere = deletion(id(1), vault: StoreFixtures.vaultB, version: 2, bytes: [6])
        try await subject.store.commit(StoreChange(journal: rows.reversed() + [elsewhere]))
        let expected = State(journal: rows + [elsewhere])
        var found = try await differences(from: expected, of: subject, after: "deletions were journalled")
        found += try await refusal(
            of: StoreChange(journal: [rows[0], rows[0]]), by: subject.second, as: nil, "a journal row it holds")
        found += try await differences(from: expected, of: subject, after: "a journal row was put again")
        return found
    }

    /// A row that stands under the key may be the only record of a deletion: another one never takes its place unasked.
    package static func replacesNoDeletion<Store: BandStateRows>(_ subject: Subject<Store>) async throws -> [String] {
        let (held, other) = (deletion(id(1), version: 2), deletion(id(1), version: 2, bytes: [7]))
        let record = StoreFixtures.record(id(3))
        try await subject.store.commit(StoreChange(journal: [held]))
        let conflict = RecordStoreError.versionConflict(recordID: id(1))
        let twice = [deletion(id(2), version: 2), deletion(id(2), version: 2, bytes: [7])]
        var found: [String] = []
        for (change, reason) in [
            (StoreChange(upserts: [record], journal: [other]), conflict),
            (StoreChange(upserts: [record], journal: [other], journalRemovals: [other]), conflict),
            (StoreChange(upserts: [record], journal: twice), .versionConflict(recordID: id(2))),
        ] {
            found += try await refusal(of: change, by: subject.store, as: reason, "a deletion over another on record")
            found += try await differences(
                from: State(journal: [held]), of: subject, after: "a deletion over another on record")
        }
        found += try await refusal(
            of: StoreChange(journal: [other], journalRemovals: [held]), by: subject.store, as: nil,
            "a deletion in place of the one it removes")
        found += try await differences(
            from: State(journal: [other]), of: subject, after: "a deletion in place of the one it removes")
        return found
    }

    /// Exactly the row that is named goes, and naming one that is not there is no error.
    package static func takesOutTheRowNamed<Store: BandStateRows>(_ subject: Subject<Store>) async throws -> [String] {
        let rows = [deletion(id(1), version: 2), deletion(id(1), version: 3), deletion(id(2), version: 2)]
        try await subject.store.commit(StoreChange(journal: rows))
        var found: [String] = []
        var changed = rows[1]
        changed.bytes = [0]
        for (removed, left, what) in [
            ([changed], rows, "a removal of other bytes"), ([rows[0]], Array(rows[1...]), "a removal of one row"),
            ([rows[0]], Array(rows[1...]), "a second removal"),
        ] {
            found += try await refusal(of: StoreChange(journalRemovals: removed), by: subject.store, as: nil, what)
            found += try await differences(from: State(journal: left), of: subject, after: what)
        }
        return found
    }

    /// A change that is refused for any part leaves the journal and the states as they were, and one that is taken
    /// changes every part.
    package static func refusedChangeWritesNothing<Store: BandStateRows>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        let kept = StoreFixtures.record(id(1), version: 5)
        let held = deletion(id(9), version: 1)
        let set = BandStateSet(vaultID: StoreFixtures.vaultA, set: 1)
        let before = State(records: [kept], journal: [held], states: [row(set, 0, [1]), row(set, 1, [1])])
        try await subject.store.commit(
            StoreChange(account: .create(StoreFixtures.account()), upserts: [kept], journal: [held]),
            saving: BandStateChange(rows: before.rows))
        let made = deletion(id(1), version: 6)
        let sound = StoreChange(
            conditionalDeletions: [kept], expectedDeviceID: StoreFixtures.device, journal: [made],
            journalRemovals: [held])
        let saving = BandStateChange(removals: [set], rows: [row(set, 0, [2])])
        var (moved, deleting, expecting) = (sound, sound, sound)
        moved.expectedDeviceID = StoreFixtures.vaultB
        deleting.conditionalDeletions = [StoreFixtures.record(id(1), version: 5, envelope: [0])]
        expecting.expectations = [RecordKey(recordID: id(1), kind: .item): .absent]
        var found: [String] = []
        for (change, reason) in [
            (moved, RecordStoreError.accountVersionConflict), (deleting, .versionConflict(recordID: id(1))),
            (expecting, .versionConflict(recordID: id(1))),
        ] {
            found += try await refusal(
                of: change, saving: saving, by: subject.store, as: reason, "a change with one bad part")
            found += try await differences(from: before, of: subject, after: "a refused change")
        }
        found += try await refusal(of: sound, saving: saving, by: subject.store, as: nil, "a change of every part")
        found += try await differences(
            from: State(journal: [made], states: [row(set, 0, [2])]), of: subject, after: "a change of every part")
        return found
    }

    /// A change the storage fails to write part-way leaves nothing of the records, the journal or the states: once at a
    /// journal row and once at a state too long for a database, after everything else is written.
    package static func appliesAllOrNothing<Store: BandStateRows>(_ subject: Subject<Store>) async throws -> [String] {
        let kept = StoreFixtures.record(id(1))
        let set = BandStateSet(vaultID: StoreFixtures.vaultA, set: 1)
        var expected = State(records: [kept], states: [row(set, 0, [1])])
        try await subject.store.commit(
            StoreChange(upserts: [kept]), saving: BandStateChange(rows: expected.rows))
        let tooLong = [UInt8](repeating: 0, count: Envelope.maximumLength + 1)
        var found: [String] = []
        for journalled in [true, false] {
            let made = deletion(id(1), version: 6, bytes: journalled ? tooLong : [1])
            let states = [row(set, 0, [2]), row(set, 1, journalled ? [2] : tooLong)]
            do {
                try await subject.store.commit(
                    StoreChange(deletions: [kept.key], journal: [made]), saving: BandStateChange(rows: states))
                // A store that takes it must have taken all of it, and is put back for the other.
                expected = State(journal: [made], states: states)
                found += try await differences(from: expected, of: subject, after: "a write of a long row")
                expected = State(records: [kept], states: [row(set, 0, [1])])
                try await subject.store.commit(
                    StoreChange(upserts: [kept], journalRemovals: [made]),
                    saving: BandStateChange(removals: [set], rows: expected.rows))
            } catch {
                found += try await differences(from: expected, of: subject, after: "a write that failed")
            }
        }
        return found
    }

    /// Whoever reads a set while another handle saves it gets the parts of one save: the first names the others by
    /// digest, and a mixture would read as damage.
    package static func readsAStateOfOneMoment<Store: BandStateRows>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        let set = BandStateSet(vaultID: StoreFixtures.vaultA, set: 1)
        func save(_ number: UInt8) -> BandStateChange {
            BandStateChange(rows: [row(set, 0, [number]), row(set, 1, [number])])
        }
        try await subject.store.commit(StoreChange(), saving: save(0))
        for number in 1...100 as ClosedRange<UInt8> {
            async let writing: Void = subject.second.commit(StoreChange(), saving: save(number))
            let seen = Set(try await subject.reader.bandState(set).values)
            try await writing
            if seen.count != 1 { return ["the parts of two saves were read together"] }
        }
        return []
    }

    /// Nothing is left of the journal or of any state (PRD F10.3).
    package static func erasesEverything<Store: BandStateRows>(_ subject: Subject<Store>) async throws -> [String] {
        let sets = [StoreFixtures.vaultA, StoreFixtures.vaultB].map { BandStateSet(vaultID: $0, set: 1) }
        try await subject.store.commit(
            StoreChange(journal: [deletion(id(1), version: 2)]),
            saving: BandStateChange(rows: sets.map { row($0, 0, [1]) }))
        try await subject.store.eraseAll()
        return try await differences(from: State(), of: subject, after: "an erase")
    }

    // MARK: - What is compared

    /// What a store holds of the vaults and sets the contract uses.
    private struct State: Equatable {
        var records: Set<StoredRecord> = []
        var journal: [DeletionJournalRow] = []
        var states: [BandStateSet: [UInt32: [UInt8]]] = [:]

        init(records: [StoredRecord] = [], journal: [DeletionJournalRow] = [], states: [BandStateRow] = []) {
            self.records = Set(records)
            self.journal = journal
            for row in states { self.states[row.set, default: [:]][row.part] = row.bytes }
        }

        var rows: [BandStateRow] {
            states.flatMap { set, parts in parts.map { BandStateRow(set: set, part: $0.key, bytes: $0.value) } }
        }
    }

    private static func differences<Store: BandStateRows>(
        from expected: State, of subject: Subject<Store>, after what: String
    ) async throws -> [String] {
        let handles: [(String, any BandStateRows)] = [
            ("", subject.store), (", by another handle", subject.second), (", by the reading handle", subject.reader),
        ]
        var found: [String] = []
        for (name, handle) in handles {
            let records = try await handle.records(in: StoreFixtures.vaultA, kind: .item)
            if Set(records) != expected.records {
                found.append("the records are not what they should be after \(what)\(name)")
            }
            var (journal, states): ([DeletionJournalRow], [BandStateSet: [UInt32: [UInt8]]]) = ([], [:])
            for vaultID in [StoreFixtures.vaultA, StoreFixtures.vaultB] {
                journal += try await handle.deletionJournal(in: vaultID)
                for number in [0, 1, 255] as [UInt8] {
                    let set = BandStateSet(vaultID: vaultID, set: number)
                    let parts = try await handle.bandState(set)
                    if !parts.isEmpty { states[set] = parts }
                }
            }
            if journal != expected.journal.sorted(by: precedes) {
                found.append("the journal is not what it should be after \(what)\(name)")
            }
            if states != expected.states {
                found.append("the states are not what they should be after \(what)\(name)")
            }
        }
        return found
    }

    /// The order a journal is listed in, and its vaults in the order they are asked for.
    private static func precedes(_ a: DeletionJournalRow, _ b: DeletionJournalRow) -> Bool {
        func order(_ key: DeletionJournalRow.Key) -> (String, String, UInt64, UInt64, String) {
            (
                key.vaultID.uuidString, key.recordID.uuidString, UInt64(key.kind), key.version, key.deviceID.uuidString
            )
        }
        return order(a.key) < order(b.key)
    }

    private static func refusal(
        of change: StoreChange, saving state: BandStateChange = BandStateChange(), by store: any BandStateRows,
        as reason: RecordStoreError?, _ what: String
    ) async throws -> [String] {
        do {
            try await store.commit(change, saving: state)
            return reason == nil ? [] : ["took \(what)"]
        } catch let error as RecordStoreError where error == reason {
            return []
        } catch {
            return ["refused \(what) as \(error)"]
        }
    }

    private static func row(_ set: BandStateSet, _ part: UInt32, _ bytes: [UInt8]) -> BandStateRow {
        BandStateRow(set: set, part: part, bytes: bytes)
    }

    private static func deletion(
        _ recordID: UUID, vault: UUID = StoreFixtures.vaultA, kind: UInt8 = EnvelopeKind.item.rawValue,
        version: UInt64, device: UUID = StoreFixtures.device, bytes: [UInt8] = [1]
    ) -> DeletionJournalRow {
        DeletionJournalRow(
            key: .init(vaultID: vault, kind: kind, recordID: recordID, version: version, deviceID: device),
            bytes: bytes)
    }

    private static func id(_ number: UInt8) -> UUID {
        UUID(uuid: (number, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, number))
    }
}
