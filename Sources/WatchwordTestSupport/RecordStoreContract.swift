import Foundation
import SecureMemory
import WatchwordEnvelope
import WatchwordStore

/// The `RecordStore` contract (docs/02-architecture.md §6; ADR 0012, D2 and D8.5): a store keeps rows as they were
/// given, and a change is applied as `StoreChange.plan` says, whole, or refused and nothing of it written, whichever of
/// the storage's handles asks. Each check returns what it found wrong. `mise-tasks/test/contract-runs.txt` lists every
/// implementation and where it runs.
package enum RecordStoreContract {
    package static let port = "RecordStore"

    /// One empty storage, and its handles.
    package struct Subject<Store: RecordStore> {
        package let store: Store
        /// Another handle on the storage, which may write: for a database, another connection to its file.
        package let second: any RecordStore
        /// A handle that only reads, as the AutoFill extension has it (§10).
        package let reader: any RecordStore
        package let files: CreatedFiles

        package init(store: Store, second: any RecordStore, reader: any RecordStore, files: CreatedFiles) {
            self.store = store
            self.second = second
            self.reader = reader
            self.files = files
        }
    }

    package typealias Factory<Store: RecordStore> = () async throws -> Subject<Store>

    /// The run of the contract over one implementation, with the line that says it ran.
    package static func violations<Store: RecordStore>(_ make: Factory<Store>) async throws -> [String] {
        try ContractRun.began(port, by: Store.self)
        return try await findings(make)
    }

    /// `violations` without the line, for a test of the contract itself.
    package static func findings<Store: RecordStore>(_ make: Factory<Store>) async throws -> [String] {
        var found: [String] = []
        found += try await keepsRowsAsGiven(try await make())
        found += try await keepsTheAccountAsGiven(try await make())
        found += try await createsAnAccountOnce(try await make())
        found += try await updatesTheAccountThatWasRead(try await make())
        found += try await keepsTheMigrationUnlessTold(try await make())
        found += try await keepsTheGivenUpUnlessTold(try await make())
        found += try await keepsTheKitConfirmationUnlessTold(try await make())
        found += try await movesVersionsForward(try await make())
        found += try await changesOnlyTheRowThatWasRead(try await make())
        found += try await refusedCreationLeavesNoAccount(try await make())
        found += try await refusedChangeWritesNothing(try await make())
        found += try await appliesTheWholePlan(try await make())
        found += try await appliesAllOrNothing(try await make())
        found += try await oneOfTwoWritersWins(try await make())
        found += try await readsTheAccountOfOneMoment(try await make())
        found += try await erasesEverything(try await make())
        found += try await asksBeforeCreating(try await make())
        return found
    }

    /// Every file and directory was named to the file-attribute policy before it existed (ADR 0012, D1).
    package static func asksBeforeCreating<Store: RecordStore>(_ subject: Subject<Store>) async throws -> [String] {
        try await subject.store.commit(StoreChange(upserts: [StoreFixtures.record()]))
        return try subject.files.violations()
    }

    /// A row reads back as it was given: under its ID and kind, which are its name together; listed under its vault and
    /// kind only, in the order of the IDs' bytes; whatever its version and the length of its envelope.
    package static func keepsRowsAsGiven<Store: RecordStore>(_ subject: Subject<Store>) async throws -> [String] {
        var found: [String] = []
        if try await subject.store.loadAccount() != nil { found.append("a new store has an account") }
        if try await !subject.store.records(in: StoreFixtures.vaultA, kind: .item).isEmpty {
            found.append("a new store has records")
        }
        let long = StoreFixtures.record(id(2), version: .max - 1, envelope: Array(repeating: 0xEE, count: 70_000))
        let empty = StoreFixtures.record(id(1), envelope: [])
        let last = StoreFixtures.record(id(0xF0))
        let elsewhere = StoreFixtures.record(id(3), vault: StoreFixtures.vaultB)
        let wrap = StoreFixtures.record(id(2), kind: .vaultKeyWrap)
        try await subject.store.commit(StoreChange(upserts: [last, long, elsewhere, wrap, empty]))
        for handle in [subject.store, subject.second, subject.reader] as [any RecordStore] {
            for row in [long, empty, last, elsewhere, wrap] where try await handle.record(row.key) != row {
                found.append("a row does not read back as it was given")
            }
            if try await handle.record(RecordKey(recordID: id(3), kind: .vaultKeyWrap)) != nil {
                found.append("a row was found under another kind")
            }
            let items = try await handle.records(in: StoreFixtures.vaultA, kind: .item)
            if Set(items) != [empty, long, last] { found.append("a vault's rows of a kind were not the ones listed") }
            if items != items.sorted(by: { $0.recordID.uuidString < $1.recordID.uuidString }) {
                found.append("rows were not listed in the order of their IDs")
            }
            let others = [
                try await handle.records(in: StoreFixtures.vaultA, kind: .vaultKeyWrap),
                try await handle.records(in: StoreFixtures.vaultB, kind: .item),
            ]
            if others != [[wrap], [elsewhere]] {
                found.append("a vault's rows of a kind were not the ones listed")
            }
        }
        return found
    }

    /// The account record reads back as it was given, with and without its optional parts. The dates are ones a double
    /// holds exactly from either epoch.
    package static func keepsTheAccountAsGiven<Store: RecordStore>(_ subject: Subject<Store>) async throws -> [String] {
        var found: [String] = []
        let first = StoreFixtures.account()
        try await subject.store.commit(StoreChange(account: .create(first)))
        found += try await differences(from: State(account: first), of: subject, after: "an account was created")
        let confirmed = Date(timeIntervalSince1970: 1_800_000_100)
        let second = StoreFixtures.account(keysetVersion: .max - 1, confirmed: confirmed)
        found += try await refusal(
            of: StoreChange(account: .update(second, expectedKeysetVersion: 0), kitConfirmation: .set(confirmed)),
            by: subject.store, as: nil, "an update of the account read")
        found += try await differences(from: State(account: second), of: subject, after: "an account was updated")
        return found
    }

    /// Creating an account never overwrites one: that would destroy its wrapped keyset.
    package static func createsAnAccountOnce<Store: RecordStore>(_ subject: Subject<Store>) async throws -> [String] {
        let account = StoreFixtures.account()
        try await subject.store.commit(StoreChange(account: .create(account)))
        var other = account
        other.wrappedKeyset = [9, 9, 9]
        var found: [String] = []
        for handle in [subject.store, subject.second] as [any RecordStore] {
            found += try await refusal(
                of: StoreChange(account: .create(other)), by: handle, as: .accountAlreadyExists,
                "an account over another")
        }
        found += try await differences(from: State(account: account), of: subject, after: "a second creation")
        return found
    }

    /// An update names the keyset version it read, and may name the device ID (review of round 13, L-b); one with no
    /// account to replace, or another one, is refused.
    package static func updatesTheAccountThatWasRead<Store: RecordStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        let account = StoreFixtures.account(keysetVersion: 3)
        var next = StoreFixtures.account(keysetVersion: 4)
        next.deviceID = StoreFixtures.vaultB
        let update = AccountWrite.update(next, expectedKeysetVersion: 3)
        var found = try await refusal(
            of: StoreChange(account: update), by: subject.store, as: .accountVersionConflict,
            "an update with no account")
        found += try await refusal(
            of: StoreChange(account: .create(account)), by: subject.store, as: nil, "a first account")
        for stale: UInt64 in [2, 4] {
            found += try await refusal(
                of: StoreChange(account: .update(next, expectedKeysetVersion: stale)), by: subject.store,
                as: .accountVersionConflict, "an update of another keyset version")
        }
        for change in [
            StoreChange(account: update, expectedDeviceID: StoreFixtures.vaultB),
            StoreChange(upserts: [StoreFixtures.record()], expectedDeviceID: StoreFixtures.vaultB),
        ] {
            found += try await refusal(
                of: change, by: subject.store, as: .accountVersionConflict, "a change over another device ID")
        }
        found += try await refusal(
            of: StoreChange(account: update, expectedDeviceID: StoreFixtures.device), by: subject.store, as: nil,
            "an update of what was read")
        found += try await differences(from: State(account: next), of: subject, after: "an update of what was read")
        return found
    }

    /// The account row is written whole, and a writer that read it before an `await` holds the migration of that moment
    /// (review of rounds 10 and 11, Z181 and Z186): the stored one stays unless the change says what becomes of it.
    package static func keepsTheMigrationUnlessTold<Store: RecordStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        let store = subject.store
        let move = DeviceMigration(previousDeviceID: StoreFixtures.vaultB, authenticator: Array(0..<64))
        let other = DeviceMigration(previousDeviceID: StoreFixtures.device, authenticator: [7])
        func account(_ version: UInt64, _ migration: DeviceMigration?) -> AccountRecord {
            var account = StoreFixtures.account(keysetVersion: version)
            account.migration = migration
            return account
        }
        var found = try await refusal(
            of: StoreChange(migration: .set(move)), by: store, as: .accountVersionConflict,
            "a migration with no account")
        // Each write in turn, the record it was given, and the migration that must be there after it.
        let writes: [(StoreChange, UInt64, DeviceMigration?, String)] = [
            (StoreChange(account: .create(account(0, move))), 0, move, "an account was created with one"),
            (StoreChange(account: .update(account(1, nil), expectedKeysetVersion: 0)), 1, move, "an update named none"),
            (
                StoreChange(account: .update(account(2, other), expectedKeysetVersion: 1)), 2, move,
                "an update held another"
            ),
            (StoreChange(migration: .set(other)), 2, other, "one was set alone"),
            (
                StoreChange(account: .update(account(3, other), expectedKeysetVersion: 2), migration: .clear), 3, nil,
                "an update cleared it"
            ),
            (
                StoreChange(account: .update(account(4, move), expectedKeysetVersion: 3)), 4, nil,
                "an update held a cleared one"
            ),
            (
                StoreChange(account: .update(account(5, nil), expectedKeysetVersion: 4), migration: .set(move)), 5,
                move, "an update set it"
            ),
            (StoreChange(migration: .clear), 5, nil, "one was cleared alone"),
        ]
        for (change, version, migration, what) in writes {
            found += try await refusal(of: change, by: store, as: nil, "a write where \(what)")
            let expected = State(account: account(version, migration))
            found += try await differences(from: expected, of: subject, after: what)
        }
        return found
    }

    /// The record of device IDs given up is kept as the migration is, and for the same reason (§6.1, rule 3): lost to a
    /// password change that read the account before a registration, it is lost for good.
    package static func keepsTheGivenUpUnlessTold<Store: RecordStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        let store = subject.store
        let (record, other): ([UInt8], [UInt8]) = (Array(0..<130), [7])
        func account(_ version: UInt64, _ givenUp: [UInt8]?) -> AccountRecord {
            var account = StoreFixtures.account(keysetVersion: version)
            account.givenUp = givenUp
            return account
        }
        var found = try await refusal(
            of: StoreChange(givenUp: .set(record)), by: store, as: .accountVersionConflict,
            "a record of given-up IDs with no account")
        let writes: [(StoreChange, UInt64, [UInt8]?, String)] = [
            (StoreChange(account: .create(account(0, record))), 0, record, "an account was created with given-up IDs"),
            (
                StoreChange(account: .update(account(1, nil), expectedKeysetVersion: 0)), 1, record,
                "an update named no given-up IDs"
            ),
            (
                StoreChange(account: .update(account(2, other), expectedKeysetVersion: 1)), 2, record,
                "an update held other given-up IDs"
            ),
            (StoreChange(givenUp: .set(other)), 2, other, "given-up IDs were set alone"),
            (
                StoreChange(account: .update(account(3, other), expectedKeysetVersion: 2), givenUp: .clear), 3, nil,
                "an update cleared the given-up IDs"
            ),
            (
                StoreChange(account: .update(account(4, nil), expectedKeysetVersion: 3), givenUp: .set(record)), 4,
                record, "an update set the given-up IDs"
            ),
            (StoreChange(givenUp: .clear), 4, nil, "the given-up IDs were cleared alone"),
        ]
        for (change, version, givenUp, what) in writes {
            found += try await refusal(of: change, by: store, as: nil, "a write where \(what)")
            found += try await differences(from: State(account: account(version, givenUp)), of: subject, after: what)
        }
        return found
    }

    /// When the person confirmed saving the Emergency Kit is kept as well (PRD F5.1): undone by a registration or a
    /// password change that read the account before it, the kit would be shown again as never saved.
    package static func keepsTheKitConfirmationUnlessTold<Store: RecordStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        let store = subject.store
        let (first, other) = (Date(timeIntervalSince1970: 1_800_000_200), Date(timeIntervalSince1970: 1_800_000_300))
        func account(_ version: UInt64, _ confirmed: Date?) -> AccountRecord {
            StoreFixtures.account(keysetVersion: version, confirmed: confirmed)
        }
        var found = try await refusal(
            of: StoreChange(kitConfirmation: .set(first)), by: store, as: .accountVersionConflict,
            "a kit's confirmation with no account")
        let writes: [(StoreChange, UInt64, Date?, String)] = [
            (StoreChange(account: .create(account(0, nil))), 0, nil, "an account was created unconfirmed"),
            (
                StoreChange(account: .update(account(1, other), expectedKeysetVersion: 0)), 1, nil,
                "an update held a confirmation"
            ),
            (StoreChange(kitConfirmation: .set(first)), 1, first, "the kit was confirmed alone"),
            (
                StoreChange(account: .update(account(2, nil), expectedKeysetVersion: 1)), 2, first,
                "an update named no confirmation"
            ),
            (
                StoreChange(account: .update(account(3, nil), expectedKeysetVersion: 2), kitConfirmation: .set(other)),
                3, other, "an update confirmed the kit"
            ),
        ]
        for (change, version, confirmed, what) in writes {
            found += try await refusal(of: change, by: store, as: nil, "a write where \(what)")
            found += try await differences(from: State(account: account(version, confirmed)), of: subject, after: what)
        }
        return found
    }

    /// A row is replaced only by a later version (SEC2).
    package static func movesVersionsForward<Store: RecordStore>(_ subject: Subject<Store>) async throws -> [String] {
        let row = StoreFixtures.record(id(1), version: 5)
        try await subject.store.commit(StoreChange(upserts: [row]))
        var found: [String] = []
        for stale: UInt64 in [5, 4, 0] {
            found += try await refusal(
                of: StoreChange(upserts: [StoreFixtures.record(id(1), version: stale)]), by: subject.store,
                as: .versionRegression(recordID: id(1), stored: 5, attempted: stale), "a version that is not later")
        }
        let next = StoreFixtures.record(id(1), version: 6)
        found += try await refusal(
            of: StoreChange(upserts: [next]), by: subject.store, as: nil, "a later version")
        found += try await differences(from: State(rows: [next]), of: subject, after: "a later version")
        return found
    }

    /// What was decided on one row, a write or a deletion, applies to no other, whatever they have in common: a version
    /// number names no row (§7.6). Nor does it apply where there is none, or to one where there was none.
    package static func changesOnlyTheRowThatWasRead<Store: RecordStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        let row = StoreFixtures.record(id(1), version: 3)
        try await subject.store.commit(StoreChange(upserts: [row], expectations: [row.key: .absent]))
        var (writer, vault, key, envelope, version) = (row, row, row, row, row)
        writer.deviceID = StoreFixtures.vaultB
        vault.vaultID = StoreFixtures.vaultB
        key.keyID = StoreFixtures.vaultB
        envelope.envelope[envelope.envelope.count - 1] ^= 1
        version.version = 2
        var next = row
        next.version = 4
        let conflict = RecordStoreError.versionConflict(recordID: row.recordID)
        let missing = StoreFixtures.record(id(2))
        var found: [String] = []
        for other in [writer, vault, key, envelope, version] {
            found += try await refusal(
                of: StoreChange(conditionalDeletions: [other]), by: subject.store, as: conflict,
                "a deletion of another row")
            found += try await refusal(
                of: StoreChange(upserts: [next], expectations: [row.key: .row(other)]), by: subject.store,
                as: conflict, "a write over another row")
        }
        found += try await refusal(
            of: StoreChange(upserts: [next], expectations: [row.key: .absent]), by: subject.store, as: conflict,
            "a write where there was no row")
        for change in [
            StoreChange(conditionalDeletions: [missing]), StoreChange(expectations: [missing.key: .row(missing)]),
        ] {
            found += try await refusal(
                of: change, by: subject.store, as: .versionConflict(recordID: missing.recordID), "a row that is gone")
        }
        found += try await differences(from: State(rows: [row]), of: subject, after: "refusals")
        found += try await refusal(
            of: StoreChange(upserts: [next], expectations: [row.key: .row(row)]), by: subject.store, as: nil,
            "a write over the row read")
        found += try await differences(from: State(rows: [next]), of: subject, after: "a write over the row read")
        found += try await refusal(
            of: StoreChange(conditionalDeletions: [next]), by: subject.store, as: nil, "a deletion of the row read")
        found += try await differences(from: State(), of: subject, after: "a deletion of the row read")
        return found
    }

    /// A change that creates an account and is refused for another part leaves none: a vault that was never finished
    /// would stand in the way of the next.
    package static func refusedCreationLeavesNoAccount<Store: RecordStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        let kept = StoreFixtures.record(id(1), version: 5)
        try await subject.store.commit(StoreChange(upserts: [kept]))
        let sound = StoreChange(account: .create(StoreFixtures.account()), upserts: [StoreFixtures.record(id(2))])
        var (moved, deleting, expecting, lowering) = (sound, sound, sound, sound)
        moved.expectedDeviceID = StoreFixtures.device
        deleting.conditionalDeletions = [StoreFixtures.record(id(1), version: 5, envelope: [0])]
        expecting.expectations = [kept.key: .absent]
        lowering.upserts.append(StoreFixtures.record(id(1), version: 1))
        var found: [String] = []
        for (change, reason) in [
            (moved, .accountVersionConflict), (deleting, .versionConflict(recordID: id(1))),
            (expecting, .versionConflict(recordID: id(1))),
            (lowering, .versionRegression(recordID: id(1), stored: 5, attempted: 1)),
        ] as [(StoreChange, RecordStoreError)] {
            found += try await refusal(of: change, by: subject.store, as: reason, "a creation with one bad part")
            let after = try await differences(from: State(rows: [kept]), of: subject, after: "a refused creation")
            if !after.isEmpty { return found + after }
        }
        return found
    }

    /// Each reason to refuse, in a change whose every other part would apply: none of them does.
    package static func refusedChangeWritesNothing<Store: RecordStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        let account = StoreFixtures.account()
        let (kept, dropped) = (StoreFixtures.record(id(1), version: 5), StoreFixtures.record(id(2)))
        try await subject.store.commit(StoreChange(account: .create(account), upserts: [kept, dropped]))
        let sound = StoreChange(
            account: .update(StoreFixtures.account(keysetVersion: 1), expectedKeysetVersion: 0),
            migration: .set(DeviceMigration(previousDeviceID: StoreFixtures.vaultB, authenticator: [1])),
            givenUp: .set([1]), upserts: [StoreFixtures.record(id(3)), StoreFixtures.record(id(1), version: 6)],
            deletions: [dropped.key])
        var (creating, stale, moved, deleting, expecting, lowering) = (sound, sound, sound, sound, sound, sound)
        creating.account = .create(account)
        stale.account = .update(account, expectedKeysetVersion: 7)
        moved.expectedDeviceID = StoreFixtures.vaultB
        deleting.conditionalDeletions = [StoreFixtures.record(id(1), version: 5, envelope: [0])]
        expecting.expectations = [kept.key: .absent]
        lowering.upserts.append(StoreFixtures.record(id(1), version: 1))
        let refused: [(StoreChange, RecordStoreError)] = [
            (creating, .accountAlreadyExists), (stale, .accountVersionConflict), (moved, .accountVersionConflict),
            (deleting, .versionConflict(recordID: id(1))), (expecting, .versionConflict(recordID: id(1))),
            (lowering, .versionRegression(recordID: id(1), stored: 5, attempted: 1)),
        ]
        var found: [String] = []
        for (change, reason) in refused {
            found += try await refusal(of: change, by: subject.store, as: reason, "a change with one bad part")
            let after = try await differences(
                from: State(account: account, rows: [kept, dropped]), of: subject, after: "a refused change")
            if !after.isEmpty { return found + after }
        }
        return found
    }

    /// Every part of a change is applied, in the order the plan gives: a row deleted and put again by one change is
    /// there afterwards, and of two versions of one row the last.
    package static func appliesTheWholePlan<Store: RecordStore>(_ subject: Subject<Store>) async throws -> [String] {
        let rows = (1...4).map { StoreFixtures.record(id($0)) }
        try await subject.store.commit(StoreChange(account: .create(StoreFixtures.account()), upserts: rows))
        let again = StoreFixtures.record(id(3), version: 2)
        let new = [StoreFixtures.record(id(5), version: 8), StoreFixtures.record(id(5), version: 7)]
        let move = DeviceMigration(previousDeviceID: StoreFixtures.vaultB, authenticator: [1])
        var account = StoreFixtures.account(keysetVersion: 1)
        let change = StoreChange(
            account: .update(account, expectedKeysetVersion: 0), migration: .set(move),
            givenUp: .set([1, 2]), upserts: [again] + new,
            deletions: [rows[0].key, rows[2].key, RecordKey(recordID: id(9), kind: .item)],
            conditionalDeletions: [rows[1]])
        account.migration = move
        account.givenUp = [1, 2]
        let refused = try await refusal(of: change, by: subject.store, as: nil, "a change of every part")
        return try await refused
            + differences(
                from: State(account: account, rows: [again, rows[3], new[1]]), of: subject,
                after: "a change of every part")
    }

    /// A change the storage fails to write part-way leaves nothing. Its last row is one byte more than an envelope may
    /// be, which a database refuses once the rest is written; a store that takes it must have taken all of it.
    package static func appliesAllOrNothing<Store: RecordStore>(_ subject: Subject<Store>) async throws -> [String] {
        let account = StoreFixtures.account()
        let (kept, dropped) = (StoreFixtures.record(id(1)), StoreFixtures.record(id(2)))
        try await subject.store.commit(StoreChange(account: .create(account), upserts: [kept, dropped]))
        let next = StoreFixtures.account(keysetVersion: 1)
        let new = StoreFixtures.record(id(3))
        let tooLong = StoreFixtures.record(id(4), envelope: Array(repeating: 0, count: Envelope.maximumLength + 1))
        do {
            try await subject.store.commit(
                StoreChange(
                    account: .update(next, expectedKeysetVersion: 0), givenUp: .set([1]), upserts: [new, tooLong],
                    deletions: [dropped.key]))
        } catch {
            return try await differences(
                from: State(account: account, rows: [kept, dropped]), of: subject, after: "a write that failed")
        }
        var taken = next
        taken.givenUp = [1]
        return try await differences(
            from: State(account: taken, rows: [kept, new, tooLong]), of: subject, after: "a write of a long row")
    }

    /// Two handles that write over the row both read: one does and the other is refused, every time, however the two
    /// interleave; and the rows of one change are seen together. It is the read inside the atomic section that makes
    /// it so.
    package static func oneOfTwoWritersWins<Store: RecordStore>(_ subject: Subject<Store>) async throws -> [String] {
        var row = StoreFixtures.record(id(1))
        var twin = StoreFixtures.record(id(2))
        try await subject.store.commit(StoreChange(upserts: [row, twin]))
        var found: [String] = []
        for round in 2...60 as ClosedRange<UInt64> {
            let writers = [subject.store, subject.second] as [any RecordStore]
            let changes = [UInt8(0), 1].map { writer in
                let rows = [row, twin].map { old in
                    var new = old
                    new.version = round
                    new.envelope = [writer]
                    return new
                }
                return StoreChange(upserts: rows, expectations: [row.key: .row(row)])
            }
            let (reader, conflict) = (subject.reader, RecordStoreError.versionConflict(recordID: row.recordID))
            let outcomes = try await withThrowingTaskGroup(of: Outcome.self) { group in
                for (writer, change) in zip(writers, changes) {
                    group.addTask { await outcome(of: change, by: writer, refusedAs: conflict) }
                }
                group.addTask {
                    let seen = try await reader.records(in: StoreFixtures.vaultA, kind: .item)
                    return Set(seen.map { [$0.version] + $0.envelope.map(UInt64.init) }).count == 1 ? .sawOne : .sawHalf
                }
                return try await group.reduce(into: []) { $0.append($1) }
            }
            if let failed = failure(among: outcomes) { return found + ["a writer of one row \(failed)"] }
            let written = outcomes.count { $0 == .wrote }
            if written != 1 { return found + ["\(written) of two writers of one row wrote it"] }
            if outcomes.contains(.sawHalf) { found.append("half of a change was seen") }
            guard let now = try await subject.reader.record(row.key),
                let beside = try await subject.reader.record(twin.key), now.envelope == beside.envelope
            else { return found + ["a change of two rows left them apart"] }
            (row, twin) = (now, beside)
        }
        return found
    }

    /// Two handles that update the account both read: one does and the other is refused, every time. Whoever reads it
    /// meanwhile gets the record of one moment, its migration and its given-up IDs included, which a database may keep
    /// in tables beside it.
    package static func readsTheAccountOfOneMoment<Store: RecordStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        func change(_ version: UInt64, by writer: UInt8) -> StoreChange {
            var account = StoreFixtures.account(keysetVersion: version)
            account.wrappedKeyset = [UInt8(truncatingIfNeeded: version), writer]
            let move = DeviceMigration(previousDeviceID: StoreFixtures.vaultB, authenticator: account.wrappedKeyset)
            let givenUp = GivenUpWrite.set(account.wrappedKeyset)
            guard version > 0 else {
                return StoreChange(account: .create(account), migration: .set(move), givenUp: givenUp)
            }
            return StoreChange(
                account: .update(account, expectedKeysetVersion: version - 1), migration: .set(move), givenUp: givenUp)
        }
        try await subject.store.commit(change(0, by: 0))
        let writing = LockedValue(true)
        return try await withThrowingTaskGroup(of: [String].self) { group in
            for reader in [subject.reader, subject.second] as [any RecordStore] {
                group.addTask {
                    // Once at the least: a reader that first runs when the writers are done has still read.
                    repeat {
                        let account = try await reader.loadAccount()
                        if account?.migration?.authenticator != account?.wrappedKeyset {
                            return ["an account was read with the migration of another moment"]
                        }
                        if account?.givenUp != account?.wrappedKeyset {
                            return ["an account was read with the given-up IDs of another moment"]
                        }
                        // The writers need the thread too, where there are few.
                        await Task.yield()
                    } while writing.withLock({ $0 })
                    return []
                }
            }
            group.addTask {
                defer { writing.withLock { $0 = false } }
                for version in 1...100 as ClosedRange<UInt64> {
                    async let first = outcome(
                        of: change(version, by: 0), by: subject.store, refusedAs: .accountVersionConflict)
                    async let second = outcome(
                        of: change(version, by: 1), by: subject.second, refusedAs: .accountVersionConflict)
                    let outcomes = await [first, second]
                    if let failed = failure(among: outcomes) { return ["a writer of the account \(failed)"] }
                    let written = outcomes.count { $0 == .wrote }
                    if written != 1 { return ["\(written) of two writers of the account wrote it"] }
                }
                return []
            }
            return try await group.reduce(into: []) { $0 += $1 }
        }
    }

    /// What came of one task of a race. A write that failed for any reason but losing says so: counted as written or
    /// as refused, a storage that was only busy would read as a lost comparison, or hide one.
    private enum Outcome: Equatable { case wrote, refused, failed(String), sawOne, sawHalf }

    private static func outcome(
        of change: StoreChange, by writer: any RecordStore, refusedAs reason: RecordStoreError
    ) async -> Outcome {
        do {
            try await writer.commit(change)
            return .wrote
        } catch let error as RecordStoreError where error == reason {
            return .refused
        } catch {
            return .failed("\(error)")
        }
    }

    private static func failure(among outcomes: [Outcome]) -> String? {
        for case .failed(let error) in outcomes { return "failed for another reason than losing: \(error)" }
        return nil
    }

    /// Nothing is left of the account, its migration or any record (PRD F10.3), and an account can be created again.
    package static func erasesEverything<Store: RecordStore>(_ subject: Subject<Store>) async throws -> [String] {
        var account = StoreFixtures.account()
        account.migration = DeviceMigration(previousDeviceID: StoreFixtures.vaultB, authenticator: [1])
        account.givenUp = [1]
        try await subject.store.commit(
            StoreChange(account: .create(account), upserts: [StoreFixtures.record(id(1)), StoreFixtures.record(id(2))]))
        try await subject.store.eraseAll()
        var found = try await differences(from: State(), of: subject, after: "an erase")
        let fresh = StoreFixtures.account()
        found += try await refusal(
            of: StoreChange(account: .create(fresh)), by: subject.store, as: nil, "a new account after an erase")
        found += try await differences(from: State(account: fresh), of: subject, after: "an erase and a new account")
        return found
    }

    // MARK: - What is compared

    /// What a store holds of the IDs the contract uses.
    private struct State: Equatable {
        var account: AccountRecord?
        var rows: [RecordKey: StoredRecord]

        init(account: AccountRecord? = nil, rows: [StoredRecord] = []) {
            self.account = account
            self.rows = Dictionary(rows.map { ($0.key, $0) }, uniquingKeysWith: { $1 })
        }
    }

    /// What each handle finds that is not `expected`.
    private static func differences<Store: RecordStore>(
        from expected: State, of subject: Subject<Store>, after what: String
    ) async throws -> [String] {
        let handles: [(String, any RecordStore)] = [
            ("", subject.store), (", by another handle", subject.second), (", by the reading handle", subject.reader),
        ]
        var found: [String] = []
        for (name, handle) in handles {
            if try await handle.loadAccount() != expected.account {
                found.append("the account is not what it should be after \(what)\(name)")
            }
            let rows = try await handle.records(in: StoreFixtures.vaultA, kind: .item)
            if State(rows: rows).rows != expected.rows {
                found.append("the rows are not what they should be after \(what)\(name)")
            }
        }
        return found
    }

    /// What was wrong with a store's answer to `change`: `reason` is the error it is refused with, `nil` where it is not
    /// refused.
    private static func refusal(
        of change: StoreChange, by store: any RecordStore, as reason: RecordStoreError?, _ what: String
    ) async throws -> [String] {
        do {
            try await store.commit(change)
            return reason == nil ? [] : ["took \(what)"]
        } catch let error as RecordStoreError where error == reason {
            return []
        } catch {
            return ["refused \(what) as \(error)"]
        }
    }

    private static func id(_ number: Int) -> UUID {
        let byte = UInt8(truncatingIfNeeded: number)
        return UUID(uuid: (byte, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, byte))
    }
}
