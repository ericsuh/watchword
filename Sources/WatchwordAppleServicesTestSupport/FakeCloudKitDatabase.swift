#if canImport(CloudKit)
    import CloudKit
    import Foundation
    import SecureMemory
    import WatchwordAppleServices

    /// An in-memory private database with CloudKit's semantics where the transport depends on them: zones must exist
    /// before records are saved in them (a per-record `zoneNotFound` inside a partial failure), a new record saved with
    /// `.ifServerRecordUnchanged` over an existing one fails with `serverRecordChanged` while any other policy
    /// overwrites (so a transport that chose the wrong one would fail the contract), queries are read (a CKQuery's
    /// predicate cannot be evaluated on Apple platforms: only `TRUEPREDICATE` and `name BEGINSWITH <string>` are
    /// understood; any other shape is kept in `unrecognisedQueries` and throws, and every suite that uses the fake
    /// asserts after each test that none was kept, so a transport that changes its query cannot pass unnoticed even
    /// where it maps the error) and page by an integer cursor, `desiredKeys` limits the fields returned, and assets are
    /// copied at save. Every save's policy is recorded, and an error can be injected for the next call. A zone whose
    /// encryption key was reset (`resetEncryptionKey`) behaves as Apple documents for
    /// `CKErrorUserDidResetEncryptedDataKey`, as read here: its metadata still fetches, and its records answer
    /// `zoneNotFound` with that key set, until the zone is deleted (review finding SR26). How a query answers it is not
    /// settled by the documentation (SR29), so `resetReporting` chooses one of three readings and the transport's tests
    /// run under each.
    ///
    /// Its helpers are synchronous and its state is behind one lock, not an actor's: a hook (`onCall`) plays another
    /// device acting between two calls, and does it with these helpers. Made only by `FakeCloudKitDatabases`, which is
    /// how a suite asserts that no query went unrecognised in any of them (ADR 0012, D7).
    public final class FakeCloudKitDatabase: CloudKitDatabase {
        public typealias Cursor = Int

        private struct State: Sendable {
            var zones: Set<String> = []
            var stored: [CKRecord.ID: CKRecord] = [:]
            var injected: [(call: Call?, error: any Error)] = []
            var calls: [Call: Int] = [:]
            var hooks: [Call: [Int: @Sendable () -> Void]] = [:]
            var savePolicies: [CKModifyRecordsOperation.RecordSavePolicy] = []
            var savedChangeTags: [String?] = []
            var queriedKeys: [[CKRecord.FieldKey]] = []
            var queries: [(predicate: String, limit: Int)] = []
            var unrecognisedQueries: [String] = []
            /// Zones whose encryption key CloudKit reset: present, with records nobody can read.
            var keyReset: Set<String> = []
            var savedZones: [String] = []
            var deletedZones: [String] = []
            var endless = false
            var resetReporting: ResetReporting = .everyQuery
        }

        private let state = LockedValue(State())

        public let pageLimit: Int

        /// The policy, and the change tag, of every record saved, in order.
        public var savePolicies: [CKModifyRecordsOperation.RecordSavePolicy] { state.withLock { $0.savePolicies } }
        public var savedChangeTags: [String?] { state.withLock { $0.savedChangeTags } }

        /// The fields every query asked for, in order.
        public var queriedKeys: [[CKRecord.FieldKey]] { state.withLock { $0.queriedKeys } }

        /// The predicate format and results limit of every query, in order.
        public var queries: [(predicate: String, limit: Int)] { state.withLock { $0.queries } }

        /// The predicate format of every query the fake does not understand, in order. Each also threw.
        public var unrecognisedQueries: [String] { state.withLock { $0.unrecognisedQueries } }

        /// Every zone save and zone deletion asked for, in order.
        public var savedZones: [String] { state.withLock { $0.savedZones } }
        public var deletedZones: [String] { state.withLock { $0.deletedZones } }

        /// A1 answering without end: every page repeats the same records and offers another.
        public var endless: Bool {
            get { state.withLock { $0.endless } }
            set { state.withLock { $0.endless = newValue } }
        }

        public var resetReporting: ResetReporting {
            get { state.withLock { $0.resetReporting } }
            set { state.withLock { $0.resetReporting = newValue } }
        }

        public struct UnsupportedQuery: Error {}

        /// The database's calls, for aiming a failure or a hook at one of them.
        public enum Call: Hashable, Sendable {
            case query, fetchRecord, modifyRecords, saveZone, fetchZone, deleteZone
        }

        /// How a zone whose key was reset answers a query (review finding SR29): Apple documents the reset flag on
        /// errors from fetching records, and says nothing about a query that asks only for plain fields, or whether
        /// the flag comes for the whole query or record by record. A fetch of a record, which reads every field, and
        /// every write answer the reset under all three.
        public enum ResetReporting: CaseIterable, Sendable {
            /// The whole query throws the reset, whatever fields it asks for (SR26's reading).
            case everyQuery
            /// Only a query that asks for an encrypted field throws it; one for plain fields alone succeeds.
            case encryptedFieldsOnly
            /// The query succeeds and each matching record's result is the reset.
            case perRecord
        }

        fileprivate init(pageLimit: Int) {
            self.pageLimit = pageLimit
        }

        /// Deletes a zone and everything in it, as the person's "delete data" in iCloud settings does.
        public func purgeZone(_ zoneName: String) {
            state.withLock { state in
                state.zones.remove(zoneName)
                state.keyReset.remove(zoneName)
                state.stored = state.stored.filter { $0.key.zoneID.zoneName != zoneName }
            }
        }

        /// CloudKit resets the key that protects `zoneName`'s encrypted fields (the person reset their iCloud
        /// Keychain, or recovered the account): the zone and its records stay on the server, unreadable.
        public func resetEncryptionKey(of zoneName: String) {
            state.withLock { _ = $0.keyReset.insert(zoneName) }
        }

        public static var resetError: CKError {
            CKError(.zoneNotFound, userInfo: [CKErrorUserDidResetEncryptedDataKey: true])
        }

        /// The prefix a query asks for: `""` for `TRUEPREDICATE`, the constant of `name BEGINSWITH <string>`, or `nil`
        /// for anything else.
        private static func prefix(of predicate: NSPredicate) -> String? {
            if predicate.predicateFormat == "TRUEPREDICATE" { return "" }
            guard let comparison = predicate as? NSComparisonPredicate,
                comparison.predicateOperatorType == .beginsWith, comparison.comparisonPredicateModifier == .direct,
                comparison.leftExpression.expressionType == .keyPath, comparison.leftExpression.keyPath == "name",
                comparison.rightExpression.expressionType == .constantValue
            else { return nil }
            return comparison.rightExpression.constantValue as? String
        }

        /// The next call (of kind `call`, when given) throws `error` instead of doing anything.
        public func injectFailure(_ error: any Error, on call: Call? = nil) {
            state.withLock { $0.injected.append((call, error)) }
        }

        /// Runs `action` just before the `number`th call of kind `call` (counted from 1) does anything: another device
        /// acting at that moment. It runs after the lock is released, so it can call the helpers here.
        public func onCall(_ call: Call, number: Int, run action: @escaping @Sendable () -> Void) {
            state.withLock { $0.hooks[call, default: [:]][number] = action }
        }

        /// How many calls of kind `call` were made.
        public func callCount(_ call: Call) -> Int {
            state.withLock { $0.calls[call] ?? 0 }
        }

        /// What the server holds under `id`, for inspection and for planting records as A1 could.
        public func storedRecord(_ id: CKRecord.ID) -> CKRecord? {
            state.withLock { $0.stored[id] }
        }

        public func plant(_ record: CKRecord) {
            state.withLock { state in
                state.zones.insert(record.recordID.zoneID.zoneName)
                state.stored[record.recordID] = record
            }
        }

        public var zoneNames: Set<String> { state.withLock { $0.zones } }

        /// Counts the call, runs its hook outside the lock, then throws the first failure aimed at it, if any.
        private func begin(_ call: Call) throws {
            let hook: (@Sendable () -> Void)? = state.withLock { state in
                state.calls[call, default: 0] += 1
                return state.hooks[call]?.removeValue(forKey: state.calls[call] ?? 0)
            }
            hook?()
            let error: (any Error)? = state.withLock { state in
                guard let index = state.injected.firstIndex(where: { $0.call == nil || $0.call == call }) else {
                    return nil
                }
                return state.injected.remove(at: index).error
            }
            if let error { throw error }
        }

        public func records(
            matching query: CKQuery, inZoneWith zoneID: CKRecordZone.ID, desiredKeys: [CKRecord.FieldKey],
            resultsLimit: Int, continuing cursor: Int?
        ) async throws -> (matchResults: [(CKRecord.ID, Result<CKRecord, any Error>)], cursor: Int?) {
            try begin(.query)
            guard let prefix = Self.prefix(of: query.predicate) else {
                let format = query.predicate.predicateFormat
                state.withLock { $0.unrecognisedQueries.append(format) }
                throw UnsupportedQuery()
            }
            return try state.withLock { state in
                state.queriedKeys.append(desiredKeys)
                state.queries.append((query.predicate.predicateFormat, resultsLimit))
                guard state.zones.contains(zoneID.zoneName) else { throw CKError(.zoneNotFound) }
                let matching = state.stored.values.filter {
                    $0.recordID.zoneID == zoneID && $0.recordType == query.recordType
                        && ($0["name"] as? String ?? "").hasPrefix(prefix)
                }.sorted { $0.recordID.recordName < $1.recordID.recordName }
                let limit = min(resultsLimit, pageLimit)
                if state.keyReset.contains(zoneID.zoneName) {
                    switch state.resetReporting {
                    case .everyQuery:
                        throw Self.resetError
                    case .encryptedFieldsOnly:
                        let asksEncrypted = matching.contains {
                            !Set($0.encryptedValues.allKeys()).isDisjoint(with: desiredKeys)
                        }
                        if asksEncrypted { throw Self.resetError }
                    case .perRecord:
                        let start = cursor ?? 0
                        let page = matching.dropFirst(start).prefix(limit).map {
                            ($0.recordID, Result<CKRecord, any Error>.failure(Self.resetError))
                        }
                        return (Array(page), start + limit < matching.count ? start + limit : nil)
                    }
                }
                if state.endless {
                    let page = matching.prefix(limit).map { record in
                        (record.recordID, Result<CKRecord, any Error>.success(Self.copy(record, keys: desiredKeys)))
                    }
                    return (Array(page), (cursor ?? 0) + 1)
                }
                let start = cursor ?? 0
                let page = matching.dropFirst(start).prefix(limit).map { record in
                    (record.recordID, Result<CKRecord, any Error>.success(Self.copy(record, keys: desiredKeys)))
                }
                let next = start + limit < matching.count ? start + limit : nil
                return (Array(page), next)
            }
        }

        public func record(for recordID: CKRecord.ID) async throws -> CKRecord {
            try begin(.fetchRecord)
            return try state.withLock { state in
                guard state.zones.contains(recordID.zoneID.zoneName) else { throw CKError(.zoneNotFound) }
                guard !state.keyReset.contains(recordID.zoneID.zoneName) else { throw Self.resetError }
                guard let record = state.stored[recordID] else { throw CKError(.unknownItem) }
                return Self.copy(record, keys: nil)
            }
        }

        public func modifyRecords(
            saving recordsToSave: [CKRecord], deleting recordIDsToDelete: [CKRecord.ID],
            savePolicy: CKModifyRecordsOperation.RecordSavePolicy, atomically: Bool
        ) async throws -> (
            saveResults: [CKRecord.ID: Result<CKRecord, any Error>],
            deleteResults: [CKRecord.ID: Result<Void, any Error>]
        ) {
            try begin(.modifyRecords)
            return try state.withLock { state in
                var saves: [CKRecord.ID: Result<CKRecord, any Error>] = [:]
                var deletes: [CKRecord.ID: Result<Void, any Error>] = [:]
                var partial: [AnyHashable: any Error] = [:]
                for record in recordsToSave {
                    state.savePolicies.append(savePolicy)
                    state.savedChangeTags.append(record.recordChangeTag)
                    guard state.zones.contains(record.recordID.zoneID.zoneName) else {
                        partial[record.recordID] = CKError(.zoneNotFound)
                        continue
                    }
                    guard !state.keyReset.contains(record.recordID.zoneID.zoneName) else {
                        partial[record.recordID] = Self.resetError
                        continue
                    }
                    if state.stored[record.recordID] != nil, savePolicy == .ifServerRecordUnchanged {
                        saves[record.recordID] = .failure(CKError(.serverRecordChanged))
                        continue
                    }
                    let copy = try Self.copyAssets(record)
                    state.stored[record.recordID] = copy
                    saves[record.recordID] = .success(copy)
                }
                for id in recordIDsToDelete {
                    guard state.zones.contains(id.zoneID.zoneName) else {
                        partial[id] = CKError(.zoneNotFound)
                        continue
                    }
                    guard !state.keyReset.contains(id.zoneID.zoneName) else {
                        partial[id] = Self.resetError
                        continue
                    }
                    deletes[id] =
                        state.stored.removeValue(forKey: id) == nil ? .failure(CKError(.unknownItem)) : .success(())
                }
                if !partial.isEmpty {
                    throw CKError(.partialFailure, userInfo: [CKPartialErrorsByItemIDKey: partial])
                }
                return (saves, deletes)
            }
        }

        public func saveZone(_ zone: CKRecordZone) async throws {
            try begin(.saveZone)
            state.withLock { state in
                _ = state.zones.insert(zone.zoneID.zoneName)
                state.savedZones.append(zone.zoneID.zoneName)
            }
        }

        public func fetchZone(_ zoneID: CKRecordZone.ID) async throws {
            try begin(.fetchZone)
            try state.withLock { state in
                guard state.zones.contains(zoneID.zoneName) else { throw CKError(.zoneNotFound) }
            }
        }

        public func deleteZone(_ zoneID: CKRecordZone.ID) async throws {
            try begin(.deleteZone)
            state.withLock { state in
                state.zones.remove(zoneID.zoneName)
                state.keyReset.remove(zoneID.zoneName)
                state.stored = state.stored.filter { $0.key.zoneID.zoneName != zoneID.zoneName }
                state.deletedZones.append(zoneID.zoneName)
            }
        }

        /// A copy as the server would return it, with only `keys` (plain or encrypted) when given.
        private static func copy(_ record: CKRecord, keys: [CKRecord.FieldKey]?) -> CKRecord {
            let copy = CKRecord(recordType: record.recordType, recordID: record.recordID)
            let encrypted = Set(record.encryptedValues.allKeys())
            for key in record.allKeys() where !encrypted.contains(key) && (keys?.contains(key) ?? true) {
                copy[key] = record[key]
            }
            for key in encrypted where keys?.contains(key) ?? true {
                copy.encryptedValues[key] = record.encryptedValues[key]
            }
            return copy
        }

        /// A record whose assets point at files of the fake's own, as CloudKit uploads the file at save.
        private static func copyAssets(_ record: CKRecord) throws -> CKRecord {
            let copy = Self.copy(record, keys: nil)
            let encrypted = Set(record.encryptedValues.allKeys())
            for key in record.allKeys() where !encrypted.contains(key) {
                guard let asset = record[key] as? CKAsset, let url = asset.fileURL else { continue }
                let file = FileManager.default.temporaryDirectory.appendingPathComponent(
                    "fake-ck-\(UUID().uuidString)")
                try FileManager.default.copyItem(at: url, to: file)
                copy[key] = CKAsset(fileURL: file)
            }
            return copy
        }
    }

    /// Makes the fake databases of one test, and holds each, so that the suite can assert after the test that none of
    /// them was asked a query the fake does not understand, whatever the transport made of the error.
    public final class FakeCloudKitDatabases: Sendable {
        private let made = LockedValue<[FakeCloudKitDatabase]>([])

        public init() {}

        public func make(pageLimit: Int = 3) -> FakeCloudKitDatabase {
            let database = FakeCloudKitDatabase(pageLimit: pageLimit)
            made.withLock { $0.append(database) }
            return database
        }

        /// The predicate format of every such query, of every database made here.
        public var unrecognisedQueries: [String] {
            made.withLock { $0 }.flatMap(\.unrecognisedQueries)
        }
    }
#endif
