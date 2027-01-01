import Foundation
import SecureMemory
import WatchwordEnvelope
import WatchwordStore

/// The App Group ciphertext database (docs/02-architecture.md §6).
///
/// Holds envelopes and storage locations only. The tables are `STRICT`, so a value of the wrong type is refused by
/// SQLite itself, and every row read back is checked again here (UUID lengths, known kinds) before it reaches a
/// caller: the file is outside the keys' protection, so its contents are treated as untrusted input, and anything
/// odd is reported as `malformedRow` rather than repaired.
///
/// The schema version is `PRAGMA user_version`. A database from a newer schema is refused rather than misread.
/// Tables for the sync change log and the HIBP cache arrive with milestones 3 and 6. Version 2 adds
/// `device_migration`, the account record's `migration` (review of round 10, Z181), at most one row, written and
/// cleared with the account row in one transaction. Version 3 adds `given_up_devices`, the account record's `givenUp`,
/// kept the same way, `deletion_journal` and `band_state` (§6.1), which share this file with the records so that one
/// commit, and one backup, holds them together.
public final class SQLiteRecordStore: RecordStore, BandStateRows {
    public static let schemaVersion = 3

    private let connection: SQLiteConnection
    private let isReadOnly: Bool

    /// Opens or creates the store at `url`. The directory and the database files get `attributes`' protection for the
    /// vault, the directory before anything is created in it: on iOS a class that lets the AutoFill extension read
    /// ciphertext after the first unlock since boot; key material is never in this file (§6).
    public init(url: URL, attributes: any FileAttributePolicy) throws {
        let url = try VaultDatabaseFiles.prepareDirectory(of: url, attributes: attributes)
        connection = try SQLiteConnection(path: url.path)
        isReadOnly = false
        try migrate()
        try VaultDatabaseFiles.protectExistingFiles(of: url, attributes: attributes)
    }

    /// Opens the store the app made, for the AutoFill extension (§10): nothing is created or migrated, no write lock
    /// is taken, so the extension opens while the app writes, and every write is refused, here (`readOnly`) and by
    /// the connection. The schema must be exactly this build's, older ones included: only the app migrates, so after
    /// an update the extension refuses until the app has been opened once. It takes no `FileAttributePolicy`, because it
    /// makes nothing of its own: the app's store gave the directory its protection.
    public init(readingExisting url: URL) throws {
        connection = try SQLiteConnection(readingExisting: VaultDatabaseFiles.resolvingDirectory(of: url).path)
        isReadOnly = true
        try connection.readTransaction {
            let version = try Self.int(connection.query("PRAGMA user_version").first?.first)
            guard version == Self.schemaVersion else {
                throw RecordStoreError.unsupportedSchemaVersion(Int(clamping: version))
            }
            try verifySchema()
        }
    }

    /// The exact schema this code creates. Each statement is stored by SQLite verbatim in `sqlite_schema`, which is
    /// how `verifySchema()` recognises it.
    static let accountTable = """
        CREATE TABLE account (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            account_id BLOB NOT NULL CHECK (length(account_id) = 16),
            device_id BLOB NOT NULL CHECK (length(device_id) = 16),
            personal_vault_id BLOB NOT NULL CHECK (length(personal_vault_id) = 16),
            personal_vault_key_id BLOB NOT NULL CHECK (length(personal_vault_key_id) = 16),
            kdf_algorithm TEXT NOT NULL,
            kdf_iterations INTEGER NOT NULL,
            kdf_salt_length INTEGER NOT NULL,
            kdf_output_length INTEGER NOT NULL,
            salt BLOB NOT NULL,
            unlock_key_id BLOB NOT NULL CHECK (length(unlock_key_id) = 16),
            wrapped_keyset BLOB NOT NULL,
            keyset_version INTEGER NOT NULL,
            credential_generation INTEGER NOT NULL,
            created_at REAL NOT NULL,
            emergency_kit_confirmed_at REAL
        ) STRICT
        """
    static let recordsTable = """
        CREATE TABLE records (
            record_id BLOB NOT NULL CHECK (length(record_id) = 16),
            kind INTEGER NOT NULL,
            vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
            key_id BLOB NOT NULL CHECK (length(key_id) = 16),
            version INTEGER NOT NULL,
            device_id BLOB NOT NULL CHECK (length(device_id) = 16),
            envelope BLOB NOT NULL,
            PRIMARY KEY (record_id, kind)
        ) STRICT
        """
    static let recordsIndex = "CREATE INDEX records_by_vault ON records (vault_id, kind)"
    static let migrationTable = """
        CREATE TABLE device_migration (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            previous_device_id BLOB NOT NULL CHECK (length(previous_device_id) = 16),
            authenticator BLOB NOT NULL
        ) STRICT
        """
    static let givenUpTable = """
        CREATE TABLE given_up_devices (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            bytes BLOB NOT NULL
        ) STRICT
        """
    static let journalTable = """
        CREATE TABLE deletion_journal (
            vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
            record_id BLOB NOT NULL CHECK (length(record_id) = 16),
            kind INTEGER NOT NULL CHECK (kind BETWEEN 0 AND 255),
            stamp_version BLOB NOT NULL CHECK (length(stamp_version) = 8),
            stamp_device_id BLOB NOT NULL CHECK (length(stamp_device_id) = 16),
            bytes BLOB NOT NULL,
            PRIMARY KEY (vault_id, record_id, kind, stamp_version, stamp_device_id)
        ) STRICT
        """
    static let bandStateTable = """
        CREATE TABLE band_state (
            vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
            band_set INTEGER NOT NULL CHECK (band_set BETWEEN 0 AND 255),
            part INTEGER NOT NULL CHECK (part BETWEEN 0 AND 4294967295),
            bytes BLOB NOT NULL,
            PRIMARY KEY (vault_id, band_set, part)
        ) STRICT
        """

    /// `(type, name, table, sql)` for every entry `sqlite_schema` may hold.
    static let expectedSchema: Set<[SQLiteValue]> = [
        [.text("table"), .text("account"), .text("account"), .text(accountTable)],
        [.text("table"), .text("records"), .text("records"), .text(recordsTable)],
        [.text("index"), .text("records_by_vault"), .text("records"), .text(recordsIndex)],
        [.text("index"), .text("sqlite_autoindex_records_1"), .text("records"), .null],
        [.text("table"), .text("device_migration"), .text("device_migration"), .text(migrationTable)],
        [.text("table"), .text("given_up_devices"), .text("given_up_devices"), .text(givenUpTable)],
        [.text("table"), .text("deletion_journal"), .text("deletion_journal"), .text(journalTable)],
        [.text("index"), .text("sqlite_autoindex_deletion_journal_1"), .text("deletion_journal"), .null],
        [.text("table"), .text("band_state"), .text("band_state"), .text(bandStateTable)],
        [.text("index"), .text("sqlite_autoindex_band_state_1"), .text("band_state"), .null],
    ]

    private func migrate() throws {
        try connection.transaction {
            let version = try Self.int(connection.query("PRAGMA user_version").first?.first)
            guard version >= 0, version <= Self.schemaVersion else {
                throw RecordStoreError.unsupportedSchemaVersion(Int(version))
            }
            if version < 1 {
                try connection.execute(Self.accountTable)
                try connection.execute(Self.recordsTable)
                try connection.execute(Self.recordsIndex)
                try connection.execute("PRAGMA user_version = 1")
            }
            if version < 2 {
                try connection.execute(Self.migrationTable)
                try connection.execute("PRAGMA user_version = 2")
            }
            if version < 3 {
                try connection.execute(Self.givenUpTable)
                try connection.execute(Self.journalTable)
                try connection.execute(Self.bandStateTable)
                try connection.execute("PRAGMA user_version = 3")
            }
            try verifySchema()
        }
    }

    /// Refuses a database whose schema is anything but exactly what `migrate()` creates.
    ///
    /// `trusted_schema = OFF` stops schema objects from calling functions with side effects, but ordinary triggers
    /// still run: one planted `BEFORE DELETE … RAISE(IGNORE)` makes every deletion (and `eraseAll`) report success
    /// while erasing nothing, and an `AFTER INSERT` trigger can roll every update back to an old, validly sealed
    /// envelope. So the file is untrusted down to its schema, and any extra trigger, view, table, index or altered
    /// definition fails closed (review finding S1).
    private func verifySchema() throws {
        let rows = try connection.query("SELECT type, name, tbl_name, sql FROM sqlite_schema")
        for row in rows where !Self.expectedSchema.contains(row) {
            let name: String
            if case .text(let text) = row.count > 1 ? row[1] : .null { name = text } else { name = "?" }
            throw RecordStoreError.unexpectedSchema(name)
        }
        guard rows.count == Self.expectedSchema.count else { throw RecordStoreError.unexpectedSchema("missing") }
    }

    // MARK: - RecordStore

    /// The account, its migration and its record of IDs given up in one statement, which sees one commit of another
    /// connection whole or not at all.
    public func loadAccount() throws -> AccountRecord? {
        let rows = try connection.query(
            """
            SELECT account_id, device_id, personal_vault_id, personal_vault_key_id, kdf_algorithm, kdf_iterations,
                   kdf_salt_length, kdf_output_length, salt, unlock_key_id, wrapped_keyset, keyset_version,
                   credential_generation, created_at, emergency_kit_confirmed_at, previous_device_id, authenticator,
                   given_up_devices.bytes
            FROM account LEFT JOIN device_migration USING (singleton) LEFT JOIN given_up_devices USING (singleton)
            WHERE singleton = 1
            """)
        guard let row = rows.first else { return nil }
        guard row.count == 18 else { throw RecordStoreError.malformedRow("account") }
        guard let algorithm = KDFAlgorithm(rawValue: try Self.text(row[4])) else {
            throw RecordStoreError.malformedRow("account.kdf_algorithm")
        }
        let iterations = try Self.int(row[5])
        let saltLength = try Self.int(row[6])
        let outputLength = try Self.int(row[7])
        // Range checks only: whether the values are acceptable is `KDFParameters.validate()`'s decision, made
        // before any derivation, so a tampered header surfaces as the same typed error wherever it came from.
        guard let iterations = UInt32(exactly: iterations), let saltLength = Int(exactly: saltLength),
            let outputLength = Int(exactly: outputLength)
        else { throw RecordStoreError.malformedRow("account.kdf") }
        // Both columns are `NOT NULL` in their table: nulls mean that it has no row.
        var migration: DeviceMigration?
        if row[15] != .null || row[16] != .null {
            migration = DeviceMigration(previousDeviceID: try Self.uuid(row[15]), authenticator: try Self.blob(row[16]))
        }
        return AccountRecord(
            accountID: try Self.uuid(row[0]),
            deviceID: try Self.uuid(row[1]),
            personalVaultID: try Self.uuid(row[2]),
            personalVaultKeyID: try Self.uuid(row[3]),
            kdf: KDFParameters(
                algorithm: algorithm, iterations: iterations, saltLength: saltLength, outputLength: outputLength),
            salt: try Self.blob(row[8]),
            unlockKeyID: try Self.uuid(row[9]),
            wrappedKeyset: try Self.blob(row[10]),
            keysetVersion: try Self.version(row[11]),
            credentialGeneration: try Self.version(row[12]),
            createdAt: Date(timeIntervalSince1970: try Self.real(row[13])),
            emergencyKitConfirmedAt: try Self.optionalReal(row[14]).map(Date.init(timeIntervalSince1970:)),
            migration: migration,
            givenUp: row[17] == .null ? nil : try Self.blob(row[17])
        )
    }

    public func record(_ key: RecordKey) throws -> StoredRecord? {
        try connection.query(
            "SELECT record_id, kind, vault_id, key_id, version, device_id, envelope FROM records "
                + "WHERE record_id = ? AND kind = ?",
            [Self.value(key.recordID), .integer(Int64(key.kind.rawValue))]
        ).first.map(Self.storedRecord)
    }

    public func records(in vaultID: UUID, kind: EnvelopeKind) throws -> [StoredRecord] {
        try connection.query(
            "SELECT record_id, kind, vault_id, key_id, version, device_id, envelope FROM records "
                + "WHERE vault_id = ? AND kind = ? ORDER BY record_id",
            [Self.value(vaultID), .integer(Int64(kind.rawValue))]
        ).map(Self.storedRecord)
    }

    public func bandState(_ set: BandStateSet) throws -> [UInt32: [UInt8]] {
        var parts: [UInt32: [UInt8]] = [:]
        for row in try connection.query(
            "SELECT part, bytes FROM band_state WHERE vault_id = ? AND band_set = ?",
            [Self.value(set.vaultID), .integer(Int64(set.set))])
        {
            guard row.count == 2, let part = UInt32(exactly: try Self.int(row[0])) else {
                throw RecordStoreError.malformedRow("band_state")
            }
            parts[part] = try Self.blob(row[1])
        }
        return parts
    }

    public func deletionJournal(in vaultID: UUID) throws -> [DeletionJournalRow] {
        try connection.query(
            "SELECT record_id, kind, stamp_version, stamp_device_id, bytes FROM deletion_journal WHERE vault_id = ? "
                + "ORDER BY record_id, kind, stamp_version, stamp_device_id",
            [Self.value(vaultID)]
        ).map { row in
            guard row.count == 5, let kind = UInt8(exactly: try Self.int(row[1])) else {
                throw RecordStoreError.malformedRow("deletion_journal")
            }
            return DeletionJournalRow(
                key: DeletionJournalRow.Key(
                    vaultID: vaultID, kind: kind, recordID: try Self.uuid(row[0]),
                    version: try Self.ordered(row[2]), deviceID: try Self.uuid(row[3])),
                bytes: try Self.blob(row[4]))
        }
    }

    /// The columns of a journal row's key, in the order of `journalKeyMatches`.
    private static func columns(_ key: DeletionJournalRow.Key) -> [SQLiteValue] {
        [
            value(key.vaultID), value(key.recordID), .integer(Int64(key.kind)), .blob(ordered(key.version)),
            value(key.deviceID),
        ]
    }

    private static let journalKeyMatches =
        "vault_id = ? AND record_id = ? AND kind = ? AND stamp_version = ? AND stamp_device_id = ?"

    /// A version as eight big-endian bytes, which SQLite orders as the numbers are ordered; an `INTEGER` holds only the
    /// bit pattern of one past `Int64.max`.
    private static func ordered(_ version: UInt64) -> [UInt8] {
        (0..<8).map { UInt8(truncatingIfNeeded: version >> UInt64(56 - 8 * $0)) }
    }

    private static func ordered(_ value: SQLiteValue) throws -> UInt64 {
        let bytes = try blob(value)
        guard bytes.count == 8 else { throw RecordStoreError.malformedRow("deletion_journal.stamp_version") }
        return bytes.reduce(0) { $0 << 8 | UInt64($1) }
    }

    public func commit(_ change: StoreChange) throws {
        try commit(change, saving: BandStateChange())
    }

    public func commit(_ change: StoreChange, saving state: BandStateChange) throws {
        guard !isReadOnly else { throw RecordStoreError.readOnly }
        try connection.transaction {
            // Planned inside the transaction (BEGIN IMMEDIATE holds the write lock), so no other connection to the
            // file can change what the plan was made on before it is written.
            let plan = try change.plan(
                currentAccount: try loadAccount(), existing: { try record($0) },
                journalled: { key in
                    try connection.query(
                        "SELECT bytes FROM deletion_journal WHERE " + Self.journalKeyMatches, Self.columns(key)
                    ).first?.first.map(Self.blob)
                })
            if let account = plan.account {
                try connection.query(
                    """
                    INSERT OR REPLACE INTO account (singleton, account_id, device_id, personal_vault_id,
                        personal_vault_key_id, kdf_algorithm, kdf_iterations, kdf_salt_length, kdf_output_length,
                        salt, unlock_key_id, wrapped_keyset, keyset_version, credential_generation, created_at,
                        emergency_kit_confirmed_at)
                    VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        Self.value(account.accountID), Self.value(account.deviceID),
                        Self.value(account.personalVaultID), Self.value(account.personalVaultKeyID),
                        .text(account.kdf.algorithm.rawValue), .integer(Int64(account.kdf.iterations)),
                        .integer(Int64(account.kdf.saltLength)), .integer(Int64(account.kdf.outputLength)),
                        .blob(account.salt), Self.value(account.unlockKeyID), .blob(account.wrappedKeyset),
                        .integer(Int64(bitPattern: account.keysetVersion)),
                        .integer(Int64(bitPattern: account.credentialGeneration)),
                        .real(account.createdAt.timeIntervalSince1970),
                        account.emergencyKitConfirmedAt.map { .real($0.timeIntervalSince1970) } ?? .null,
                    ])
                try connection.execute("DELETE FROM device_migration")
                if let migration = account.migration {
                    try connection.query(
                        "INSERT INTO device_migration (singleton, previous_device_id, authenticator) "
                            + "VALUES (1, ?, ?)",
                        [Self.value(migration.previousDeviceID), .blob(migration.authenticator)])
                }
                try connection.execute("DELETE FROM given_up_devices")
                if let givenUp = account.givenUp {
                    try connection.query(
                        "INSERT INTO given_up_devices (singleton, bytes) VALUES (1, ?)", [.blob(givenUp)])
                }
            }
            for key in plan.deletions {
                try connection.query(
                    "DELETE FROM records WHERE record_id = ? AND kind = ?",
                    [Self.value(key.recordID), .integer(Int64(key.kind.rawValue))])
            }
            for record in plan.upserts {
                try connection.query(
                    """
                    INSERT OR REPLACE INTO records (record_id, kind, vault_id, key_id, version, device_id, envelope)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        Self.value(record.recordID), .integer(Int64(record.kind.rawValue)),
                        Self.value(record.vaultID), Self.value(record.keyID),
                        .integer(Int64(bitPattern: record.version)), Self.value(record.deviceID),
                        .blob(record.envelope),
                    ])
            }
            for row in plan.journalRemovals {
                try connection.query(
                    "DELETE FROM deletion_journal WHERE " + Self.journalKeyMatches + " AND bytes = ?",
                    Self.columns(row.key) + [.blob(row.bytes)])
            }
            for row in plan.journal {
                try connection.query(
                    """
                    INSERT OR REPLACE INTO deletion_journal
                        (vault_id, record_id, kind, stamp_version, stamp_device_id, bytes)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """, Self.columns(row.key) + [.blob(row.bytes)])
            }
            for set in state.removals {
                try connection.query(
                    "DELETE FROM band_state WHERE vault_id = ? AND band_set = ?",
                    [Self.value(set.vaultID), .integer(Int64(set.set))])
            }
            for row in state.rows {
                try connection.query(
                    "INSERT OR REPLACE INTO band_state (vault_id, band_set, part, bytes) VALUES (?, ?, ?, ?)",
                    [
                        Self.value(row.set.vaultID), .integer(Int64(row.set.set)), .integer(Int64(row.part)),
                        .blob(row.bytes),
                    ])
            }
        }
        if case .update = change.account {
            try? checkpoint(required: false)
        }
    }

    public func eraseAll() throws {
        guard !isReadOnly else { throw RecordStoreError.readOnly }
        try connection.transaction {
            try connection.execute(
                """
                DELETE FROM records; DELETE FROM account; DELETE FROM device_migration; DELETE FROM given_up_devices;
                DELETE FROM deletion_journal; DELETE FROM band_state;
                """)
        }
        // secure_delete overwrote the rows in the main file and VACUUM drops the freed pages, but in WAL mode the
        // old pages (every superseded envelope and account header) are still in `-wal` until a checkpoint resets
        // it. TRUNCATE copies back and empties it; a reader holding the log (the AutoFill extension) makes it
        // report busy, which is an error here rather than a silent partial erase (review finding S2).
        try connection.execute("VACUUM")
        try checkpoint(required: true)
    }

    /// `PRAGMA wal_checkpoint(TRUNCATE)`. Also run, best effort, after a password change, so the previous wrapped
    /// keyset does not linger in the log.
    private func checkpoint(required: Bool) throws {
        let result = try connection.query("PRAGMA wal_checkpoint(TRUNCATE)")
        let busy = result.first.flatMap { $0.first } ?? .integer(1)
        if required, busy != .integer(0) { throw RecordStoreError.checkpointIncomplete }
    }

    /// The physical path of a directory. `URL.resolvingSymlinksInPath()` cannot be used: it deliberately turns
    /// `/private/var/…` back into the symlinked `/var/…`. Every store's directory goes through it
    /// (`VaultDatabaseFiles`).
    public static func resolvingSymlinks(_ path: String) throws -> String {
        var pending = Array((path as NSString).pathComponents.dropFirst())
        var resolved: [String] = []
        var hops = 0
        while !pending.isEmpty {
            let component = pending.removeFirst()
            if component == "." || component.isEmpty { continue }
            if component == ".." {
                _ = resolved.popLast()
                continue
            }
            let candidate = "/" + (resolved + [component]).joined(separator: "/")
            let type = (try? FileManager.default.attributesOfItem(atPath: candidate))?[.type] as? FileAttributeType
            guard type == .typeSymbolicLink else {
                resolved.append(component)
                continue
            }
            hops += 1
            guard hops <= 32 else { throw CocoaError(.fileReadInvalidFileName) }
            let destination = try FileManager.default.destinationOfSymbolicLink(atPath: candidate)
            let parts = Array((destination as NSString).pathComponents)
            if destination.hasPrefix("/") {
                resolved = []
                pending = Array(parts.dropFirst()) + pending
            } else {
                pending = parts + pending
            }
        }
        return "/" + resolved.joined(separator: "/")
    }

    // MARK: - Row decoding

    private static func storedRecord(_ row: [SQLiteValue]) throws -> StoredRecord {
        guard row.count == 7 else { throw RecordStoreError.malformedRow("records") }
        let rawKind = try int(row[1])
        guard let byte = UInt8(exactly: rawKind), let kind = EnvelopeKind(rawValue: byte) else {
            throw RecordStoreError.malformedRow("records.kind")
        }
        return StoredRecord(
            recordID: try uuid(row[0]),
            kind: kind,
            vaultID: try uuid(row[2]),
            keyID: try uuid(row[3]),
            version: try version(row[4]),
            deviceID: try uuid(row[5]),
            envelope: try blob(row[6])
        )
    }

    /// A UUID as the 16-byte blob every table stores.
    public static func value(_ uuid: UUID) -> SQLiteValue {
        let u = uuid.uuid
        return .blob([
            u.0, u.1, u.2, u.3, u.4, u.5, u.6, u.7, u.8, u.9, u.10, u.11, u.12, u.13, u.14, u.15,
        ])
    }

    private static func uuid(_ value: SQLiteValue) throws -> UUID {
        guard case .blob(let bytes) = value, bytes.count == 16 else {
            throw RecordStoreError.malformedRow("uuid")
        }
        return UUID(
            uuid: (
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9],
                bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
            ))
    }

    private static func blob(_ value: SQLiteValue) throws -> [UInt8] {
        guard case .blob(let bytes) = value else { throw RecordStoreError.malformedRow("blob") }
        return bytes
    }

    private static func text(_ value: SQLiteValue) throws -> String {
        guard case .text(let text) = value else { throw RecordStoreError.malformedRow("text") }
        return text
    }

    private static func int(_ value: SQLiteValue?) throws -> Int64 {
        guard case .integer(let integer) = value else { throw RecordStoreError.malformedRow("integer") }
        return integer
    }

    /// Versions are `UInt64` stored as their `Int64` bit pattern.
    private static func version(_ value: SQLiteValue) throws -> UInt64 {
        UInt64(bitPattern: try int(value))
    }

    private static func real(_ value: SQLiteValue) throws -> Double {
        guard case .real(let real) = value, real.isFinite else { throw RecordStoreError.malformedRow("real") }
        return real
    }

    private static func optionalReal(_ value: SQLiteValue) throws -> Double? {
        if case .null = value { return nil }
        return try real(value)
    }
}

/// A failure of the database itself: it stops a sync rather than refusing the object being merged (review finding
/// Z39).
extension SQLiteConnection.Failure: StorageFailure {}
