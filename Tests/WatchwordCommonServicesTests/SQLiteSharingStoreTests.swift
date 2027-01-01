import Foundation
import Testing
import WatchwordCommonServices
import WatchwordKit
import WatchwordLinuxServices

@Suite("SQLite sharing store")
struct SQLiteSharingStoreTests {
    @Test("a value survives closing and reopening the database, and is gone once set to nothing")
    func persistence() async throws {
        let url = try AttributeFixtures.root().appendingPathComponent(SQLiteSharingStore.databaseName)
        let vault = UUID()
        do {
            let store = try SQLiteSharingStore(url: url, attributes: NoFileAttributePolicy())
            try await store.setValue([1, 2], for: .ledger, vaultID: vault)
        }
        let reopened = try SQLiteSharingStore(url: url, attributes: NoFileAttributePolicy())
        #expect(try await reopened.value(.ledger, vaultID: vault) == [1, 2])
        #expect(try await reopened.value(.plan, vaultID: vault) == nil)
        try await reopened.setValue(nil, for: .ledger, vaultID: vault)
        #expect(try await reopened.value(.ledger, vaultID: vault) == nil)
    }

    @Test("its directory is protected before the database exists, and its files before it is used")
    func protectsItsFiles() throws {
        try AttributeFixtures.checkDatabase(named: SQLiteSharingStore.databaseName) {
            try SQLiteSharingStore(url: $0, attributes: $1)
        }
    }
}
