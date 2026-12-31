#if canImport(Darwin)
    import Foundation
    import Testing
    import WatchwordCommonServices
    import WatchwordCommonServicesTestSupport
    import WatchwordKit

    @testable import WatchwordAppleServices

    /// The table of docs/02-architecture.md §6, and the backup flags read back from files. The class is not:
    /// the runner's Mac reports one for every file, whatever was asked. `docs/manual-tests/file-protection.md` reads
    /// it.
    @Suite("Apple file attributes")
    struct AppleFileAttributePolicyTests {
        private static func options(_ purpose: FilePurpose, on device: DeviceClass) -> FileCreationOptions {
            AppleFileAttributePolicy(for: device)
                .creationOptions(for: URL(fileURLWithPath: "/a/b"), purpose: purpose)
        }

        @Test("this device's policy meets the contract")
        func contract() throws {
            let found = try FileAttributePolicyContract.violations(
                of: AppleFileAttributePolicy(for: AppBuild.deviceClass), excluding: [.deviceLocal, .stagingFolder],
                classReadsBack: .declared(.manual(case: "file-protection")))
            #expect(found == [])
        }

        @Test("on an iPhone or iPad each purpose has its class")
        func mobileTable() {
            let table: [FilePurpose: (Data.WritingOptions, FileProtectionType?)] = [
                .vault: (
                    .completeFileProtectionUntilFirstUserAuthentication, .completeUntilFirstUserAuthentication
                ),
                .deviceLocal: (
                    .completeFileProtectionUntilFirstUserAuthentication, .completeUntilFirstUserAuthentication
                ),
                .export: (.completeFileProtectionUnlessOpen, .completeUnlessOpen),
                .emergencyKit: (.completeFileProtection, .complete),
                .stagingFolder: ([], nil),
            ]
            #expect(table.count == FilePurpose.allCases.count)
            for (purpose, (writing, protection)) in table {
                let options = Self.options(purpose, on: .mobile)
                #expect(options.writing == writing, "\(purpose)")
                let given = options.directoryAttributes[.protectionKey] as? FileProtectionType
                #expect(given?.rawValue == protection?.rawValue, "\(purpose)")
            }
            let mobile = AppleFileAttributePolicy(for: .mobile)
            #expect(FileAttributePolicyContract.mappingIsStable(mobile) == [])
            #expect(FileAttributePolicyContract.onlyAProtectionClass(mobile) == [])
        }

        /// Setting `complete` or `completeUnlessOpen` fails on the runner's Mac, so `apply` must have none to set.
        @Test("on a Mac no class is asked for", arguments: FilePurpose.allCases)
        func macTable(purpose: FilePurpose) {
            let options = Self.options(purpose, on: .mac)
            #expect(options.writing == [])
            #expect(options.directoryAttributes.isEmpty)
        }

        @Test(
            "only the device's own records and the staging folder are kept out of backups",
            arguments: FilePurpose.allCases)
        func backupTable(purpose: FilePurpose) {
            #expect(
                AppleFileAttributePolicy.isExcludedFromBackup(purpose)
                    == [.deviceLocal, .stagingFolder].contains(purpose))
        }

        /// The store's directory and records go in no backup; the directory above, where the vault's database is, does.
        @Test("the device-local store's directory and records are excluded from backup, and nothing above them")
        func deviceLocalStore() async throws {
            let container = FileManager.default.temporaryDirectory
                .appendingPathComponent("watchword-attributes-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: container) }
            let attributes = AppleFileAttributePolicy(for: AppBuild.deviceClass)
            let store = AppContainer.deviceLocalStore(in: container, attributes: attributes)
            let name = UUID()
            for bytes: [UInt8] in [[1], [2]] {
                try await store.write(bytes, as: name)
                #expect(try Self.isExcluded(store.directory))
                #expect(try Self.isExcluded(store.fileURL(for: name)))
            }
            let database = AppContainer.databaseURL(in: container)
            let records = try SQLiteRecordStore(url: database, attributes: attributes)
            #expect(try !Self.isExcluded(database))
            #expect(try !Self.isExcluded(database.deletingLastPathComponent()))
            #expect(try !Self.isExcluded(container))
            withExtendedLifetime(records) {}
        }

        private static func isExcluded(_ url: URL) throws -> Bool {
            try URL(fileURLWithPath: url.path).resourceValues(forKeys: [.isExcludedFromBackupKey])
                .isExcludedFromBackup ?? false
        }
    }
#endif
