#if canImport(Security) && canImport(LocalAuthentication)
    import Foundation
    import SecureMemory
    import Testing
    import WatchwordCommonServices
    import WatchwordHygiene
    import WatchwordPresentation
    import WatchwordTestSupport

    @testable import WatchwordAppleServices
    @testable import WatchwordKit

    /// Where the app's composition puts its files, what it gives the session for the network, and what it refuses. It
    /// does not unlock anything: a whole path through a composed session is ADR 0012's slice 5c.
    @Suite("Production composition")
    struct ProductionCompositionTests {
        private static let configuration = VaultConfiguration(appVersion: "1.0 (1)", autoLock: .default(for: .mac))

        private static func container() -> URL {
            FileManager.default.temporaryDirectory
                .appendingPathComponent("watchword-composition-\(UUID().uuidString)", isDirectory: true)
        }

        /// The backup flags are the policy's: with one that sets nothing, neither directory would have it.
        @Test("the database is where the extension looks, the device's own records are beside it, in no backup")
        func places() async throws {
            let container = Self.container()
            defer { try? FileManager.default.removeItem(at: container) }
            let services = try ProductionComposition.services(
                container: container, keychain: FakeKeychain(), configuration: Self.configuration, hygiene: nil)
            let folder = AppContainer.databaseURL(in: container).deletingLastPathComponent()
            try await services.deviceLocalStore.write([1], as: UUID())
            try await services.syncStoreMarker.markSeen("cloudkit-Watchword")
            let names = Set(try FileManager.default.contentsOfDirectory(atPath: folder.path))
            #expect(names.isSuperset(of: [AppContainer.databaseName, "DeviceLocal", "SyncStores"]))
            for name in ["DeviceLocal", "SyncStores"] {
                #expect(try Self.isExcluded(folder.appendingPathComponent(name)), "\(name)")
            }
            #expect(try !Self.isExcluded(folder.appendingPathComponent(AppContainer.databaseName)))
            #expect(try !Self.isExcluded(folder))
            withExtendedLifetime(services) {}
        }

        @Test("a file is staged in a folder of its own below the directory given, in no backup, and swept from there")
        func staging() throws {
            let directory = Self.container()
            defer { try? FileManager.default.removeItem(at: directory) }
            let staging = ProductionComposition.stagingFiles(temporaryDirectory: directory)
            let first = try staging.stage(SecureBytes(copying: [1, 2]), purpose: .export, named: "Export.csv")
            let second = try staging.stage(SecureBytes(copying: [3]), purpose: .emergencyKit, named: "Kit.pdf")
            #expect(try Data(contentsOf: first) == Data([1, 2]))
            #expect(first.deletingLastPathComponent() != second.deletingLastPathComponent())
            let folder = directory.appendingPathComponent(StagingLayout.folderName, isDirectory: true)
            for file in [first, second] {
                let own = file.deletingLastPathComponent()
                #expect(own.deletingLastPathComponent().path == folder.path)
                #expect(try Self.isExcluded(own))
            }
            #expect(try Self.isExcluded(folder))
            staging.sweep()
            #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path) == [])
        }

        private static func isExcluded(_ url: URL) throws -> Bool {
            try URL(fileURLWithPath: url.path).resourceValues(forKeys: [.isExcludedFromBackupKey])
                .isExcludedFromBackup ?? false
        }

        /// The session is read, not the expression that composed it: another transport there, or other limits, fails
        /// this.
        @Test("the composed session checks passwords over the URLSession transport, with the options' limits for both")
        func network() async throws {
            let container = Self.container()
            defer { try? FileManager.default.removeItem(at: container) }
            let options = HygieneOptions(
                userAgent: .app(version: "1"), limits: TransportHTTPClient.Limits(idleTimeout: 3, totalTimeout: 8))
            let services = try ProductionComposition.services(
                container: container, keychain: FakeKeychain(), configuration: Self.configuration, hygiene: options)
            let settings = try #require(await services.session.configuration.hygiene)
            #expect(settings.localStore is FileDeviceLocalStore)
            let client = try #require(settings.http as? TransportHTTPClient)
            #expect(client.limits == options.limits)
            #expect((client.transport as? URLSessionTransport)?.limits == options.limits)
        }

        @Test("a configuration with hygiene of its own is refused before anything is created")
        func hygieneTwice() throws {
            let container = Self.container()
            var configuration = Self.configuration
            configuration.hygiene = HygieneSettings(
                http: FakeHTTPClient(), userAgent: try #require(HygieneUserAgent(version: "1")),
                localStore: InMemoryDeviceLocalStore())
            #expect(throws: ProductionComposition.HygieneConfiguredTwice.self) {
                _ = try ProductionComposition.services(
                    container: container, keychain: FakeKeychain(), configuration: configuration, hygiene: nil)
            }
            #expect(!FileManager.default.fileExists(atPath: container.path))
        }
    }
#endif
