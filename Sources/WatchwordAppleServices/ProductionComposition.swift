#if canImport(Security) && canImport(LocalAuthentication)
    import Foundation
    import WatchwordCommonServices
    import WatchwordKit
    import WatchwordPresentation
    import WatchwordSync

    /// What the app runs on: the session, and the services beside it that the app hands on.
    public struct ProductionServices: Sendable {
        public let session: VaultSession
        /// This device's sealed records (§13.8), which the session uses where hygiene is on.
        public let deviceLocalStore: any DeviceLocalStore
        /// Which remote stores this device has seen (§7.2).
        public let syncStoreMarker: any SyncStoreMarker
    }

    /// The one place the app's services are put together (ADR 0012, D1). It alone makes an `AppleFileAttributePolicy`, and
    /// no app target may link or import the stores that take one (`yaml-audit.py`, `test_dependency_tripwire.py`), so
    /// none builds a store that protects nothing. The extension's vault is `AutoFillServices`', which creates no file and
    /// so names no policy.
    public enum ProductionComposition {
        /// The settings of the hygiene checks come from `HygieneOptions`; a configuration that has some already would be
        /// overwritten, or would name a network and a store this composition did not make.
        public struct HygieneConfiguredTwice: Error {}

        /// The services of an app whose App Group container is `container`. Opens or creates the database.
        ///
        /// - Parameters:
        ///   - keychainAccessGroup: The group shared with the extension, or `nil` for the app's own.
        ///   - configuration: The session's, without its `hygiene`.
        ///   - hygiene: What to check passwords with, or `nil` for no checks and no report.
        public static func services(
            container: URL, keychainService: String, keychainAccessGroup: String?,
            configuration: VaultConfiguration, hygiene: HygieneOptions?
        ) throws -> ProductionServices {
            try compose(
                container: container,
                keychain: SystemKeychainStore(service: keychainService, accessGroup: keychainAccessGroup),
                configuration: configuration, hygiene: hygiene)
        }

        #if DEBUG
            /// The same over another Keychain, for the package's tests: a test process has no Keychain access group. No
            /// app calls it.
            public static func services(
                container: URL, keychain: any KeychainStore,
                configuration: VaultConfiguration, hygiene: HygieneOptions?
            ) throws -> ProductionServices {
                try compose(container: container, keychain: keychain, configuration: configuration, hygiene: hygiene)
            }
        #endif

        /// Where the app writes a file for the system's file mover: a folder of its own under `temporaryDirectory`.
        /// Apart from `services`, since the first sweep comes before any session exists.
        public static func stagingFiles(temporaryDirectory: URL) -> any StagingFiles {
            FileStagingFiles(
                temporaryDirectory: temporaryDirectory, attributes: AppleFileAttributePolicy(for: AppBuild.deviceClass),
                names: { UUID() })
        }

        private static func compose(
            container: URL, keychain: any KeychainStore, configuration: VaultConfiguration, hygiene: HygieneOptions?
        ) throws -> ProductionServices {
            guard configuration.hygiene == nil else { throw HygieneConfiguredTwice() }
            let attributes = AppleFileAttributePolicy(for: AppBuild.deviceClass)
            let store = try SQLiteRecordStore(url: AppContainer.databaseURL(in: container), attributes: attributes)
            let deviceLocalStore = AppContainer.deviceLocalStore(in: container, attributes: attributes)
            var configuration = configuration
            configuration.hygiene = hygiene?.settings(
                over: URLSessionTransport.init(limits:), localStore: deviceLocalStore)
            return ProductionServices(
                session: VaultSession(
                    store: store, keychain: keychain, biometrics: LocalAuthenticationGate(),
                    configuration: configuration),
                deviceLocalStore: deviceLocalStore,
                syncStoreMarker: AppContainer.syncStoreMarker(in: container, attributes: attributes))
        }
    }
#endif
