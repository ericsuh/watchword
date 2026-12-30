#if canImport(Security) && canImport(LocalAuthentication)
    import Foundation
    import WatchwordCommonServices
    import WatchwordKit

    /// The AutoFill extension's way to the vault the app keeps (docs/02-architecture.md §10).
    public enum AutoFillServices {
        /// There is no App Group container or no Keychain group to look in, or no database there yet.
        public struct NoVault: Error {}

        /// A new, locked vault over the shared database, opened read-only and never created, and the shared Keychain
        /// group. For one request.
        ///
        /// - Parameter info: The extension's Info.plist, which names both groups as the app's does.
        public static func openVault(info: [String: Any]?) throws -> any AutoFillVault {
            guard let appGroup = info?["WatchwordAppGroup"] as? String, !appGroup.isEmpty,
                let keychainGroup = info?["WatchwordKeychainGroup"] as? String, !keychainGroup.isEmpty,
                let container = AppContainer.url(appGroup: appGroup)
            else { throw NoVault() }
            return VaultSession.autoFillVault(
                store: try SQLiteRecordStore(readingExisting: AppContainer.databaseURL(in: container)),
                keychain: SystemKeychainStore(service: AppBuild.keychainService, accessGroup: keychainGroup),
                biometrics: LocalAuthenticationGate(), appVersion: AppBuild.version(info: info),
                autoLock: .default(for: AppBuild.deviceClass))
        }
    }
#endif
