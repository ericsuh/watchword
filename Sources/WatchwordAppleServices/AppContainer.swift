#if canImport(Darwin)
    import Foundation
    import WatchwordCommonServices

    /// Where the ciphertext store lives (docs/02-architecture.md §3, §6): the App Group container shared by the app and
    /// the AutoFill extension.
    public enum AppContainer {
        public static let databaseName = "Watchword.sqlite"

        /// The container of the App Group.
        ///
        /// Returns `nil` when the App Group is not available (an unsigned build without the entitlement). There is
        /// deliberately no fallback to the app's own container: the extension could not see a store there, and a silent
        /// split between two stores is worse than an error the person can report.
        public static func url(appGroup: String) -> URL? {
            FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)
        }

        /// `<container>/Library/Application Support/Watchword/Watchword.sqlite`.
        static func databaseURL(in container: URL) -> URL {
            components.reduce(container) { $0.appendingPathComponent($1, isDirectory: true) }
                .appendingPathComponent(databaseName, isDirectory: false)
        }

        /// `<container>/Library/Application Support/Watchword/DeviceLocal`: this device's sealed, unsynced records (the
        /// scan ledger and the prefix cache, §13.8). Beside the database, so erasing the account's files reaches both;
        /// never in a folder a sync provider or a backup reads. The container is its trusted ancestor, so a link
        /// planted anywhere below it is refused.
        static func deviceLocalStore(
            in container: URL, attributes: any FileAttributePolicy
        ) -> FileDeviceLocalStore {
            FileDeviceLocalStore(ancestor: container, components: components + ["DeviceLocal"], attributes: attributes)
        }

        /// Which remote stores this device has seen exist (`SyncStoreMarker`, §7.2), beside the device-local records
        /// and under the same checks. Erasing the account's files should erase it too.
        static func syncStoreMarker(in container: URL, attributes: any FileAttributePolicy) -> FileSyncStoreMarker {
            FileSyncStoreMarker(ancestor: container, components: components + ["SyncStores"], attributes: attributes)
        }

        private static let components = ["Library", "Application Support", "Watchword"]
    }
#endif
