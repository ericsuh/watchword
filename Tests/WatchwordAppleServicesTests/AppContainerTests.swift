#if canImport(Darwin)
    import Foundation
    import Testing
    import WatchwordAppleServices

    @Suite("App Group container")
    struct AppContainerTests {
        /// iOS gives no container without the entitlement; macOS names one regardless. Either way the store, when
        /// there is one, is beside the database and never in it.
        @Test("the App Group path puts the store beside the database")
        func containerPath() throws {
            let group = "group.invalid.watchword.tests"
            let database = AppContainer.databaseURL(appGroup: group)
            let local = AppContainer.deviceLocalStoreURL(appGroup: group)
            #expect((database == nil) == (local == nil))
            if let database, let local {
                #expect(local.deletingLastPathComponent() == database.deletingLastPathComponent())
                #expect(local.lastPathComponent == "DeviceLocal")
            }
        }
    }
#endif
