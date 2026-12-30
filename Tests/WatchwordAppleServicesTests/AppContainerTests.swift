#if canImport(Darwin)
    import Foundation
    import Testing
    import WatchwordCommonServices

    @testable import WatchwordAppleServices

    @Suite("App Group container")
    struct AppContainerTests {
        @Test("the device's own records are beside the database, and never in it")
        func containerPath() {
            let container = URL(fileURLWithPath: "/container", isDirectory: true)
            let database = AppContainer.databaseURL(in: container)
            #expect(database.path == "/container/Library/Application Support/Watchword/Watchword.sqlite")
            let local = AppContainer.deviceLocalStore(in: container, attributes: AppleFileAttributePolicy(for: .mac))
            #expect(local.directory.path == "/container/Library/Application Support/Watchword/DeviceLocal")
        }
    }
#endif
