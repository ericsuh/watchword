import Testing
import WatchwordAppleServices

/// What the app and the AutoFill extension must agree on (docs/02-architecture.md §10).
@Suite("App build")
struct AppBuildTests {
    /// The Keychain service is where every installed copy keeps its Secret Key: changing it loses them.
    @Test("the Keychain service and the version string keep their form")
    func form() {
        #expect(AppBuild.keychainService == "com.benchside.Watchword")
        #expect(
            AppBuild.version(info: ["CFBundleShortVersionString": "1.2", "CFBundleVersion": "34"]) == "1.2 (34)")
        #expect(AppBuild.version(info: nil) == "0 (0)")
    }

    @Test("a macOS build says it is for a Mac, and any other that it is for an iPhone or iPad")
    func deviceClass() {
        #if os(macOS)
            #expect(AppBuild.deviceClass == .mac)
        #else
            #expect(AppBuild.deviceClass == .mobile)
        #endif
    }
}
