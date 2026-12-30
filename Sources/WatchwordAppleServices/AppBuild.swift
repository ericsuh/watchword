import Foundation
import WatchwordKit

/// What the app and its AutoFill extension must agree on to read the same vault (docs/02-architecture.md §10).
public enum AppBuild {
    /// The service of every Keychain item. Under another name the extension would find no Secret Key.
    public static let keychainService = "com.benchside.Watchword"

    /// The device this was built for. What follows from it is the core's to decide (`AutoLockSettings.default(for:)`).
    public static var deviceClass: DeviceClass {
        #if os(macOS)
            .mac
        #else
            .mobile
        #endif
    }

    /// The version quick unlock is tied to (F5.4), from an Info.plist: "1.2 (34)". The extension's plist carries the
    /// app's numbers; another string there would read as an update, and biometrics would be refused.
    public static func version(info: [String: Any]?) -> String {
        let short = info?["CFBundleShortVersionString"] as? String ?? "0"
        let build = info?["CFBundleVersion"] as? String ?? "0"
        return "\(short) (\(build))"
    }
}
