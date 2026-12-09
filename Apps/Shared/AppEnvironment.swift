import Foundation
import WatchwordHygiene
import WatchwordKit
import WatchwordPlatform
import WatchwordPresentation
import WatchwordSharing
import WatchwordStore
import WatchwordSync

/// Builds the `VaultSession` and its ports for this launch (docs/02-architecture.md §15).
///
/// Production wiring: the SQLite store in the App Group container, the system Keychain in the shared access group, and
/// LocalAuthentication. Debug builds launched with `--uitest` instead use in-memory ports and the KDF floor, so UI tests
/// never touch a real vault or Keychain (docs/04-test-plan.md §2), and sync over an in-memory transport shared with a
/// simulated second device (`UITestPeer`). That switch does not exist in Release builds.
///
/// Production builds do not sync yet: the CloudKit and iCloud Drive transports are milestone 3's open work, and the
/// session is built without `SyncSettings` until one exists. Without sync there is no sharing either, and the key
/// directory's adapter is still to come. Nor do they check breaches: the security report needs `HygieneSettings`,
/// which wait for `URLSessionHTTPClient` and the file adapter for `DeviceLocalStore` (milestone 6). Each of those
/// screens says so. A `--uitest` launch has all three, over in-memory ports: sync and sharing shared with
/// `UITestPeer`, and breach checks answered by `UITestPwnedPasswords`, which never touches the network.
enum AppEnvironment {
    case ready(VaultSession)
    #if DEBUG
        /// A UI-test launch: in-memory ports, the rest of the household the test drives from Settings, and the
        /// sharing settings the app's session is configured with when it starts.
        case uiTest(VaultSession, UITestPeer, SharingSettings)
    #endif
    /// The App Group container is missing (an unsigned build, or a provisioning problem).
    case unavailable(String)

    static let keychainService = "com.ericsuh.Watchword"

    /// The session this launch has, if any.
    var session: VaultSession? {
        switch self {
        case .ready(let session): return session
        #if DEBUG
            case .uiTest(let session, _, _): return session
        #endif
        case .unavailable: return nil
        }
    }

    static var appVersion: String {
        let info = Bundle.main.infoDictionary ?? [:]
        let version = info["CFBundleShortVersionString"] as? String ?? "0"
        let build = info["CFBundleVersion"] as? String ?? "0"
        return "\(version) (\(build))"
    }

    #if DEBUG
        /// The appearance a UI-test launch asks to be drawn in whatever the system's is: `--uitest-appearance=light`
        /// or `--uitest-appearance=dark`, beside `--uitest`. The screenshot tour passes one for every set it captures
        /// (docs/04-test-plan.md §5.1), so a set named light is light on a machine in Dark Mode, and a dark set needs
        /// no setting changed. Without the argument, or with any other value, the app follows the system, as every
        /// other UI test does. Like `--uitest` itself, the switch does not exist in Release builds, and it changes
        /// nothing but colours.
        enum UITestAppearance: String {
            case light
            case dark
        }

        /// Whether this is a Debug `--uitest` launch (macOS keeps its windows capturable for the screenshot tour).
        static var isUITestLaunch: Bool { ProcessInfo.processInfo.arguments.contains("--uitest") }

        /// Whether this `--uitest` launch keeps the touch record (`UITestTouchRecord`, iOS): `--uitest-touch-record`
        /// beside `--uitest`, which the UI tests pass only when a run asks for it (docs/04-test-plan.md §5), because
        /// the record watches every touch and view and rewrites an accessibility label each time, and no run has
        /// measured what that costs the accessibility queries every other step makes.
        static var recordsUITestTouches: Bool {
            isUITestLaunch && ProcessInfo.processInfo.arguments.contains("--uitest-touch-record")
        }

        static func uiTestAppearance(arguments: [String] = ProcessInfo.processInfo.arguments) -> UITestAppearance? {
            let prefix = "--uitest-appearance="
            guard arguments.contains("--uitest"), let argument = arguments.last(where: { $0.hasPrefix(prefix) }) else {
                return nil
            }
            return UITestAppearance(rawValue: String(argument.dropFirst(prefix.count)))
        }
    #endif

    static func make(arguments: [String] = ProcessInfo.processInfo.arguments) -> AppEnvironment {
        // First, before a session or any UI exists: whatever a process that died with the file mover up left in the
        // staging folder (a plaintext export, the Emergency Kit) goes (review §Z, Z80).
        StagingFolder.standard.sweep()
        #if DEBUG
            if arguments.contains("--uitest") {
                let store = InMemoryRecordStore()
                let keychain = InMemoryKeychainStore()
                let transport = InMemorySyncTransport()
                let directory = InMemoryKeyBundleDirectory()
                let board = InMemorySharingBoard()
                let peer = UITestPeer(transport: transport, directory: directory, board: board)
                // A version more than this far above anything seen is held aside (review finding U5). The default is
                // 2^20; a UI test cannot make a jump that large, and `UITestPeer.makeImplausibleEdit` makes one of 40,
                // so the quarantine screen can be reached through the real sync path.
                var sync = SyncSettings(state: InMemorySyncStateStore(), transport: transport)
                sync.configuration.maximumVersionJump = UITestPeer.maximumVersionJump
                let session = VaultSession(
                    store: store,
                    keychain: keychain,
                    biometrics: UnavailableBiometricGate(),
                    configuration: VaultConfiguration(
                        appVersion: appVersion, kdf: .fixed(.baseline),
                        // No auto-lock a UI test does not ask for: a slow simulator run must not lock part way. The
                        // tests lock through the Lock button and the screens' Debug-only "Lock now".
                        autoLock: AutoLockSettings(
                            idleTimeout: 24 * 60 * 60, backgroundGracePeriod: 24 * 60 * 60, lockOnSleep: false),
                        deviceName: UITestPeer.appDeviceName,
                        hygiene: HygieneSettings(
                            http: UITestPwnedPasswords(), userAgent: HygieneUserAgent(version: "uitest")!,
                            localStore: InMemoryDeviceLocalStore())),
                    sync: sync
                )
                return .uiTest(session, peer, UITestPeer.appSharing(directory: directory, board: board))
            }
        #endif
        let info = Bundle.main.infoDictionary ?? [:]
        guard let appGroup = info["WatchwordAppGroup"] as? String, !appGroup.isEmpty,
            let url = AppContainer.databaseURL(appGroup: appGroup)
        else {
            return .unavailable(
                "Watchword cannot reach its shared storage. This build is missing its App Group entitlement.")
        }
        do {
            let store = try SQLiteRecordStore(url: url)
            let keychainGroup = (info["WatchwordKeychainGroup"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            return .ready(
                VaultSession(
                    store: store,
                    keychain: SystemKeychainStore(service: keychainService, accessGroup: keychainGroup),
                    biometrics: LocalAuthenticationGate(),
                    configuration: VaultConfiguration(appVersion: appVersion)
                ))
        } catch {
            return .unavailable("Watchword could not open its vault database.")
        }
    }
}
