// swift-tools-version: 6.2
import PackageDescription

// CryptoKit's API everywhere (ADR 0006). On Apple platforms the `Crypto` module re-exports CryptoKit and compiles no
// cryptography of its own; on Linux it is CryptoKit's API over BoringSSL. One import, one code path.
let crypto = Target.Dependency.product(name: "Crypto", package: "swift-crypto")
// PBKDF2, which CryptoKit lacks, on Linux only: `CryptoExtras` compiles BoringSSL into whatever links it, so Apple
// builds keep CommonCrypto's.
let linuxCryptoExtras = Target.Dependency.product(
    name: "CryptoExtras", package: "swift-crypto", condition: .when(platforms: [.linux]))
// SQLite's C API on Linux, which has no SDK to supply it (ADR 0012, D3). Apple builds use the SDK's `SQLite3`.
let linuxSQLite = Target.Dependency.target(name: "CSQLite", condition: .when(platforms: [.linux]))

let package = Package(
    name: "Watchword",
    platforms: [
        .macOS(.v14),
        .iOS(.v17),
    ],
    products: [
        .library(name: "WatchwordModel", targets: ["WatchwordModel"]),
        .library(name: "WatchwordMatching", targets: ["WatchwordMatching"]),
        .library(name: "WatchwordGenerator", targets: ["WatchwordGenerator"]),
        .library(name: "WatchwordEnvelope", targets: ["WatchwordEnvelope"]),
        .library(name: "SecureMemory", targets: ["SecureMemory"]),
        .library(name: "WatchwordCrypto", targets: ["WatchwordCrypto"]),
        .library(name: "WatchwordStore", targets: ["WatchwordStore"]),
        .library(name: "WatchwordSync", targets: ["WatchwordSync"]),
        .library(name: "WatchwordSharing", targets: ["WatchwordSharing"]),
        .library(name: "WatchwordHygiene", targets: ["WatchwordHygiene"]),
        .library(name: "WatchwordKit", targets: ["WatchwordKit"]),
        .library(name: "WatchwordCommonServices", targets: ["WatchwordCommonServices"]),
        .library(name: "WatchwordAppleServices", targets: ["WatchwordAppleServices"]),
        .library(name: "WatchwordAutoFill", targets: ["WatchwordAutoFill"]),
        .library(name: "WatchwordInterchange", targets: ["WatchwordInterchange"]),
        .library(name: "WatchwordPresentation", targets: ["WatchwordPresentation"]),
    ],
    dependencies: [
        // Exact version, and Package.resolved pins the commit (ADR 0006).
        .package(url: "https://github.com/apple/swift-crypto.git", exact: "4.5.2")
    ],
    targets: [
        // Pure data types shared by every other module.
        .target(name: "WatchwordModel"),

        // Service-scope matching and ranking for AutoFill (see docs/02-architecture.md §9).
        .target(name: "WatchwordMatching", dependencies: ["WatchwordModel"]),

        // Password, passphrase and PIN generation with entropy estimates (§12).
        .target(name: "WatchwordGenerator"),

        // Envelope header and KDF parameter validation with anti-downgrade floors (§5, ADR 0003).
        .target(name: "WatchwordEnvelope"),

        // Zeroising, page-locked buffers for key material, their CryptoKit bridging, and PBKDF2.
        // The only module allowed unsafe constructs; each one is marked `unsafe` (§11, ADR 0001).
        .target(name: "SecureMemory", dependencies: [crypto, linuxCryptoExtras, linuxSQLite]),

        // The header and link name of the SQLite mise.lock pins for Linux; no code of its own, and only
        // `SQLiteConnection.swift` imports it. `mise-tasks/swift.sh` says where `sqlite3.pc` is.
        .systemLibrary(name: "CSQLite", pkgConfig: "sqlite3"),

        // Secret Key, 2SKD, keyset, vault keys, HPKE grants, signatures, record sealing (§4, §5; milestone 1).
        .target(name: "WatchwordCrypto", dependencies: ["SecureMemory", "WatchwordEnvelope", crypto]),

        // Local ciphertext store: the port and an in-memory implementation (§6; milestone 2). The database is in
        // WatchwordCommonServices.
        .target(name: "WatchwordStore", dependencies: ["WatchwordEnvelope"]),

        // Change-log segments, snapshots, field-level merge and the SyncTransport port (§7; milestone 3). Pure: segment
        // sealing, signing and item decryption reach it through ports, so nothing here imports CryptoKit and the whole
        // engine runs under `swift test` on Linux (docs/03-implementation-plan.md, "Where each milestone is built").
        .target(name: "WatchwordSync", dependencies: ["WatchwordModel", "WatchwordEnvelope", "WatchwordStore"]),

        // Shared vaults: the signed membership chain, fingerprint verification and pinned contacts, invitations, key
        // grants, and rotation on removal or departure (§8; milestone 4). Portable: real cryptography through
        // WatchwordCrypto, storage and the key directory through ports. VaultSession drives it (§8.10).
        .target(
            name: "WatchwordSharing",
            dependencies: ["WatchwordEnvelope", "WatchwordCrypto", "SecureMemory", crypto]
        ),

        // Breach checking, strength, reuse and the report behind them (§13; milestone 6). Portable: the network is the
        // `HTTPTransport` port, time and randomness are passed in, and the only cryptography is SHA-1 for the Pwned
        // Passwords range API and HMAC for the in-memory reuse index. It knows nothing of the session or the store.
        .target(name: "WatchwordHygiene", dependencies: ["WatchwordModel", "SecureMemory", crypto]),

        // VaultSession façade, unlock and auto-lock policies, and the ports the UI and adapters plug into (§10, §15). Also
        // the production SyncKeyring and ItemSealer, since they need the keys VaultSession holds (§7; milestone 3), the
        // session's conformance to WatchwordAutoFill's CredentialVault port (§9.2), the hygiene engine it drives (§13.8),
        // shared vaults in the session and in sync (§8.10; milestone 4), and import, export and the encrypted archive
        // through the session (§14.1; milestone 7).
        .target(
            name: "WatchwordKit",
            dependencies: [
                "WatchwordModel", "WatchwordMatching", "WatchwordEnvelope", "WatchwordCrypto", "WatchwordStore",
                "WatchwordSync", "WatchwordSharing", "SecureMemory", "WatchwordAutoFill", "WatchwordHygiene",
                "WatchwordInterchange",
            ]
        ),

        // The services that are the same on every platform (ADR 0012, D1): the SQLite record, sync-state and sharing
        // stores (§6), the plain-directory sync transport (§7), the device-local files (§13.8) with the sync-store
        // marker (§7.2) over them, and the files staged for the system's file mover (§14.1). What performs an effect,
        // so not core; never a sibling service module.
        .target(
            name: "WatchwordCommonServices",
            dependencies: [
                "WatchwordKit", "WatchwordPresentation", "WatchwordStore", "WatchwordSync", "WatchwordSharing",
                "WatchwordEnvelope", "SecureMemory",
            ]
        ),

        // The services only an Apple platform has: Keychain, LocalAuthentication, the App Group container and the
        // Emergency Kit PDF (WatchwordKit); hygiene's HTTPTransport over URLSession; the coordinated iCloud
        // Drive and CloudKit sync transports (§7.2, §7.3). In the package rather than Apps/ so the strict build
        // (`build:strict`), the unsafe tripwire, lint and `swift test` cover them. Also what opens the AutoFill
        // extension's vault over the shared container and Keychain (§10).
        .target(
            name: "WatchwordAppleServices",
            dependencies: [
                "WatchwordCommonServices", "WatchwordKit", "WatchwordPresentation", "WatchwordSync", "WatchwordHygiene",
                "SecureMemory",
            ]
        ),

        // The services a Linux build uses where neither the core's in-memory ones nor WatchwordCommonServices apply
        // (ADR 0012, D1): the file-attribute policy of a platform that has no attributes to set, hygiene's
        // `HTTPTransport` over corelibs' URLSession, and the emulated Keychain (D4). For test targets only: never a
        // product, and no production target may depend on it.
        .target(
            name: "WatchwordLinuxServices",
            dependencies: ["WatchwordCommonServices", "WatchwordKit", "WatchwordHygiene", "SecureMemory"]
        ),

        // The portable core of the credential provider extension: every decision and every byte it returns, behind a
        // vault port, so the extension itself is an adapter (§9.1; milestone 5). No AuthenticationServices, and not
        // WatchwordKit: `VaultSession` conforms to its `CredentialVault` port, not the other way round. `Crypto` for the
        // passkey's P-256 key, HMAC (TOTP, `prf`) and SHA-256; SecureMemory for drawing key bytes.
        .target(
            name: "WatchwordAutoFill",
            dependencies: ["WatchwordModel", "WatchwordMatching", "WatchwordGenerator", "SecureMemory", crypto]
        ),
        // Import and export of other password managers' formats: CSV, 1PUX and the Credential Exchange Format, with the
        // ZIP reader and DEFLATE inflater 1PUX needs (§14; milestone 7). Foundation only, and no cryptography: parsers are
        // pure functions from hostile bytes to item drafts and a report, so all of it runs under `swift test` on Linux.
        .target(name: "WatchwordInterchange", dependencies: ["WatchwordModel", "WatchwordMatching"]),

        // What the apps' screens show and do, as view models over `VaultSession`: vaults, devices, the quarantine,
        // sharing, the security report, import and export (§15), and the AutoFill extension's one screen (§9.3). Portable,
        // so the screens' logic runs under `swift test` on Linux against real sessions; the SwiftUI views in Apps/ only lay
        // it out. Decides nothing about security: every refusal is the session's or `WatchwordAutoFill`'s, and the models
        // word it.
        .target(
            name: "WatchwordPresentation",
            dependencies: [
                "WatchwordKit", "WatchwordModel", "WatchwordSync", "WatchwordStore", "WatchwordEnvelope",
                "WatchwordCrypto", "WatchwordSharing", "WatchwordHygiene", "WatchwordInterchange", "WatchwordMatching",
                "WatchwordAutoFill", "SecureMemory",
            ]
        ),

        // Seeded and deliberately broken generators and vector helpers, for test targets only (§15). Not a product,
        // and no production target may depend on it.
        .target(
            name: "WatchwordTestSupport",
            dependencies: [
                "WatchwordKit", "WatchwordModel", "WatchwordStore", "WatchwordSync", "WatchwordEnvelope",
                "WatchwordAutoFill", "WatchwordMatching", "WatchwordHygiene", "SecureMemory", "WatchwordCrypto",
                "WatchwordSharing", "WatchwordPresentation", "WatchwordLinuxServices",
            ]
        ),

        // What tests of WatchwordCommonServices share: the contract of the file-attribute port it declares, and the policy
        // that records what a service asked (ADR 0012, D1). A target of its own because WatchwordTestSupport may not name
        // that module. As that one, never a product.
        .target(
            name: "WatchwordCommonServicesTestSupport",
            dependencies: ["WatchwordCommonServices", "WatchwordTestSupport", "SecureMemory"]
        ),

        // The fakes of what WatchwordAppleServices talks to, for the test targets that run it (ADR 0012, D7): a target
        // of its own because WatchwordTestSupport may not name a service module. As that one, never a product.
        .target(
            name: "WatchwordAppleServicesTestSupport",
            dependencies: ["WatchwordAppleServices", "SecureMemory"]
        ),

        // XCTest suite.
        .testTarget(name: "WatchwordMatchingTests", dependencies: ["WatchwordMatching", "WatchwordModel"]),

        // Swift Testing suites.
        .testTarget(name: "WatchwordModelTests", dependencies: ["WatchwordModel"]),
        .testTarget(name: "WatchwordGeneratorTests", dependencies: ["WatchwordGenerator", "WatchwordTestSupport"]),
        .testTarget(name: "WatchwordEnvelopeTests", dependencies: ["WatchwordEnvelope", "WatchwordTestSupport"]),
        .testTarget(name: "SecureMemoryTests", dependencies: ["SecureMemory", "WatchwordTestSupport", crypto]),
        .testTarget(
            name: "WatchwordCryptoTests",
            dependencies: [
                "WatchwordCrypto", "SecureMemory", "WatchwordEnvelope", "WatchwordTestSupport", crypto,
            ]
        ),

        .testTarget(
            name: "WatchwordStoreTests",
            dependencies: [
                "WatchwordStore", "WatchwordCommonServices", "WatchwordLinuxServices", "WatchwordEnvelope",
                "WatchwordTestSupport",
                "WatchwordCommonServicesTestSupport",
            ]
        ),
        .testTarget(
            name: "WatchwordSyncTests",
            dependencies: [
                "WatchwordSync", "WatchwordModel", "WatchwordStore", "WatchwordEnvelope", "WatchwordKit",
                "WatchwordCommonServices", "WatchwordLinuxServices", "SecureMemory", "WatchwordTestSupport",
                "WatchwordCommonServicesTestSupport",
            ]
        ),
        .testTarget(
            name: "WatchwordKitTests",
            dependencies: [
                "WatchwordKit", "WatchwordModel", "WatchwordMatching", "WatchwordStore", "WatchwordCrypto",
                "WatchwordEnvelope", "WatchwordSync", "WatchwordSharing", "SecureMemory", "WatchwordTestSupport",
                "WatchwordAutoFill", "WatchwordHygiene", "WatchwordInterchange", "WatchwordPresentation",
                "WatchwordCommonServices", "WatchwordLinuxServices",
                "WatchwordCommonServicesTestSupport",
            ]
        ),
        .testTarget(
            name: "WatchwordAutoFillTests",
            dependencies: [
                "WatchwordAutoFill", "WatchwordModel", "WatchwordMatching", "WatchwordGenerator", "WatchwordKit",
                "WatchwordTestSupport", crypto,
            ]
        ),
        .testTarget(
            name: "WatchwordHygieneTests",
            dependencies: [
                "WatchwordHygiene", "WatchwordModel", "WatchwordGenerator", "SecureMemory", "WatchwordTestSupport",
            ]
        ),
        .testTarget(
            name: "WatchwordSharingTests",
            dependencies: [
                "WatchwordSharing", "WatchwordCrypto", "WatchwordEnvelope", "SecureMemory", "WatchwordTestSupport",
                crypto,
                "WatchwordCommonServices", "WatchwordCommonServicesTestSupport", "WatchwordLinuxServices",
            ]
        ),
        .testTarget(
            name: "WatchwordCommonServicesTests",
            dependencies: [
                "WatchwordCommonServices", "WatchwordLinuxServices", "WatchwordStore", "WatchwordSync",
                "WatchwordEnvelope", "WatchwordKit", "SecureMemory", "WatchwordTestSupport",
                "WatchwordCommonServicesTestSupport", "WatchwordPresentation",
            ]
        ),
        .testTarget(
            name: "WatchwordLinuxServicesTests",
            dependencies: [
                "WatchwordLinuxServices", "WatchwordCommonServices", "WatchwordCommonServicesTestSupport",
                "WatchwordHygiene", "WatchwordTestSupport",
            ]
        ),
        .testTarget(
            name: "WatchwordAppleServicesTests",
            dependencies: [
                "WatchwordAppleServices", "WatchwordCommonServices", "WatchwordKit", "WatchwordSync",
                "WatchwordHygiene", "WatchwordModel", "SecureMemory", "WatchwordTestSupport", "WatchwordPresentation",
                "WatchwordCommonServicesTestSupport", "WatchwordAppleServicesTestSupport",
            ]
        ),

        .testTarget(
            name: "WatchwordInterchangeTests",
            dependencies: ["WatchwordInterchange", "WatchwordModel", "WatchwordMatching", "WatchwordTestSupport"]
        ),

        .testTarget(
            name: "WatchwordPresentationTests",
            dependencies: [
                "WatchwordPresentation", "WatchwordKit", "WatchwordModel", "WatchwordSync", "WatchwordStore",
                "WatchwordEnvelope", "WatchwordCrypto", "WatchwordSharing", "WatchwordHygiene", "WatchwordInterchange",
                "WatchwordAutoFill", "WatchwordMatching", "WatchwordCommonServices", "WatchwordLinuxServices",
                "SecureMemory", "WatchwordTestSupport",
            ]
        ),

        // Adversarial security suite (Swift Testing, tag .adversarial; a CI step of its own on Linux, part of `test` on
        // macOS).
        .testTarget(
            name: "WatchwordAdversarialTests",
            dependencies: [
                "WatchwordMatching", "WatchwordGenerator", "WatchwordEnvelope", "WatchwordModel", "WatchwordCrypto",
                "SecureMemory", "WatchwordStore", "WatchwordSync", "WatchwordSharing", "WatchwordKit",
                "WatchwordCommonServices", "WatchwordAppleServices", "WatchwordLinuxServices", "WatchwordAutoFill",
                "WatchwordHygiene", "WatchwordInterchange", "WatchwordPresentation", "WatchwordTestSupport",
                "WatchwordCommonServicesTestSupport", "WatchwordAppleServicesTestSupport", crypto,
            ]
        ),
    ],
    swiftLanguageModes: [.v6]
)
