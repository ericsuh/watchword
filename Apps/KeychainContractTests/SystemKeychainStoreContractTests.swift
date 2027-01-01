import Foundation
import SecureMemory
import Security
import Testing
import WatchwordAppleServices
import WatchwordKit

/// The Keychain contract over the real Keychain (docs/02-architecture.md §6; ADR 0012, D4). It needs a signed process
/// with a Keychain entitlement, so only the signed scheme runs this bundle (`mise run app:test-keychain --team <ID>`);
/// `Watchword-macOS`, the scheme CI tests, builds it and does not run it (Apps/project.yml). Every test needs the
/// entitlement and none is skipped without it. The contract and the lines it prints, which that task checks, are
/// compiled into the bundle from `Sources/WatchwordTestSupport`.
@Suite("System Keychain store contract")
struct SystemKeychainStoreContractTests {
    /// Each test's own service, so that what one leaves or removes is no other's.
    private let service = "com.benchside.Watchword.tests.\(UUID().uuidString)"
    private var store: SystemKeychainStore { SystemKeychainStore(service: service, accessGroup: nil) }

    init() throws {
        try #require(Self.isEntitled, "errSecMissingEntitlement: the test host was signed without its access group")
    }

    /// Every item of a service, whatever its account.
    private static func everyItem(of service: String) -> CFDictionary {
        [
            kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
            kSecUseDataProtectionKeychain as String: true,
        ] as CFDictionary
    }

    private static let probe = "entitlement-probe"

    /// Whether this process may use the data-protection Keychain. Asked once, before the first test, and the probe item
    /// is deleted again, with any an earlier run left behind.
    private static let isEntitled: Bool = {
        let item: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: probe,
            kSecUseDataProtectionKeychain as String: true, kSecAttrAccount as String: "probe",
            kSecValueData as String: Data([1]),
        ]
        let status = SecItemAdd(item as CFDictionary, nil)
        _ = SecItemDelete(everyItem(of: probe))
        return status != errSecMissingEntitlement
    }()

    @Test("the probe of the entitlement leaves nothing in the Keychain")
    func probeCleansUp() {
        #expect(SecItemDelete(Self.everyItem(of: Self.probe)) == errSecItemNotFound, "the probe left an item")
    }

    /// The six obligations it declares take a person, or a device that is locked, has no passcode or was restored.
    @Test("the real Keychain meets the contract, but for what takes a person or a state of the device")
    func contract() async throws {
        defer { _ = SecItemDelete(Self.everyItem(of: service)) }
        let found = try await KeychainStoreContract.violations(
            onADevice: { obligation in
                switch obligation {
                case .releasesTheUnlockKeyToThePersonAlone, .keepsTheUnlockKeyOfEachAccount,
                    .bindsTheUnlockKeyToTheEnrolment:
                    .declared(.manual(case: "quick-unlock"))
                case .refusesReadsWhileLocked, .keepsNothingWithoutAPasscode, .staysOnTheDevice:
                    .declared(.manual(case: "keychain-and-device-binding"))
                }
            },
            { KeychainStoreContract.Subject(store, second: store) })
        #expect(found == [])
    }

    /// An update keeps what it does not name, so an item an older build stored under another class would stay readable
    /// where a new one is not. Of this adapter alone: another Keychain has no classes.
    @Test("an item stored again takes today's protection, whatever it had")
    func protectionRenewed() throws {
        defer { _ = SecItemDelete(Self.everyItem(of: service)) }
        let item = KeychainItem.accountSigningKey(accountID: UUID())
        var old = store.baseQuery(for: item)
        old[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        old[kSecValueData as String] = Data([1])
        try #require(SecItemAdd(old as CFDictionary, nil) == errSecSuccess)
        try store.store(SecureBytes(copying: [2]), for: item)

        var today = store.baseQuery(for: item)
        today[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        #expect(SecItemCopyMatching(today as CFDictionary, nil) == errSecSuccess)
        #expect(try store.read(item, prompt: "")?.unprotectedCopy() == [2])
    }
}
