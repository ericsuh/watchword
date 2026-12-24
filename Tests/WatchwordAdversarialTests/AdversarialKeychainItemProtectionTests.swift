#if canImport(Security)
    import Foundation
    import Security
    import Testing
    import WatchwordKit

    @testable import WatchwordPlatform

    /// Adversarial obligations for the Keychain adapter (docs/03-implementation-plan.md, working agreements).
    ///
    /// Threat model: **an iCloud-account compromise (A1) and a thief who knows the device passcode (A2/A3).** If any item
    /// were synchronisable, the Secret Key would sit beside the vault ciphertext in one Apple account and collapse 2SKD
    /// to a single secret (ADR 0004). If the Local Unlock Key's access control allowed a passcode fallback
    /// (`.userPresence`, `.devicePasscode`) or any biometric enrolment (`.biometryAny`), a shoulder-surfed passcode or a
    /// newly added face would quick-unlock the vault.
    @Suite("Adversarial: Keychain item protection", .tags(.adversarial))
    struct AdversarialKeychainAttributeTests {
        static let store = SystemKeychainStore(service: "test.watchword", accessGroup: "TEAMID.test.watchword")
        static let accountID = UUID()
        /// Every item, the device signing key and the registry anchor included (docs/02-architecture.md §7.8): a
        /// device key that synchronised would be every device's, and an anchor that did would be the store's to set.
        static let items = KeychainItem.all(accountID: accountID)

        @Test("every item is device-only, non-synchronisable and in the shared access group")
        func deviceOnly() throws {
            for item in Self.items {
                let query = Self.store.baseQuery(for: item)
                #expect(query[kSecAttrSynchronizable as String] as? Bool == false)
                #expect(query[kSecUseDataProtectionKeychain as String] as? Bool == true)
                #expect(query[kSecAttrAccessGroup as String] as? String == "TEAMID.test.watchword")
                let protection = try SystemKeychainStore.protectionAttributes(for: item)
                if case .quickUnlockKey = item {
                    #expect(protection[kSecAttrAccessControl as String] != nil)
                    #expect(protection[kSecAttrAccessible as String] == nil)
                } else {
                    #expect(
                        protection[kSecAttrAccessible as String] as? String
                            == kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String)
                }
            }
        }

        /// The account signing key copy and the registry anchor (milestone 3) are trust roots for locked downloads: if
        /// one shared a Keychain account name with another item, storing one would replace the other.
        @Test("every item has its own Keychain account name")
        func distinctNames() {
            let names = Self.items.compactMap { Self.store.baseQuery(for: $0)[kSecAttrAccount as String] as? String }
            #expect(names.count == Self.items.count)
            #expect(Set(names).count == names.count)
        }

        @Test("the Local Unlock Key needs the current biometric set, with no passcode or any-biometry fallback")
        func biometricFlags() {
            let flags = SystemKeychainStore.biometricFlags
            #expect(flags.contains(.biometryCurrentSet))
            #expect(!flags.contains(.userPresence))
            #expect(!flags.contains(.devicePasscode))
            #expect(!flags.contains(.biometryAny))
            #expect(!flags.contains(.applicationPassword))
        }
    }
#endif
