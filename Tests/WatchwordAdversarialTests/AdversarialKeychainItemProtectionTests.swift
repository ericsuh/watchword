#if canImport(Security)
    import Foundation
    import Security
    import SecureMemory
    import Testing
    import WatchwordKit

    @testable import WatchwordAppleServices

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

        /// Threat: A3 with the passcode adds a face, and the Local Unlock Key of the next enrolment is written over
        /// the old item, which keeps that item's access control. It alone is deleted and added; every other item is
        /// updated, so that another process never reads it as absent, and has no access control an update could keep.
        @Test("only the Local Unlock Key is deleted before it is stored again")
        func replacedInPlace() throws {
            for item in Self.items {
                let protection = try SystemKeychainStore.protectionAttributes(for: item)
                let hasAccessControl = protection[kSecAttrAccessControl as String] != nil
                #expect(SystemKeychainStore.isReplacedInPlace(item) != hasAccessControl)
            }
            #expect(!SystemKeychainStore.isReplacedInPlace(.quickUnlockKey(accountID: Self.accountID)))
        }

        /// Threat: a store that falls back to a deletion, or gives up, because the other process was at the item: what
        /// each status leads to, with statuses in place of the Keychain. A failed update is the answer as it is: nothing
        /// is added over an item that is there.
        @Test("an item is added only where the update finds none, and updated if it turned up in between")
        func storingInPlace() {
            struct Outcome: Equatable {
                var made: [String]
                var status: OSStatus
            }
            func calls(updates: [OSStatus], add: OSStatus) -> Outcome {
                var made: [String] = []
                var updates = updates
                let status = SystemKeychainStore.storing(
                    update: {
                        made.append("update")
                        return updates.removeFirst()
                    },
                    add: {
                        made.append("add")
                        return add
                    })
                return Outcome(made: made, status: status)
            }
            for failure in [errSecSuccess, errSecInteractionNotAllowed, errSecAuthFailed, errSecDuplicateItem] {
                #expect(calls(updates: [failure], add: errSecSuccess) == Outcome(made: ["update"], status: failure))
            }
            for added in [errSecSuccess, errSecInteractionNotAllowed] {
                let made = ["update", "add"]
                #expect(calls(updates: [errSecItemNotFound], add: added) == Outcome(made: made, status: added))
            }
            for second in [errSecSuccess, errSecInteractionNotAllowed] {
                #expect(
                    calls(updates: [errSecItemNotFound, second], add: errSecDuplicateItem)
                        == Outcome(made: ["update", "add", "update"], status: second))
            }
        }

        /// Threat: the attempt count written over a quick unlock that was turned off meanwhile. "Not there" is an answer
        /// and never an addition, and no other failure is taken for it; and the Local Unlock Key, which an update would
        /// leave bound to the enrolment it was added in, cannot be replaced at all.
        @Test("a replacement reports an item that is not there, and refuses the Local Unlock Key")
        func replacedOrNotThere() throws {
            #expect(try SystemKeychainStore.replaced(errSecSuccess))
            #expect(try !SystemKeychainStore.replaced(errSecItemNotFound))
            #expect(throws: KeychainError.interactionNotAllowed) {
                try SystemKeychainStore.replaced(errSecInteractionNotAllowed)
            }
            #expect(throws: KeychainError.unexpectedStatus(errSecParam)) {
                try Self.store.replace(SecureBytes(copying: [1]), for: .quickUnlockKey(accountID: Self.accountID))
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
