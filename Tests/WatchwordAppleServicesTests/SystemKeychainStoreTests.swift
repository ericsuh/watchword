#if canImport(Security) && canImport(LocalAuthentication)
    import Security
    import Testing
    import WatchwordAppleServices
    import WatchwordKit

    /// What of the real Keychain's adapter needs no Keychain. Its contract needs a signed process with a Keychain
    /// entitlement, which `swift test` does not have: `Apps/KeychainContractTests/` runs it, by
    /// `mise run app:test-keychain --team <ID>`. The shape of its queries is the adversarial suite's.
    @Suite("System Keychain store")
    struct SystemKeychainStoreTests {
        @Test("error statuses map to typed errors")
        func errorMapping() {
            #expect(SystemKeychainStore.error(for: errSecUserCanceled) == .userCancelled)
            #expect(SystemKeychainStore.error(for: errSecAuthFailed) == .authenticationFailed)
            #expect(SystemKeychainStore.error(for: errSecInteractionNotAllowed) == .interactionNotAllowed)
            #expect(SystemKeychainStore.error(for: -1) == .unexpectedStatus(-1))
        }
    }
#endif
