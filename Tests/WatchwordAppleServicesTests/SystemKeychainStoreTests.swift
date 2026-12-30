#if canImport(Security) && canImport(LocalAuthentication)
    import Foundation
    import Security
    import SecureMemory
    import Testing
    import WatchwordAppleServices
    import WatchwordKit

    /// The real Keychain. The data-protection Keychain needs a signed process with a Keychain entitlement, which
    /// `swift test` does not have (`errSecMissingEntitlement`); there the round trip is skipped and only the query
    /// shape is checked (in the adversarial suite). `mise run app:test-keychain --team <ID>` runs it for real, inside
    /// the `WatchwordKeychainHost` app (Apps/project.yml), whose only entitlement is its own Keychain access group.
    @Suite("System Keychain store")
    struct SystemKeychainStoreTests {
        static let store = SystemKeychainStore(
            service: "com.benchside.Watchword.tests.\(UUID().uuidString)", accessGroup: nil)

        /// Set by `app:test-keychain` (as `TEST_RUNNER_WATCHWORD_REQUIRE_KEYCHAIN`), so a signing mistake that drops
        /// the entitlement fails the signed run instead of quietly skipping the round trip.
        static var keychainRequired: Bool {
            ProcessInfo.processInfo.environment["WATCHWORD_REQUIRE_KEYCHAIN"] == "1"
        }

        /// Every probe item, whatever its account: the service names it, so a delete with this query also removes
        /// any an earlier run left behind.
        static var probeQuery: [String: Any] {
            [
                kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "entitlement-probe",
                kSecUseDataProtectionKeychain as String: true,
            ]
        }

        /// Whether this process may use the data-protection Keychain. The probe item is deleted again, so an entitled
        /// run leaves nothing in the developer's Keychain.
        static var isEntitled: Bool {
            var item = probeQuery
            item[kSecAttrAccount as String] = "probe"
            item[kSecValueData as String] = Data([1])
            let status = SecItemAdd(item as CFDictionary, nil)
            _ = SecItemDelete(probeQuery as CFDictionary)
            return status != errSecMissingEntitlement
        }

        @Test("the signed run has the Keychain entitlement and the probe cleans up", .enabled(if: keychainRequired))
        func entitled() throws {
            try #require(Self.isEntitled, "errSecMissingEntitlement: the test host was signed without its access group")
            #expect(SecItemDelete(Self.probeQuery as CFDictionary) == errSecItemNotFound, "the probe left an item")
        }

        @Test("store, read, replace and delete a device-only item", .enabled(if: isEntitled))
        func roundTrip() throws {
            let item = KeychainItem.secretKey(accountID: UUID())
            try Self.store.store(SecureBytes(copying: [1, 2, 3]), for: item)
            #expect(try Self.store.read(item, prompt: "")?.unprotectedCopy() == [1, 2, 3])
            try Self.store.store(SecureBytes(copying: [4, 5]), for: item)
            #expect(try Self.store.read(item, prompt: "")?.unprotectedCopy() == [4, 5])
            try Self.store.delete(item)
            #expect(try Self.store.read(item, prompt: "") == nil)
            try Self.store.delete(item)
        }

        /// The app and the AutoFill extension read each other's items, and an absent one can mean something
        /// (docs/02-architecture.md §6). The reader is another task and not another process, which this bundle has none
        /// of; a store that deletes first is absent to both.
        @Test("an item stored again is never absent to a reader", .enabled(if: isEntitled))
        func replacedInPlace() async throws {
            let item = KeychainItem.deviceRegistryAnchor(accountID: UUID())
            let store = Self.store
            defer { try? store.delete(item) }
            try store.store(SecureBytes(copying: [0]), for: item)
            let (reading, started) = AsyncStream<Void>.makeStream()
            let reader = Task.detached {
                var absences = 0
                repeat {
                    if try store.read(item, prompt: "") == nil { absences += 1 }
                    started.finish()
                } while !Task.isCancelled
                return absences
            }
            for await _ in reading {}
            for value in UInt8(1)...200 { try store.store(SecureBytes(copying: [value]), for: item) }
            reader.cancel()
            #expect(try await reader.value == 0)
            #expect(try store.read(item, prompt: "")?.unprotectedCopy() == [200])
        }

        /// The attempt count is written this way, so that it cannot bring back a quick unlock turned off since it was read
        /// (docs/02-architecture.md §10).
        @Test("a replacement writes over an item that is there and adds none", .enabled(if: isEntitled))
        func replaceNeverAdds() throws {
            let item = KeychainItem.quickUnlockState(accountID: UUID())
            defer { try? Self.store.delete(item) }
            #expect(try !Self.store.replace(SecureBytes(copying: [1]), for: item))
            #expect(try Self.store.read(item, prompt: "") == nil)
            try Self.store.store(SecureBytes(copying: [1]), for: item)
            #expect(try Self.store.replace(SecureBytes(copying: [2]), for: item))
            #expect(try Self.store.read(item, prompt: "")?.unprotectedCopy() == [2])
        }

        /// An update keeps what it does not name, so an item an older build stored under another class would stay
        /// readable where a new one is not.
        @Test("an item stored again takes today's protection, whatever it had", .enabled(if: isEntitled))
        func protectionRenewed() throws {
            let item = KeychainItem.accountSigningKey(accountID: UUID())
            defer { try? Self.store.delete(item) }
            var old = Self.store.baseQuery(for: item)
            old[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
            old[kSecValueData as String] = Data([1])
            try #require(SecItemAdd(old as CFDictionary, nil) == errSecSuccess)
            try Self.store.store(SecureBytes(copying: [2]), for: item)

            var today = Self.store.baseQuery(for: item)
            today[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
            #expect(SecItemCopyMatching(today as CFDictionary, nil) == errSecSuccess)
            #expect(try Self.store.read(item, prompt: "")?.unprotectedCopy() == [2])
        }

        @Test("error statuses map to typed errors")
        func errorMapping() {
            #expect(SystemKeychainStore.error(for: errSecUserCanceled) == .userCancelled)
            #expect(SystemKeychainStore.error(for: errSecAuthFailed) == .authenticationFailed)
            #expect(SystemKeychainStore.error(for: errSecInteractionNotAllowed) == .interactionNotAllowed)
            #expect(SystemKeychainStore.error(for: -1) == .unexpectedStatus(-1))
        }
    }
#endif
