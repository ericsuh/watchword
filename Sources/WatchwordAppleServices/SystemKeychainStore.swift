#if canImport(Security) && canImport(LocalAuthentication)
    import Foundation
    import LocalAuthentication
    import Security
    import SecureMemory
    import WatchwordKit

    /// The production `KeychainStore` (docs/02-architecture.md §6, ADR 0004).
    ///
    /// Every item is a generic password in the data-protection Keychain (`kSecUseDataProtectionKeychain`, so macOS
    /// gets iOS semantics), in the access group shared with the AutoFill extension, never synchronisable, and
    /// `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`: it never leaves this device, is unreadable while the device is
    /// locked, and is destroyed if the device passcode is removed.
    ///
    /// The Local Unlock Key additionally carries an access control of `biometryCurrentSet` (iOS) or `biometryCurrentSet
    /// or companion` (macOS, F5.3: Touch ID or a paired companion device, such as an Apple Watch). The OS releases it
    /// to a face or finger only under the enrolment that existed when it was stored, and to none once that enrolment
    /// changes. The companion is a second way that the enrolment does not govern: after a change only the app's own
    /// comparison refuses it (docs/02-architecture.md §10).
    public struct SystemKeychainStore: KeychainStore {
        public let service: String
        /// `nil` uses the app's default access group (the first in its entitlement).
        public let accessGroup: String?

        public init(service: String, accessGroup: String?) {
            self.service = service
            self.accessGroup = accessGroup
        }

        /// Replaces the item, or adds it. The app and the AutoFill extension read each other's items, and an absent one
        /// can mean something of its own (no registry anchor, no quick unlock), so an item is updated in place and
        /// added only where there is none: never deleted first. The Local Unlock Key alone is (`isReplacedInPlace`).
        public func store(_ value: SecureBytes, for item: KeychainItem) throws {
            let replacesInPlace = Self.isReplacedInPlace(item)
            if !replacesInPlace { try delete(item) }
            // The Security framework takes the secret as CFData; this copy is the price of using the Keychain at all.
            // One copy, made straight from protected storage (no intermediate array), in an `NSMutableData` that the
            // query holds as it is (no bridging) and that is zeroed through the object once the call returns, so the
            // zeros reach the one buffer whoever retained it (review §Z, Z98 and Z126; a `Data` wiped with
            // `resetBytes` copies a shared buffer first). Whatever Security.framework copies internally is beyond
            // reach.
            let status = try value.withMutableDataCopy { secret in
                guard replacesInPlace else { return try add(secret, for: item) }
                return try Self.storing(update: { try update(item, with: secret) }, add: { try add(secret, for: item) })
            }
            guard status == errSecSuccess else { throw Self.error(for: status) }
        }

        /// The update alone: an item that is not there is not added. The Local Unlock Key is refused, since an update
        /// keeps the item it was added as.
        public func replace(_ value: SecureBytes, for item: KeychainItem) throws -> Bool {
            guard Self.isReplacedInPlace(item) else { throw Self.error(for: errSecParam) }
            return try Self.replaced(try value.withMutableDataCopy { try update(item, with: $0) })
        }

        /// The status of storing an item that is replaced in place: updated, or added only where the update finds none.
        /// Every other failure of the update is the answer, with nothing deleted. An item that turns up between the two
        /// (the other process added it) is updated.
        static func storing(update: () throws -> OSStatus, add: () throws -> OSStatus) rethrows -> OSStatus {
            let updated = try update()
            guard updated == errSecItemNotFound else { return updated }
            let added = try add()
            return added == errSecDuplicateItem ? try update() : added
        }

        /// What the status of an update says of the item: replaced, or not there. Anything else is thrown.
        static func replaced(_ status: OSStatus) throws -> Bool {
            switch status {
            case errSecSuccess: return true
            case errSecItemNotFound: return false
            default: throw error(for: status)
            }
        }

        /// `SecItemAdd` with `secret` as the value; the query (and its reference to `secret`) ends with this call.
        private func add(_ secret: NSMutableData, for item: KeychainItem) throws -> OSStatus {
            var attributes = baseQuery(for: item)
            attributes.merge(try Self.protectionAttributes(for: item)) { _, new in new }
            attributes[kSecValueData as String] = secret
            return SecItemAdd(attributes as CFDictionary, nil)
        }

        /// `SecItemUpdate` with `secret` as the value. An update keeps every attribute it does not name, so it names the
        /// protection too: a replaced item is protected exactly as a new one would be, whatever an older build stored.
        /// Apple's page on `kSecAttrAccessible` has it changed on an existing item
        /// (developer.apple.com/documentation/security/ksecattraccessible).
        private func update(_ item: KeychainItem, with secret: NSMutableData) throws -> OSStatus {
            var attributes = try Self.protectionAttributes(for: item)
            attributes[kSecValueData as String] = secret
            return SecItemUpdate(baseQuery(for: item) as CFDictionary, attributes as CFDictionary)
        }

        public func read(_ item: KeychainItem, prompt: String) throws -> SecureBytes? {
            var query = baseQuery(for: item)
            query[kSecReturnData as String] = true
            query[kSecMatchLimit as String] = kSecMatchLimitOne
            let context = LAContext()
            if case .quickUnlockKey = item {
                context.localizedReason = prompt
            } else {
                // No item but the Local Unlock Key may ever show UI.
                context.interactionNotAllowed = true
            }
            query[kSecUseAuthenticationContext as String] = context
            switch KeychainBridge.copyData(matching: query as CFDictionary) {
            case .found(let bytes): return bytes
            case .notFound: return nil
            case .failure(let status): throw Self.error(for: status)
            }
        }

        public func delete(_ item: KeychainItem) throws {
            let status = SecItemDelete(baseQuery(for: item) as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else { throw Self.error(for: status) }
        }

        // MARK: - Queries (pure, so the security-relevant attributes are unit-tested)

        /// The attributes that identify an item.
        public func baseQuery(for item: KeychainItem) -> [String: Any] {
            var query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: Self.accountName(for: item),
                kSecAttrSynchronizable as String: false,
                kSecUseDataProtectionKeychain as String: true,
            ]
            if let accessGroup {
                query[kSecAttrAccessGroup as String] = accessGroup
            }
            return query
        }

        /// Whether storing the item again updates the one that is there. Not the Local Unlock Key: its access control is
        /// bound to the biometric enrolment of the moment it was added, so each enrolment adds a new item (§6).
        static func isReplacedInPlace(_ item: KeychainItem) -> Bool {
            switch item {
            case .quickUnlockKey: return false
            case .secretKey, .quickUnlockState, .accountSigningKey, .deviceSigningKey, .deviceRegistryAnchor,
                .deviceLocalSecret:
                return true
            }
        }

        static func accountName(for item: KeychainItem) -> String {
            switch item {
            case .secretKey(let id): return "secret-key." + id.uuidString
            case .quickUnlockKey(let id): return "quick-unlock-key." + id.uuidString
            case .quickUnlockState(let id): return "quick-unlock-state." + id.uuidString
            case .accountSigningKey(let id): return "account-signing-key." + id.uuidString
            case .deviceSigningKey(let id): return "device-signing-key." + id.uuidString
            case .deviceRegistryAnchor(let id): return "device-registry-anchor." + id.uuidString
            case .deviceLocalSecret(let id): return "device-local-secret." + id.uuidString
            }
        }

        /// Accessibility, or for the Local Unlock Key an access control that includes it.
        public static func protectionAttributes(for item: KeychainItem) throws -> [String: Any] {
            guard case .quickUnlockKey = item else {
                return [kSecAttrAccessible as String: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly]
            }
            guard
                let access = SecAccessControlCreateWithFlags(
                    nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, biometricFlags, nil)
            else { throw KeychainError.biometryUnavailable }
            return [kSecAttrAccessControl as String: access]
        }

        public static var biometricFlags: SecAccessControlCreateFlags {
            #if os(macOS)
                if #available(macOS 15, *) {
                    return [.biometryCurrentSet, .or, .companion]
                }
                return [.biometryCurrentSet, .or, .watch]
            #else
                return [.biometryCurrentSet]
            #endif
        }

        public static func error(for status: OSStatus) -> KeychainError {
            switch status {
            case errSecUserCanceled: return .userCancelled
            case errSecAuthFailed: return .authenticationFailed
            case errSecInteractionNotAllowed: return .interactionNotAllowed
            case errSecNotAvailable: return .biometryUnavailable
            default: return .unexpectedStatus(status)
            }
        }
    }

    /// The production `BiometricGate`: reports whether biometrics (or, on the Mac, a paired Watch) can authenticate and
    /// the opaque hash of the current enrolment. It never authenticates anything itself; the Keychain does. What the
    /// hashes come to, a missing one included, is `BiometricEnrolment.named(by:)`, which is tested without a device.
    public struct LocalAuthenticationGate: BiometricGate {
        public init() {}

        public func enrolment() -> BiometricEnrolment {
            let context = LAContext()
            guard LocalAuthenticationBridge.canEvaluate(Self.policy, in: context) else { return .unavailable }
            if #available(macOS 15, iOS 18, *) {
                let state = context.domainState
                #if os(macOS)
                    return .named(by: [state.biometry.stateHash, state.companion.stateHash])
                #else
                    return .named(by: [state.biometry.stateHash])
                #endif
            }
            return .named(by: [context.evaluatedPolicyDomainState])
        }

        static var policy: LAPolicy {
            #if os(macOS)
                if #available(macOS 15, *) {
                    return .deviceOwnerAuthenticationWithBiometricsOrCompanion
                }
                return .deviceOwnerAuthenticationWithBiometricsOrWatch
            #else
                return .deviceOwnerAuthenticationWithBiometrics
            #endif
        }
    }
#endif
