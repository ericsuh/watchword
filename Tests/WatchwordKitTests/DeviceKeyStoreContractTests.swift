import Foundation
import SecureMemory
import Testing
import WatchwordCrypto
import WatchwordKit
import WatchwordLinuxServices
import WatchwordTestSupport

/// One contract, every `DeviceKeyStore` (docs/02-architecture.md §7.8).
@Suite("Device key store contract")
struct DeviceKeyStoreContractTests {
    @Test(
        "the software keys meet the contract over each Keychain that builds here, across a relaunch", arguments: [0, 1])
    func software(_ kind: Int) async throws {
        let found = try await DeviceKeyStoreContract.violations {
            let keychain: any KeychainStore =
                kind == 0 ? InMemoryKeychainStore() : EmulatedKeychain(on: EmulatedDevice())
            return .init(
                KeychainDeviceKeyStore(keychain: keychain, random: SeededGenerator(seed: 5)),
                second: KeychainDeviceKeyStore(keychain: keychain))
        }
        #expect(found == [])
    }

    @Test("the fake meets the contract")
    func fake() async throws {
        let found = try await DeviceKeyStoreContract.violations {
            let store = FakeDeviceKeyStore(seed: 9)
            return .init(store, second: store)
        }
        #expect(found == [])
    }

    @Test("a store that breaks one obligation is found by it", arguments: BrokenDeviceKeyStore.Flaw.allCases)
    func brokenImplementations(_ flaw: BrokenDeviceKeyStore.Flaw) async throws {
        let sound = try await findings(of: nil)
        #expect(sound == [])
        let found = try await findings(of: flaw)
        #expect(found.contains { $0.contains(flaw.rawValue) }, "\(found)")
    }

    private func findings(of flaw: BrokenDeviceKeyStore.Flaw?) async throws -> [String] {
        try await DeviceKeyStoreContract.findings {
            let store = BrokenDeviceKeyStore(flaw: flaw)
            return .init(store, second: flaw == .keepsToItself ? BrokenDeviceKeyStore(flaw: flaw) : store)
        }
    }
}

/// A store that is right but for one thing.
actor BrokenDeviceKeyStore: DeviceKeyStore {
    /// Each with a finding that flaw leads to.
    enum Flaw: String, CaseIterable, Sendable {
        case choosesAnID = "a new device's ID does not commit to its account and key"
        case makesOneKey = "two devices have one key"
        case keepsToItself = "a new device's key is not held"
        case answersForAnyDevice = "a key is held for a device that has none"
        case answersForAnyAccount = "a key is held for another account"
        case keepsTheFirst = "a key made is not held"
        case keepsEveryDevice = "a device's key outlived the next one made"
        case signsForAnyDevice = "signed for a device whose key it does not hold"
        case mislabelsAMissingKey = "a missing key is another error"
        case signsOtherBytes = "no signature that verifies under the key held: signatureInvalid"
        case deletesAnyDevice = "deleting another device's key took this one"
        case deletesNothing = "a key deleted is still held"
        case deletesEveryAccount = "deleting an account's key took another account's"
    }

    private struct Place: Hashable {
        let account: UUID
        let device: UUID
    }

    private let flaw: Flaw?
    private var held: [Place: SoftwareDeviceKey] = [:]
    private var random = SystemRandomNumberGenerator()
    private var only: SoftwareDeviceKey?

    init(flaw: Flaw?) {
        self.flaw = flaw
    }

    private func make() -> SoftwareDeviceKey {
        if flaw == .makesOneKey, let only { return only }
        let key = SoftwareDeviceKey.generate(using: &random)
        only = key
        return key
    }

    private func hold(_ key: SoftwareDeviceKey, _ account: UUID, _ device: UUID) {
        if flaw == .keepsTheFirst, held.keys.contains(where: { $0.account == account }) { return }
        if flaw != .keepsEveryDevice { held = held.filter { $0.key.account != account } }
        held[Place(account: account, device: device)] = key
    }

    private func key(_ account: UUID, _ device: UUID) -> SoftwareDeviceKey? {
        switch flaw {
        case .answersForAnyDevice: held.first { $0.key.account == account }?.value
        case .answersForAnyAccount: held.first { $0.key.device == device }?.value
        default: held[Place(account: account, device: device)]
        }
    }

    func createDevice(accountID: UUID) throws -> DeviceIdentity {
        let key = make()
        let publicKey = try key.publicKey()
        let derived = DeviceIdentifier.derive(accountID: accountID, key: publicKey)
        let id = flaw == .choosesAnID ? UUID() : derived
        hold(key, accountID, id)
        return DeviceIdentity(id: id, key: publicKey)
    }

    func create(accountID: UUID, deviceID: UUID) throws -> DevicePublicKey {
        let key = make()
        hold(key, accountID, deviceID)
        return try key.publicKey()
    }

    func publicKey(accountID: UUID, deviceID: UUID) throws -> DevicePublicKey? {
        try key(accountID, deviceID)?.publicKey()
    }

    func sign(_ prepared: [UInt8], accountID: UUID, deviceID: UUID) throws -> [UInt8] {
        let key = key(accountID, deviceID) ?? (flaw == .signsForAnyDevice ? make() : nil)
        guard let key else {
            throw flaw == .mislabelsAMissingKey ? KeychainError.authenticationFailed : DeviceKeyError.keyMissing
        }
        return try key.sign(prepared: flaw == .signsOtherBytes ? prepared + [0] : prepared)
    }

    func delete(accountID: UUID) {
        switch flaw {
        case .deletesNothing: break
        case .deletesEveryAccount: held = [:]
        default: held = held.filter { $0.key.account != accountID }
        }
    }

    func delete(accountID: UUID, deviceID: UUID) {
        if flaw == .deletesAnyDevice { return delete(accountID: accountID) }
        if flaw == .deletesNothing { return }
        held[Place(account: accountID, device: deviceID)] = nil
    }
}
