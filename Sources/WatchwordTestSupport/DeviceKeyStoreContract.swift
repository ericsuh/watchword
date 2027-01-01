import Foundation
import WatchwordCrypto
import WatchwordKit

/// The `DeviceKeyStore` contract (docs/02-architecture.md §7.8; ADR 0012, D2): one signing key per account on this
/// installation, for one device ID. Each check returns what it found wrong. `mise-tasks/test/contract-runs.txt` lists
/// every implementation and where it runs.
package enum DeviceKeyStoreContract {
    package static let port = "DeviceKeyStore"

    /// A store that holds no key, and a second one on the same installation: a relaunch.
    package struct Subject<Store: DeviceKeyStore> {
        package let store: Store
        package let second: any DeviceKeyStore

        package init(_ store: Store, second: any DeviceKeyStore) {
            self.store = store
            self.second = second
        }

        var handles: [any DeviceKeyStore] { [store, second] }
    }

    package typealias Factory<Store: DeviceKeyStore> = () async throws -> Subject<Store>

    /// The run of the contract over one store, with the line that says it ran.
    package static func violations<Store: DeviceKeyStore>(_ make: Factory<Store>) async throws -> [String] {
        try ContractRun.began(port, by: Store.self)
        return try await findings(make)
    }

    /// `violations` without the line, for a test of the contract itself.
    package static func findings<Store: DeviceKeyStore>(_ make: Factory<Store>) async throws -> [String] {
        var found: [String] = []
        found += try await makesADeviceThatCommitsToItsAccount(try await make())
        found += try await holdsOneKeyForOneDevice(try await make())
        found += try await signsWithTheKeyItHolds(try await make())
        found += try await deletesOnlyTheKeyGiven(try await make())
        return found
    }

    /// The ID is the one the account and the key give (review finding Z157), and each device's key is its own.
    package static func makesADeviceThatCommitsToItsAccount<Store: DeviceKeyStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        var found: [String] = []
        var keys: Set<[UInt8]> = []
        for account in [UUID(), UUID()] {
            for _ in 0..<2 {
                let device = try await subject.store.createDevice(accountID: account)
                if device.id != DeviceIdentifier.derive(accountID: account, key: device.key) {
                    found.append("a new device's ID does not commit to its account and key")
                }
                if !keys.insert(device.key.rawRepresentation).inserted { found.append("two devices have one key") }
                for handle in subject.handles
                where try await handle.publicKey(accountID: account, deviceID: device.id) != device.key {
                    found.append("a new device's key is not held")
                }
            }
        }
        return found
    }

    /// A key is held for the account and the device it was made for, and the next one made for the account takes its
    /// place.
    package static func holdsOneKeyForOneDevice<Store: DeviceKeyStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        var found: [String] = []
        let (account, first, second) = (UUID(), UUID(), UUID())
        func check(_ expected: [UUID: DevicePublicKey]) async throws {
            for handle in subject.handles {
                for device in [first, second] {
                    let key = try await handle.publicKey(accountID: account, deviceID: device)
                    if key != expected[device] {
                        found.append(key == nil ? "a key made is not held" : "a key is held for a device that has none")
                    }
                    if try await handle.publicKey(accountID: UUID(), deviceID: device) != nil {
                        found.append("a key is held for another account")
                    }
                }
            }
        }
        try await check([:])
        let key = try await subject.store.create(accountID: account, deviceID: first)
        try await check([first: key])
        try await check([second: try await subject.store.create(accountID: account, deviceID: second)])
        let again = try await subject.store.create(accountID: account, deviceID: first)
        try await check([first: again])
        if again == key { found.append("a key made again is the same one") }
        let made = try await subject.store.createDevice(accountID: account)
        try await check([:])
        _ = try await subject.store.create(accountID: account, deviceID: first)
        if try await subject.second.publicKey(accountID: account, deviceID: made.id) != nil {
            found.append("a device's key outlived the next one made")
        }
        return found
    }

    /// Exactly the bytes given, under the key that is held; with none for that account and device, `keyMissing`.
    package static func signsWithTheKeyItHolds<Store: DeviceKeyStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        var found: [String] = []
        func expectMissing(_ account: UUID, _ device: UUID) async {
            for handle in subject.handles {
                do {
                    _ = try await handle.sign([1, 2, 3], accountID: account, deviceID: device)
                    found.append("signed for a device whose key it does not hold")
                } catch DeviceKeyError.keyMissing {
                } catch {
                    found.append("a missing key is another error: \(error)")
                }
            }
        }
        let account = UUID()
        await expectMissing(account, UUID())
        let device = try await subject.store.createDevice(accountID: account)
        await expectMissing(account, UUID())
        await expectMissing(UUID(), device.id)
        for handle in subject.handles {
            let message = Array("a segment".utf8)
            do {
                let signature = try await handle.sign(
                    DeviceSignatures.signedBytes(domain: .logSegment, deviceID: device.id, message: message),
                    accountID: account, deviceID: device.id)
                try DeviceSignatures.verify(
                    signature, for: message, domain: .logSegment, deviceID: device.id, key: device.key)
            } catch {
                found.append("no signature that verifies under the key held: \(error)")
            }
        }
        return found
    }

    /// An account's key and no other account's; with a device named, only that device's. Deleting none is no error.
    package static func deletesOnlyTheKeyGiven<Store: DeviceKeyStore>(
        _ subject: Subject<Store>
    ) async throws -> [String] {
        var found: [String] = []
        let (account, other) = (UUID(), UUID())
        try await subject.store.delete(accountID: account)
        try await subject.store.delete(accountID: account, deviceID: UUID())
        let bystander = try await subject.store.createDevice(accountID: other)
        for naming in [true, false] {
            let device = try await subject.store.createDevice(accountID: account)
            try await subject.store.delete(accountID: account, deviceID: UUID())
            try await subject.store.delete(accountID: other, deviceID: device.id)
            if try await subject.second.publicKey(accountID: account, deviceID: device.id) != device.key {
                found.append("deleting another device's key took this one")
            }
            if naming {
                try await subject.store.delete(accountID: account, deviceID: device.id)
            } else {
                try await subject.store.delete(accountID: account)
            }
            if try await subject.second.publicKey(accountID: account, deviceID: device.id) != nil {
                found.append("a key deleted is still held")
            }
            if try await subject.second.publicKey(accountID: other, deviceID: bystander.id) != bystander.key {
                found.append("deleting an account's key took another account's")
            }
        }
        return found
    }
}
