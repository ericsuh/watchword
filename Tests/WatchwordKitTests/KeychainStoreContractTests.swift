import Foundation
import SecureMemory
import Testing
import WatchwordKit
import WatchwordLinuxServices
import WatchwordTestSupport

/// One contract, every `KeychainStore` (docs/02-architecture.md §6; ADR 0012, D4). `SystemKeychainStore` runs it in the
/// signed host, from `Apps/KeychainContractTests/`.
@Suite("Keychain store contract")
struct KeychainStoreContractTests {
    typealias Contract = KeychainStoreContract

    /// The states of an emulated device, as the contract sets them.
    private static func device<Keychain: KeychainStore>(
        _ device: EmulatedDevice, _ keychain: Keychain, restoredTo restored: (any KeychainStore)? = nil
    ) -> Contract.Device<Keychain> {
        Contract.Device(
            keychain,
            person: { person in
                switch person {
                case .isRecognised: device.setPerson(.isRecognised)
                case .isNotRecognised: device.setPerson(.isNotRecognised)
                case .cancels: device.setPerson(.cancels)
                }
            },
            enrol: { device.setEnrolment(.enrolled(domainState: [$0])) },
            setLocked: { device.setLocked($0) }, setPasscode: { device.setPasscode($0) },
            restored: { restored ?? EmulatedKeychain(on: device.restoredElsewhere()) })
    }

    @Test(
        "the emulated Keychain meets the contract, across two handles on one device",
        arguments: EmulatedDevice.InvalidatedKey.allCases)
    func emulated(_ invalidatedKey: EmulatedDevice.InvalidatedKey) async throws {
        let found = try await Contract.violations(
            onADevice: { _ in
                .checked {
                    let device = EmulatedDevice(invalidatedKey: invalidatedKey)
                    return Self.device(device, EmulatedKeychain(on: device))
                }
            },
            {
                let device = EmulatedDevice()
                return .init(EmulatedKeychain(on: device), second: EmulatedKeychain(on: device))
            })
        #expect(found == [])
    }

    @Test("the controls over the emulation keep its contract", arguments: EmulatedDevice.InvalidatedKey.allCases)
    func controlled(_ invalidatedKey: EmulatedDevice.InvalidatedKey) async throws {
        let found = try await Contract.violations(
            onADevice: { _ in
                .checked {
                    let keychain = FakeKeychain(on: EmulatedDevice(invalidatedKey: invalidatedKey))
                    return Self.device(keychain.device, keychain)
                }
            },
            {
                let keychain = FakeKeychain()
                return .init(keychain, second: EmulatedKeychain(on: keychain.device))
            })
        #expect(found == [])
    }

    /// Why the in-memory store meets so little of what takes a device, and what each obligation makes of it. It backs
    /// Debug `--uitest` launches and never a real account.
    private static let notADevice: [Contract.DeviceObligation: (reason: String, found: String)] = [
        .releasesTheUnlockKeyToThePersonAlone: (
            "it has no biometric prompt: the Local Unlock Key is read like any item", "ended in something else"
        ),
        .bindsTheUnlockKeyToTheEnrolment: (
            "it knows of no biometric enrolment", "the Local Unlock Key outlived its enrolment"
        ),
        .refusesReadsWhileLocked: ("it knows of no device that locks", "a locked device did not refuse an item"),
        .keepsNothingWithoutAPasscode: ("it knows of no passcode", "an item outlived the passcode"),
    ]

    private static func inMemoryDevice() -> Contract.Device<InMemoryKeychainStore> {
        Contract.Device(
            InMemoryKeychainStore(), person: { _ in }, enrol: { _ in }, setLocked: { _ in }, setPasscode: { _ in },
            restored: { InMemoryKeychainStore() })
    }

    @Test("the in-memory Keychain meets the contract, but for what takes a prompt, an enrolment, a lock or a passcode")
    func inMemory() async throws {
        let found = try await Contract.violations(
            onADevice: { obligation in
                Self.notADevice[obligation].map { .declared(.unmet(reason: $0.reason)) }
                    ?? .checked { Self.inMemoryDevice() }
            },
            {
                let keychain = InMemoryKeychainStore()
                return .init(keychain, second: keychain)
            })
        #expect(found == [])
        // Run all the same, so that the test fails the day one is met.
        for (obligation, declared) in Self.notADevice {
            let device = Self.inMemoryDevice()
            let found =
                switch obligation {
                case .releasesTheUnlockKeyToThePersonAlone:
                    try await Contract.releasesTheUnlockKeyToThePersonAlone(device)
                case .keepsTheUnlockKeyOfEachAccount: try await Contract.keepsTheUnlockKeyOfEachAccount(device)
                case .bindsTheUnlockKeyToTheEnrolment: try await Contract.bindsTheUnlockKeyToTheEnrolment(device)
                case .refusesReadsWhileLocked: try await Contract.refusesReadsWhileLocked(device)
                case .keepsNothingWithoutAPasscode: try await Contract.keepsNothingWithoutAPasscode(device)
                case .staysOnTheDevice: try await Contract.staysOnTheDevice(device)
                }
            withKnownIssue("\(declared.reason)") { #expect(found == []) }
            #expect(found.contains { $0.contains(declared.found) }, "\(obligation): \(found)")
        }
    }

    @Test("a Keychain that breaks one obligation is found by it", arguments: BrokenKeychain.Flaw.allCases)
    func brokenImplementations(_ flaw: BrokenKeychain.Flaw) async throws {
        let sound = try await findings(of: nil)
        #expect(sound == [])
        let found = try await findings(of: flaw)
        #expect(found.contains { $0.contains(flaw.rawValue) }, "\(found)")
    }

    private func findings(of flaw: BrokenKeychain.Flaw?) async throws -> [String] {
        if flaw == .deletesBeforeStoring {
            // It waits for a read that meets the gap, which only this obligation makes.
            let keychain = BrokenKeychain(on: EmulatedDevice(), flaw: flaw)
            return try await Contract.isNeverAbsentWhileStoredAgain(.init(keychain, second: keychain))
        }
        return try await Contract.findings(
            onADevice: { _ in
                .checked {
                    let device = EmulatedDevice(invalidatedKey: .gone)
                    let broken = BrokenKeychain(on: device, flaw: flaw)
                    return Self.device(device, broken, restoredTo: flaw == .followsABackup ? broken : nil)
                }
            },
            {
                let device = EmulatedDevice()
                let keychain = BrokenKeychain(on: device, flaw: flaw)
                let second = flaw == .keepsToItself ? BrokenKeychain(on: EmulatedDevice(), flaw: flaw) : keychain
                return .init(keychain, second: second)
            })
    }

    /// Locked out of biometrics is not another enrolment: the OS keeps the item, and refuses it.
    @Test("the emulated device keeps the Local Unlock Key while biometrics are unavailable, and gives it to nobody")
    func unavailable() throws {
        let device = EmulatedDevice()
        let keychain = EmulatedKeychain(on: device)
        let item = KeychainItem.quickUnlockKey(accountID: UUID())
        let enrolled = device.enrolment
        try keychain.store(SecureBytes(copying: [1]), for: item)
        device.setEnrolment(.unavailable)
        #expect(throws: KeychainError.biometryUnavailable) { try keychain.read(item, prompt: "") }
        #expect(throws: KeychainError.biometryUnavailable) {
            try keychain.store(SecureBytes(copying: [2]), for: .quickUnlockKey(accountID: UUID()))
        }
        device.setEnrolment(enrolled)
        #expect(try keychain.read(item, prompt: "")?.unprotectedCopy() == [1])
    }

    /// Each answer `EmulatedDevice.InvalidatedKey` stands for, and what both assume: the key is not revived by an
    /// enrolment put back, and a new one is good.
    @Test(
        "an invalidated key is gone or refused, as the device was made",
        arguments: EmulatedDevice.InvalidatedKey.allCases)
    func invalidated(_ invalidatedKey: EmulatedDevice.InvalidatedKey) throws {
        let device = EmulatedDevice(invalidatedKey: invalidatedKey)
        let keychain = EmulatedKeychain(on: device)
        let item = KeychainItem.quickUnlockKey(accountID: UUID())
        func isRefused() throws {
            #expect((device.contents[item] != nil) == (invalidatedKey == .keptAndRefused))
            for person in [EmulatedDevice.Person.isRecognised, .cancels] {
                switch invalidatedKey {
                case .gone: #expect(try keychain.read(item, person: person) == nil)
                case .keptAndRefused:
                    #expect(throws: KeychainError.authenticationFailed) { try keychain.read(item, person: person) }
                }
            }
        }
        let first = device.enrolment
        try keychain.store(SecureBytes(copying: [1]), for: item)
        device.setEnrolment(.enrolled(domainState: [9]))
        try isRefused()
        device.setEnrolment(first)
        try isRefused()
        try keychain.store(SecureBytes(copying: [2]), for: item)
        #expect(try keychain.read(item, prompt: "")?.unprotectedCopy() == [2])
        device.invalidateUnlockKeys()
        try isRefused()
        #expect(device.restoredElsewhere().invalidatedKey == invalidatedKey)
    }

    /// `SystemKeychainStore` deletes the Local Unlock Key before it adds the new one, so a store that fails has cost
    /// the old one. An emulation that kept it would be the kinder of the two.
    @Test("a store of the Local Unlock Key that is refused leaves none, whoever refuses it")
    func refusedStore() async throws {
        let item = KeychainItem.quickUnlockKey(accountID: UUID())
        let refusals: [(FakeKeychain) async -> Void] = [
            { $0.device.setLocked(true) }, { $0.device.setEnrolment(.unavailable) },
            { await $0.refuseStores(of: [item]) },
        ]
        for refuse in refusals {
            let keychain = FakeKeychain()
            try await keychain.store(SecureBytes(copying: [1]), for: item)
            await refuse(keychain)
            await #expect(throws: KeychainError.self) {
                try await keychain.store(SecureBytes(copying: [2]), for: item)
            }
            #expect(await !keychain.contains(item))
            #expect(await !keychain.hasDeleted(item), "nobody asked for a delete")
        }
    }

    @Test("a script decides one prompt, and the person the ones after it")
    func scripted() async throws {
        let keychain = FakeKeychain()
        let item = KeychainItem.quickUnlockKey(accountID: UUID())
        try await keychain.store(SecureBytes(copying: [1]), for: item)
        keychain.device.setPerson(.cancels)
        await keychain.script(.succeed, .fail)
        #expect(try await keychain.read(item, prompt: "first")?.unprotectedCopy() == [1])
        await #expect(throws: KeychainError.authenticationFailed) { try await keychain.read(item, prompt: "second") }
        await #expect(throws: KeychainError.userCancelled) { try await keychain.read(item, prompt: "third") }
        #expect(await keychain.prompts == ["first", "second", "third"])
    }
}

/// The emulated Keychain, wrong in one thing.
actor BrokenKeychain: KeychainStore {
    /// Each with a finding that flaw leads to.
    enum Flaw: String, CaseIterable, Sendable {
        case cutsValues = "4096 bytes stored were read as 4095"
        case dropsTrailingZeros = "50 bytes stored were read as 48"
        case keepsTheFirstValue = "32 bytes stored were read as 1"
        case answersEmptyForMissing = "an item never stored is there"
        case readsNothingWithAReason = "bytes stored were read as 0"
        case deletesNothing = "an item deleted is still there"
        case keepsToItself = "bytes stored were read as"
        case confusesKinds = "storing an item changed another"
        case replacesForEveryAccount = "replacing an item changed another"
        case deletesEveryAccounts = "deleting an item changed another"
        case replaceAdds = "replacing an item added it"
        case replaceAlwaysTrue = "replacing an item that is not there answered that it was"
        case replaceAlwaysFalse = "replacing an item that is there answered that it was not"
        case replaceWritesNothing = "replacing an item did not write it"
        case replacesTheUnlockKey = "the Local Unlock Key was taken for a replacement"
        case deletesBeforeStoring = "an item was absent while it was stored again"
        case keepsTheUnlockKeyToItself = "the Local Unlock Key was not released to the person"
        case releasesToAnyone = "a prompt that isNotRecognised ended in something else"
        case releasesOnACancel = "a prompt that cancels ended in something else"
        case takesACancelForAFailure = "a prompt that cancels ended in something else: failure(WatchwordKit.K"
        case promptsForEveryItem = "an item other than the Local Unlock Key waited for a person"
        case outlivesTheEnrolment = "the Local Unlock Key outlived its enrolment"
        case keepsTheUnlockKey = "the Local Unlock Key deleted is still there"
        case keepsTheFirstUnlockKey = "the Local Unlock Key stored again is the old one"
        case deletesEveryUnlockKey = "another account's Local Unlock Key was changed"
        case storesOneUnlockKey = "the Local Unlock Key stored was not read"
        case neverStoresTheUnlockKeyAgain = "the Local Unlock Key could not be stored after it was deleted"
        case losesEverythingAtEnrolment = "a change of enrolment took another item"
        case staysBoundToTheFirstEnrolment = "the Local Unlock Key could not be stored again under the new enrolment"
        case outlivesTheSecondEnrolment = "the Local Unlock Key stored again outlived its enrolment"
        case readsWhileLocked = "a locked device did not refuse an item"
        case isAbsentWhileLocked = "locked device did not refuse an item"
        case losesItemsWhenLocked = "an item was not there once the device was unlocked"
        case keepsItemsWithoutAPasscode = "an item outlived the passcode"
        case storesWithoutAPasscode = "an item was stored without a passcode"
        case hidesItemsWithoutAPasscode = "a new passcode brought an item back"
        case neverStoresAgain = "nothing could be stored once there was a passcode"
        case followsABackup = "an item went to another device"
    }

    private let device: EmulatedDevice
    private let keychain: EmulatedKeychain
    private let flaw: Flaw?
    /// What was stored, whatever the device has done to it since.
    private var kept: [KeychainItem: [UInt8]] = [:]
    private var deleted: Set<KeychainItem> = []
    private var hasBeenRefused = false
    private var waitingForARead: [CheckedContinuation<Void, Never>] = []
    private var deletedBeforeStoring: KeychainItem?

    init(on device: EmulatedDevice, flaw: Flaw?) {
        self.device = device
        self.flaw = flaw
        keychain = EmulatedKeychain(on: device)
    }

    private func isUnlockKey(_ item: KeychainItem) -> Bool {
        item == .quickUnlockKey(accountID: item.accountID)
    }

    private func place(_ item: KeychainItem) -> KeychainItem {
        flaw == .confusesKinds && !isUnlockKey(item) ? .secretKey(accountID: item.accountID) : item
    }

    func store(_ value: SecureBytes, for item: KeychainItem) async throws {
        var bytes = value.unprotectedCopy()
        switch flaw {
        case .cutsValues where bytes.count > 100: bytes.removeLast()
        case .dropsTrailingZeros: while bytes.count > 1, bytes.last == 0 { bytes.removeLast() }
        case .keepsTheFirstValue: bytes = kept[item] ?? bytes
        case .storesWithoutAPasscode:
            kept[item] = bytes
            do { return try keychain.store(value, for: item) } catch { return }
        case .neverStoresAgain where hasBeenRefused: return
        case .staysBoundToTheFirstEnrolment where isUnlockKey(item) && kept[item] != nil: return
        case .keepsTheFirstUnlockKey where isUnlockKey(item) && device.contents[item] != nil: return
        case .storesOneUnlockKey where isUnlockKey(item):
            for other in device.contents.keys where isUnlockKey(other) { keychain.delete(other) }
        case .neverStoresTheUnlockKeyAgain where isUnlockKey(item) && deleted.contains(item): return
        case .deletesBeforeStoring where kept[item] != nil:
            // Until a reader has met the gap, so that the test turns on no timing.
            keychain.delete(item)
            deletedBeforeStoring = item
            await withCheckedContinuation { waitingForARead.append($0) }
            deletedBeforeStoring = nil
        default: break
        }
        do {
            try keychain.store(SecureBytes(copying: bytes), for: place(item))
        } catch {
            hasBeenRefused = true
            throw error
        }
        kept[item] = bytes
    }

    func replace(_ value: SecureBytes, for item: KeychainItem) async throws -> Bool {
        switch flaw {
        case .replacesTheUnlockKey where isUnlockKey(item): return false
        case .replaceWritesNothing: return device.contents[item] != nil
        case .replaceAlwaysTrue:
            _ = try keychain.replace(value, for: item)
            return true
        case .replaceAlwaysFalse:
            _ = try keychain.replace(value, for: item)
            return false
        case .replaceAdds:
            let isThere = try keychain.replace(value, for: item)
            if !isThere { try keychain.store(value, for: item) }
            return isThere
        case .replacesForEveryAccount:
            for other in device.contents.keys where sameKind(other, item) {
                _ = try keychain.replace(value, for: other)
            }
            return try keychain.replace(value, for: item)
        default: return try keychain.replace(value, for: place(item))
        }
    }

    private func sameKind(_ one: KeychainItem, _ other: KeychainItem) -> Bool {
        KeychainItem.all(accountID: one.accountID).firstIndex(of: one)
            == KeychainItem.all(accountID: other.accountID).firstIndex(of: other)
    }

    func read(_ item: KeychainItem, prompt: String) async throws -> SecureBytes? {
        if item == deletedBeforeStoring {
            for waiter in waitingForARead { waiter.resume() }
            waitingForARead = []
        }
        func stored() -> SecureBytes? { kept[item].map { SecureBytes(copying: $0) } }
        switch flaw {
        case .answersEmptyForMissing: return try keychain.read(item, prompt: prompt) ?? SecureBytes(copying: [])
        case .readsNothingWithAReason where !prompt.isEmpty: return nil
        case .keepsTheUnlockKeyToItself where isUnlockKey(item): throw KeychainError.authenticationFailed
        case .releasesToAnyone where isUnlockKey(item): return try keychain.read(item, person: .isRecognised)
        case .releasesOnACancel, .takesACancelForAFailure:
            do { return try keychain.read(item, prompt: prompt) } catch KeychainError.userCancelled {
                guard flaw == .releasesOnACancel else { throw KeychainError.authenticationFailed }
                return stored()
            }
        case .promptsForEveryItem where !isUnlockKey(item):
            _ = try keychain.read(.quickUnlockKey(accountID: item.accountID), prompt: prompt)
            return try keychain.read(item, prompt: prompt)
        case .outlivesTheEnrolment where isUnlockKey(item): return try keychain.read(item, prompt: prompt) ?? stored()
        case .outlivesTheSecondEnrolment where isUnlockKey(item) && device.enrolment == .enrolled(domainState: [3]):
            return try keychain.read(item, prompt: prompt) ?? stored()
        case .losesEverythingAtEnrolment where device.enrolment == .enrolled(domainState: [2]): return nil
        case .staysBoundToTheFirstEnrolment: return try keychain.read(item, prompt: prompt)
        case .readsWhileLocked, .isAbsentWhileLocked:
            do { return try keychain.read(item, prompt: prompt) } catch KeychainError.interactionNotAllowed {
                return flaw == .readsWhileLocked ? stored() : nil
            }
        case .losesItemsWhenLocked:
            do { return try keychain.read(item, prompt: prompt) } catch KeychainError.interactionNotAllowed {
                keychain.delete(item)
                throw KeychainError.interactionNotAllowed
            }
        case .keepsItemsWithoutAPasscode: return try keychain.read(item, prompt: prompt) ?? stored()
        case .hidesItemsWithoutAPasscode:
            // Gone while nothing can be stored, and there again after.
            guard let bytes = try keychain.read(item, prompt: prompt) else { return hasBeenRefused ? stored() : nil }
            return bytes
        default: return try keychain.read(place(item), prompt: prompt)
        }
    }

    func delete(_ item: KeychainItem) async throws {
        deleted.insert(item)
        if flaw == .deletesNothing || flaw == .keepsTheUnlockKey && isUnlockKey(item) { return }
        if flaw == .deletesEveryUnlockKey, isUnlockKey(item) {
            for other in device.contents.keys where isUnlockKey(other) { keychain.delete(other) }
        }
        if flaw == .deletesEveryAccounts {
            for other in device.contents.keys where sameKind(other, item) { keychain.delete(other) }
        }
        kept[item] = nil
        keychain.delete(place(item))
    }
}
