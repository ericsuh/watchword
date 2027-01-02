import Foundation
import SecureMemory
import WatchwordKit

/// The `KeychainStore` contract (docs/02-architecture.md §6; ADR 0012, D2 and D4): what the session relies on of the
/// Keychain. Each check returns what it found wrong. `mise-tasks/test/contract-runs.txt` lists every implementation and
/// where it runs: the real Keychain only in a signed process, from `Apps/KeychainContractTests/`, into which this file
/// is compiled a second time (`ContractDeclaration.swift` says what that asks of it).
///
/// Left unstated, because neither Apple's documentation nor the adapter shows it: what a write does while the device is
/// locked, what storing the Local Unlock Key does with no biometrics enrolled, what an item with no bytes is, which
/// status a store is refused with, and whether an enrolment put back as it was revives a Local Unlock Key.
public enum KeychainStoreContract {
    public static let port = "KeychainStore"

    /// One Keychain, and two handles on it: the app's and the AutoFill extension's.
    public struct Subject<Keychain: KeychainStore>: Sendable {
        public let keychain: Keychain
        public let second: any KeychainStore

        public init(_ keychain: Keychain, second: any KeychainStore) {
            self.keychain = keychain
            self.second = second
        }

        var handles: [any KeychainStore] { [keychain, second] }
    }

    public typealias Factory<Keychain: KeychainStore> = () async throws -> Subject<Keychain>

    /// What the person in front of the device does when the biometric prompt goes up.
    public enum Person: Sendable {
        case isRecognised
        case isNotRecognised
        case cancels
    }

    /// A Keychain on a device whose states a test can set.
    public struct Device<Keychain: KeychainStore>: Sendable {
        public let keychain: Keychain
        let person: @Sendable (Person) async -> Void
        let enrol: @Sendable (_ enrolment: UInt8) async -> Void
        let setLocked: @Sendable (Bool) async -> Void
        let setPasscode: @Sendable (Bool) async -> Void
        let restored: @Sendable () async -> any KeychainStore

        /// - Parameters:
        ///   - enrol: Makes the biometric enrolment the one of this number: the same number is the same enrolment.
        ///   - restored: The Keychain of another device that a backup of this one was restored onto.
        public init(
            _ keychain: Keychain, person: @escaping @Sendable (Person) async -> Void,
            enrol: @escaping @Sendable (_ enrolment: UInt8) async -> Void,
            setLocked: @escaping @Sendable (Bool) async -> Void,
            setPasscode: @escaping @Sendable (Bool) async -> Void,
            restored: @escaping @Sendable () async -> any KeychainStore
        ) {
            self.keychain = keychain
            self.person = person
            self.enrol = enrol
            self.setLocked = setLocked
            self.setPasscode = setPasscode
            self.restored = restored
        }
    }

    /// The obligations that need a person or a state of the device, by their functions' names.
    public enum DeviceObligation: String, CaseIterable, Sendable {
        case releasesTheUnlockKeyToThePersonAlone
        case keepsTheUnlockKeyOfEachAccount
        case bindsTheUnlockKeyToTheEnrolment
        case refusesReadsWhileLocked
        case keepsNothingWithoutAPasscode
        case staysOnTheDevice
    }

    /// How a run answers one of them.
    public enum OnADevice<Keychain: KeychainStore> {
        case checked(() async throws -> Device<Keychain>)
        /// It is not checked in this run, which declares why.
        case declared(ContractDeclaration.Kind)
    }

    /// The run of the contract over one Keychain, with the lines that say it ran and what it declares.
    public static func violations<Keychain: KeychainStore>(
        onADevice answer: (DeviceObligation) -> OnADevice<Keychain>, _ make: Factory<Keychain>
    ) async throws -> [String] {
        try ContractRun.began(port, by: Keychain.self)
        for obligation in DeviceObligation.allCases {
            guard case .declared(let kind) = answer(obligation) else { continue }
            try ContractDeclaration(
                port: port, implementation: Keychain.self, obligation: obligation.rawValue, kind: kind
            ).write()
        }
        return try await findings(onADevice: answer, make)
    }

    /// `violations` without the lines, for a test of the contract itself.
    public static func findings<Keychain: KeychainStore>(
        onADevice answer: (DeviceObligation) -> OnADevice<Keychain>, _ make: Factory<Keychain>
    ) async throws -> [String] {
        var found: [String] = []
        found += try await readsBackWhatWasStored(try await make())
        found += try await keepsItemsApart(try await make())
        found += try await replacesOnlyWhatIsThere(try await make())
        found += try await refusesToReplaceTheUnlockKey(try await make())
        found += try await isNeverAbsentWhileStoredAgain(try await make())
        for obligation in DeviceObligation.allCases {
            guard case .checked(let device) = answer(obligation) else { continue }
            switch obligation {
            case .releasesTheUnlockKeyToThePersonAlone:
                found += try await releasesTheUnlockKeyToThePersonAlone(try await device())
            case .keepsTheUnlockKeyOfEachAccount:
                found += try await keepsTheUnlockKeyOfEachAccount(try await device())
            case .bindsTheUnlockKeyToTheEnrolment:
                found += try await bindsTheUnlockKeyToTheEnrolment(try await device())
            case .refusesReadsWhileLocked:
                found += try await refusesReadsWhileLocked(try await device())
            case .keepsNothingWithoutAPasscode:
                found += try await keepsNothingWithoutAPasscode(try await device())
            case .staysOnTheDevice:
                found += try await staysOnTheDevice(try await device())
            }
        }
        return found
    }

    // MARK: What any process can check

    /// Every byte, whatever was there before, through either handle and with a prompt's reason or none. An item that
    /// was never stored, or was deleted, is `nil` and no error, and deleting it again is none either.
    public static func readsBackWhatWasStored<Keychain: KeychainStore>(
        _ subject: Subject<Keychain>
    ) async throws -> [String] {
        var found: [String] = []
        let values: [[UInt8]] = [
            [0], Array(repeating: 0xFF, count: 32), (0..<48).map { $0 } + [0, 0],
            (0..<4096).map { UInt8(truncatingIfNeeded: $0 &* 31) }, [7],
        ]
        for item in unprompted(UUID()) {
            for handle in subject.handles where try await bytes(item, handle) != nil {
                found.append("an item never stored is there")
            }
            for (index, value) in values.enumerated() {
                try await subject.handles[index % 2].store(SecureBytes(copying: value), for: item)
                for handle in subject.handles {
                    for prompt in ["", "a reason"] {
                        let stored = try await handle.read(item, prompt: prompt)?.unprotectedCopy()
                        if stored != value {
                            found.append("\(value.count) bytes stored were read as \(stored?.count ?? 0)")
                        }
                    }
                }
            }
        }
        for item in KeychainItem.all(accountID: UUID()) {
            for handle in subject.handles { try await handle.delete(item) }
        }
        for item in unprompted(UUID()) {
            try await subject.keychain.store(SecureBytes(copying: [1]), for: item)
            try await subject.second.delete(item)
            for handle in subject.handles where try await bytes(item, handle) != nil {
                found.append("an item deleted is still there")
            }
        }
        return found
    }

    /// An item is one kind's and one account's: writing or deleting it changes no other.
    public static func keepsItemsApart<Keychain: KeychainStore>(
        _ subject: Subject<Keychain>
    ) async throws -> [String] {
        let items = [UUID(), UUID()].flatMap(unprompted)
        var expected: [KeychainItem: [UInt8]] = [:]
        var found: [String] = []
        func compare(after change: String) async throws {
            for item in items where try await bytes(item, subject.second) != expected[item] {
                found.append("\(change) an item changed another")
            }
        }
        for (index, item) in items.enumerated() {
            expected[item] = [UInt8(index)]
            try await subject.keychain.store(SecureBytes(copying: [UInt8(index)]), for: item)
        }
        try await compare(after: "storing")
        for item in items {
            expected[item] = [0xAA]
            _ = try await subject.keychain.replace(SecureBytes(copying: [0xAA]), for: item)
            try await compare(after: "replacing")
            expected[item] = nil
            try await subject.keychain.delete(item)
            try await compare(after: "deleting")
        }
        return found
    }

    /// The attempt count is written this way, so that it cannot bring back a quick unlock turned off since it was read
    /// (docs/02-architecture.md §10).
    public static func replacesOnlyWhatIsThere<Keychain: KeychainStore>(
        _ subject: Subject<Keychain>
    ) async throws -> [String] {
        var found: [String] = []
        for item in unprompted(UUID()) {
            if try await subject.keychain.replace(SecureBytes(copying: [1]), for: item) {
                found.append("replacing an item that is not there answered that it was")
            }
            if try await bytes(item, subject.second) != nil { found.append("replacing an item added it") }
            try await subject.second.store(SecureBytes(copying: [1]), for: item)
            if try await !subject.keychain.replace(SecureBytes(copying: [2, 3]), for: item) {
                found.append("replacing an item that is there answered that it was not")
            }
            if try await bytes(item, subject.second) != [2, 3] { found.append("replacing an item did not write it") }
            try await subject.second.delete(item)
            if try await subject.keychain.replace(SecureBytes(copying: [4]), for: item) {
                found.append("replacing an item deleted since answered that it was there")
            }
        }
        return found
    }

    /// A replaced item keeps the access control it was added with, which for this one belongs to an enrolment.
    public static func refusesToReplaceTheUnlockKey<Keychain: KeychainStore>(
        _ subject: Subject<Keychain>
    ) async throws -> [String] {
        do {
            _ = try await subject.keychain.replace(
                SecureBytes(copying: [1]), for: .quickUnlockKey(accountID: UUID()))
            return ["the Local Unlock Key was taken for a replacement"]
        } catch is KeychainError {
            return []
        }
    }

    /// An absent item means something (no registry anchor, no quick unlock), and the other process may ask at any
    /// moment. The reader here is another task and, in the signed host as elsewhere, not another process.
    public static func isNeverAbsentWhileStoredAgain<Keychain: KeychainStore>(
        _ subject: Subject<Keychain>
    ) async throws -> [String] {
        let item = KeychainItem.deviceRegistryAnchor(accountID: UUID())
        try await subject.keychain.store(SecureBytes(copying: [0]), for: item)
        let (reading, started) = AsyncStream<Void>.makeStream()
        let second = subject.second
        let reader = Task.detached {
            defer { started.finish() }
            var absences = 0
            repeat {
                if try await second.read(item, prompt: "") == nil { absences += 1 }
                started.finish()
                // A Keychain that never suspends would otherwise keep this thread from everyone else.
                await Task.yield()
            } while !Task.isCancelled
            return absences
        }
        for await _ in reading {}
        for value in UInt8(1)...200 { try await subject.keychain.store(SecureBytes(copying: [value]), for: item) }
        reader.cancel()
        var found: [String] = []
        if try await reader.value > 0 { found.append("an item was absent while it was stored again") }
        if try await bytes(item, second) != [200] { found.append("an item stored again is not the last one stored") }
        return found
    }

    // MARK: What takes a person, or a state of the device

    /// The Local Unlock Key's bytes are the only sign of a successful prompt there is, so nobody else gets them. A
    /// failure or a cancel is its own error and costs the item nothing; no other item asks anybody.
    public static func releasesTheUnlockKeyToThePersonAlone<Keychain: KeychainStore>(
        _ device: Device<Keychain>
    ) async throws -> [String] {
        let account = UUID()
        let unlockKey = KeychainItem.quickUnlockKey(accountID: account)
        try await storeEvery(account, in: device.keychain)
        var found: [String] = []
        for person in [Person.isRecognised, .isNotRecognised, .cancels, .isRecognised] {
            await device.person(person)
            let expected: KeychainError? =
                switch person {
                case .isRecognised: nil
                case .isNotRecognised: .authenticationFailed
                case .cancels: .userCancelled
                }
            let answer = await reading(unlockKey, in: device.keychain)
            if expected == nil, answer != .success([1]) {
                found.append("the Local Unlock Key was not released to the person")
            }
            if let expected, answer != .failure(expected) {
                found.append("a prompt that \(person) ended in something else: \(answer)")
            }
            for item in unprompted(account) where await reading(item, in: device.keychain) != .success([1]) {
                found.append("an item other than the Local Unlock Key waited for a person")
            }
        }
        return found
    }

    /// What the other checks say of an item, for the one that takes a person to read: stored again it is the new one,
    /// deleted it is gone, and neither touches another account's.
    public static func keepsTheUnlockKeyOfEachAccount<Keychain: KeychainStore>(
        _ device: Device<Keychain>
    ) async throws -> [String] {
        let one = KeychainItem.quickUnlockKey(accountID: UUID())
        let other = KeychainItem.quickUnlockKey(accountID: UUID())
        var found: [String] = []
        func compare(_ expected: [UInt8]?, _ finding: String) async {
            if await reading(one, in: device.keychain) != .success(expected) { found.append(finding) }
            if await reading(other, in: device.keychain) != .success([9]) {
                found.append("another account's Local Unlock Key was changed")
            }
        }
        await device.person(.isRecognised)
        try await device.keychain.store(SecureBytes(copying: [1]), for: one)
        try await device.keychain.store(SecureBytes(copying: [9]), for: other)
        await compare([1], "the Local Unlock Key stored was not read")
        try await device.keychain.store(SecureBytes(copying: [2, 3]), for: one)
        await compare([2, 3], "the Local Unlock Key stored again is the old one")
        for _ in 0..<2 {
            try await device.keychain.delete(one)
            await compare(nil, "the Local Unlock Key deleted is still there")
        }
        try await device.keychain.store(SecureBytes(copying: [4]), for: one)
        await compare([4], "the Local Unlock Key could not be stored after it was deleted")
        return found
    }

    /// A change of enrolment takes the Local Unlock Key from everyone, and no other item from anyone (PRD F5.3); one
    /// stored since belongs to the enrolment of its day. It may be gone or refused, which Apple does not say: the
    /// session takes the first for a change of enrolment and the second for a failed attempt, and opens on neither.
    /// This is about biometrics alone: on a Mac a paired Apple Watch releases the key too (docs/02-architecture.md
    /// §10).
    public static func bindsTheUnlockKeyToTheEnrolment<Keychain: KeychainStore>(
        _ device: Device<Keychain>
    ) async throws -> [String] {
        let account = UUID()
        let unlockKey = KeychainItem.quickUnlockKey(accountID: account)
        var found: [String] = []
        await device.person(.isRecognised)
        await device.enrol(1)
        try await storeEvery(account, in: device.keychain)
        await device.enrol(2)
        if await !isInvalidated(unlockKey, in: device.keychain) {
            found.append("the Local Unlock Key outlived its enrolment")
        }
        for item in unprompted(account) where await reading(item, in: device.keychain) != .success([1]) {
            found.append("a change of enrolment took another item")
        }
        try await device.keychain.store(SecureBytes(copying: [2]), for: unlockKey)
        if await reading(unlockKey, in: device.keychain) != .success([2]) {
            found.append("the Local Unlock Key could not be stored again under the new enrolment")
        }
        await device.enrol(3)
        if await !isInvalidated(unlockKey, in: device.keychain) {
            found.append("the Local Unlock Key stored again outlived its enrolment")
        }
        return found
    }

    /// While the device is locked an item that is there is refused, never absent: absent is taken for "never set up".
    /// It is there again after.
    public static func refusesReadsWhileLocked<Keychain: KeychainStore>(
        _ device: Device<Keychain>
    ) async throws -> [String] {
        let account = UUID()
        await device.person(.isRecognised)
        try await storeEvery(account, in: device.keychain)
        var found: [String] = []
        await device.setLocked(true)
        for item in KeychainItem.all(accountID: account)
        where await reading(item, in: device.keychain) != .failure(.interactionNotAllowed) {
            found.append("a locked device did not refuse an item")
        }
        await device.setLocked(false)
        for item in KeychainItem.all(accountID: account)
        where await reading(item, in: device.keychain) != .success([1]) {
            found.append("an item was not there once the device was unlocked")
        }
        return found
    }

    /// Turning the passcode off takes every item, and nothing is stored until there is one again
    /// (developer.apple.com/documentation/security/ksecattraccessiblewhenpasscodesetthisdeviceonly).
    public static func keepsNothingWithoutAPasscode<Keychain: KeychainStore>(
        _ device: Device<Keychain>
    ) async throws -> [String] {
        let account = UUID()
        await device.person(.isRecognised)
        try await storeEvery(account, in: device.keychain)
        var found: [String] = []
        await device.setPasscode(false)
        for item in KeychainItem.all(accountID: account) {
            if await reading(item, in: device.keychain) != .success(nil) {
                found.append("an item outlived the passcode")
            }
            do {
                try await device.keychain.store(SecureBytes(copying: [2]), for: item)
                found.append("an item was stored without a passcode")
            } catch is KeychainError {}
        }
        await device.setPasscode(true)
        for item in KeychainItem.all(accountID: account)
        where await reading(item, in: device.keychain) != .success(nil) {
            found.append("a new passcode brought an item back")
        }
        try await storeEvery(account, in: device.keychain)
        for item in KeychainItem.all(accountID: account)
        where await reading(item, in: device.keychain) != .success([1]) {
            found.append("nothing could be stored once there was a passcode")
        }
        return found
    }

    /// A backup restored onto another device brings none of the items (ADR 0004).
    public static func staysOnTheDevice<Keychain: KeychainStore>(_ device: Device<Keychain>) async throws -> [String] {
        let account = UUID()
        await device.person(.isRecognised)
        try await storeEvery(account, in: device.keychain)
        let restored = await device.restored()
        var found: [String] = []
        for item in KeychainItem.all(accountID: account) {
            if await reading(item, in: restored) != .success(nil) { found.append("an item went to another device") }
            if await reading(item, in: device.keychain) != .success([1]) {
                found.append("a backup took an item from its device")
            }
        }
        return found
    }

    // MARK: Helpers

    /// Every item of an account but the Local Unlock Key, which a process with nobody in front of it can neither read
    /// nor, on a device with no biometrics enrolled, be sure to store.
    static func unprompted(_ accountID: UUID) -> [KeychainItem] {
        KeychainItem.all(accountID: accountID).filter { $0 != .quickUnlockKey(accountID: accountID) }
    }

    private static func storeEvery(_ accountID: UUID, in keychain: some KeychainStore) async throws {
        for item in KeychainItem.all(accountID: accountID) {
            try await keychain.store(SecureBytes(copying: [1]), for: item)
        }
    }

    private static func bytes(_ item: KeychainItem, _ keychain: any KeychainStore) async throws -> [UInt8]? {
        try await keychain.read(item, prompt: "")?.unprotectedCopy()
    }

    private static func isInvalidated(_ item: KeychainItem, in keychain: any KeychainStore) async -> Bool {
        let answer = await reading(item, in: keychain)
        return answer == .success(nil) || answer == .failure(.authenticationFailed)
    }

    /// What a read came to. An error that is no `KeychainError` is none the port may throw.
    private static func reading(
        _ item: KeychainItem, in keychain: any KeychainStore
    ) async -> Result<[UInt8]?, KeychainError> {
        do {
            return .success(try await keychain.read(item, prompt: "a reason")?.unprotectedCopy())
        } catch {
            return .failure(error as? KeychainError ?? .unexpectedStatus(0))
        }
    }
}
