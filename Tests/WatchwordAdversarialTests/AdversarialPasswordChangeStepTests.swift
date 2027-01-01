import Foundation
import SecureMemory
import Testing
import WatchwordCrypto
import WatchwordEnvelope
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordKit

/// The two halves of a password change that the reviews found open (docs/02-architecture.md §7.8, "Changing the password
/// from Settings"): whose waiting change stands in its way, and what a commit that throws leaves.
extension AdversarialAccountTests {
    static let thiefPassword = "what the thief chose first"

    /// The change waits here, sync with it, and is the only thing that waits.
    static func waits(_ f: Fixture, sourceLocation: SourceLocation = #_sourceLocation) async throws {
        #expect(try await f.a.session.syncAll().awaitingNewPassword, sourceLocation: sourceLocation)
        #expect(try await f.a.session.isAwaitingNewPassword(), sourceLocation: sourceLocation)
    }

    /// `new` is the password now, and the only one of `retired` and `new` that opens the vault; sync goes on.
    static func changed(
        _ f: Fixture, to new: String, from retired: [String], sourceLocation: SourceLocation = #_sourceLocation
    ) async throws {
        #expect(try await !f.a.session.syncAll().awaitingNewPassword, sourceLocation: sourceLocation)
        await f.a.session.lock()
        for password in retired {
            await #expect(throws: CryptoError.authenticationFailed, sourceLocation: sourceLocation) {
                try await f.a.session.unlock(password: password)
            }
        }
        try await f.a.session.unlock(password: new)
    }

    /// The change is refused for exactly these changes of devices that do not count here, with nothing written, and
    /// made once the person has said to go on past them.
    static func changedPastTheQuestion(
        _ vault: TestVault, from current: String = TestVault.password, to new: String = newPassword,
        about changes: [ObjectDigest], sourceLocation: SourceLocation = #_sourceLocation
    ) async throws {
        let account = try await vault.store.loadAccount()
        await #expect(throws: VaultError.passwordChangesPassedOver(Set(changes)), sourceLocation: sourceLocation) {
            try await vault.session.changePassword(current: current, new: new)
        }
        #expect(try await vault.store.loadAccount() == account, sourceLocation: sourceLocation)
        try await vault.session.changePassword(current: current, new: new, passingOver: Set(changes))
    }

    // MARK: - Whose change stands

    /// Threat: the holder of a stolen device X that knows the password changes it, enrols a device C of their own with
    /// theirs and changes it again there. The person removes X and keeps the password. C counts for nothing here and is
    /// on no screen, so nothing they could do would answer C's change; if it stood, nobody could ever change this
    /// account's password from this device again. The same whether X was removed after that or before it published.
    @Test(
        "a change by a device a removed one let in does not keep the person from changing the password",
        arguments: ["removed after", "removed before"])
    func changeOfAPuppet(removed: String) async throws {
        let f = try await Self.fixture()
        // Another device counts, as one must for a change whose author nothing here names to stand: this one's is named.
        _ = try await f.enrolled(Self.deviceB)
        let stolen = try await f.enrolled(Self.deviceX)
        let first = try await Self.rogueChange(from: stolen, passwords: [Self.thiefPassword])
        let keep = RevocationPasswordChoice.keepPassword(current: TestVault.password)
        if removed == "removed before" {
            try await f.a.session.revokeDevice(Self.deviceX, password: keep)
            try await f.a.session.sync()
        }
        let kit = try await f.a.session.emergencyKit(password: TestVault.password)
        await Self.plant(first, in: f)
        let puppet = f.fresh(seed: 77)
        try await puppet.session.enrol(
            password: Self.thiefPassword, secretKey: kit.secretKey, accountID: f.accountID,
            assigningDeviceID: Self.deviceC)
        try await puppet.session.sync()
        try await puppet.session.changePassword(current: Self.thiefPassword, new: "what the thief chose next")
        try await puppet.session.sync()
        try await Self.waits(f)
        if removed == "removed after" {
            await #expect(throws: VaultError.passwordChangedOnAnotherDevice) {
                try await f.a.session.changePassword(current: TestVault.password, new: Self.newPassword)
            }
            try await f.a.session.revokeDevice(Self.deviceX, password: keep)
        }
        let state = try await f.registryView(f.a).state
        #expect(state.standing(of: Self.deviceX) == .revoked && state.standing(of: Self.deviceC) == .unknown)
        #expect(state.pendingCredentials.map(\.author) == [Self.deviceX, Self.deviceC])

        try await Self.changedPastTheQuestion(f.a, about: state.pendingCredentials.map(\.id))
        try await Self.changed(
            f, to: Self.newPassword,
            from: [TestVault.password, Self.thiefPassword, "what the thief chose next"])
    }

    /// Threat: as above, with a client of the holder's own. C's change does not name X's as the one it replaces but the
    /// credential entry this device follows, whose enrolment key the retired password yields: along `previous` nothing
    /// of a removed device's leads to it. What gives it away is that C counts for nothing here.
    @Test("nor does one that names this device's own credential as the one it replaces")
    func changeOfAPuppetFromTheHead() async throws {
        let f = try await Self.fixture()
        let stolen = try await f.enrolled(Self.deviceX)
        let head = try await f.registryView(f.a).state.credential
        let first = try await Self.rogueChange(from: stolen, passwords: [Self.thiefPassword])
        let kit = try await f.a.session.emergencyKit(password: TestVault.password)
        await Self.plant(first, in: f)
        let puppet = f.fresh(seed: 77)
        try await puppet.session.enrol(
            password: Self.thiefPassword, secretKey: kit.secretKey, accountID: f.accountID,
            assigningDeviceID: Self.deviceC)
        try await puppet.session.sync()

        let account = try #require(await puppet.session.account)
        let keys = try #require(await puppet.session.keys)
        let retired = EnrolmentKey.derive(
            from: try #require(await stolen.session.keys).accountUnlockKey, accountID: f.accountID)
        var generator = SeededGenerator(seed: 4242)
        let chosen = EnrolmentKey.derive(from: EncryptionKey.generate(using: &generator), accountID: f.accountID)
        let entry = try await puppet.session.signedRegistryEntry(
            parents: try await f.registryView(puppet).state.heads, author: .device(Self.deviceC),
            body: .credential(
                generation: head.generation + 1, enrolmentKey: try chosen.publicKey(), previous: head.id),
            account: account, keyset: keys.keyset, previousCredential: retired)
        await f.plant(entry)
        try await Self.waits(f)
        try await f.a.session.revokeDevice(
            Self.deviceX, password: .keepPassword(current: TestVault.password))
        let listed = try await f.registryView(f.a).state.pendingCredentials
        #expect(listed.contains { $0.id == entry.id && $0.previous == head.id }, "the change is not listed")

        try await Self.changedPastTheQuestion(f.a, about: listed.map(\.id))
        try await Self.changed(f, to: Self.newPassword, from: [TestVault.password, Self.thiefPassword])
    }

    /// Threat: a change of the person's own taken for a stranger's because of the one that follows it. They changed the
    /// password on B, set C up with it and changed it again there; here, not told of either password, C counts for
    /// nothing. B does, and its change stands until the person has answered it. Removing B with a new password is one
    /// answer, always open to who did not make the change.
    @Test("a genuine change stands, though the newest one is by a device this one does not know")
    func genuineChangeUnderAnUnknownOne() async throws {
        let f = try await Self.fixture()
        let b = try await f.enrolled(Self.deviceB)
        try await b.session.changePassword(current: TestVault.password, new: "changed on the second one")
        try await b.session.sync()
        let c = try await b.enrolledDevice(
            deviceID: Self.deviceC, over: f.transport, password: "changed on the second one")
        try await c.session.unlock(password: "changed on the second one")
        try await c.session.changePassword(current: "changed on the second one", new: "changed on the third one")
        try await c.session.sync()
        try await Self.waits(f)
        let state = try await f.registryView(f.a).state
        #expect(state.standing(of: Self.deviceB) == .active && state.standing(of: Self.deviceC) == .unknown)
        #expect(state.pendingCredentials.map(\.author) == [Self.deviceB, Self.deviceC])
        await #expect(throws: VaultError.passwordChangedOnAnotherDevice) {
            try await f.a.session.changePassword(current: TestVault.password, new: Self.newPassword)
        }
        #expect(try await f.registryView(f.a).state.credential.generation == 0)

        try await f.a.session.revokeDevice(
            Self.deviceB, password: .change(current: TestVault.password, new: Self.newPassword))
        try await Self.changed(
            f, to: Self.newPassword,
            from: [TestVault.password, "changed on the second one", "changed on the third one"])
    }

    /// Threat: A8 deletes the entry of a change the Keychain's anchor remembers (Z3), or the file lost it. While another
    /// device counts here the change may be the person's, and stands. With none left it can only be a removed or an
    /// unknown device's, and a one-device account whose file and storage lost that entry must not be held for good.
    @Test("a remembered change whose entry is gone stands while another device counts here, and not with none")
    func rememberedChangeWithoutItsEntry() async throws {
        let f = try await Self.fixture()
        let stolen = try await f.enrolled(Self.deviceX)
        _ = try await f.enrolled(Self.deviceB)
        let rogue = try await Self.rogueChange(from: stolen, passwords: [Self.thiefPassword])
        await Self.plant(rogue, in: f)
        try await Self.waits(f)
        try await f.a.session.revokeDevice(
            Self.deviceX, password: .keepPassword(current: TestVault.password))
        let change = rogue.credentials[0]
        let account = try #require(await f.a.session.account)
        try await f.a.store.commit(StoreChange(deletions: [VaultSession.registryRow(change, account: account).key]))
        #expect(try await f.registryView(f.a).state.pendingCredentials.isEmpty)
        #expect(await f.a.session.readAnchor(f.accountID)?.pending == [change.id])
        await #expect(throws: VaultError.passwordChangedOnAnotherDevice) {
            try await f.a.session.changePassword(current: TestVault.password, new: Self.newPassword)
        }
        try await f.a.session.revokeDevice(
            Self.deviceB, password: .keepPassword(current: TestVault.password))
        try await Self.changedPastTheQuestion(f.a, about: [change.id])
        await f.a.session.lock()
        try await f.a.session.unlock(password: Self.newPassword)
        #expect(try await !f.a.session.isAwaitingNewPassword())
    }

    /// The limit §7.8 records, so that what the person is told of their other devices stays true: they removed B on C
    /// with the password kept, and then followed B's change there. This device's change does not wait for a removed
    /// device's once they went on past the question, and C is then on another branch: it never asks for this one's
    /// password. The sheet says what to do with a device that does not take the new password: remove it and set it up
    /// again, which works.
    @Test("a device that follows a removed one's change does not ask for this one's, and can be set up again")
    func followedOnAnotherDevice() async throws {
        let f = try await Self.fixture()
        let b = try await f.enrolled(Self.deviceB)
        let c = try await f.enrolled(Self.deviceC)
        try await b.session.changePassword(current: TestVault.password, new: "changed on the second one")
        try await b.session.sync()
        try await c.session.revokeDevice(
            Self.deviceB, password: .keepPassword(current: TestVault.password))
        try await c.session.syncAll()
        await c.session.lock()
        try await c.session.unlock(password: "changed on the second one")
        try await c.session.syncAll()

        try await f.a.session.syncAll()
        let state = try await f.registryView(f.a).state
        #expect(state.standing(of: Self.deviceB) == .revoked)
        try await Self.changedPastTheQuestion(f.a, about: state.pendingCredentials.map(\.id))
        try await f.a.session.syncAll()
        try await c.session.syncAll()
        #expect(try await !c.session.isAwaitingNewPassword())
        await c.session.lock()
        await #expect(throws: CryptoError.authenticationFailed) {
            try await c.session.unlock(password: Self.newPassword)
        }
        try await c.session.unlock(password: "changed on the second one")

        try await f.a.session.revokeDevice(
            Self.deviceC, password: .keepPassword(current: Self.newPassword))
        try await f.a.session.syncAll()
        let again = try await f.a.enrolledDevice(over: f.transport, seed: 991, password: Self.newPassword)
        try await again.session.unlock(password: Self.newPassword)
        #expect(try await !again.session.syncAll().awaitingNewPassword)
    }

    /// Threat: the header of a removed device's change planted in the file as this device's own, one generation ahead of
    /// the anchor (Z9), and the person changes their password from there. The change itself does not stand, its author
    /// being removed; the row does, and nothing is derived over it: a change made on top would adopt the adversary's
    /// branch by the back door.
    @Test("a header planted ahead of the anchor refuses a change of the password")
    func changeOverAPlantedHeader() async throws {
        let f = try await Self.fixture()
        let laptop = try await f.enrolled(Self.deviceB)
        let lost = try await f.enrolled(Self.deviceX)
        let rogue = try await Self.rogueChange(from: lost, passwords: [TestVault.password])
        try await f.a.session.revokeDevice(
            Self.deviceX, password: .keepPassword(current: TestVault.password))
        try await f.a.session.sync()
        try await laptop.session.syncAll()
        await laptop.session.lock()
        try await Self.plantOwnHeader(rogue.headers[0], entries: rogue.entries, in: laptop)
        let relaunched = laptop.relaunched()
        try await relaunched.session.unlock(password: TestVault.password, ignoringPasswordChange: true)
        let anchor = try #require(await relaunched.session.readAnchor(f.accountID))
        #expect(anchor.generation == 0 && anchor.intent == nil)
        #expect(try await f.registryView(relaunched).state.standing(of: Self.deviceX) == .revoked)
        await #expect(throws: VaultError.passwordChangedOnAnotherDevice) {
            try await relaunched.session.changePassword(current: TestVault.password, new: Self.newPassword)
        }
        #expect(await relaunched.session.readAnchor(f.accountID) == anchor)
    }

    // MARK: - A commit that throws

    /// A device over a store a test can make fail, syncing over `f.transport` and enrolled as B.
    static func hooked(_ f: Fixture) async throws -> (device: TestVault, store: HookedRecordStore) {
        let store = HookedRecordStore()
        let device = TestVault(
            store: store, sync: SyncSettings(state: InMemorySyncStateStore(), transport: f.transport), seed: 41,
            deviceName: "Second device")
        let kit = try await f.a.session.emergencyKit(password: TestVault.password)
        try await device.session.enrol(
            password: TestVault.password, secretKey: kit.secretKey, accountID: f.accountID,
            assigningDeviceID: Self.deviceB)
        try await device.session.sync()
        try await f.a.session.sync()
        return (device, store)
    }

    enum OwnStep: String, CaseIterable, Sendable { case change, removal, adoption, following }

    /// Threat: the database takes a step and loses its answer (an I/O error at the end of the commit). Were the intent
    /// taken back on that error, the row would stand ahead of the anchor with nothing naming it: the old password opens
    /// nothing, the new one is refused as another device's, sync waits, and nothing the person can do ends it. What the
    /// file holds decides instead. The step was made, and is said to be; where the file cannot be read either, that is
    /// said, and the new password opens this device, here and after a relaunch.
    @Test(
        "a step whose commit was made and reported as failed is made, for every step of this device's own",
        arguments: OwnStep.allCases, [false, true])
    func commitThatLandsAndThrows(step: OwnStep, unreadable: Bool) async throws {
        let f = try await Self.fixture()
        let (device, store) = try await Self.hooked(f)
        let session = device.session
        if step == .removal { _ = try await f.enrolled(Self.deviceX) }
        try await session.sync()
        if step == .adoption || step == .following {
            try await f.a.session.changePassword(current: TestVault.password, new: Self.newPassword)
            try await f.a.session.sync()
            try await session.syncAll()
        }
        if step == .adoption { await session.lock() }
        let author = try #require(await f.a.session.account?.deviceID)
        await store.landAndFailNextAccountCommit(refusingReads: unreadable)
        let result: Result<Void, any Error>
        do {
            switch step {
            case .change: try await session.changePassword(current: TestVault.password, new: Self.newPassword)
            case .removal:
                try await session.revokeDevice(
                    Self.deviceX, password: .change(current: TestVault.password, new: Self.newPassword))
            case .adoption: try await session.unlock(password: Self.newPassword)
            case .following:
                try await session.followPasswordChange(
                    by: author, current: TestVault.password, password: Self.newPassword)
            }
            result = .success(())
        } catch {
            result = .failure(error)
        }
        await store.allowReads()
        if unreadable {
            #expect(throws: RecordStoreError.checkpointIncomplete) { try result.get() }
            #expect(await session.readAnchor(f.accountID)?.intent != nil, "the row ahead has nothing naming it")
        } else {
            try result.get()
            #expect(await session.readAnchor(f.accountID)?.intent == nil)
        }
        // In this session, which had read the account before, and in the next.
        for vault in [device, device.relaunched()] {
            await vault.session.lock()
            await #expect(throws: CryptoError.authenticationFailed) {
                try await vault.session.unlock(password: TestVault.password)
            }
            try await vault.session.unlock(password: Self.newPassword)
            #expect(try await !vault.session.syncAll().awaitingNewPassword, "sync waits for a change it has")
            let state = try await f.registryView(vault).state
            #expect(state.credential.generation == 1 && state.pendingCredentials.isEmpty)
            if step == .removal { #expect(state.standing(of: Self.deviceX) == .revoked) }
        }
    }

    /// Threat: none of an adversary's own; a sync, or the Devices screen, asks what this device follows while its own
    /// step is being written. The row from before is still there. Were the intent dropped then as one never carried out,
    /// an app that died in the next moment would leave the row ahead with nothing naming it. Whoever reads meanwhile
    /// answers from before and leaves it, and whoever writes the anchor carries it. A second step is refused, for its
    /// intent would take the first one's place.
    @Test("a reader that meets a step being written leaves its intent, and a second step does not begin")
    func readDuringTheCommit() async throws {
        let f = try await Self.fixture()
        let (device, store) = try await Self.hooked(f)
        let session = device.session
        let record = try #require(await session.account)
        let before = try #require(await session.readAnchor(f.accountID))
        let written = LockedValue(0)
        await store.beforeNextAccountCommit {
            await device.keychain.onStore { _ in written.withLock { $0 += 1 } }
            #expect(await session.trustedAnchor(record) == before)
            #expect(await !session.passwordChangePending(record))
            await device.keychain.onStore(nil)
            #expect(written.withLock { $0 } == 0, "a reader wrote over the step")
            #expect(await session.readAnchor(f.accountID)?.intent != nil, "dropped by a reader")
            // Written by a sync that had read the anchor before the intent was there.
            try? await session.writeAnchor(before, accountID: f.accountID)
            #expect(await session.readAnchor(f.accountID)?.intent != nil, "lost to a writer")
            let named = await session.readAnchor(f.accountID)
            let row = StoredRecord(
                recordID: UUID(), kind: .accountHeader, vaultID: f.accountID, keyID: UUID(), version: 1,
                deviceID: Self.deviceB, envelope: [1])
            await #expect(throws: RecordStoreError.accountVersionConflict) {
                try await session.commitOwnStep(
                    StoreChange(), credential: before.credential, header: row, account: record)
            }
            #expect(await session.readAnchor(f.accountID) == named)
        }
        try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        let after = try #require(await session.readAnchor(f.accountID))
        #expect(after.intent == nil && after.generation == 1)

        // Nothing of the step is left in the session, whichever way it ended.
        await store.failNextAccountCommit()
        await #expect(throws: RecordStoreError.checkpointIncomplete) {
            try await session.changePassword(current: Self.newPassword, new: "a third password")
        }
        #expect(await session.readAnchor(f.accountID) == after)
        try await session.changePassword(current: Self.newPassword, new: "a third password")
    }

    /// Threat: as above, with the answer to the reader's question on its way for longer than the step takes. What it
    /// read is from before the step, and written now it would take the place of the anchor the step wrote. The same for
    /// a sync that pins a view it made before.
    @Test("what was read before a step does not replace the anchor the step wrote")
    func readFromBeforeTheStep() async throws {
        let f = try await Self.fixture()
        let (device, store) = try await Self.hooked(f)
        let session = device.session
        let record = try #require(await session.account)
        let before = try #require(await session.readAnchor(f.accountID))
        let old = try await f.registryView(device)
        let (reading, readingBegan) = AsyncStream.makeStream(of: Void.self)
        let (stepped, stepEnded) = AsyncStream.makeStream(of: Void.self)
        let reader = LockedValue<Task<RegistryAnchor?, Never>?>(nil)
        await store.beforeNextAccountCommit {
            await store.afterNextHeaderRead {
                readingBegan.finish()
                for await _ in stepped {}
            }
            reader.withLock { $0 = Task { await session.trustedAnchor(record) } }
            for await _ in reading {}
        }
        try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        let after = try #require(await session.readAnchor(f.accountID))
        #expect(after.generation == 1 && after.intent == nil)
        stepEnded.finish()
        #expect(await reader.withLock { $0 }?.value == before)
        #expect(await session.readAnchor(f.accountID) == after, "the reader wrote what it had read")

        try await session.pinRegistry(old, accountID: f.accountID)
        #expect(await session.readAnchor(f.accountID) == after, "a view from before the step was pinned")
        await session.lock()
        try await device.relaunched().session.unlock(password: Self.newPassword)
    }

    /// Threat: none of an adversary's own; a step begins while the anchor still names another, which may have been
    /// carried out. Its intent would take that one's place, and the row that one wrote would be nobody's.
    @Test("no step begins while the anchor names another")
    func stepOverAnUnsettledOne() async throws {
        let f = try await Self.fixture()
        let (device, store) = try await Self.hooked(f)
        let account = try #require(await store.loadAccount())
        var anchor = try #require(await device.session.readAnchor(f.accountID))
        anchor.intent = RegistryAnchor.Intent(
            credential: ObjectDigest(hashing: [1]), header: ObjectDigest(hashing: [2]))
        await device.keychain.overwrite(.deviceRegistryAnchor(accountID: f.accountID), with: anchor.encoded())
        let row = try #require(try await store.record(VaultSession.headerKey(f.accountID)))
        await #expect(throws: RecordStoreError.accountVersionConflict) {
            try await device.session.commitOwnStep(
                StoreChange(deletions: [row.key]), credential: ObjectDigest(hashing: [3]), header: row,
                account: account)
        }
        #expect(try await store.loadAccount() == account)
        #expect(try await store.record(row.key) == row)
    }

    /// Threat: the file lost the registry entry of a step this device made and had not settled. The step is its own, and
    /// the person must not be told that another device changed their password, or remove one that did nothing.
    @Test("a step of this device's own that cannot be settled is not said to be another device's")
    func unsettledStep() async throws {
        let f = try await Self.fixture()
        let session = f.a.session
        let before = try #require(await session.readAnchor(f.accountID))
        try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        _ = try await Self.interruptedStep(f.a, before: before)
        let account = try #require(await session.account)
        let entry = try await f.registryView(f.a).state.credential.id
        let rows = try await f.a.store.records(in: f.accountID, kind: .deviceRegistry)
        let row = try #require(rows.first { ObjectDigest(hashing: $0.envelope) == entry })
        _ = try await Self.interruptedStep(f.a, before: before)
        try await f.a.store.commit(StoreChange(deletions: [row.key]))
        await session.invalidateRegistry()
        await #expect(throws: VaultError.deviceRegistryUnavailable) {
            try await session.changePassword(current: Self.newPassword, new: "a third password")
        }
        #expect(try await f.a.store.loadAccount() == account)
    }

    // MARK: - What a sync brings while the step is signed

    /// Threat: another device of the person's removes this one, or lets a new one in, and a sync brings that after this
    /// device read the registry for its change and before it wrote it. A removed device must not set the account's
    /// password, and a change that seals the registry without what this device had seen leaves the new device outside
    /// the seal, where an entry back-dated in front of it displaces it (W1).
    @Test(
        "what arrives while the change is signed refuses it: a removal of this device, and a device added",
        arguments: ["removal", "addition"])
    func registryMovesWhileSigning(brings: String) async throws {
        let f = try await Self.fixture()
        let (device, store) = try await Self.hooked(f)
        let session = device.session
        if brings == "removal" {
            try await f.a.session.revokeDevice(
                Self.deviceB, password: .keepPassword(current: TestVault.password))
            try await f.a.session.sync()
        } else {
            let added = try await f.a.enrolledDevice(deviceID: Self.deviceC, over: f.transport)
            try await added.session.unlock(password: TestVault.password)
            try await added.session.sync()
        }
        await store.onNextHeaderListing { _ = try? await session.syncAll() }
        let account = try await store.loadAccount()
        await #expect(
            throws: brings == "removal" ? VaultError.deviceRevoked : VaultError.deviceRegistryUnavailable
        ) {
            try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        }
        #expect(await store.hookRan)
        #expect(try await store.loadAccount() == account)
        if brings == "addition" {
            #expect(try await f.registryView(device).state.standing(of: Self.deviceC) == .active)
            try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        }
    }

    /// Threat: as above, for a removal that keeps the password: a device the person removed elsewhere, told of it while
    /// it signs, must not still remove another one.
    @Test("a device removed while it signs a removal does not make it")
    func removalWhileRemoved() async throws {
        let f = try await Self.fixture()
        let (device, store) = try await Self.hooked(f)
        let session = device.session
        _ = try await f.enrolled(Self.deviceX)
        try await session.sync()
        try await f.a.session.revokeDevice(Self.deviceB, password: .keepPassword(current: TestVault.password))
        try await f.a.session.sync()
        // The first read of this device's own key once the password was checked is the signature's.
        let isArmed = LockedValue(false)
        await session.setDerivedKeyProbe { _, _ in isArmed.withLock { $0 = true } }
        await device.keychain.onRead { item in
            guard case .deviceSigningKey = item,
                isArmed.withLock({ armed in
                    defer { armed = false }
                    return armed
                })
            else { return }
            _ = try? await session.syncAll()
        }
        await #expect(throws: VaultError.deviceRevoked) {
            try await session.revokeDevice(Self.deviceX, password: .keepPassword(current: TestVault.password))
        }
        await device.keychain.onRead(nil)
        let rows = try await store.records(in: f.accountID, kind: .deviceRegistry)
        let removed = rows.compactMap { row -> UUID? in
            guard case .revoke(let id)? = (try? RegistryEntry.parse(row.envelope))?.body else { return nil }
            return id
        }
        #expect(removed == [Self.deviceB])
    }

    /// Whether what runs now is still the caller's own task, as the session's actor is: a detached step inherits no
    /// task-local value.
    @TaskLocal static var isTheCallersTask = false

    /// Stands still, which calibrates to the floor, and notes which task reads it.
    private struct TaskNotingClock: Clock {
        let readings: LockedValue<[Bool]>
        let start = ContinuousClock.now

        var now: ContinuousClock.Instant {
            readings.withLock { $0.append(AdversarialAccountTests.isTheCallersTask) }
            return start
        }
        var minimumResolution: Duration { .zero }
        func sleep(until deadline: ContinuousClock.Instant, tolerance: Duration?) async throws {}
    }

    /// Threat: A3 takes the unlocked device while a change chooses what the new password's derivation costs. That is
    /// timed on a derivation of its own, and on the actor `lock()` would wait for it with every key resident.
    @Test("the cost of the new derivation is timed off the actor, as the derivations are")
    func calibratedOffTheActor() async throws {
        let readings = LockedValue<[Bool]>([])
        let keychain = FakeKeychain()
        let session = VaultSession(
            store: InMemoryRecordStore(), keychain: keychain, biometrics: FakeBiometricGate(on: keychain),
            clock: FakeClock(),
            configuration: VaultConfiguration(
                appVersion: TestVault.appVersion, kdf: .calibrate, autoLock: .neverIdle),
            deviceKeys: KeychainDeviceKeyStore(keychain: keychain, random: SeededGenerator(seed: 5)),
            random: SeededGenerator(seed: 6), calibrationClock: TaskNotingClock(readings: readings))
        _ = try await session.createAccount(password: TestVault.password)
        readings.withLock { $0 = [] }
        try await Self.$isTheCallersTask.withValue(true) {
            try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        }
        #expect(readings.withLock { $0 } == [false, false])
    }

    // MARK: - Keys and passwords that must not stay

    /// Threat: a person removes a stolen device "with a new password", and types the leaked one in a form that only
    /// looks different: they would be told both were done while the holder's password still opens the account.
    @Test("removing a device does not take the same password for a new one, however it is typed")
    func samePasswordWithARemoval() async throws {
        let password = "caf\u{E9} on the corner"
        let transport = InMemorySyncTransport()
        let vault = TestVault.syncing(over: transport)
        _ = try await vault.session.createAccount(password: password)
        let other = try await vault.enrolledDevice(deviceID: Self.deviceX, over: transport, password: password)
        try await other.session.unlock(password: password)
        try await other.session.sync()
        try await vault.session.sync()
        await #expect(throws: VaultError.passwordUnchanged) {
            try await vault.session.revokeDevice(
                Self.deviceX, password: .change(current: password, new: "cafe\u{301} on the corner"))
        }
        #expect(try await vault.session.devices().allSatisfy { !$0.isRevoked })
    }

    /// Threat: a later memory disclosure (A3 with the device in hand) finds a key the change had no more use for: the
    /// retired one while the person waits for the second derivation, or the new one after a change that was refused.
    @Test("the retired key is wiped before the new one is derived, and the new one when the change fails")
    func keysOfAFailedChange() async throws {
        let store = HookedRecordStore()
        let vault = TestVault(store: store)
        try await vault.createAccount()
        let session = vault.session
        let wiped = LockedValue<[AwayWork: @Sendable () -> Bool]>([:])
        await session.setDerivedKeyProbe { step, isWiped in wiped.withLock { $0[step] = isWiped } }
        await store.failNextAccountCommit()
        let result = try await Self.meanwhile(.passwordChangeDerivation, in: vault) {
            try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        } do: {
            #expect(wiped.withLock { $0[.passwordChangeCheck]?() } == true, "kept while the new one is derived")
        }
        #expect(throws: RecordStoreError.checkpointIncomplete) { try result.get() }
        #expect(wiped.withLock { $0[.passwordChangeDerivation]?() } == true)
        // And not of one that was made: it is the session's key now.
        try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        #expect(wiped.withLock { $0[.passwordChangeDerivation]?() } == false)
    }
}
