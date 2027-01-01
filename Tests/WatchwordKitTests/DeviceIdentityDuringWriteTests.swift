import Foundation
import Testing
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordKit

/// A write of the person's that was read, stamped and sealed as one device ID, and reaches the store after a
/// registration has given the installation another (docs/02-architecture.md §6.1, rule 3; PRD F7.7): a store restored
/// onto other hardware registers at a sync while the person saves. Each write is held at its commit while the
/// registration finishes. What lands names the new ID, and nothing is lost.
@Suite("Device identity during a write")
struct DeviceIdentityDuringWriteTests {
    /// A device and another of the account over one transport, in step, with one login and a second vault.
    private struct Household {
        let store: RegisteringStore
        let vault: TestVault
        let other: TestVault
        let personal: UUID
        let second: UUID
        let item: Item

        var session: VaultSession { vault.session }

        func exchange() async throws {
            for device in [vault, other, vault] { try await device.session.sync() }
        }

        /// The device's ID now, as its store has it.
        func deviceID() async throws -> UUID { try #require(await store.base.loadAccount()).deviceID }

        /// Makes the next commit wait until this installation, whose key is gone, has registered another ID. First it
        /// publishes what it has, while there is a key to sign that with, unless told not to.
        func registerDuringTheNextWrite(
            publishingFirst: Bool = true, then also: @escaping @Sendable () async -> Void = {}
        ) async throws {
            let accountID = try #require(await store.base.loadAccount()).accountID
            let (vault, session) = (vault, vault.session)
            await store.beforeTheNextCommit {
                if publishingFirst { _ = try await session.sync() }
                await vault.forgetDeviceKey(accountID: accountID)
                _ = try await session.sync()
                await also()
            }
        }

        enum Moment { case now, commit, headerListing }

        /// Registers this installation, whose key is gone, as a new device: now, or at a moment of the next write.
        func registerNow(at moment: Moment = .now) async throws {
            let accountID = try #require(await store.base.loadAccount()).accountID
            let (vault, session) = (vault, vault.session)
            let register: @Sendable () async throws -> Void = {
                await vault.forgetDeviceKey(accountID: accountID)
                try await session.registerAsNewDevice()
            }
            switch moment {
            case .now: try await register()
            case .commit: await store.beforeTheNextCommit(register)
            case .headerListing: await store.beforeTheNextHeaderListing(register)
            }
        }

        /// The two devices are registered, and hear of each other's work.
        func expectSaveArrives() async throws {
            try await exchange()
            var edited = try await session.item(id: item.id)
            edited.title = "City library"
            try await session.save(edited)
            try await exchange()
            #expect(try await other.session.item(id: item.id).title == "City library")
        }

        /// Runs `write` across a registration, and returns the ID before and the one after it.
        func registering(
            during write: (VaultSession) async throws -> Void
        ) async throws -> (before: UUID, after: UUID) {
            let before = try await deviceID()
            try await registerDuringTheNextWrite()
            try await write(session)
            let after = try await deviceID()
            #expect(before != after, "nothing was registered: nothing is tested")
            #expect(await store.refusals == 1, "the write made as the old ID was not refused once")
            return (before, after)
        }

        func row(_ id: UUID, _ kind: EnvelopeKind = .item) async -> StoredRecord? {
            await store.base.record(RecordKey(recordID: id, kind: kind))
        }
    }

    private static func household(seed: UInt64) async throws -> Household {
        let transport = InMemorySyncTransport()
        let store = RegisteringStore()
        let vault = TestVault(
            store: store, sync: SyncSettings(state: InMemorySyncStateStore(), transport: transport), seed: seed,
            deviceName: "First device")
        try await vault.createAccount()
        let personal = try #require(await vault.session.personalVaultID)
        let second = try await vault.session.createVault(name: "Work").id
        let item = try await vault.session.save(login(personal, title: "Library"))
        let other = try await vault.enrolledDevice(over: transport, name: "Second device")
        try await other.session.unlock(password: TestVault.password)
        let household = Household(
            store: store, vault: vault, other: other, personal: personal, second: second, item: item)
        try await household.exchange()
        return household
    }

    @Test("a save")
    func save() async throws {
        let home = try await Self.household(seed: 401)
        var edited = home.item
        edited.title = "City library"
        let ids = try await home.registering { edited = try await $0.save(edited) }
        #expect(await home.row(home.item.id)?.deviceID == ids.after)
        #expect(edited.version == (await home.row(home.item.id))?.version)
        #expect(edited.revisions[.title]?.revision.device == ids.after, "the edit is stamped by the ID given up")
        try await home.exchange()
        #expect(try await home.other.session.item(id: home.item.id).title == "City library")
    }

    /// The new item's stamps and its history are made again, not only its envelope.
    @Test("an import")
    func importing() async throws {
        let home = try await Self.household(seed: 402)
        let preview = try await home.session.previewImport(
            InterchangeSessionTests.csv, format: .passwordCSV, into: home.personal)
        var created: [UUID] = []
        let ids = try await home.registering {
            let outcome = try await $0.commitImport(preview.id, decisions: [:])
            #expect(outcome.failed.isEmpty)
            created = outcome.created
        }
        #expect(created.count == 2)
        for id in created { #expect(await home.row(id)?.deviceID == ids.after) }
        try await home.exchange()
        for id in created { _ = try await home.other.session.item(id: id) }
    }

    @Test("a choice between conflicting values")
    func conflictResolution() async throws {
        let home = try await Self.household(seed: 403)
        for (session, title) in [(home.session, "Public library"), (home.other.session, "City library")] {
            var edited = try await session.item(id: home.item.id)
            edited.title = title
            try await session.save(edited)
        }
        try await home.exchange()
        let shown = try await home.session.item(id: home.item.id)
        let other = try #require(shown.conflicts[.title]?.first?.value)
        let ids = try await home.registering {
            let resolved = try await $0.resolveConflict(
                itemID: shown.id, group: .title, choosing: other, expecting: ShownItemVersion(shown))
            #expect(!resolved.hasConflicts)
        }
        #expect(await home.row(shown.id)?.deviceID == ids.after)
        try await home.exchange()
        let settled = try await home.other.session.item(id: shown.id)
        #expect(!settled.hasConflicts && .title(settled.title) == other)
    }

    /// The deletion is on record for the ID the installation has: one stamped by the ID given up would never be
    /// published.
    @Test("a deletion for good")
    func deletion() async throws {
        let home = try await Self.household(seed: 404)
        try await home.session.trash(id: home.item.id)
        try await home.exchange()
        _ = try await home.registering { try await $0.deletePermanently(id: home.item.id) }
        #expect(await home.row(home.item.id) == nil)
        try await home.exchange()
        await #expect(throws: (any Error).self) { try await home.other.session.item(id: home.item.id) }
    }

    @Test("the emptying of the trash after 30 days")
    func purge() async throws {
        let home = try await Self.household(seed: 405)
        try await home.session.trash(id: home.item.id)
        try await home.exchange()
        await home.vault.clock.advance(by: 31 * 86_400)
        _ = try await home.registering { try await $0.purgeExpiredTrash() }
        #expect(await home.row(home.item.id) == nil)
        try await home.exchange()
        await #expect(throws: (any Error).self) { try await home.other.session.item(id: home.item.id) }
    }

    @Test("a move to another vault, and a copy", arguments: [true, false])
    func transfer(_ moves: Bool) async throws {
        let home = try await Self.household(seed: moves ? 406 : 407)
        var placed: Item?
        let ids = try await home.registering {
            placed =
                moves
                ? try await $0.move(itemID: home.item.id, to: home.second)
                : try await $0.copy(itemID: home.item.id, to: home.second)
        }
        let copy = try #require(placed)
        #expect(await home.row(copy.id)?.deviceID == ids.after)
        #expect((await home.row(home.item.id) == nil) == moves)
        let copies = await home.store.base.records(in: home.second, kind: .item)
        #expect(copies.map(\.recordID) == [copy.id], "the item was put there twice")
        try await home.exchange()
        #expect(try await home.other.session.item(id: copy.id).vaultID == home.second)
        #expect(((try? await home.other.session.item(id: home.item.id)) == nil) == moves)
    }

    @Test("a new vault, a vault's new name, and a vault's deletion")
    func vaults() async throws {
        let home = try await Self.household(seed: 408)
        var made: VaultInfo?
        var ids = try await home.registering { made = try await $0.createVault(name: "Travel") }
        let created = try #require(made)
        #expect(await home.row(created.id, .vaultMetadata)?.deviceID == ids.after)
        try await home.exchange()

        await home.store.countAgain()
        ids = try await home.registering { _ = try await $0.renameVault(id: created.id, to: "Journeys") }
        #expect(await home.row(created.id, .vaultMetadata)?.deviceID == ids.after)
        try await home.exchange()
        #expect(try await home.other.session.vaults().first { $0.id == created.id }?.name == "Journeys")

        await home.store.countAgain()
        _ = try await home.registering { try await $0.deleteVault(id: created.id, confirmingItemCount: 0) }
        try await home.exchange()
        #expect(try await home.other.session.vaults().contains { $0.id == created.id } == false)
    }

    @Test("the confirmation that the Emergency Kit was saved keeps the new ID")
    func emergencyKit() async throws {
        let home = try await Self.household(seed: 409)
        _ = try await home.registering { try await $0.confirmEmergencyKitSaved() }
        #expect(await home.store.base.loadAccount()?.emergencyKitConfirmedAt != nil)
    }

    /// The draft was made from a row the registration wrote again, so the person is asked to look again rather than
    /// answered with a save over what they did not see; what stood there stands.
    @Test("a save over an item the registration itself wrote again is refused, and nothing is lost")
    func saveOverARowWrittenAgain() async throws {
        let home = try await Self.household(seed: 410)
        var edited = home.item
        edited.title = "Never published"
        edited = try await home.session.save(edited)
        let before = try await home.deviceID()
        try await home.registerDuringTheNextWrite(publishingFirst: false)
        edited.title = "Typed meanwhile"
        let refused = VaultError.versionConflict(home.item.id)
        await #expect(throws: refused) { try await home.session.save(edited) }
        #expect(try await home.deviceID() != before)
        try await home.exchange()
        #expect(try await home.other.session.item(id: home.item.id).title == "Never published")
    }

    @Test("an installation whose ID changes again during the second try is told, and nothing is written")
    func registeredTwice() async throws {
        let home = try await Self.household(seed: 411)
        var edited = home.item
        edited.title = "City library"
        try await home.registerDuringTheNextWrite { try? await home.registerDuringTheNextWrite() }
        await #expect(throws: RecordStoreError.accountVersionConflict) { try await home.session.save(edited) }
        #expect(await home.store.refusals == 2)
        #expect(try await home.session.item(id: home.item.id).title == "Library")
    }

    /// The lock wins: the second try asks for the keys it began with.
    @Test("a lock during the registration ends the write")
    func lockedMeanwhile() async throws {
        let home = try await Self.household(seed: 412)
        var edited = home.item
        edited.title = "City library"
        let session = home.session
        try await home.registerDuringTheNextWrite { await session.lock() }
        await #expect(throws: VaultError.locked) { try await home.session.save(edited) }
        try await home.session.unlock(password: TestVault.password)
        #expect(try await home.session.item(id: home.item.id).title == "Library")
    }

    /// The confirmation seals nothing, so nothing but the second try's own look would find the keys gone.
    @Test("a lock during the registration ends a write that needs no key")
    func lockedMeanwhileWithoutAKey() async throws {
        let home = try await Self.household(seed: 414)
        let session = home.session
        try await home.registerDuringTheNextWrite { await session.lock() }
        await #expect(throws: VaultError.locked) { try await home.session.confirmEmergencyKitSaved() }
        #expect(await home.store.base.loadAccount()?.emergencyKitConfirmedAt == nil)
    }

    /// A conflict about anything but the ID is another writer's, and made again it would be made over that.
    @Test("a write refused under the ID the store still names is not made again")
    func anotherConflict() async throws {
        let home = try await Self.household(seed: 413)
        await home.store.beforeTheNextCommit { throw RecordStoreError.accountVersionConflict }
        await #expect(throws: RecordStoreError.accountVersionConflict) {
            try await home.session.confirmEmergencyKitSaved()
        }
        #expect(await home.store.base.loadAccount()?.emergencyKitConfirmedAt == nil, "it was made a second time")
    }

    /// The entry that vouches for the new device is signed as its author, so the second try signs it again.
    @Test("the approval of another device")
    func approval() async throws {
        let home = try await Self.household(seed: 415)
        let accountID = try #require(await home.store.base.loadAccount()).accountID
        let tablet = try await FakeDeviceKeyStore(seed: 416).createDevice(accountID: accountID)
        let ids = try await home.registering {
            try await $0.approveDevice(id: tablet.id, key: tablet.key, name: "Tablet")
        }
        try await home.exchange()
        #expect(try await home.other.session.devices().first { $0.id == tablet.id }?.addedBy == ids.after)
    }

    // MARK: - What is refused, and asked for again

    /// A change of credentials signs what this device believes of the registry, so it is not made again by itself. The
    /// registration lands before the step's last look at the registry, or after it and with the step's intent already
    /// in the Keychain. Either way nothing has changed, the old password still opens the account, and the same change
    /// asked for again is made.
    @Test("a password change is refused whole, and made when it is asked for again", arguments: [true, false])
    func passwordChange(_ atItsCommit: Bool) async throws {
        let home = try await Self.household(seed: atItsCommit ? 417 : 418)
        let before = try #require(await home.store.base.loadAccount())
        let change = { try await home.session.changePassword(current: TestVault.password, new: Self.newPassword) }
        try await home.registerNow(at: atItsCommit ? .commit : .headerListing)
        if atItsCommit {
            await #expect(throws: RecordStoreError.accountVersionConflict) { try await change() }
        } else {
            await #expect(throws: VaultError.deviceRegistryUnavailable) { try await change() }
        }
        let after = try #require(await home.store.base.loadAccount())
        #expect(after.deviceID != before.deviceID && after.wrappedKeyset == before.wrappedKeyset)

        try await change()
        let changed = try #require(await home.store.base.loadAccount())
        #expect(changed.deviceID == after.deviceID && changed.keysetVersion == before.keysetVersion + 1)
        await home.session.lock()
        try await home.session.unlock(password: Self.newPassword)
        try await home.session.sync()
        await home.other.session.lock()
        try await home.other.session.unlock(password: TestVault.password, ignoringPasswordChange: true)
        try await home.other.session.sync()
        await home.other.session.lock()
        try await home.other.session.unlock(password: Self.newPassword)
        try await home.expectSaveArrives()
    }

    /// The other device's change is pending, so no registration begins; one begun before it was known can still land
    /// in between.
    @Test("following a password change is refused whole, and done when it is asked for again")
    func adoption() async throws {
        let home = try await Self.household(seed: 419)
        try await home.other.session.changePassword(current: TestVault.password, new: Self.newPassword)
        try await home.other.session.sync()
        #expect(try await home.session.syncAll().awaitingNewPassword)
        let author = try #require(await home.other.store.loadAccount()).deviceID
        let before = try #require(await home.store.base.loadAccount())
        let follow = {
            try await home.session.followPasswordChange(
                by: author, current: TestVault.password, password: Self.newPassword)
        }
        try await home.registerNow(at: .commit)
        await #expect(throws: RecordStoreError.accountVersionConflict) { try await follow() }
        let after = try #require(await home.store.base.loadAccount())
        #expect(after.deviceID != before.deviceID && after.wrappedKeyset == before.wrappedKeyset)

        try await follow()
        #expect(await home.store.base.loadAccount()?.deviceID == after.deviceID)
        await home.session.lock()
        try await home.session.unlock(password: Self.newPassword)
        try await home.expectSaveArrives()
    }

    @Test("a revocation is refused whole, and made when it is asked for again")
    func revocation() async throws {
        let home = try await Self.household(seed: 420)
        let other = try #require(await home.other.store.loadAccount()).deviceID
        let revoke = {
            try await home.session.revokeDevice(other, password: .keepPassword(current: TestVault.password))
        }
        try await home.registerDuringTheNextWrite()
        await #expect(throws: RecordStoreError.accountVersionConflict) { try await revoke() }
        #expect(try await home.session.devices().first { $0.id == other }?.isRevoked == false)
        try await revoke()
        #expect(try await home.session.devices().first { $0.id == other }?.isRevoked == true)
    }

    // MARK: - The account row, which is written whole

    enum WholeRowWrite: CaseIterable {
        case registration, moveOfItsRecords, passwordChange, adoption
    }

    /// Each of these read the account before its awaits and writes the row whole. A confirmation that lands meanwhile
    /// stays (PRD F5.1): in the store, and in the session, which would otherwise show the kit as never confirmed until
    /// the app is opened again.
    @Test("a kit confirmed during another write of the account row stays confirmed", arguments: WholeRowWrite.allCases)
    func confirmedDuringAnotherWrite(_ write: WholeRowWrite) async throws {
        let home = try await Self.household(seed: 421)
        let session = home.session
        if write == .adoption {
            try await home.other.session.changePassword(current: TestVault.password, new: Self.newPassword)
            try await home.other.session.sync()
            try await session.sync()
        }
        await home.store.beforeAnAccountWrite(after: write == .moveOfItsRecords ? 1 : 0) {
            #expect(await session.account?.emergencyKitConfirmedAt == nil)
            try await session.confirmEmergencyKitSaved()
        }
        switch write {
        case .registration, .moveOfItsRecords:
            await home.vault.forgetDeviceKey(accountID: try #require(await home.store.base.loadAccount()).accountID)
            try await session.sync()
        case .passwordChange:
            try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        case .adoption:
            let author = try #require(await home.other.store.loadAccount()).deviceID
            try await session.followPasswordChange(by: author, current: TestVault.password, password: Self.newPassword)
        }
        let stored = try #require(await home.store.base.loadAccount())
        #expect(stored.emergencyKitConfirmedAt != nil, "the confirmation was undone")
        #expect(stored.migration == nil)
        #expect(await session.account == stored)
        #expect(try await session.status().emergencyKitConfirmed)
    }

    /// What the session remembers of the account is read from the store after each write of it. A registration that
    /// lands while that read is on its way back makes its answer an old one: remembered, the session would go on under
    /// the ID given up, and each sync would wait for a registration that has been made.
    @Test("the account read before another write of it is not remembered over it", arguments: [true, false])
    func readAcrossAWrite(_ afterAWrite: Bool) async throws {
        let home = try await Self.household(seed: afterAWrite ? 422 : 423)
        let (store, session) = (home.store, home.session)
        if afterAWrite {
            await store.afterTheNextAccountRead { try await home.registerNow() }
            try await session.confirmEmergencyKitSaved()
        } else {
            await session.forgetAccount()
            await store.afterTheNextAccountRead { try await session.confirmEmergencyKitSaved() }
            #expect(try await session.loadAccount()?.emergencyKitConfirmedAt == nil, "nothing was read before it")
        }
        let stored = try #require(await store.base.loadAccount())
        #expect(stored.emergencyKitConfirmedAt != nil)
        #expect(await session.account == stored)
        #expect(try await session.syncAll().ownDeviceKeyWait == nil)
    }

    /// The same, where the store does not answer after the write's commit: the session then goes by what it knows
    /// itself. The registration is that of an installation without syncing, which no move follows that would write the
    /// row, and read it back, once more.
    @Test(
        "a kit confirmed during another write stays confirmed where the account cannot be read back",
        arguments: [true, false])
    func confirmedAndNotReadBack(_ registers: Bool) async throws {
        let store = RegisteringStore()
        let vault = TestVault(store: store, seed: registers ? 424 : 425)
        try await vault.createAccount()
        let session = vault.session
        await store.beforeAnAccountWrite(after: 0) {
            try await session.confirmEmergencyKitSaved()
            await store.afterTheNextAccountRead { throw RecordStoreError.malformedRow("not read") }
        }
        if registers {
            await vault.forgetDeviceKey(accountID: try #require(await store.base.loadAccount()).accountID)
            try await session.registerAsNewDevice()
        } else {
            try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        }
        let remembered = try #require(await session.account)
        let stored = try #require(await store.base.loadAccount())
        #expect(stored.emergencyKitConfirmedAt != nil)
        #expect(remembered == stored)
    }

    /// Two writes of the row can land in one order and come back in the other: a password change that lands after the
    /// end of a registration's move, and returns first. The move, returning last, remembers what the store holds and
    /// not its own row, whose keyset the password change replaced: with that one the new password would be refused
    /// until the app is opened again.
    @Test("a write of the account that returns last does not bring its own row back")
    func returnsLast() async throws {
        let home = try await Self.household(seed: 426)
        let (store, session) = (home.store, home.session)
        await store.afterAnAccountWrite(after: 1) {
            try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        }
        await home.vault.forgetDeviceKey(accountID: try #require(await store.base.loadAccount()).accountID)
        try await session.sync()
        let stored = try #require(await store.base.loadAccount())
        #expect(stored.migration == nil)
        #expect(await session.account == stored)
        await session.lock()
        try await session.unlock(password: Self.newPassword)
    }

    /// A move that completes during a password change clears the migration the change read, and the session keeps that
    /// where the row cannot be read back: remembered as pending, each sync would wait for a move that has been made.
    @Test("a move that completes during a password change stays completed where the account cannot be read back")
    func movedAndNotReadBack() async throws {
        let home = try await Self.household(seed: 427)
        let (store, session) = (home.store, home.session)
        await store.beforeAnAccountWrite(after: 1) { throw RecordStoreError.malformedRow("the move fails once") }
        await #expect(throws: RecordStoreError.malformedRow("the move fails once")) { try await home.registerNow() }
        #expect(await session.account?.migration != nil)
        await store.beforeAnAccountWrite(after: 0) {
            try await session.completeDeviceMigration(account: try #require(await store.base.loadAccount()))
            await store.afterTheNextAccountRead { throw RecordStoreError.malformedRow("not read") }
        }
        try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        let stored = try #require(await store.base.loadAccount())
        #expect(stored.migration == nil && stored.keysetVersion == 1)
        #expect(await session.account == stored)
    }

    // MARK: - What the session derived from the account row

    /// The registration has landed and its row is being read back: the session goes by the new ID, so a registry from
    /// before it would say that this device is none of the account's, and the person that it was revoked.
    @Test("another device is approved while a registration's row is read back")
    func approvalAfterTheRegistrationLands() async throws {
        let home = try await Self.household(seed: 428)
        let (store, session) = (home.store, home.session)
        let accountID = try #require(await store.base.loadAccount()).accountID
        let tablet = try await FakeDeviceKeyStore(seed: 429).createDevice(accountID: accountID)
        _ = try await session.devices()
        await store.afterAnAccountWrite(after: 0) {
            await store.afterTheNextAccountRead {
                try await session.approveDevice(id: tablet.id, key: tablet.key, name: "Tablet")
            }
        }
        try await home.registerNow()
        let deviceID = try await home.deviceID()
        #expect(try await session.devices().first { $0.id == tablet.id }?.addedBy == deviceID)
    }

    /// The same of a registry whose rows were read before the registration and evaluated after it.
    @Test("registry rows read before a registration are not remembered after it")
    func registryReadAcrossARegistration() async throws {
        let home = try await Self.household(seed: 430)
        let (store, session) = (home.store, home.session)
        await session.invalidateRegistry()
        await store.afterTheNextRegistryRead { try await home.registerNow() }
        _ = try await session.devices()
        let deviceID = try await home.deviceID()
        #expect(try await session.devices().contains { $0.id == deviceID })
    }

    enum RegistryReader: CaseIterable {
        /// Holds the account row from before the change: a sync under way.
        case withTheRowFromBefore
        /// Holds the row of now, and could not read the entries that would settle the change's step.
        case settlingNothing
    }

    /// A registry asked for after a password change has landed, and before the anchor has moved, is evaluated
    /// along the old ones. That view is not kept: it has this device's own change as another's, so that after a lock
    /// the new password would be refused, and the old one too.
    @Test("a registry evaluated before the anchor moved is not remembered", arguments: RegistryReader.allCases)
    func registryEvaluatedBeforeTheAnchorMoved(_ reader: RegistryReader) async throws {
        let home = try await Self.household(seed: 431)
        let (store, session) = (home.store, home.session)
        let before = try #require(await store.base.loadAccount())
        await store.afterAnAccountWrite(after: 0) {
            await store.afterTheNextAccountRead {
                var account = before
                if reader == .settlingNothing {
                    account = try #require(await store.base.loadAccount())
                    await store.afterTheNextRegistryRead { throw RecordStoreError.malformedRow("not read") }
                }
                #expect(try await session.registry(account).state.credential.generation == 0, "the anchor had moved")
            }
        }
        try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        let after = try #require(await store.base.loadAccount())
        #expect(after.keysetVersion == before.keysetVersion + 1)
        #expect(try await session.registry(after).state.credential.generation == 1)
        await session.lock()
        try await session.unlock(password: Self.newPassword)
    }

    enum CredentialStep: CaseIterable { case passwordChange, adoptionByUnlocking, adoptionWhileUnlocked }

    /// The same of a caller that read the anchor before it moved and goes on once the change is over, so that nothing
    /// done at its end can forget the view: this device's own password change, and another's that it follows.
    @Test(
        "a registry evaluated along the anchor from before a change of credentials is not remembered after it",
        arguments: CredentialStep.allCases)
    func registryEvaluatedAcrossTheAnchorsMove(_ step: CredentialStep) async throws {
        let home = try await Self.household(seed: 439)
        let (store, session) = (home.store, home.session)
        if step != .passwordChange {
            try await home.other.session.changePassword(current: TestVault.password, new: Self.newPassword)
            try await home.other.session.sync()
            #expect(try await session.syncAll().awaitingNewPassword)
        }
        if step == .adoptionByUnlocking { await session.lock() }
        let before = try #require(await store.base.loadAccount())
        let (start, midway) = (CheckpointGate(holdingAfter: 1), CheckpointGate(holdingAfter: 1))
        let reader = Task {
            await start.pass()
            let view = try? await session.registry(before)
            await midway.nobodyWillPass()
            return view
        }
        await store.afterAnAccountWrite(after: 0) {
            await store.afterTheNextAccountRead {
                await store.afterTheNextHeaderRead { await midway.pass() }
                await start.waitUntilHeld()
                await start.release()
                await midway.waitUntilHeld()
            }
        }
        switch step {
        case .passwordChange:
            try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        case .adoptionByUnlocking: try await session.unlock(password: Self.newPassword)
        case .adoptionWhileUnlocked:
            let author = try #require(await home.other.store.loadAccount()).deviceID
            try await session.followPasswordChange(by: author, current: TestVault.password, password: Self.newPassword)
        }
        await midway.release()
        #expect(await reader.value?.state.credential.generation == 0, "the anchor was read after it had moved")
        await session.lock()
        try await session.unlock(password: Self.newPassword)
    }

    /// Between a password change's commit and the installing of its key the session holds the key from before. An entry
    /// signed with what that yields counts for nobody, and the ID it was for would be this device's.
    @Test("a registration during a password change's last steps writes nothing, and is made later")
    func registrationWithTheKeyFromBefore() async throws {
        let home = try await Self.household(seed: 433)
        let (store, session) = (home.store, home.session)
        let before = try await home.deviceID()
        await store.afterAnAccountWrite(after: 0) {
            await store.afterTheNextAccountRead {
                await #expect(throws: RecordStoreError.accountVersionConflict) { try await home.registerNow() }
            }
        }
        try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        #expect(try await home.deviceID() == before)
        try await session.sync()
        let after = try await home.deviceID()
        #expect(after != before)
        #expect(try await session.devices().contains { $0.id == after })
        #expect(try await session.syncAll().ownDeviceKeyWait == nil)
    }

    /// The key of this device's local records is its ID's: with the one from before, what hygiene stored for the rest
    /// of this unlock would open for nobody (docs/02-architecture.md §13.8).
    @Test("a registration gives the local records the new ID's key")
    func localKeyAfterARegistration() async throws {
        let store = RegisteringStore()
        let vault = TestVault(store: store, seed: 434, hygiene: await HygieneSessionFixture.settings().settings)
        try await vault.createAccount()
        let session = vault.session
        let before = try #require(await session.localKeyID())
        await vault.forgetDeviceKey(accountID: try #require(await store.base.loadAccount()).accountID)
        await store.afterAnAccountWrite(after: 0) {
            await store.afterTheNextAccountRead {
                #expect(await session.localKeyID() == nil, "the key of the ID given up is used under the new one")
            }
        }
        try await session.registerAsNewDevice()
        let after = try #require(await session.localKeyID())
        #expect(after != before)
        #expect(await session.storedScanLedger() != nil, "what the engine holds is not stored under the new key")
        await session.lock()
        try await session.unlock(password: TestVault.password)
        #expect(await session.localKeyID() == after)
    }

    /// The other order: the unlock asked for the secret as the old ID, and has it only after the registration is over.
    @Test("the local records keep the new ID's key where the secret was asked for as the old one")
    func localKeyAskedForBeforeARegistration() async throws {
        let store = RegisteringStore()
        let vault = TestVault(store: store, seed: 440, hygiene: await HygieneSessionFixture.settings().settings)
        try await vault.createAccount()
        let (session, keychain) = (vault.session, vault.keychain)
        let before = try #require(await session.localKeyID())
        let accountID = try #require(await store.base.loadAccount()).accountID
        await keychain.onRead { item in
            guard item == .deviceLocalSecret(accountID: accountID) else { return }
            await keychain.onRead(nil)
            await vault.forgetDeviceKey(accountID: accountID)
            await #expect(throws: Never.self) { try await session.registerAsNewDevice() }
        }
        await session.installLocalKeyNow()
        let after = try #require(await session.localKeyID())
        #expect(after != before)
        await session.lock()
        try await session.unlock(password: TestVault.password)
        #expect(await session.localKeyID() == after, "the key of the ID given up was installed over the new one's")
    }

    // MARK: - An account erased meanwhile

    /// A write of the account lands, the account is erased, and only then does the commit return. Nothing of it comes
    /// back: not in the session, which would refuse a new account until the app is opened again, and not in the
    /// Keychain, where the erasure has been.
    @Test("an account erased before a write of it returns is not brought back", arguments: [true, false])
    func erasedBeforeTheWriteReturns(_ adopts: Bool) async throws {
        let home = try await Self.household(seed: adopts ? 435 : 436)
        let (store, session) = (home.store, home.session)
        let accountID = try #require(await store.base.loadAccount()).accountID
        if adopts {
            try await home.other.session.changePassword(current: TestVault.password, new: Self.newPassword)
            try await home.other.session.sync()
            try await session.sync()
        }
        await store.afterAnAccountWrite(after: 0) { try await session.deleteAccount(password: TestVault.password) }
        if adopts {
            let author = try #require(await home.other.store.loadAccount()).deviceID
            try await session.followPasswordChange(by: author, current: TestVault.password, password: Self.newPassword)
        } else {
            try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        }
        #expect(await session.account == nil)
        #expect(await session.keys == nil)
        for item in KeychainItem.all(accountID: accountID) {
            #expect(await home.vault.keychain.raw(item) == nil, "\(item) is back")
        }
        _ = try await session.createAccount(password: Self.newPassword)
    }

    enum KeychainWrite: CaseIterable { case anchor, localSecret }

    /// What is read from the Keychain, found gone and written again: the anchor by whoever records what it has seen of
    /// the registry (a sync), and the secret of the local records the first time it is needed. Nothing would delete
    /// either again.
    @Test(
        "an account erased during a read of the Keychain gets nothing written there", arguments: KeychainWrite.allCases)
    func erasedBeforeAKeychainWrite(_ write: KeychainWrite) async throws {
        let store = RegisteringStore()
        let vault = TestVault(
            store: store, seed: write == .anchor ? 441 : 442, hygiene: await HygieneSessionFixture.settings().settings)
        try await vault.createAccount()
        let (session, keychain) = (vault.session, vault.keychain)
        _ = await session.localKeyID()
        let account = try #require(await store.base.loadAccount())
        let view = try await session.registry(account)
        let item: KeychainItem =
            write == .anchor
            ? .deviceRegistryAnchor(accountID: account.accountID) : .deviceLocalSecret(accountID: account.accountID)
        await keychain.onRead { read in
            guard read == item else { return }
            await keychain.onRead(nil)
            await #expect(throws: Never.self) { try await session.deleteAccount(password: TestVault.password) }
        }
        switch write {
        case .anchor:
            await #expect(throws: VaultError.noAccount) {
                try await session.pinRegistry(view, accountID: account.accountID)
            }
        case .localSecret: await session.installLocalKeyNow()
        }
        #expect(await session.account == nil)
        for item in KeychainItem.all(accountID: account.accountID) {
            #expect(await keychain.raw(item) == nil, "\(item) is back")
        }
    }

    /// An installation with no account asks for one, and the answer that there is none comes once it has one.
    @Test("a read that found no account is not remembered over the one made meanwhile", arguments: [true, false])
    func readAcrossTheAccountsMaking(_ enrols: Bool) async throws {
        let home = try await Self.household(seed: enrols ? 443 : 444)
        let kit = try await home.session.emergencyKit(password: TestVault.password)
        let store = RegisteringStore()
        let transport = try #require(home.vault.sync).transport
        let vault = TestVault(
            store: store, sync: SyncSettings(state: InMemorySyncStateStore(), transport: transport),
            seed: enrols ? 445 : 446)
        let session = vault.session
        await store.afterTheNextAccountRead {
            if enrols {
                try await session.enrol(
                    password: TestVault.password, secretKey: kit.secretKey, accountID: kit.accountID)
            } else {
                _ = try await session.createAccount(password: TestVault.password)
            }
        }
        #expect(try await session.loadAccount() == nil, "nothing was read before it")
        let stored = try #require(await store.base.loadAccount())
        #expect(await session.account == stored)
    }

    /// The account read before it was erased, and answered after.
    @Test("the account read before it was erased is not remembered")
    func readAcrossAnErasure() async throws {
        let home = try await Self.household(seed: 437)
        let (store, session) = (home.store, home.session)
        await session.forgetAccount()
        await store.afterTheNextAccountRead { try await session.deleteAccount(password: TestVault.password) }
        #expect(try await session.loadAccount() != nil, "nothing was read before it")
        #expect(await session.account == nil)
    }

    /// A password change whose commit lands and throws, with the store unreadable: the session knows nothing of the
    /// account then, and an answer from before the change is not taken for it, which would refuse the new password.
    @Test("the account read before a step whose outcome is not known is not remembered")
    func readAcrossAStepNotKnown() async throws {
        let home = try await Self.household(seed: 438)
        let (store, session) = (home.store, home.session)
        let lost = RecordStoreError.malformedRow("the commit's answer is lost")
        await store.afterAnAccountWrite(after: 0) {
            await store.afterTheNextAccountRead { throw RecordStoreError.malformedRow("not read") }
            throw lost
        }
        await session.forgetAccount()
        await store.afterTheNextAccountRead {
            await #expect(throws: lost) {
                try await session.changePassword(current: TestVault.password, new: Self.newPassword)
            }
        }
        #expect(try await session.loadAccount()?.keysetVersion == 0, "nothing was read before it")
        #expect(await session.account == nil)
        await session.lock()
        try await session.unlock(password: Self.newPassword)
    }

    private static let newPassword = "another long password"
}

extension VaultSession {
    /// As a commit whose outcome is not known leaves it.
    fileprivate func forgetAccount() { account = nil }

    /// The ID of the key the local records are sealed under, once this unlock has one.
    fileprivate func localKeyID() async -> UUID? {
        await hygieneRuntime?.unlockTask?.value
        return hygieneRuntime?.localKey?.keyID
    }

    fileprivate func installLocalKeyNow() async { await installLocalKey(since: lockEpoch) }

    /// The registration of this installation, whose device key is gone, as a new device: begun earlier, so without a
    /// sync's or an unlock's own questions.
    fileprivate func registerAsNewDevice() async throws {
        let account = try #require(try await store.loadAccount())
        try await registerThisDevice(account: account, keys: try requireKeys(), asNewDevice: true)
    }
}

/// A store that runs a step once, before its next commit is looked at, and counts the commits it refused for the
/// account it holds.
private actor RegisteringStore: RecordStore {
    let base = InMemoryRecordStore()
    private var step: (@Sendable () async throws -> Void)?
    private var accountStep: (after: Int, run: @Sendable () async throws -> Void)?
    private var landedStep: (after: Int, run: @Sendable () async throws -> Void)?
    private var readStep: (@Sendable () async throws -> Void)?
    private var listingStep: (@Sendable () async throws -> Void)?
    private var registryStep: (@Sendable () async throws -> Void)?
    private var headerStep: (@Sendable () async throws -> Void)?
    private(set) var refusals = 0

    func beforeTheNextCommit(_ step: @escaping @Sendable () async throws -> Void) { self.step = step }
    /// Before a commit that writes the account row whole, past the first `others` of them.
    func beforeAnAccountWrite(after others: Int, _ step: @escaping @Sendable () async throws -> Void) {
        accountStep = (others, step)
    }
    /// Once a commit that writes the account row whole has landed, past the first `others` of them, before it returns.
    func afterAnAccountWrite(after others: Int, _ step: @escaping @Sendable () async throws -> Void) {
        landedStep = (others, step)
    }
    /// Once the next read of the account has its answer, before that is given.
    func afterTheNextAccountRead(_ step: @escaping @Sendable () async throws -> Void) { readStep = step }
    func beforeTheNextHeaderListing(_ step: @escaping @Sendable () async throws -> Void) { listingStep = step }
    /// Once the next read of the registry's rows has its answer, before that is given.
    func afterTheNextRegistryRead(_ step: @escaping @Sendable () async throws -> Void) { registryStep = step }
    /// Once the next read of one account header has its answer, before that is given.
    func afterTheNextHeaderRead(_ step: @escaping @Sendable () async throws -> Void) { headerStep = step }
    func countAgain() { refusals = 0 }

    func loadAccount() async throws -> AccountRecord? {
        let account = await base.loadAccount()
        if let readStep {
            self.readStep = nil
            try await readStep()
        }
        return account
    }
    func record(_ key: RecordKey) async throws -> StoredRecord? {
        let row = await base.record(key)
        if key.kind == .accountHeader, let headerStep {
            self.headerStep = nil
            try await headerStep()
        }
        return row
    }
    func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        if kind == .accountHeader, let listingStep {
            self.listingStep = nil
            try await listingStep()
        }
        let rows = await base.records(in: vaultID, kind: kind)
        if kind == .deviceRegistry, let registryStep {
            self.registryStep = nil
            try await registryStep()
        }
        return rows
    }

    func commit(_ change: StoreChange) async throws {
        if let step {
            self.step = nil
            try await step()
        }
        if change.account != nil, let (others, run) = accountStep {
            accountStep = others == 0 ? nil : (others - 1, run)
            if others == 0 { try await run() }
        }
        do {
            try await base.commit(change)
        } catch RecordStoreError.accountVersionConflict {
            refusals += 1
            throw RecordStoreError.accountVersionConflict
        }
        if change.account != nil, let (others, run) = landedStep {
            landedStep = others == 0 ? nil : (others - 1, run)
            if others == 0 { try await run() }
        }
    }

    func eraseAll() async { await base.eraseAll() }
}
