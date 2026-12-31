import Foundation
import SecureMemory
import Testing
import WatchwordCrypto
import WatchwordModel
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordKit

/// A password change that does not stand in the way of one made here, its author removed or unknown, may still be the
/// person's own: they are asked, and both answers must work (docs/02-architecture.md §7.8, "Changing the password from
/// Settings"; §7.7 for the unlock).
extension AdversarialAccountTests {
    static let secondPassword = "changed on the second one"
    static let thirdPassword = "changed on the third one"

    /// B changes the password and C is set up with it, with an item only C has written. A knows neither yet.
    /// C's ID is the one its key gives it, as every production device's is; `named` gives it one that commits to nothing,
    /// as a device of an account from before IDs committed has.
    static func setUpFromB(
        _ f: Fixture, named id: UUID? = nil
    ) async throws -> (b: TestVault, c: TestVault, deviceC: UUID) {
        let b = try await f.enrolled(deviceB)
        try await b.session.changePassword(current: TestVault.password, new: secondPassword)
        try await b.session.sync()
        let c = try await b.enrolledDevice(
            deviceID: id, over: f.transport, seed: 1912, password: secondPassword, name: "New phone")
        try await c.session.unlock(password: secondPassword)
        try await c.session.save(Item(vaultID: f.personal, title: "Written on C", scopes: [], fields: []))
        try await c.session.syncAll()
        return (b, c, try #require(await c.session.account?.deviceID))
    }

    static func titles(_ vault: TestVault) async throws -> Set<String> {
        Set(try await vault.session.items().items.map(\.title))
    }

    /// Threat: none but the person's own forgetting, which the code cannot tell from an attack: they changed the password
    /// on an old phone B, set a new one C up from it, and on this device, not told of it, remove B with the password
    /// kept. A change made here then counts nowhere C looks: C never asks for it, is on no screen here, and what is made
    /// on it reaches nobody. So nothing is changed before they were asked. "It was me" brings everything; "it was not"
    /// goes on, and costs what §7.8 says it does.
    @Test(
        "a change made on a device since removed is asked about, and each answer does what it says",
        arguments: [true, false])
    func setUpFromARemovedDevice(itWasMe: Bool) async throws {
        let f = try await Self.fixture()
        let (_, c, deviceC) = try await Self.setUpFromB(f)
        try await Self.waits(f)
        try await f.a.session.revokeDevice(Self.deviceB, password: .keepPassword(current: TestVault.password))
        try await f.a.session.syncAll()
        let state = try await f.registryView(f.a).state
        #expect(state.standing(of: Self.deviceB) == .revoked && state.standing(of: deviceC) == .unknown)
        let changes = state.pendingCredentials.map(\.id)
        #expect(changes.count == 1)
        if itWasMe {
            await #expect(throws: VaultError.passwordChangesPassedOver(Set(changes))) {
                try await f.a.session.changePassword(current: TestVault.password, new: Self.newPassword)
            }
            await f.a.session.lock()
            try await f.a.session.unlock(password: Self.secondPassword)
            #expect(try await !f.a.session.syncAll().awaitingNewPassword)
            #expect(try await Self.titles(f.a) == ["Bank", "Written on C"])
            let after = try await f.registryView(f.a).state
            #expect(after.standing(of: Self.deviceB) == .revoked && after.standing(of: deviceC) == .active)
            // Nothing waits any more, and nothing is asked.
            try await f.a.session.changePassword(current: Self.secondPassword, new: Self.newPassword)
            try await f.a.session.syncAll()
            try await c.session.syncAll()
            #expect(try await c.session.isAwaitingNewPassword())
        } else {
            try await Self.changedPastTheQuestion(f.a, about: changes)
            try await f.a.session.syncAll()
            #expect(try await !c.session.syncAll().awaitingNewPassword)
            try await f.a.session.syncAll()
            #expect(try await Self.titles(f.a) == ["Bank"])
            #expect(try await f.a.session.devices().allSatisfy { $0.id != deviceC })
            await #expect(throws: VaultError.unknownDevice(deviceC)) {
                try await f.a.session.revokeDevice(
                    deviceC, password: .keepPassword(current: Self.newPassword))
            }
            // What the person is told to do first: it is all still there to be exported.
            #expect(try await Self.titles(c) == ["Bank", "Written on C"])
        }
    }

    /// Threat: as above, and the password was changed once more on C. The one the person uses is C's, a device that
    /// counts for nothing here; B has followed it and taken its own header off the storage. If the header of a device
    /// not known here were not tried, no password they know but the retired one would open this device again, and the
    /// answer "it was me" would lead nowhere.
    @Test(
        "the password of a device not known here opens this one, whether its introducer was removed",
        arguments: [true, false])
    func passwordOfAnUnknownDevice(isRemoved: Bool) async throws {
        let f = try await Self.fixture()
        let (b, c, deviceC) = try await Self.setUpFromB(f)
        try await c.session.changePassword(current: Self.secondPassword, new: Self.thirdPassword)
        try await c.session.syncAll()
        try await b.session.syncAll()
        await b.session.lock()
        try await b.session.unlock(password: Self.thirdPassword)
        try await b.session.syncAll()
        let authors = await f.headerNames().compactMap { name -> UUID? in
            guard case .header(_, _, let author)? = AccountObjectLocation(name: name) else { return nil }
            return author
        }
        #expect(!authors.contains(Self.deviceB) && authors.contains(deviceC), "the test is about another case")

        try await Self.waits(f)
        if isRemoved {
            try await f.a.session.revokeDevice(
                Self.deviceB, password: .keepPassword(current: TestVault.password))
        }
        #expect(try await f.registryView(f.a).state.standing(of: deviceC) == .unknown)
        await f.a.session.lock()
        await #expect(throws: VaultError.passwordChangedOnAnotherDevice) {
            try await f.a.session.unlock(password: TestVault.password)
        }
        await #expect(throws: CryptoError.authenticationFailed) {
            try await f.a.session.unlock(password: "none of these")
        }
        try await f.a.session.unlock(password: Self.thirdPassword)
        #expect(try await !f.a.session.syncAll().awaitingNewPassword)
        #expect(try await Self.titles(f.a) == ["Bank", "Written on C"])
        let state = try await f.registryView(f.a).state
        #expect(state.standing(of: Self.deviceB) == (isRemoved ? .revoked : .active))
        #expect(state.standing(of: deviceC) == .active)
    }

    /// Threat: the holder of a stolen device X that still counts sets up puppets of their own with a password they chose,
    /// each changing it once more, so that their changes are newer than the person's. An unlock tries three. Were
    /// devices not known here tried by age like the rest, the person's own change, made on B, would never be.
    @Test("devices not known here take no attempt from one that is")
    func puppetsComeLast() async throws {
        let f = try await Self.fixture()
        let b = try await f.enrolled(Self.deviceB)
        let stolen = try await f.enrolled(Self.deviceX)
        let kit = try await f.a.session.emergencyKit(password: TestVault.password)
        await Self.plant(try await Self.rogueChange(from: stolen, passwords: [Self.thiefPassword]), in: f)
        // All set up before any of them changes it: an account is joined with its newest password only.
        var puppets: [TestVault] = []
        for number in 1...3 {
            let puppet = f.fresh(seed: 700 + UInt64(number))
            try await puppet.session.enrol(
                password: Self.thiefPassword, secretKey: kit.secretKey, accountID: f.accountID)
            try await puppet.session.sync()
            puppets.append(puppet)
        }
        for (number, puppet) in puppets.enumerated() {
            try await puppet.session.changePassword(current: Self.thiefPassword, new: "a puppet's password \(number)")
        }
        for puppet in puppets { try await puppet.session.sync() }
        try await b.session.changePassword(current: TestVault.password, new: Self.secondPassword)
        try await b.session.sync()
        try await Self.waits(f)
        let account = try #require(await f.a.session.account)
        #expect(await f.a.session.candidateHeaders(account).pending.count == 5)
        await f.a.session.lock()
        try await f.a.session.unlock(password: Self.secondPassword)
        #expect(try await f.registryView(f.a).state.credential.author == Self.deviceB)
    }

    /// Threat: the holder of a removed device publishes one more change while the person answers the question about the
    /// last, or while the new password is derived, or signed. Named are the changes they were shown; one that they were
    /// not may be their own, and is asked about. Nor can the holder go on with it: what waits is asked about once more
    /// for each sync that brings one, the change is made without a sync, and after it nothing of theirs waits again.
    @Test(
        "a change that arrives after the question is asked about, and none waits once the password is changed",
        arguments: ["before the answer", "while deriving", "at the last read"])
    func arrivesAfterTheQuestion(when: String) async throws {
        let f = try await Self.fixture()
        let (device, store) = try await Self.hooked(f)
        let session = device.session
        let stolen = try await f.enrolled(Self.deviceX)
        var rogues: [RogueChange] = []
        for number in 0..<3 {
            rogues.append(
                try await Self.rogueChange(
                    from: stolen, passwords: ["chosen by the thief \(number)"], seed: 2020 + UInt64(number)))
        }
        let ids = rogues.map { $0.credentials[0].id }
        await Self.plant(rogues[0], in: f)
        try await session.syncAll()
        try await session.revokeDevice(Self.deviceX, password: .keepPassword(current: TestVault.password))
        await #expect(throws: VaultError.passwordChangesPassedOver([ids[0]])) {
            try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        }

        await Self.plant(rogues[1], in: f)
        let account = try await store.loadAccount()
        let change: @Sendable () async throws -> Void = {
            try await session.changePassword(
                current: TestVault.password, new: Self.newPassword, passingOver: [ids[0]])
        }
        var result: Result<Void, any Error> = .success(())
        switch when {
        case "while deriving":
            result = try await Self.meanwhile(.passwordChangeDerivation, in: device, change: change) {
                try await session.syncAll()
            }
        case "at the last read":
            // The listing of headers is the last thing read before the registry is read once more.
            await store.onNextHeaderListing { await store.beforeNextRegistryRead { _ = try? await session.syncAll() } }
            do { try await change() } catch { result = .failure(error) }
            #expect(await store.hookRan)
        default:
            try await session.syncAll()
            do { try await change() } catch { result = .failure(error) }
        }
        #expect(throws: VaultError.passwordChangesPassedOver(Set(ids[..<2]))) { try result.get() }
        #expect(try await store.loadAccount() == account)
        #expect(await session.readAnchor(f.accountID)?.intent == nil)

        // Published and not fetched: the change needs no sync, and so waits for nothing that only a sync brings.
        await Self.plant(rogues[2], in: f)
        try await session.changePassword(
            current: TestVault.password, new: Self.newPassword, passingOver: Set(ids[..<2]))
        #expect(try await !session.syncAll().awaitingNewPassword)
        #expect(try await f.registryView(device).state.pendingCredentials.isEmpty)
        try await session.changePassword(current: Self.newPassword, new: "a third password")
    }

    /// Threat: the holder of a removed device publishes more changes than the Keychain's anchor remembers (sixteen), and
    /// with them the person's own is among those it does not. The person is asked about every one that is listed.
    @Test("more changes than the anchor remembers are asked about, every one")
    func moreThanTheAnchorRemembers() async throws {
        let f = try await Self.fixture()
        let stolen = try await f.enrolled(Self.deviceX)
        let count = RegistryAnchor.maximumPending + 1
        let rogue = try await Self.rogueChange(from: stolen, passwords: [String?](repeating: nil, count: count))
        await Self.plant(rogue, in: f)
        try await Self.waits(f)
        try await f.a.session.revokeDevice(Self.deviceX, password: .keepPassword(current: TestVault.password))
        #expect(await f.a.session.readAnchor(f.accountID)?.pending.count == RegistryAnchor.maximumPending)
        try await Self.changedPastTheQuestion(f.a, about: rogue.credentials.map(\.id))
    }

    /// Threat: the holder of a removed device, who has the account key, puts a header of their own under the name of a
    /// genuine change's, with a derivation they chose. Taken for its author's it would be what an unlock spends its
    /// attempt on, and keep the genuine one out. It is the author's only under the author's key, which for a device not
    /// known here is the one its change's ancestors register.
    @Test("a header another device signed is no candidate, its author known here or not", arguments: [true, false])
    func headerSignedByAnother(isKnown: Bool) async throws {
        let f = try await Self.fixture()
        let stolen = try await f.enrolled(Self.deviceX)
        let (_, c, deviceC) = try await Self.setUpFromB(f)
        if !isKnown {
            try await c.session.changePassword(current: Self.secondPassword, new: Self.thirdPassword)
            try await c.session.syncAll()
        }
        let author = isKnown ? Self.deviceB : deviceC
        let name = try #require(
            await f.headerNames().first {
                guard case .header(_, _, author)? = AccountObjectLocation(name: $0) else { return false }
                return true
            })
        let genuine = try #require(
            try await f.transport.fetch(name, maximumLength: AccountHeaderObject.maximumLength))
        var forged = try AccountHeaderObject.parse(genuine)
        forged.deviceSignature = try await stolen.session.deviceSignature(
            forged.signedPart, domain: .accountHeader, account: try #require(await stolen.session.account))
        await f.transport.tamper(name, contents: forged.serialized())
        try await Self.waits(f)
        let account = try #require(await f.a.session.account)
        let state = try await f.registryView(f.a).state
        #expect(state.standing(of: author) == (isKnown ? .active : .unknown))
        #expect(await f.a.session.candidateHeaders(account).pending.allSatisfy { $0.author != author })
        await f.transport.tamper(name, contents: genuine)
        try await f.a.session.syncAll()
        #expect(await f.a.session.candidateHeaders(account).pending.contains { $0.author == author })
    }

    // MARK: - What a step leaves in memory

    /// Threat: none of an adversary's own; a sync or the Devices screen reads what this device follows as its own change
    /// is written: the anchor from before it, the entries from after. In that view the change is another device's. Kept,
    /// the right new password would be refused as changed elsewhere until something made the session read again.
    @Test(
        "a view read across a step is read again, and does not make this device's change another's",
        arguments: ["the anchor", "the entries"])
    func viewReadAcrossAStep(late: String) async throws {
        let f = try await Self.fixture()
        let (device, store) = try await Self.hooked(f)
        let session = device.session
        let record = try #require(await session.account)
        let (reading, readingBegan) = AsyncStream.makeStream(of: Void.self)
        let (stepped, stepEnded) = AsyncStream.makeStream(of: Void.self)
        let reader = LockedValue<Task<RegistryView, any Error>?>(nil)
        await store.beforeNextAccountCommit {
            await session.invalidateRegistry()
            let hold: @Sendable () async -> Void = {
                readingBegan.finish()
                for await _ in stepped {}
            }
            // Whether the anchor is this device's own is judged by the header's row, whose answer is what is late.
            if late == "the anchor" {
                await store.afterNextHeaderRead(hold)
            } else {
                await store.beforeNextRegistryRead(hold)
            }
            reader.withLock { $0 = Task { try await session.registry(record) } }
            for await _ in reading {}
        }
        try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        stepEnded.finish()
        let view = try #require(try await reader.withLock { $0 }?.value)
        #expect(view.state.credential.generation == 1 && view.state.pendingCredentials.isEmpty)
        #expect(try await !session.isAwaitingNewPassword())
        try await session.changePassword(current: Self.newPassword, new: "a third password")
    }

    /// Threat: as above. What is read while the step is under way is the registry from before it, and right until the
    /// step ends, but never kept: whatever ends a step has nothing to clear that a reader put there since.
    @Test("a view read during a step is answered and not kept")
    func viewReadDuringAStep() async throws {
        let f = try await Self.fixture()
        let (device, store) = try await Self.hooked(f)
        let session = device.session
        let record = try #require(await session.account)
        let kept = LockedValue<[Bool]>([])
        await store.beforeNextAccountCommit {
            await session.invalidateRegistry()
            let view = try? await session.registry(record)
            let isKept = await session.registryView != nil
            kept.withLock { $0 = [view?.state.credential.generation == 0, isKept] }
        }
        try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        #expect(kept.withLock { $0 } == [true, false])
    }

    /// Threat: none of an adversary's own; the commit landed and nothing could be read back, so the session goes on with
    /// the key from before. Quick unlock turned on now, with the right new password, would wrap that key: said to be on,
    /// and refused the first time it is used.
    @Test("quick unlock is not turned on with a key that is no longer the account's")
    func quickUnlockWithTheKeyFromBefore() async throws {
        let f = try await Self.fixture()
        let (device, store) = try await Self.hooked(f)
        let session = device.session
        await store.landAndFailNextAccountCommit(refusingReads: true)
        await #expect(throws: RecordStoreError.checkpointIncomplete) {
            try await session.changePassword(current: TestVault.password, new: Self.newPassword)
        }
        await store.allowReads()
        await #expect(throws: VaultError.quickUnlockRefused(.passwordUnlockNeeded)) {
            try await session.enableQuickUnlock(password: Self.newPassword)
        }
        #expect(try await session.status().quickUnlock == nil)
        await session.lock()
        try await session.unlock(password: Self.newPassword)
        try await session.enableQuickUnlock(password: Self.newPassword)
        await session.lock()
        try await session.quickUnlock()
    }
}
