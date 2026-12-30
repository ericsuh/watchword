import Foundation
import Testing
import WatchwordCrypto
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordKit
@testable import WatchwordSync

/// Whose a password change is (docs/02-architecture.md §7.7, "Whose change it is"): a device's by its key, never by its
/// ID, which anyone can read in object names and whoever holds the account key can register again.
extension AdversarialAccountTests {
    /// What is published under the new device C's ID by X, a removed or stolen device that holds the account key and
    /// the password A still follows.
    enum Squat: String, CaseIterable, Sendable {
        /// A puppet on a branch of X's own, one change newer than C's.
        case onItsBranch
        /// The same with a chain of changes longer than the fetches an author gets.
        case onItsBranchAtLength
        /// Registered among the entries that count on A, so that A knows C's ID, under another key.
        case amongWhatCounts
        /// The same, with a chain of changes.
        case amongWhatCountsAtLength

        var isKnownThere: Bool { self == .amongWhatCounts || self == .amongWhatCountsAtLength }
        var changes: Int {
            switch self {
            case .onItsBranch: 2
            case .onItsBranchAtLength, .amongWhatCountsAtLength: VaultSession.maximumHeaderAttempts + 2
            case .amongWhatCounts: 0
            }
        }
    }

    /// B changed the password, C was set up with it and changed it again, B followed C and took its own header off the
    /// storage; and X has published `squat` under C's ID. A has synced, and knows neither password.
    static func squatted(
        _ f: Fixture, by squat: Squat
    ) async throws -> (deviceC: UUID, genuine: ObjectDigest, key: DevicePublicKey) {
        let stolen = try await f.enrolled(deviceX)
        let (b, c, deviceC) = try await setUpFromB(f)
        // Made before X hears of any of it, over the registry as it was; planted once C's own header is up.
        let planted = try await puppetChanges(
            from: stolen, count: 1, changes: squat.changes, ids: [deviceC], onOwnBranch: !squat.isKnownThere)
        try await c.session.changePassword(current: secondPassword, new: thirdPassword)
        try await c.session.syncAll()
        try await b.session.syncAll()
        await b.session.lock()
        try await b.session.unlock(password: thirdPassword)
        try await b.session.syncAll()
        let own = try await f.registryView(c).state
        let genuine = own.credential.id
        // Names are taken by whoever creates them first (Z16): here C's own was there before.
        for entry in planted.entries { await f.plant(entry) }
        for header in planted.headers {
            let name = AccountObjectLocation.header(
                accountID: f.accountID, generation: header.generation, author: header.author
            ).name
            if await f.transport.allObjects[name] == nil {
                await f.transport.tamper(name, contents: header.serialized())
            }
        }
        try await waits(f)
        return (deviceC, genuine, try #require(own.devices[deviceC]?.key))
    }

    /// Threat: X, removed or stolen, holds the account key and the password this device still follows, and reads the new
    /// device C's ID in object names. It registers that ID under a key of its own, on a branch of its own or among what
    /// counts here, and publishes newer changes under it. Were they taken for C's, C's own header would not be fetched
    /// or not tried, or be held to X's key: the password the person uses would be a wrong one here, and "It was me"
    /// would lead nowhere, by the unlock or by naming C.
    @Test("another key under a new device's ID takes nothing from it", arguments: Squat.allCases, [true, false])
    func anotherKeyUnderItsID(squat: Squat, byUnlocking: Bool) async throws {
        let f = try await Self.fixture()
        let (deviceC, genuine, key) = try await Self.squatted(f, by: squat)
        let session = f.a.session
        let state = try await f.registryView(f.a).state
        #expect(state.standing(of: deviceC) == (squat.isKnownThere ? .active : .unknown))
        #expect(state.devices[deviceC]?.key != key, "the test is about another case")
        let account = try #require(await session.account)
        let candidates = await session.candidateHeaders(account)
        #expect(candidates.forked.isEmpty)
        #expect(candidates.pending.map(\.credentialID) == [genuine])
        let listed = try #require(try await session.pendingPasswordChanges().first { $0.device == deviceC })
        #expect(!listed.isKnownHere && !listed.registeredBeforeFollowed && listed.canBeFollowed)
        #expect(listed.deviceName == "New phone")

        if byUnlocking {
            await session.lock()
            try await session.unlock(password: Self.thirdPassword)
        } else {
            try await session.followPasswordChange(
                by: deviceC, current: TestVault.password, password: Self.thirdPassword)
        }
        #expect(try await !session.syncAll().awaitingNewPassword)
        #expect(try await Self.titles(f.a) == ["Bank", "Written on C"])
        let after = try await f.registryView(f.a).state
        #expect(after.credential.id == genuine && after.devices[deviceC]?.key == key)
    }

    /// Threat: as above, and the header a sync kept is gone from this device's file (A8), so following C fetches it: past
    /// a chain longer than the three fetches an author gets.
    @Test("naming a device fetches its own header, not one of those published under its ID")
    func namingFetchesItsOwn() async throws {
        let f = try await Self.fixture()
        let (deviceC, genuine, _) = try await Self.squatted(f, by: .onItsBranchAtLength)
        let kept = try await f.a.store.records(in: f.accountID, kind: .accountHeader)
            .filter { $0.recordID != f.accountID }.map(\.key)
        #expect(kept.count == 1)
        try await f.a.store.commit(StoreChange(deletions: kept))
        try await f.a.session.followPasswordChange(
            by: deviceC, current: TestVault.password, password: Self.thirdPassword)
        #expect(try await f.registryView(f.a).state.credential.id == genuine)
    }

    /// Threat: as above, and the person changes the password here. By its ID, registered here under X's key and
    /// counting, C's change would stand as one the person can answer by entering its password or removing the device; it
    /// is asked about instead, as every change of a device not known here. One X makes under the key it registered here
    /// is that of a device which counts, and stands.
    @Test(
        "a change under an ID registered here with another key is asked about, one under that key stands",
        arguments: [Squat.amongWhatCounts, .amongWhatCountsAtLength])
    func standsByItsKey(squat: Squat) async throws {
        let f = try await Self.fixture()
        _ = try await Self.squatted(f, by: squat)
        try await f.a.session.revokeDevice(Self.deviceB, password: .keepPassword(current: TestVault.password))
        let waiting = Set(try await f.registryView(f.a).state.pendingCredentials.map(\.id))
        let expected: VaultError =
            squat.changes == 0 ? .passwordChangesPassedOver(waiting) : .passwordChangedOnAnotherDevice
        await #expect(throws: expected) {
            try await f.a.session.changePassword(current: TestVault.password, new: Self.newPassword)
        }
    }

    /// Threat: X publishes changes under the ID of a device B that is registered here, on a branch where that ID has a
    /// key of X's. B made none itself. They are listed, so the person is told that something waits, and last; no header of
    /// them is a candidate, and none can be followed, with the password X chose or any other.
    @Test("changes published under a registered device's ID with another key are listed last and never followed")
    func anotherKeyUnderARegisteredID() async throws {
        let f = try await Self.fixture()
        let b = try await f.a.enrolledDevice(over: f.transport, seed: 1913, name: "Tablet")
        try await b.session.unlock(password: TestVault.password)
        try await b.session.sync()
        try await f.a.session.sync()
        let deviceB = try #require(await b.session.account?.deviceID)
        let stolen = try await f.enrolled(Self.deviceX)
        await Self.plant(
            try await Self.puppetChanges(from: stolen, count: 1, ids: [deviceB], onOwnBranch: true), in: f)
        try await Self.waits(f)
        let session = f.a.session
        #expect(try await f.registryView(f.a).state.standing(of: deviceB) == .active)
        let account = try #require(await session.account)
        #expect(await session.candidateHeaders(account).pending.isEmpty)
        let listed = try await session.pendingPasswordChanges()
        #expect(listed.map(\.device) == [Self.deviceX, deviceB])
        #expect(listed.last?.isKnownHere == false && listed.last?.canBeFollowed == false)
        #expect(listed.last?.deviceName == "", "B's name is not that of whoever used its ID")
        await #expect(throws: VaultError.noPasswordChangeToFollow(deviceB)) {
            try await session.followPasswordChange(
                by: deviceB, current: TestVault.password, password: Self.newPassword)
        }
    }

    /// An account from before IDs committed (Z157) keeps what it had: its devices' IDs commit to nothing, so there is
    /// only the registered key to go by. One registered here is tried and followed; one that is not is no candidate.
    ///
    /// Threat: X sets up a device under an ID it chose, of which nobody can say whose it is; as a candidate it would take
    /// an attempt and a derivation of its author's choice.
    @Test("with an ID that commits to nothing, a device registered here is tried and another is not")
    func oldAccounts() async throws {
        let f = try await Self.fixture()
        let (_, c, deviceC) = try await Self.setUpFromB(f, named: Self.deviceC)
        #expect(deviceC == Self.deviceC)
        try await c.session.changePassword(current: Self.secondPassword, new: Self.thirdPassword)
        try await c.session.syncAll()
        try await Self.waits(f)
        let session = f.a.session
        let account = try #require(await session.account)
        #expect(await session.candidateHeaders(account).pending.map(\.author) == [Self.deviceB])
        let listed = try await session.pendingPasswordChanges()
        #expect(listed.map(\.device) == [Self.deviceB, deviceC])
        #expect(listed.map(\.canBeFollowed) == [true, false])
        #expect(listed.map(\.isKnownHere) == [true, false] && listed.last?.deviceName == "New phone")
        await session.lock()
        await #expect(throws: CryptoError.authenticationFailed) {
            try await session.unlock(password: Self.thirdPassword)
        }
        try await session.unlock(password: Self.secondPassword)
        #expect(try await f.registryView(f.a).state.credential.author == Self.deviceB)
    }

    /// Threat: X holds the account key and sets up as many devices as a sync fetches headers of, each with changes newer
    /// than the person's own, made on B. By age alone B's header would never be fetched, though an unlock would try it
    /// before any of theirs: the right password would be a wrong one here until the person named B.
    @Test("as many devices not known here as a sync fetches for do not keep a known one's header out")
    func fetchedInTheOrderTried() async throws {
        let f = try await Self.fixture()
        let b = try await f.enrolled(Self.deviceB)
        let stolen = try await f.enrolled(Self.deviceX)
        let planted = try await Self.puppetChanges(
            from: stolen, count: VaultSession.maximumCandidateAuthors, changes: 1, onOwnBranch: true)
        try await b.session.changePassword(current: TestVault.password, new: Self.secondPassword)
        try await b.session.sync()
        await Self.plant(planted, in: f)
        try await Self.waits(f)
        let session = f.a.session
        let account = try #require(await session.account)
        let candidates = await session.candidateHeaders(account).pending.map(\.author)
        #expect(candidates.contains(Self.deviceB))
        // X is an author too, whose own change has no header here.
        #expect(candidates.count == VaultSession.maximumCandidateAuthors - 1)
        // One order: what is listed first is fetched first, and tried first.
        let listed = try await session.pendingPasswordChanges().map(\.device)
        #expect(Set(listed.prefix(2)) == [Self.deviceB, Self.deviceX])
        #expect(candidates == listed.filter { $0 != Self.deviceX }.prefix(candidates.count).map { $0 })
        await session.lock()
        try await session.unlock(password: Self.secondPassword)
        #expect(try await f.registryView(f.a).state.credential.author == Self.deviceB)
    }
}
