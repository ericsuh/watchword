import Foundation
import Testing
import WatchwordEnvelope
import WatchwordKit
import WatchwordModel
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordPresentation

/// What a screen says when something was done and the vault could not be read again to show it: never that the vault is
/// unchanged (docs/02-architecture.md §7.6).
@Suite("Screen models: read again after a change") @MainActor
struct ReadAgainTests {
    static let done = ErrorWording.message(for: ReadAgainFailed())

    @Test("the sentence says that it was done, that the screen may be out of date, and what to do")
    func wording() {
        for part in [
            "That was done", "could not read your vault again", "out of date", "lock Watchword and unlock it",
            "quit it and open it",
        ] {
            #expect(Self.done.contains(part))
        }
        #expect(!Self.done.contains("unchanged"))
    }

    /// A sync that merged before it failed, or a role changed whose key could not then be replaced: neither left the
    /// vault as it was.
    @Test("an error without a sentence of its own never says that the vault is unchanged")
    func unknownErrors() {
        struct Unknown: Error {}
        for error in [Unknown(), RecordStoreError.malformedRow("x"), VaultError.noAccount] as [any Error] {
            #expect(!ErrorWording.message(for: error).contains("unchanged"))
        }
        #expect(ErrorWording.message(for: Unknown()) == ErrorWording.unknown)
        #expect(ErrorWording.unknown.contains("could not be finished"))
    }

    @Test("a list that could not be read says that, and not that something was done")
    func nothingWasDone() async throws {
        let setting = try await Self.oneItem("restore")
        let model = TrashModel(context: ScreenContext(session: setting.session))
        await setting.store.reset(failingFrom: 1)
        await model.load()
        #expect(model.errorMessage != nil && model.errorMessage != Self.done)
    }

    @Test("where the Trash is a choice, the person is told since when the item is there and until when it would stay")
    func trashChoice() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let (since, until) = (now.addingTimeInterval(-86_400 * 35), now.addingTimeInterval(86_400 * 30))
        #expect(TrashChoice.describe(nil) == "Not in the Trash")
        #expect(TrashChoice.describe(since) == "In the Trash since \(TrashRow.day(since))")
        let explanation = TrashChoice.explanation(at: now)
        #expect(explanation.contains("its 30 days start now"))
        #expect(explanation.contains("until \(TrashRow.day(until)). After that it is deleted permanently"))
    }

    /// One thing a person does on a screen, over a store that can fail.
    private struct Case {
        let store: FailingStore
        let session: VaultSession
        /// Does it, and returns what the screen says.
        let act: @MainActor () async throws -> String?
        /// Whether the vault holds what was asked for.
        let isDone: @MainActor () async throws -> Bool
    }

    /// Wherever the store begins to fail, from the first call to the last: "unchanged" is said of a vault that is, and
    /// a change that was made is said to have been.
    @Test(
        "whichever call of the store fails, the screen says that it was done exactly when it was",
        arguments: ["trash", "archive", "restore", "delete", "rename"])
    func everyFailure(name: String) async throws {
        let clean = try await Self.oneItem(name)
        await clean.store.reset()
        #expect(try await clean.act() == nil)
        #expect(try await clean.isDone())
        let calls = await clean.store.calls
        #expect(calls > 2)
        var afterIt = 0
        for call in 1...calls {
            let setting = try await Self.oneItem(name)
            await setting.store.reset(failingFrom: call)
            let said = try await setting.act()
            await setting.store.reset()
            let isDone = try await setting.isDone()
            // Nothing is said where the screen can do without what it could not read.
            #expect(isDone == (said == nil || said == Self.done), "\(name), call \(call): \(said ?? "nothing")")
            afterIt += said == Self.done ? 1 : 0
        }
        #expect(afterIt > 0, "no failure came after the change")
    }

    private static func oneItem(_ name: String) async throws -> Case {
        let store = FailingStore()
        let vault = TestVault(store: store)
        try await vault.createAccount()
        let session = vault.session
        let personal = try #require(await session.personalVaultID)
        let item = try await session.save(Item(vaultID: personal, title: "Library", scopes: [], fields: []))
        let context = ScreenContext(session: session)
        switch name {
        case "trash", "archive":
            let screens = AppScreenModel(session: session, locks: LockSignal())
            try await screens.start()
            let model = ItemDecisionModel(context: context) { try await screens.reload() }
            return Case(store: store, session: session) {
                if name == "trash" { try await model.trash(item) } else { try await model.setArchived(true, item) }
                return model.notice(about: item.id)
            } isDone: {
                let now = try await session.item(id: item.id)
                // On what is left of the item on screen nothing more is decided until it was read again.
                #expect(
                    model.mayDecide(on: item) == (now.version == item.version || model.notice(about: item.id) == nil))
                #expect(model.mayDecide(on: now))
                return name == "trash" ? now.isTrashed : now.archived
            }
        case "restore", "delete":
            try await session.trash(id: item.id, expecting: ShownItemVersion(item))
            let model = TrashModel(context: context)
            await model.load()
            let row = try #require(model.rows.first)
            return Case(store: store, session: session) {
                if name == "restore" { await model.restore(row) } else { await model.deletePermanently(row) }
                return model.errorMessage
            } isDone: {
                let now = try await session.items().items.first
                return name == "restore" ? now?.isTrashed == false : now == nil
            }
        default:
            let vaultID = try await session.createVault(name: "Home").id
            let model = VaultsModel(context: context)
            await model.load()
            return Case(store: store, session: session) {
                _ = await model.rename(vaultID, to: "Family")
                return model.errorMessage
            } isDone: {
                try await session.vaults().contains { $0.name == "Family" }
            }
        }
    }

    /// The screens whose action is several writes: here the failure is of the last call the screen cannot do without,
    /// which is its own reading.
    @Test(
        "an account screen that could not read itself again says that what was asked for was done",
        arguments: [
            "create", "share", "rotate", "role", "remove", "leave", "remove here", "set up", "revoke", "follow",
            "discard",
        ])
    func accountScreens(name: String) async throws {
        let clean = try await Self.screen(name)
        await clean.store.reset()
        #expect(try await clean.act() == nil)
        #expect(try await clean.isDone())
        var said: String?
        for call in (1...(await clean.store.calls)).reversed() where said == nil {
            let setting = try await Self.screen(name)
            await setting.store.reset(failingFrom: call)
            said = try await setting.act()
            await setting.store.reset()
            #expect(try await setting.isDone())
        }
        #expect(said == Self.done)
    }

    private static func screen(_ name: String) async throws -> Case {
        switch name {
        case "create":
            let store = FailingStore()
            let vault = TestVault(store: store)
            try await vault.createAccount()
            let model = VaultsModel(context: ScreenContext(session: vault.session))
            return Case(store: store, session: vault.session) {
                _ = await model.create(name: "Home")
                return model.errorMessage
            } isDone: {
                try await vault.session.vaults().count == 2
            }
        case "share", "rotate", "role", "remove": return try await ownersScreen(name)
        case "leave", "remove here", "set up": return try await membersScreen(name)
        case "follow": return try await followScreen()
        default: return try await devicesScreen(name)
        }
    }

    private static func ownersScreen(_ name: String) async throws -> Case {
        let store = FailingStore()
        let household = SharedVaultHousehold()
        let owner = try await household.account(seed: 1_601, store: store)
        let session = owner.session
        let vaultID = try await session.createVault(name: "Household").id
        let model = SharedVaultModel(vaultID: vaultID, context: ScreenContext(session: session))
        if name != "share" { try await session.shareVault(vaultID) }
        if name == "role" || name == "remove" {
            let member = try await household.account(seed: 1_602)
            try await owner.invite(member, to: vaultID, as: .readWrite, owner: owner)
        }
        await model.load()
        #expect(model.errorMessage == nil)
        let member = model.members.first { $0.trust != .you }
        return Case(store: store, session: session) {
            switch name {
            case "share": await model.share()
            case "rotate": await model.rotate()
            case "role": await model.changeRole(of: try #require(member), to: .administrator)
            default: await model.remove(try #require(member))
            }
            return model.errorMessage
        } isDone: {
            let members = try await session.sharedVaultStatus(vaultID).membership.members
            switch name {
            case "role": return members.contains { $0.accountID == member?.id && $0.role == .administrator }
            case "remove": return members.count == 1
            default: return true
            }
        }
    }

    private static func membersScreen(_ name: String) async throws -> Case {
        let store = FailingStore()
        let household = SharedVaultHousehold()
        let owner = try await household.account(seed: 1_611)
        let member = try await household.account(seed: 1_612, store: store)
        let vaultID = try await owner.session.createVault(name: "Household").id
        try await owner.session.shareVault(vaultID)
        try await owner.invite(member, to: vaultID, as: .readWrite, owner: owner)
        var session = member.session
        if name == "remove here" {
            _ = try await owner.session.removeMember(member.accountID, from: vaultID)
            try await session.sync()
        } else if name == "set up" {
            await member.state.tamper(.ledger, vaultID: vaultID, value: Array(repeating: 0x57, count: 96))
            let relaunched = member.vault.relaunched()
            session = relaunched.session
            await session.configureSharing(
                SharingSettings(state: member.state, contacts: member.contacts, directory: household.directory))
            try await session.unlock(password: TestVault.password)
        }
        let model = SharedVaultModel(vaultID: vaultID, context: ScreenContext(session: session))
        await model.load()
        #expect(model.errorMessage == nil)
        return Case(store: store, session: session) {
            switch name {
            case "leave": await model.leave()
            case "set up": await model.setUpAgain()
            default: await model.removeFromThisDevice()
            }
            return model.errorMessage
        } isDone: { [session] in
            guard name == "remove here" else { return true }
            return try await !session.vaults().contains { $0.id == vaultID }
        }
    }

    private static func followScreen() async throws -> Case {
        let store = FailingStore()
        let devices = try await TwoDevices.make(store: store)
        let (first, second) = (devices.first.session, devices.second.session)
        let password = "the person's own new password"
        try await second.changePassword(current: TestVault.password, new: password)
        try await second.sync()
        let model = DevicesModel(context: ScreenContext(session: first))
        await model.syncNow()
        await first.lock()
        try await first.unlock(password: TestVault.password, ignoringPasswordChange: true)
        await model.load()
        let change = try #require(model.passwordChanges.first)
        return Case(store: store, session: first) {
            _ = await model.follow(change, current: TestVault.password, password: password)
            return model.errorMessage
        } isDone: {
            await first.lock()
            try await first.unlock(password: password)
            return true
        }
    }

    private static func devicesScreen(_ name: String) async throws -> Case {
        let store = FailingStore()
        var configuration = SyncSettings(state: InMemorySyncStateStore(), transport: InMemorySyncTransport())
            .configuration
        configuration.maximumVersionJump = 4
        let devices = try await TwoDevices.make(firstConfiguration: configuration, store: store)
        let (first, second) = (devices.first.session, devices.second.session)
        let personal = try #require(await second.personalVaultID)
        var item = try await second.save(Item(vaultID: personal, title: "Library", scopes: [], fields: []))
        if name == "discard" {
            for title in ["1", "2", "3", "4", "5", "6"] {
                item.title = title
                item = try await second.save(item)
            }
        }
        try await second.sync()
        if name == "discard" {
            try await first.sync()
            let model = QuarantineModel(context: ScreenContext(session: first))
            await model.load()
            let row = try #require(model.rows.first)
            return Case(store: store, session: first) {
                await model.discard(row)
                return model.errorMessage
            } isDone: {
                try await first.quarantine().isEmpty
            }
        }
        let model = DevicesModel(context: ScreenContext(session: first))
        await model.load()
        let other = try #require(model.rows.first { !$0.isThisDevice })
        var form = RevocationForm()
        form.currentPassword = TestVault.password
        form.newPassword = "a brand new passphrase"
        form.confirmation = "a brand new passphrase"
        return Case(store: store, session: first) { [form] in
            _ = await model.revoke(other, with: form)
            return model.errorMessage
        } isDone: {
            try await first.devices().contains { $0.id == other.id && $0.isRevoked }
        }
    }
}

/// A record store that counts its calls and, from the one it is told, fails them all.
private actor FailingStore: RecordStore {
    private let base = InMemoryRecordStore()
    private(set) var calls = 0
    private var failing: Int?

    func reset(failingFrom call: Int? = nil) {
        calls = 0
        failing = call
    }

    private func count() throws {
        calls += 1
        if let failing, calls >= failing { throw RecordStoreError.malformedRow("the store fails") }
    }

    func loadAccount() async throws -> AccountRecord? {
        try count()
        return await base.loadAccount()
    }

    func record(_ key: RecordKey) async throws -> StoredRecord? {
        try count()
        return await base.record(key)
    }

    func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        try count()
        return await base.records(in: vaultID, kind: kind)
    }

    func commit(_ change: StoreChange) async throws {
        try count()
        try await base.commit(change)
    }

    func eraseAll() async throws { await base.eraseAll() }
}
