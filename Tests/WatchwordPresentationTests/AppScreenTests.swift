import Foundation
import Testing
import WatchwordEnvelope
import WatchwordKit
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordPresentation

/// Which screen the app shows and what it keeps of the vault (`AppScreenModel`): PRD F5.1, F2.1, and nothing across a
/// lock (Z188).
@Suite("Screen models: the app's screens")
@MainActor
struct AppScreenTests {
    @Test("a new account shows its Emergency Kit, then the list, with somewhere to put a new item")
    func created() async throws {
        let vault = TestVault()
        let screens = AppScreenModel(session: vault.session, locks: LockSignal())
        #expect(screens.phase == .loading)
        try await screens.start()
        #expect(screens.phase == .onboarding)
        try await screens.createAccount()
        #expect(screens.phase == .emergencyKit(try await vault.session.emergencyKit(password: TestVault.password)))
        try await vault.session.confirmEmergencyKitSaved()
        try await screens.reload()
        #expect(screens.phase == .unlocked && screens.vaults.map(\.isPersonal) == [true])
        #expect(screens.newItemVaultID == screens.vaults.first?.id && screens.newItemVaultID != nil)
        await #expect(throws: VaultError.accountAlreadyExists) {
            try await screens.createAccount()
        }
    }

    /// Nobody could open an account whose password was mistyped.
    @Test("no account is made while the two passwords typed differ, and the first screen says so")
    func mistypedPassword() async throws {
        let vault = TestVault()
        let screens = AppScreenModel(session: vault.session, locks: LockSignal())
        try await screens.start()
        for confirmation in ["", TestVault.password + " ", TestVault.password.uppercased()] {
            await #expect(throws: PasswordsDoNotMatch()) {
                try await screens.createAccount(password: TestVault.password, confirmation: confirmation)
            }
        }
        #expect(screens.phase == .onboarding)
        #expect(try await vault.session.state() == .noAccount)
        #expect(ErrorWording.message(for: PasswordsDoNotMatch()) == "The passwords do not match.")
        try await screens.createAccount()
        #expect(try await vault.session.state() == .unlocked)
    }

    /// Leaving the app while it makes the account is the ordinary way into this. Nothing starts again before the person
    /// unlocks, so the first unlock must bring all that the list needs.
    @Test(
        "an account made while a lock came is locked, says so, and works from its first unlock on",
        arguments: [false, true])
    func createdAndLocked(afterTheKeys: Bool) async throws {
        let vault = TestVault()
        let locks = await LockSignal.watching(vault.session)
        let screens = AppScreenModel(session: vault.session, locks: locks)
        try await screens.start()
        await vault.keychain.onStore { item in
            switch item {
            case .secretKey: if !afterTheKeys { _ = await vault.session.handle(.enteredBackground) }
            case .accountSigningKey: if afterTheKeys { _ = await vault.session.handle(.enteredBackground) }
            default: break
            }
        }
        await #expect(throws: AccountMadeAndLocked()) { try await screens.createAccount() }
        await vault.keychain.onStore(nil)
        #expect(screens.phase == .locked)
        #expect(ErrorWording.message(for: AccountMadeAndLocked()).hasPrefix("Your account was created"))

        try await screens.open(vault.session)
        #expect(screens.phase == .emergencyKit(try await vault.session.emergencyKit(password: TestVault.password)))
        try await vault.session.confirmEmergencyKitSaved()
        try await screens.reload()
        #expect(screens.phase == .unlocked && screens.newItemVaultID == screens.vaults.first?.id)
        #expect(screens.newItemVaultID != nil)
        locks.stop()
    }

    /// The gap no hook of the session's reaches: the session has answered with the kit, and the lock comes before the
    /// app has it. The signal's own fire stands for that lock, since it moves nothing in the session.
    @Test("a kit or a list that a lock overtook on its way to the screen is not shown", arguments: [false, true])
    func overtaken(confirmed: Bool) async throws {
        let vault = TestVault()
        let locks = LockSignal()
        let screens = AppScreenModel(session: vault.session, locks: locks)
        try await screens.start()
        await vault.keychain.onStore { item in
            if case .accountSigningKey = item { await locks.fire() }
        }
        await #expect(throws: AccountMadeAndLocked()) { try await screens.createAccount() }
        #expect(screens.phase == .locked, "the kit is on screen after a lock")
        await vault.keychain.onStore(nil)

        #expect(try await vault.session.state() == .locked, "open behind the unlock screen")

        if confirmed {
            try await vault.session.unlock(password: TestVault.password)
            try await vault.session.confirmEmergencyKitSaved()
        }
        let store = ReadThenHookStore(vault.store)
        let again = TestVault(store: store, keychain: vault.keychain, clock: vault.clock)
        let later = AppScreenModel(session: again.session, locks: locks)
        try await later.start()
        // Each read of the kit, and of the list, in turn.
        await store.onRead { await locks.fire() }
        await again.keychain.onRead { _ in await locks.fire() }
        try await later.open(again.session)
        #expect(later.phase == .locked && later.items.isEmpty && later.vaults.isEmpty)
        #expect(try await again.session.state() == .locked, "the unlock screen is over an open vault")
        await again.keychain.onRead(nil)
        await store.onRead(nil)
        try await later.open(again.session)
        #expect(later.phase != .locked)
    }

    @Test("a vault found locked, by any read, goes to the unlock screen with nothing kept", arguments: [false, true])
    func foundLocked(starting: Bool) async throws {
        let store = ReadThenHookStore(InMemoryRecordStore())
        let vault = TestVault(store: store)
        try await vault.createAccount()
        try await vault.session.confirmEmergencyKitSaved()
        _ = try await TrashScreenTests.saved(vault, "Library")
        let screens = AppScreenModel(session: vault.session, locks: LockSignal())
        if !starting {
            try await screens.start()
            #expect(screens.phase == .unlocked && screens.items.count == 1 && screens.vaults.count == 1)
        }
        // A window that opens on an open vault asks first and reads then: the lock comes in between.
        await store.onRead { await vault.session.lock() }
        await #expect(throws: VaultError.locked) {
            if starting { try await screens.start() } else { try await screens.reload() }
        }
        #expect(screens.phase == .locked && screens.items.isEmpty && screens.vaults.isEmpty)
    }

    /// A lock can land after the last read and before the app has heard whether there was one. Here it is queued in the
    /// session right behind the first question about it.
    @Test("a lock that comes as a starting window asks about locks does not leave it loading")
    func lockedAsItAsks() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        try await vault.session.confirmEmergencyKitSaved()
        let session = vault.session
        let locks = LockSignal()
        let lock = OneTask()
        let value = try await locks.unlessLocked(session) {
            // This begins once the main actor is free: the question has been put to the session by then, and its answer
            // is heard here only afterwards. So the lock is behind the first question, and before any second one.
            lock.task = Task { @MainActor in await session.lock() }
            return true
        }
        await lock.task?.value
        #expect(value == true, "the session was asked twice, and the lock came between")
        #expect(try await session.state() == .locked)
    }

    /// The app's own drops count as locks too, and need not be of a vault that is locked.
    @Test("a starting window whose reads count for nothing goes to the unlock screen, over a locked vault")
    func startThatStoresNothing() async throws {
        let store = ReadThenHookStore(InMemoryRecordStore())
        let vault = TestVault(store: store)
        try await vault.createAccount()
        let locks = LockSignal()
        let screens = AppScreenModel(session: vault.session, locks: locks)
        await store.onRead { await locks.fire() }
        await vault.keychain.onRead { _ in await locks.fire() }
        try await screens.start()
        #expect(screens.phase == .locked)
        #expect(try await vault.session.state() == .locked)
        await store.onRead(nil)
        await vault.keychain.onRead(nil)
        try await screens.open(vault.session)
        #expect(screens.phase == .emergencyKit(try await vault.session.emergencyKit(password: TestVault.password)))
    }

    /// The spinner has no way out and says nothing: every failed start leaves it, with what the app may claim to know.
    @Test("a start that fails says so, on the unlock screen if there is a vault to unlock", arguments: [false, true])
    func startThatFails(open: Bool) async throws {
        let store = ReadThenHookStore(InMemoryRecordStore())
        let first = TestVault(store: store)
        try await first.createAccount()
        try await first.session.confirmEmergencyKitSaved()
        let vault = open ? first : first.relaunched()
        let screens = AppScreenModel(session: vault.session, locks: LockSignal())
        await store.fail(true)
        await #expect(throws: RecordStoreError.self) { try await screens.start() }
        // Read or not, whether there is an account is not known in the second case: neither to make one nor to unlock.
        #expect(screens.phase == (open ? .locked : .unavailable(AppScreenModel.unreadable)))
        await store.fail(false)
        #expect(try await vault.session.state() == .locked)
        // The next window finds out.
        try await screens.start()
        #expect(screens.phase == .locked)
        try await screens.open(vault.session)
        #expect(screens.phase == .unlocked)
        // And one that fails takes nothing from what is shown.
        await store.fail(true)
        await #expect(throws: RecordStoreError.self) { try await screens.start() }
        #expect(screens.phase == .unlocked)
        #expect(try await vault.session.state() == .unlocked)
    }

    /// The unlock screen says that there is an account, and only an unlock leaves it: a vault said to be unavailable is
    /// read by the next window without one.
    @Test("a start that fails takes nothing from another that has found the account")
    func startFailedBesideAnother() async throws {
        let store = ReadThenHookStore(InMemoryRecordStore())
        let first = TestVault(store: store)
        try await first.createAccount()
        let screens = AppScreenModel(session: first.relaunched().session, locks: LockSignal())
        await store.onRead { @MainActor in
            await store.onRead(nil)
            await #expect(throws: Never.self) { try await screens.start() }
            #expect(screens.phase == .locked)
            await store.fail(true)
        }
        await #expect(throws: RecordStoreError.self) { try await screens.start() }
        #expect(screens.phase == .locked)
    }

    @Test("a window's start leaves an account that is being made to the call that makes it")
    func startBesideACreation() async throws {
        let vault = TestVault()
        let screens = AppScreenModel(session: vault.session, locks: LockSignal())
        try await screens.start()
        // The vault is open by now, and the creation has not ended.
        await vault.keychain.onStore { @MainActor item in
            guard case .accountSigningKey = item else { return }
            await vault.keychain.onStore(nil)
            #expect(await (try? vault.session.state()) == .unlocked)
            await #expect(throws: Never.self) { try await screens.start() }
            #expect(screens.phase == .onboarding)
        }
        try await screens.createAccount()
        #expect(screens.phase == .emergencyKit(try await vault.session.emergencyKit(password: TestVault.password)))
    }

    /// Every window starts the app's model again. One that asked before the account was made hears that there is none.
    @Test("a window's start does not put an answer from before over what another call has shown since")
    func startOvertaken() async throws {
        let store = ReadThenHookStore(InMemoryRecordStore())
        let vault = TestVault(store: store)
        let screens = AppScreenModel(session: vault.session, locks: LockSignal())
        await store.onRead {
            await store.onRead(nil)
            await #expect(throws: Never.self) { try await screens.createAccount() }
        }
        try await screens.start()
        guard case .emergencyKit = screens.phase else {
            Issue.record("the kit was taken off the screen: \(screens.phase)")
            return
        }
    }

    /// The same with a vault that another call has opened meanwhile.
    @Test("a window's start that heard of a locked vault does not cover the one another call has shown since")
    func startOvertakenByAnUnlock() async throws {
        let store = ReadThenHookStore(InMemoryRecordStore())
        let first = TestVault(store: store)
        try await first.createAccount()
        try await first.session.confirmEmergencyKitSaved()
        let vault = first.relaunched()
        let screens = AppScreenModel(session: vault.session, locks: LockSignal())
        // The account is read before the vault is opened, so what `start` hears is `locked`.
        let reads = OneTask()
        await store.onRead { @MainActor in
            await store.onRead(nil)
            reads.task = Task { try? await screens.open(vault.session) }
            await reads.task?.value
        }
        try await screens.start()
        #expect(reads.task != nil && screens.phase == .unlocked && screens.vaults.count == 1)
    }

    /// Z188's own case: the session has locked and opened again before the signal has said a word.
    @Test("what was read across a lock is dropped though no listener has heard of the lock yet")
    func lockedAndReopenedUnheard() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let value = try await LockSignal().unlessLocked(vault.session) {
            await vault.session.lock()
            try await vault.session.unlock(password: TestVault.password)
            return true
        }
        #expect(value == nil)
    }

    @Test("the vaults alone are not stored across a lock either, nor where the vault is not shown")
    func vaultsAcrossALock() async throws {
        let store = ReadThenHookStore(InMemoryRecordStore())
        let vault = TestVault(store: store)
        try await vault.createAccount()
        try await vault.session.confirmEmergencyKitSaved()
        let locks = LockSignal()
        let screens = AppScreenModel(session: vault.session, locks: locks)
        try await screens.start()
        _ = try await vault.session.createVault(name: "Work")
        await store.onRead { await locks.fire() }
        try await screens.reloadVaults()
        #expect(screens.vaults.count == 1)
        await store.onRead(nil)
        try await screens.reloadVaults()
        #expect(screens.vaults.count == 2)
        await vault.session.lock()
        await screens.locked().value
        try await vault.session.unlock(password: TestVault.password)
        try await screens.reloadVaults()
        try await screens.reload()
        #expect(screens.phase == .locked && screens.vaults.isEmpty, "only the call that opened the vault shows it")
    }

    @Test("the vault shown takes a new item, and the choice goes with the vault")
    func filter() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        try await vault.session.confirmEmergencyKitSaved()
        let work = try await vault.session.createVault(name: "Work")
        let screens = AppScreenModel(session: vault.session, locks: LockSignal())
        try await screens.start()
        let personal = try #require(screens.newItemVaultID)
        #expect(personal != work.id)
        screens.vaultFilter = work.id
        #expect(screens.newItemVaultID == work.id)
        try await vault.session.deleteVault(id: work.id, confirmingItemCount: 0)
        try await screens.reloadVaults()
        #expect(screens.vaultFilter == nil && screens.newItemVaultID == personal)
        screens.locked()
        #expect(screens.phase == .locked && screens.vaults.isEmpty)
    }

    /// The button beside the password's unlock, and a second window. The one that opened the vault shows it; the other
    /// has nothing to show, and says so while there is nothing to see.
    @Test("an unlock that another one beat leaves the vault to that one", arguments: [false, true])
    func beaten(theOtherFails: Bool) async throws {
        let store = ReadThenHookStore(InMemoryRecordStore())
        let vault = TestVault(store: store)
        try await vault.createAccount()
        try await vault.session.confirmEmergencyKitSaved()
        try await vault.session.enableQuickUnlock(password: TestVault.password)
        await vault.session.lock()
        let screens = AppScreenModel(session: vault.session, locks: LockSignal())
        try await screens.start()
        let unlocking = UnlockModel(context: ContextProbe().context(vault.session), privacy: ScreenPrivacy())
        // Quick unlock opens the vault while the typed one is on its way, and reads it once that one has ended.
        let (typedEnded, ended) = AsyncStream.makeStream(of: Void.self)
        let (quickOpened, opened) = AsyncStream.makeStream(of: Void.self)
        let quick = OneTask()
        await vault.keychain.onRead { @MainActor item in
            guard case .secretKey = item else { return }
            await vault.keychain.onRead(nil)
            quick.task = Task {
                do {
                    try await screens.open {
                        try await vault.session.quickUnlock()
                        opened.finish()
                        for await _ in typedEnded {}
                        await store.fail(theOtherFails)
                        return true
                    }
                    #expect(!theOtherFails)
                } catch {
                    #expect(theOtherFails && error is RecordStoreError)
                }
            }
            for await _ in quickOpened {}
        }
        unlocking.password = TestVault.password
        await #expect(throws: VaultStillOpening()) { try await screens.open { try await unlocking.unlock() } }
        #expect(unlocking.errorMessage == nil && unlocking.password.isEmpty)
        #expect(screens.phase == .locked, "it shows nothing itself")
        #expect(try await vault.session.state() == .unlocked, "it took the vault from the call that is reading it")
        ended.finish()
        await quick.task?.value
        await store.fail(false)
        #expect(screens.phase == (theOtherFails ? .locked : .unlocked))
        #expect(try await vault.session.state() == (theOtherFails ? .locked : .unlocked))
        if !theOtherFails {
            // Once the vault is on screen there is nothing to say either.
            try await screens.open { throw VaultError.alreadyUnlocked }
            #expect(screens.phase == .unlocked)
        }
    }

    /// Threat: with the vault open behind the unlock screen, a new window is one key press away for whoever is there.
    @Test(
        "a window's start shows nothing over the unlock screen, and takes nothing from the call that opened the vault")
    func windowBesideAnUnlock() async throws {
        let store = ReadThenHookStore(InMemoryRecordStore())
        let vault = TestVault(store: store)
        try await vault.createAccount()
        await vault.session.lock()
        let screens = AppScreenModel(session: vault.session, locks: LockSignal())
        try await screens.start()
        let (held, release) = AsyncStream.makeStream(of: Void.self)
        let (isReading, reads) = AsyncStream.makeStream(of: Void.self)
        let unlock = OneTask()
        unlock.task = Task {
            do {
                try await screens.open {
                    try await vault.session.unlock(password: TestVault.password)
                    await vault.keychain.onRead { _ in
                        await vault.keychain.onRead(nil)
                        reads.finish()
                        for await _ in held {}
                    }
                    return true
                }
            } catch { Issue.record(error) }
        }
        for await _ in isReading {}
        try await screens.start()
        #expect(screens.phase == .locked, "the Emergency Kit without a password")
        #expect(try await vault.session.state() == .unlocked)
        release.finish()
        await unlock.task?.value
        #expect(screens.phase == .emergencyKit(try await vault.session.emergencyKit(password: TestVault.password)))

        // With no such call, the window's own end locks it.
        await vault.session.lock()
        await screens.locked().value
        try await vault.session.unlock(password: TestVault.password)
        try await screens.start()
        #expect(screens.phase == .locked)
        #expect(try await vault.session.state() == .locked)
    }

    /// `settle` asks the session whether the vault is open. A call that begins while it waits for the answer has the
    /// vault to itself.
    @Test("an unlock that begins while the app asks whether to lock the vault keeps it")
    func unlockAsTheAppAsks() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        try await vault.session.confirmEmergencyKitSaved()
        await vault.session.lock()
        let session = vault.session
        let screens = AppScreenModel(session: session, locks: LockSignal())
        try await screens.start()
        try await session.unlock(password: TestVault.password)
        // Both wait for the main actor in this order, so the unlock begins before the answer is heard.
        let settling = screens.locked()
        let (going, release) = AsyncStream.makeStream(of: Void.self)
        let unlock = OneTask()
        unlock.task = Task {
            do {
                try await screens.open {
                    for await _ in going {}
                    return true
                }
            } catch { Issue.record(error) }
        }
        await settling.value
        #expect(try await session.state() == .unlocked, "locked under a call that is showing it")
        release.finish()
        await unlock.task?.value
        #expect(screens.phase == .unlocked)
    }

    /// A read that a lock ended can say so once the person has unlocked again: one lock costs one unlock.
    @Test("a reload that an old lock ended takes nothing from the vault opened since", arguments: 1...4)
    func reloadFromBeforeTheLock(read: Int) async throws {
        let store = ReadThenHookStore(InMemoryRecordStore())
        let vault = TestVault(store: store)
        try await vault.createAccount()
        try await vault.session.confirmEmergencyKitSaved()
        let locks = LockSignal()
        let screens = AppScreenModel(session: vault.session, locks: locks)
        try await screens.start()
        let reads = Tally()
        await store.onRead { @MainActor in
            reads.count += 1
            guard reads.count == read else { return }
            await store.onRead(nil)
            await vault.session.lock()
            locks.fire()
            await screens.locked().value
            await #expect(throws: Never.self) { try await screens.open(vault.session) }
        }
        try await screens.reload()
        #expect(reads.count == read && screens.phase == .unlocked && screens.vaults.count == 1)
        #expect(try await vault.session.state() == .unlocked)
    }

    /// `reload` is of what is on screen already, so nothing waits for it: one that never ends must not keep the app from
    /// locking a vault that is open behind the unlock screen.
    @Test("a reload that never ends does not leave a vault open behind the unlock screen")
    func hungReload() async throws {
        let store = ReadThenHookStore(InMemoryRecordStore())
        let vault = TestVault(store: store)
        try await vault.createAccount()
        try await vault.session.confirmEmergencyKitSaved()
        let screens = AppScreenModel(session: vault.session, locks: LockSignal())
        try await screens.start()
        let (never, answer) = AsyncStream.makeStream(of: Void.self)
        let (isStuck, stuck) = AsyncStream.makeStream(of: Void.self)
        await store.onRead {
            await store.onRead(nil)
            stuck.finish()
            for await _ in never {}
        }
        let reload = OneTask()
        reload.task = Task { try? await screens.reload() }
        for await _ in isStuck {}
        await vault.session.lock()
        await screens.locked().value
        try await vault.session.unlock(password: TestVault.password)
        await screens.locked().value
        #expect(try await vault.session.state() == .locked)
        answer.finish()
        await reload.task?.value
        #expect(screens.phase == .locked && screens.vaults.isEmpty)
    }

    /// A second window can unlock an account the first is still making: the keys are there before the first has them.
    @Test("an account made while another call opened it is shown by that call, and nothing is said")
    func createdAndOpened() async throws {
        let vault = TestVault()
        let screens = AppScreenModel(session: vault.session, locks: LockSignal())
        try await screens.start()
        await vault.keychain.onStore { @MainActor item in
            guard case .deviceRegistryAnchor = item else { return }
            await vault.keychain.onStore(nil)
            await #expect(throws: Never.self) { try await screens.open(vault.session) }
        }
        try await screens.createAccount()
        #expect(screens.phase == .emergencyKit(try await vault.session.emergencyKit(password: TestVault.password)))
    }

    /// The app can hear of a lock once the vault is open again.
    @Test("a lock heard of late drops what is shown, and does not leave the vault open behind the unlock screen")
    func lateLock() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let screens = AppScreenModel(session: vault.session, locks: LockSignal())
        try await screens.start()
        await screens.locked().value
        #expect(screens.phase == .locked)
        #expect(try await vault.session.state() == .locked)
    }

    /// A sync, a save and whatever else a lock ended can all end after the person has unlocked again. The lock cost them
    /// one unlock; it must not cost another for each of those.
    @Test("a call that a past lock ended says nothing of the vault that is open now")
    func lockedLongAgo() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        try await vault.session.confirmEmergencyKitSaved()
        let screens = AppScreenModel(session: vault.session, locks: LockSignal())
        try await screens.start()
        let context = ScreenContext(session: vault.session, didLock: { _ in screens.locked() })
        await context.foundLocked()
        let said = await ScreenOperation(context: context).run { throw VaultError.locked }
        #expect(said == ErrorWording.message(for: VaultError.locked))
        #expect(screens.phase == .unlocked && screens.vaults.count == 1)
        await vault.session.lock()
        await context.foundLocked()
        #expect(screens.phase == .locked)
    }

    /// The signal hears of a lock when the main actor gets to it. If one heard of late discarded what an unlock reads, the
    /// vault would be locked for it, with a lock to be heard of late in its turn.
    @Test("a lock of the session's heard of late discards nothing that was read since it")
    func lockHeardOfLate() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        try await vault.session.confirmEmergencyKitSaved()
        await vault.session.lock()
        let locks = LockSignal()
        let past = await vault.session.lockCount
        let screens = AppScreenModel(session: vault.session, locks: locks)
        try await screens.start()
        try await screens.open {
            try await vault.session.unlock(password: TestVault.password)
            return true
        }
        let read = try await locks.unlessLocked(vault.session) {
            locks.fire(sessionLock: past)
            return true
        }
        #expect(read == true && screens.phase == .unlocked)
        // One that came after the session answered is heard of before the app has the answer, or drops what it stored.
        let later = try await locks.unlessLocked(vault.session) {
            locks.fire(sessionLock: past + 1)
            return true
        }
        #expect(later == nil)
    }

    /// A read the system never answers: nothing is shown, no key is given out, and auto-lock ends it as for any vault.
    @Test("a vault left open by a read that never ends is locked by auto-lock, and opens again")
    func stuck() async throws {
        let store = ReadThenHookStore(InMemoryRecordStore())
        let vault = TestVault(store: store, autoLock: AutoLockSettings(idleTimeout: 300))
        try await vault.createAccount()
        try await vault.session.confirmEmergencyKitSaved()
        await vault.session.lock()
        let screens = AppScreenModel(session: vault.session, locks: LockSignal())
        try await screens.start()
        let (never, answer) = AsyncStream.makeStream(of: Void.self)
        let (isStuck, stuck) = AsyncStream.makeStream(of: Void.self)
        let first = OneTask()
        first.task = Task {
            try? await screens.open {
                try await vault.session.unlock(password: TestVault.password)
                await store.onRead {
                    await store.onRead(nil)
                    stuck.finish()
                    for await _ in never {}
                }
                return true
            }
        }
        for await _ in isStuck {}
        #expect(screens.phase == .locked)
        #expect(try await vault.session.state() == .unlocked)
        // Whatever is typed meanwhile shows nothing, the right password too, and nor does a new window.
        let unlocking = UnlockModel(context: ContextProbe().context(vault.session), privacy: ScreenPrivacy())
        for typed in ["not the password at all", TestVault.password] {
            unlocking.password = typed
            await #expect(throws: VaultStillOpening()) { try await screens.open { try await unlocking.unlock() } }
            #expect(screens.phase == .locked)
        }
        #expect(ErrorWording.message(for: VaultStillOpening()).hasPrefix("Watchword is still opening your vault."))
        try await screens.start()
        #expect(screens.phase == .locked && screens.vaults.isEmpty)

        await vault.clock.advance(by: 301)
        #expect(await vault.session.handle(.tick) == .idleTimeout)
        await screens.locked().value
        #expect(try await vault.session.state() == .locked)
        try await screens.open(vault.session)
        #expect(screens.phase == .unlocked)
        // And when it is answered after all, nothing comes of it.
        answer.finish()
        await first.task?.value
        #expect(screens.phase == .unlocked && screens.vaults.count == 1)
        #expect(try await vault.session.state() == .unlocked)
    }
}

extension AppScreenModel {
    /// As the app does it.
    fileprivate func open(_ session: VaultSession) async throws {
        try await open {
            try await session.unlock(password: TestVault.password)
            return true
        }
    }
}

@MainActor private final class OneTask {
    var task: Task<Void, Never>?
}

@MainActor private final class Tally {
    var count = 0
}

/// Runs a hook after each read of the account or of a vault's records, before the reader has what was read.
private actor ReadThenHookStore: RecordStore {
    private let base: any RecordStore
    private var hook: (@Sendable () async -> Void)?
    private var fails = false

    init(_ base: any RecordStore) { self.base = base }

    func onRead(_ hook: (@Sendable () async -> Void)?) { self.hook = hook }
    /// Until told otherwise, every one of those reads fails.
    func fail(_ fails: Bool) { self.fails = fails }

    func loadAccount() async throws -> AccountRecord? {
        if fails { throw RecordStoreError.malformedRow("test") }
        let account = try await base.loadAccount()
        if let hook { await hook() }
        if fails { throw RecordStoreError.malformedRow("test") }
        return account
    }
    func record(_ key: RecordKey) async throws -> StoredRecord? { try await base.record(key) }
    func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        if fails { throw RecordStoreError.malformedRow("test") }
        let records = try await base.records(in: vaultID, kind: kind)
        if let hook { await hook() }
        return records
    }
    func commit(_ change: StoreChange) async throws { try await base.commit(change) }
    func eraseAll() async throws { try await base.eraseAll() }
}
