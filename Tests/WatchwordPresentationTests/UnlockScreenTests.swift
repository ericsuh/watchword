import Foundation
import Testing
import WatchwordCrypto
import WatchwordKit
import WatchwordModel
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordPresentation

/// The unlock screen over real sessions (`UnlockModel`; docs/04-test-plan.md, F5.1): the password, and the Secret Key
/// from the Emergency Kit on a device that has none.
@Suite("Screen models: unlocking")
@MainActor
struct UnlockScreenTests {
    /// A vault with one item whose device was then restored from a backup onto other hardware: the database is there,
    /// the Keychain is empty (ADR 0004).
    struct Restored {
        let original: TestVault
        let vault: TestVault
        let kit: EmergencyKit
        let item: Item

        static func make(sync: SyncSettings? = nil) async throws -> Restored {
            let original = TestVault()
            let kit = try await original.createAccount()
            let personal = try #require(await original.session.personalVaultID)
            let item = try await original.session.save(
                login(personal, "Library", host: "citylibrary.org", username: "pat", password: "a password of old"))
            try await original.session.confirmEmergencyKitSaved()
            let backup = try #require(original.store as? InMemoryRecordStore)
            let store = InMemoryRecordStore()
            try await store.commit(
                StoreChange(
                    account: .create(try #require(await backup.loadAccount())), upserts: await backup.allRecords))
            let vault = TestVault(
                store: store, clock: original.clock, sync: sync, seed: 51, deviceName: "Restored phone")
            return Restored(original: original, vault: vault, kit: kit, item: item)
        }

        @MainActor func screen(locks: LockSignal? = nil) -> UnlockModel {
            UnlockModel(context: ScreenContext(session: vault.session, locks: locks), privacy: ScreenPrivacy())
        }

        var secretKeyItem: KeychainItem { .secretKey(accountID: kit.accountID) }
    }

    @Test("the password unlocks, and a wrong one is said to be wrong; neither stays in the model")
    func password() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        await vault.session.lock()
        let probe = ContextProbe()
        let screen = UnlockModel(context: probe.context(vault.session), privacy: ScreenPrivacy())
        #expect(!screen.canUnlock)
        #expect(try await !screen.unlock(), "nothing typed")
        screen.password = "not the password"
        #expect(try await !screen.unlock())
        #expect(screen.errorMessage == "Incorrect password." && screen.password.isEmpty && !screen.needsSecretKey)
        screen.password = TestVault.password
        #expect(try await screen.unlock())
        #expect(screen.errorMessage == nil && screen.password.isEmpty && !screen.isWorking)
        #expect(try await vault.session.state() == .unlocked)
        #expect(probe.activity == 2, "each try counts as activity, and an empty field is no try")
    }

    /// One unlock at a time, whatever the button and the return key do together.
    @Test("nothing can be unlocked while an unlock is under way")
    func oneAtATime() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        await vault.session.lock()
        let screen = UnlockModel(context: ContextProbe().context(vault.session), privacy: ScreenPrivacy())
        await vault.keychain.onRead { item in
            guard case .secretKey = item else { return }
            await vault.keychain.onRead(nil)
            #expect(await MainActor.run { screen.isWorking && !screen.canUnlock })
            await #expect(throws: VaultStillOpening(), "a second unlock began") { try await screen.unlock() }
        }
        screen.password = TestVault.password
        #expect(try await screen.unlock())
        #expect(!screen.isWorking && screen.errorMessage == nil)
    }

    /// The gap this closes: the device said "Enter it from your Emergency Kit" and nothing took it.
    @Test(
        "a restored device asks for the Secret Key, opens with the kit's, and from then on needs the password alone",
        arguments: ["printed", "setup code", "lower case, with a line break and spaces that are not ASCII"])
    func restored(form: String) async throws {
        let device = try await Restored.make()
        let screen = device.screen()
        screen.password = TestVault.password
        #expect(try await !screen.unlock())
        #expect(screen.needsSecretKey && screen.errorMessage == UnlockModel.secretKeyWanted)
        #expect(screen.password == TestVault.password, "it was not tried, so it need not be typed again")

        switch form {
        case "printed": screen.secretKey = device.kit.secretKey
        case "setup code": screen.secretKey = device.kit.setupCode
        default: screen.secretKey = "\u{A0}" + device.kit.secretKey.lowercased() + "\u{200B}\n"
        }
        #expect(try await screen.unlock(), "\(screen.errorMessage ?? "")")
        #expect(!screen.needsSecretKey && screen.errorMessage == nil)
        #expect(screen.password.isEmpty && screen.secretKey.isEmpty)
        #expect(try await device.vault.session.item(id: device.item.id) == device.item)

        await device.vault.session.lock()
        screen.password = TestVault.password
        #expect(try await screen.unlock() && !screen.needsSecretKey)
    }

    /// What a restored device meets after that first unlock: it is a device of its own, it can write, biometric unlock
    /// can be turned on, the Emergency Kit opens, and the AutoFill extension, which refused until then, unlocks.
    @Test("after the first unlock everything a restored device had works again")
    func afterwards() async throws {
        let transport = InMemorySyncTransport()
        let device = try await Restored.make(
            sync: SyncSettings(state: InMemorySyncStateStore(), transport: transport))
        let session = device.vault.session
        let before = device.vault.autoFillSession(overItsPorts: true)
        let refusal = await #expect(throws: VaultError.self) { try await before.unlock(password: TestVault.password) }
        #expect(refusal == .secretKeyMissing)
        #expect(AutoFillWording.openWatchword(try #require(refusal)).text.contains("Open Watchword to enter it"))

        let screen = device.screen()
        screen.password = TestVault.password
        _ = try await screen.unlock()
        screen.secretKey = device.kit.secretKey
        #expect(try await screen.unlock())

        let oldDevice = try #require(try await device.original.store.loadAccount()).deviceID
        #expect(try #require(try await device.vault.store.loadAccount()).deviceID != oldDevice)
        #expect(try await session.deviceStanding() == .active)
        #expect(try await session.status().emergencyKitConfirmed, "the kit is not shown as if it were new")
        #expect(try await session.status().quickUnlock == nil, "off, as the screen said")
        try await session.enableQuickUnlock(password: TestVault.password)
        #expect(try await session.emergencyKit(password: TestVault.password).secretKey == device.kit.secretKey)
        var draft = try await session.item(id: device.item.id)
        draft.notes = "written on the restored phone"
        try await session.save(draft)
        try await session.sync()

        await session.lock()
        try await session.quickUnlock()
        #expect(try await session.item(id: device.item.id).notes == "written on the restored phone")
        let after = device.vault.autoFillSession(overItsPorts: true)
        try await after.unlock(password: TestVault.password)
        #expect(try await after.state() == .unlocked)
    }

    @Test("a mistyped key, another account's and a pair that opens nothing are told apart as far as the session does")
    func refusals() async throws {
        let device = try await Restored.make()
        let screen = device.screen()
        screen.password = TestVault.password
        _ = try await screen.unlock()

        // Mistyped: known without the password, which stays.
        screen.secretKey = String(device.kit.secretKey.dropLast())
        #expect(try await !screen.unlock())
        #expect(screen.errorMessage == ErrorWording.message(for: SecretKeyError.wrongLength(27)))
        #expect(screen.errorMessage?.contains("not a complete Secret Key") == true)
        #expect(screen.password == TestVault.password && !screen.secretKey.isEmpty)

        // Another account's setup code names its account.
        let other = EmergencyKit(accountID: UUID(), secretKey: device.kit.secretKey, createdAt: device.kit.createdAt)
        screen.secretKey = other.setupCode
        #expect(try await !screen.unlock())
        #expect(screen.errorMessage == "That Secret Key belongs to another account.")
        #expect(screen.password == TestVault.password)

        // A wrong password with the right key: the session cannot say which was wrong, so the screen says both.
        screen.secretKey = device.kit.secretKey
        screen.password = "not the password"
        #expect(try await !screen.unlock())
        #expect(screen.errorMessage == UnlockModel.notTogether && screen.password.isEmpty)
        // The property, whatever the words: both are named, together, and neither is called the wrong one.
        let said = try #require(screen.errorMessage?.lowercased())
        #expect(said.contains("password and secret key do not open") && said.contains("check both"))
        for word in ["wrong", "incorrect", "not right", "invalid", "mistyped", "another account", "belongs"] {
            #expect(!said.contains(word), "“\(word)” says which")
        }
        #expect(screen.secretKey == device.kit.secretKey, "thirty characters are not typed again for a password's slip")
        #expect(screen.needsSecretKey)
        screen.password = TestVault.password
        #expect(try await screen.unlock())
    }

    /// Items of the Keychain class the Secret Key has need a passcode on the device: without one nothing can be saved,
    /// and the unlock fails after the two have opened the vault. The person is told what is missing.
    @Test("a device without a passcode is told that, and opens once it has one")
    func noPasscode() async throws {
        let device = try await Restored.make()
        await device.vault.keychain.setPasscode(false)
        let screen = device.screen()
        screen.password = TestVault.password
        _ = try await screen.unlock()
        screen.secretKey = device.kit.secretKey
        #expect(try await !screen.unlock())
        #expect(screen.errorMessage == UnlockModel.notSaved)
        #expect(screen.password.isEmpty && screen.needsSecretKey, "the password was used; the key was not saved")
        #expect(try await device.vault.session.state() == .locked)
        await device.vault.keychain.setPasscode(true)
        screen.password = TestVault.password
        #expect(try await screen.unlock())
    }

    /// The other way to lose the key: the passcode turned off on a device in use, which deletes every item of that
    /// class. Met while the vault is open, the sentence sends the person to the one screen that takes the key.
    @Test("a passcode turned off while the vault is open leads back to the unlock screen, which takes the key")
    func passcodeTurnedOff() async throws {
        let vault = TestVault()
        let kit = try await vault.createAccount()
        await vault.keychain.setPasscode(false)
        await vault.keychain.setPasscode(true)
        let model = EmergencyKitModel(
            context: ContextProbe().context(vault.session), privacy: ScreenPrivacy(),
            staging: StagingFixture.files(in: StagingFixture.noDirectory))
        model.password = TestVault.password
        await model.open()
        #expect(model.kit == nil && model.errorMessage?.contains("Lock Watchword, then unlock it") == true)

        await vault.session.lock()
        let screen = UnlockModel(context: ContextProbe().context(vault.session), privacy: ScreenPrivacy())
        screen.password = TestVault.password
        #expect(try await !screen.unlock() && screen.needsSecretKey)
        screen.secretKey = kit.setupCode
        #expect(try await screen.unlock())
        #expect(try await vault.session.deviceStanding() == .active)
    }

    /// Bytes in the Keychain that are no Secret Key are as good as none: the screen asks, and the kit's key replaces
    /// them.
    @Test("a stored key that is not one is asked for again, and replaced")
    func damagedKey() async throws {
        let device = try await Restored.make()
        await device.vault.keychain.overwrite(device.secretKeyItem, with: [1, 2, 3])
        let screen = device.screen()
        screen.password = TestVault.password
        #expect(try await !screen.unlock() && screen.needsSecretKey)
        #expect(screen.errorMessage == UnlockModel.secretKeyWanted)
        screen.secretKey = device.kit.secretKey
        #expect(try await screen.unlock())
        #expect(await device.vault.keychain.raw(device.secretKeyItem)?.count == SecretKey.byteCount)
    }

    /// The key is saved before the session looks for a lock, so an unlock a lock overtook can leave it there: an empty
    /// field then means this device's own, and the screen, which cannot know, stops saying that there is none.
    @Test("after a lock overtook an unlock with the key, the password alone opens it if the key was saved")
    func savedAfterAll() async throws {
        let device = try await Restored.make()
        let session = device.vault.session
        let screen = device.screen(locks: await LockSignal.watching(session))
        screen.password = TestVault.password
        _ = try await screen.unlock()
        let item = device.secretKeyItem
        await device.vault.keychain.onStore { if $0 == item { await session.lock() } }
        screen.secretKey = device.kit.secretKey
        #expect(try await !screen.unlock())
        #expect(screen.password.isEmpty && screen.secretKey.isEmpty && !screen.needsSecretKey)
        #expect(screen.errorMessage == ErrorWording.message(for: VaultError.lockedDuringUnlock))
        await device.vault.keychain.onStore(nil)
        screen.password = TestVault.password
        #expect(try await screen.unlock() && !screen.needsSecretKey)
    }

    /// What an unlock that an event ended leaves on the screen (docs/02-architecture.md §10, "Lock wins").
    @Test("a device that sleeps during an unlock leaves the vault locked, nothing typed, and says so")
    func sleepDuringUnlock() async throws {
        let device = try await Restored.make()
        let session = device.vault.session
        let screen = device.screen(locks: await LockSignal.watching(session))
        screen.password = TestVault.password
        _ = try await screen.unlock()
        screen.secretKey = device.kit.secretKey
        await device.vault.keychain.onStore { _ in
            // Once: the key is saved after the two opened the vault and before it is open.
            await device.vault.keychain.onStore(nil)
            #expect(await session.handle(.systemSleep) == .systemSleep)
        }
        #expect(try await !screen.unlock())
        #expect(try await session.state() == .locked)
        #expect(screen.password.isEmpty && screen.secretKey.isEmpty)
        #expect(screen.errorMessage == ErrorWording.message(for: VaultError.lockedDuringUnlock))
    }

    @Test("a password changed elsewhere offers the way back for the person who did not change it, until it is used")
    func changedElsewhere() async throws {
        let devices = try await TwoDevices.make()
        await devices.second.session.lock()
        try await devices.first.session.changePassword(
            current: TestVault.password, new: "a password chosen on the Mac")
        try await devices.first.session.syncAll()
        try await devices.second.session.syncAll()
        let screen = UnlockModel(context: ContextProbe().context(devices.second.session), privacy: ScreenPrivacy())
        screen.password = TestVault.password
        #expect(try await !screen.unlock())
        #expect(screen.offersThisDevicesPassword && screen.password.isEmpty)
        #expect(screen.errorMessage == ErrorWording.message(for: VaultError.passwordChangedOnAnotherDevice))
        screen.password = TestVault.password
        #expect(try await screen.unlock(ignoringPasswordChange: true))
        #expect(!screen.offersThisDevicesPassword)
    }

    /// The same, on a device that lost its Secret Key and kept the rest of its Keychain: the way back is offered beside
    /// the key's field, and takes the key.
    @Test("the way back is offered while the Secret Key is asked for, and opens with both")
    func changedElsewhereWithoutTheKey() async throws {
        let devices = try await TwoDevices.make()
        let session = devices.second.session
        let kit = try await session.emergencyKit(password: TestVault.password)
        await session.lock()
        try await devices.first.session.changePassword(
            current: TestVault.password, new: "a password chosen on the Mac")
        try await devices.first.session.syncAll()
        try await session.syncAll()
        await devices.second.keychain.delete(.secretKey(accountID: kit.accountID))
        let screen = UnlockModel(context: ContextProbe().context(session), privacy: ScreenPrivacy())
        screen.password = TestVault.password
        #expect(try await !screen.unlock() && screen.needsSecretKey)
        screen.secretKey = kit.secretKey
        #expect(try await !screen.unlock())
        #expect(screen.errorMessage == ErrorWording.message(for: VaultError.passwordChangedOnAnotherDevice))
        #expect(screen.offersThisDevicesPassword && screen.needsSecretKey && !screen.secretKey.isEmpty)
        screen.password = TestVault.password
        #expect(try await screen.unlock(ignoringPasswordChange: true), "\(screen.errorMessage ?? "")")
        #expect(!screen.offersThisDevicesPassword && !screen.needsSecretKey)
        #expect(try await session.isAwaitingNewPassword(), "opened, and nothing was followed")
    }

    /// A clock the test sets, read by a model as a keystroke is: without waiting.
    @MainActor final class Now {
        var date = Date(timeIntervalSince1970: 1_800_000_000)
    }

    /// Text typed into the locked app waits there for nobody. Leaving the app does not drop it by itself: that is how a
    /// person fetches the setup code.
    @Test("typed text goes at sleep, a locking screen or the idle timeout, and not for leaving the app")
    func typedTextGoes() async throws {
        let vault = TestVault(autoLock: AutoLockSettings(idleTimeout: 300, lockOnSleep: false))
        let kit = try await vault.createAccount()
        await vault.session.lock()
        await vault.keychain.delete(.secretKey(accountID: kit.accountID))
        let now = Now()
        let screen = UnlockModel(
            context: ContextProbe().context(vault.session), privacy: ScreenPrivacy(), now: { now.date })
        func type() {
            screen.password = TestVault.password
            screen.secretKey = "typed"
        }
        func isTyped() -> Bool {
            #expect(screen.password.isEmpty == screen.secretKey.isEmpty, "both or neither")
            return !screen.password.isEmpty
        }
        type()
        now.date += 299
        for event in [AutoLockEvent.enteredBackground, .tick, .enteringForeground] { screen.handle(event) }
        #expect(isTyped(), "gone for less than the idle timeout")
        // A keystroke starts the time again, in either field, and so does a try.
        screen.secretKey += "."
        now.date += 299
        screen.handle(.tick)
        screen.password += "."
        now.date += 299
        screen.handle(.tick)
        #expect(isTyped())
        #expect(try await !screen.unlock() && screen.needsSecretKey, "refused with nothing dropped or typed again")
        now.date += 299
        screen.handle(.tick)
        #expect(isTyped())

        for event in [AutoLockEvent.tick, .enteringForeground] {
            type()
            now.date += 300
            screen.handle(event)
            #expect(!isTyped(), "\(event) after the idle timeout")
        }
        type()
        now.date -= 1
        screen.handle(.tick)
        #expect(!isTyped(), "a clock put back shows nothing about the time")
        type()
        screen.handle(.systemSleep)
        #expect(!isTyped(), "whatever the vault's own setting for sleep")
    }

    /// PRD F5.7: the Secret Key is shown as a revealed password is, on request and until the next concealment.
    @Test("the typed Secret Key is hidden until asked for, and hidden again by every concealment and every drop")
    func showingTheKey() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        await vault.session.lock()
        let privacy = ScreenPrivacy()
        let screen = UnlockModel(context: ContextProbe().context(vault.session), privacy: privacy)
        screen.secretKey = "typed"
        #expect(!screen.showsSecretKey && screen.mayShowSecretKey && screen.shownSecretKey == nil)
        screen.toggleSecretKey()
        #expect(screen.showsSecretKey && screen.shownSecretKey == "typed")
        screen.secretKey = ""
        #expect(screen.shownSecretKey == nil, "an empty line under an empty field")
        screen.secretKey = "typed"
        screen.toggleSecretKey()
        #expect(!screen.showsSecretKey && screen.shownSecretKey == nil)
        let concealments: [() -> Void] = [
            { privacy.resignedActive() }, { privacy.locked() }, { screen.close() }, { screen.dropOnLock() },
        ]
        for conceal in concealments {
            screen.toggleSecretKey()
            #expect(screen.showsSecretKey)
            conceal()
            #expect(!screen.showsSecretKey && screen.shownSecretKey == nil)
            screen.secretKey = "typed"
        }
        screen.toggleSecretKey()
        #expect(screen.shownSecretKey == "typed")
        privacy.captureChanged(true)
        #expect(!screen.showsSecretKey && !screen.mayShowSecretKey)
        screen.toggleSecretKey()
        #expect(!screen.showsSecretKey && screen.shownSecretKey == nil, "shown to a recording")
        privacy.captureChanged(false)
        #expect(!screen.showsSecretKey, "the end of a recording shows nothing again")
    }
}
