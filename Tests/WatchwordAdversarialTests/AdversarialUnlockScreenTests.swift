import Foundation
import Testing
import WatchwordCrypto
import WatchwordPresentation
import WatchwordTestSupport

@testable import WatchwordKit

/// The unlock screen's Secret Key entry (`UnlockModel`) on a device whose Keychain has none.
extension AdversarialAccountScreenTests {
    /// Threat: A3, a thief with the unlocked phone a backup was restored to, who has the account password (watched
    /// being typed) or the Emergency Kit (found in a drawer) and not the other, and A1, who hands the person a kit of
    /// an account of their own. Neither half opens the vault, the screen does not say which half was wrong, and nothing
    /// typed reaches the Keychain, so the next try starts from the same place.
    @Test("a wrong Secret Key or another account's opens nothing, tells nothing apart, and is not kept")
    func wrongSecretKeyAtUnlock() async throws {
        let vault = TestVault()
        let kit = try await vault.createAccount()
        let stranger = try await TestVault(seed: 4242).createAccount()
        await vault.session.lock()
        await vault.keychain.delete(.secretKey(accountID: kit.accountID))
        await vault.keychain.forgetChanges()

        let screen = UnlockModel(context: Self.context(vault.session), privacy: ScreenPrivacy())
        screen.password = TestVault.password
        #expect(try await !screen.unlock() && screen.needsSecretKey)
        var said: Set<String> = []
        for (password, key) in [
            (TestVault.password, stranger.secretKey), ("not the password", kit.secretKey),
            ("not the password", stranger.secretKey),
        ] {
            screen.password = password
            screen.secretKey = key
            #expect(try await !screen.unlock())
            #expect(screen.password.isEmpty)
            said.insert(screen.errorMessage ?? "")
        }
        #expect(said.count == 1 && said.first?.contains("password and Secret Key") == true, "an oracle: \(said)")
        for word in ["wrong", "incorrect", "invalid", "another account"] {
            #expect(said.allSatisfy { !$0.lowercased().contains(word) }, "“\(word)” says which")
        }

        // Another account's setup code is refused by the account it names, before the password is used at all.
        screen.password = TestVault.password
        screen.secretKey = stranger.setupCode
        #expect(try await !screen.unlock())
        #expect(screen.errorMessage == ErrorWording.message(for: VaultError.secretKeyForAnotherAccount))

        #expect(try await vault.session.state() == .locked)
        #expect(await vault.session.keys == nil)
        #expect(await vault.keychain.changes.isEmpty, "something typed was stored")
        screen.password = TestVault.password
        screen.secretKey = kit.secretKey
        #expect(try await screen.unlock(), "the person's own still opens it")
    }

    /// Threat: A3 again, at the moment of the unlock: the lock button, the screen locking or auto-lock lands while the
    /// typed key's unlock is under way. The lock wins (`lock()` always does), no key is left resident, and neither the
    /// password nor the Secret Key stays in the screen for whoever picks the device up.
    @Test("a lock during the unlock wins, and takes what was typed with it")
    func lockDuringSecretKeyUnlock() async throws {
        let store = GatedRecordStore()
        let vault = TestVault(store: store)
        let kit = try await vault.createAccount()
        await vault.session.lock()
        await vault.keychain.delete(.secretKey(accountID: kit.accountID))
        let locks = await LockSignal.watching(vault.session)
        let screen = UnlockModel(context: ScreenContext(session: vault.session, locks: locks), privacy: ScreenPrivacy())
        screen.password = TestVault.password
        _ = try await screen.unlock()
        // Without the key the unlock below never reaches the read that is held, and the test would wait for it for ever.
        try #require(screen.needsSecretKey)
        screen.secretKey = kit.secretKey

        await store.holdNextVaultKeyRead()
        let unlocking = Task { try await screen.unlock() }
        await store.waitUntilHeld()
        let fired = locks.generation
        await vault.session.lock()
        while locks.generation == fired { await Task.yield() }
        #expect(screen.password.isEmpty && screen.secretKey.isEmpty, "typed text outlived the lock")
        await store.release()
        #expect(try await !unlocking.value, "the unlock finished after the lock")
        #expect(screen.password.isEmpty && screen.secretKey.isEmpty && !screen.isWorking)
        #expect(try await vault.session.state() == .locked)
        #expect(await vault.session.keys == nil)
        locks.stop()
    }

    /// Threat: A3 with the device later: text left in a model the app keeps for its whole life. What was typed
    /// goes when the vault opens, when the screen goes, and at every lock, whether or not it was ever used.
    @Test("the typed password and Secret Key do not outlive the unlock, the screen or a lock")
    func typedSecretKeyIsDropped() async throws {
        let vault = TestVault()
        let kit = try await vault.createAccount()
        await vault.session.lock()
        await vault.keychain.delete(.secretKey(accountID: kit.accountID))
        let locks = LockSignal()
        let screen = UnlockModel(context: ScreenContext(session: vault.session, locks: locks), privacy: ScreenPrivacy())
        for drop in [{ screen.close() }, { locks.fire() }] {
            screen.password = TestVault.password
            _ = try await screen.unlock()
            screen.secretKey = kit.secretKey
            drop()
            #expect(screen.password.isEmpty && screen.secretKey.isEmpty)
            #expect(screen.needsSecretKey, "the device still has none")
        }
        screen.password = TestVault.password
        screen.secretKey = kit.setupCode
        #expect(try await screen.unlock())
        #expect(screen.password.isEmpty && screen.secretKey.isEmpty)
    }
}
