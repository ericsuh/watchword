import Foundation
import Testing
import WatchwordCrypto
import WatchwordLinuxServices
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordKit
@testable import WatchwordPresentation

/// Changing the account password from Settings, over real sessions (`ChangePasswordModel`; docs/04-test-plan.md,
/// F10.1). What each test asks in the end is which password opens the vault, and whether that is the one the person was
/// told.
@Suite("Screen models: changing the account password")
@MainActor
struct ChangePasswordScreenTests {
    static let newPassword = "wisteria kettle orbit fathom"

    static func fill(
        _ model: ChangePasswordModel, current: String = TestVault.password, new: String = newPassword
    ) {
        model.form.current = current
        model.form.new = new
        model.form.confirmation = new
    }

    /// Whether the vault opens with `password`, from locked, and is locked again.
    static func opens(_ vault: TestVault, with password: String) async throws -> Bool {
        await vault.session.lock()
        do {
            try await vault.session.unlock(password: password)
        } catch CryptoError.authenticationFailed {
            return false
        }
        await vault.session.lock()
        return true
    }

    private actor Arrivals {
        private var count = 0

        func isFirst() -> Bool {
            count += 1
            return count == 1
        }
    }

    /// The model's fields filled and submitted, and `meanwhile` run while the change is held at `step` in the session;
    /// over when this returns.
    static func held(
        at step: AwayWork, _ model: ChangePasswordModel, in vault: TestVault, do meanwhile: () async throws -> Void
    ) async throws {
        let held = HeldStep()
        await vault.session.setAwayWorkHook { current, isolation in
            if current == step { await held.hold(on: isolation) }
        }
        fill(model)
        try await held.during({ await model.change() }, do: meanwhile).get()
        await vault.session.setAwayWorkHook(nil)
    }

    @Test("the change is made, said to be made, and nothing typed stays; only the new password opens the vault")
    func change() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let probe = ContextProbe()
        var told = 0
        let model = ChangePasswordModel(context: probe.context(vault.session), changed: { told += 1 })
        Self.fill(model)
        #expect(probe.activity == 3, "typing keeps the vault from locking under the person")
        await model.change()
        #expect(model.form == .init() && model.strength == nil && !model.isWorking && model.errorMessage == nil)
        #expect(told == 1, "the app was not told")
        let done = try #require(model.done)
        #expect(done.quickUnlock == .unused && done.sending == .notSynced)
        let said = done.paragraphs.joined(separator: "\n")
        #expect(said.contains("Use the new password from now on."))
        #expect(said.contains("Your Emergency Kit still works"))
        #expect(!said.contains("Biometric") && !said.contains("other device"), "said of what this account has not")
        model.acknowledge()
        #expect(model.done == nil && model.unlockNotice == nil)
        #expect(try await !Self.opens(vault, with: TestVault.password))
        #expect(try await Self.opens(vault, with: Self.newPassword))
    }

    @Test("the form says what is missing, and is not sent until nothing is")
    func problems() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let model = ChangePasswordModel(context: ContextProbe().context(vault.session))
        #expect(model.form.problem == "Enter your current account password.")
        model.form.current = TestVault.password
        model.form.new = "short"
        #expect(model.form.problem == "Use at least 10 characters for the new password.")
        model.form.new = Self.newPassword
        #expect(model.form.problem == "The new passwords do not match.")
        await model.change()
        #expect(model.errorMessage == model.form.problem && model.form.new == Self.newPassword)
        Self.fill(model, current: "caf\u{E9} on the corner", new: "cafe\u{301} on the corner")
        #expect(model.form.problem == "Choose a new password different from the current one.", "one key, two spellings")
        Self.fill(model, new: TestVault.password)
        #expect(model.form.problem == "Choose a new password different from the current one.")
        await model.change()
        #expect(model.done == nil)
        #expect(try await vault.store.loadAccount()?.credentialGeneration == 0)
    }

    @Test("how hard the new password is to guess is shown as it is typed, and a weak one is not refused")
    func strength() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let model = ChangePasswordModel(
            context: ContextProbe().context(vault.session), now: { Date(timeIntervalSince1970: 1_800_000_000) })
        #expect(model.strength == nil)
        model.form.new = "aaaaaaaaaaaa"
        let weak = try #require(model.strength)
        #expect(!weak.isStrong && weak.label == "Very weak" && !weak.explanation.contains("aaaa"))
        model.form.new = Self.newPassword
        #expect(try #require(model.strength).isStrong)
        model.form.new = ""
        #expect(model.strength == nil)
        Self.fill(model, new: "aaaaaaaaaaaa")
        await model.change()
        #expect(model.done != nil, "\(model.errorMessage ?? "")")
    }

    @Test("a wrong current password changes nothing, says so, and does not say what else it could be")
    func wrongPassword() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let model = ChangePasswordModel(context: ContextProbe().context(vault.session))
        Self.fill(model, current: "not my password")
        await model.change()
        #expect(
            model.errorMessage
                == "The current account password you typed was not accepted, so your account password was not changed. "
                + "Check it and try again.")
        #expect(model.form == .init() && model.done == nil && !model.isWorking)
        model.close()
        #expect(model.errorMessage == nil)
        #expect(try await Self.opens(vault, with: TestVault.password))
    }

    @Test("a second tap while a change is under way starts no second one, nor over an answer not read")
    func doubleTap() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let model = ChangePasswordModel(context: ContextProbe().context(vault.session))
        try await Self.held(at: .passwordChangeCheck, model, in: vault) {
            #expect(model.isWorking && model.form == .init(), "the passwords stay in the model while it works")
            Self.fill(model, new: "another password again")
            #expect(model.form == .init() && model.strength == nil, "a field wrote back what had been handed over")
            await model.change()
            #expect(model.isWorking && model.errorMessage == nil)
        }
        #expect(model.done != nil)
        Self.fill(model, current: Self.newPassword, new: "another password again")
        await model.change()
        #expect(try await vault.store.loadAccount()?.credentialGeneration == 1, "a second change was made")
        #expect(try await Self.opens(vault, with: Self.newPassword))
    }

    @Test("a sheet closed takes what was typed; one closed midway leaves the change, which is said when it opens again")
    func closedMidway() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let model = ChangePasswordModel(context: ContextProbe().context(vault.session))
        Self.fill(model, new: "typed and never sent")
        #expect(model.strength != nil)
        model.close()
        #expect(model.form == .init() && model.strength == nil)
        try await Self.held(at: .passwordChangeDerivation, model, in: vault) {
            model.close()
            #expect(model.isWorking)
        }
        #expect(model.done != nil)
        model.close()
        #expect(model.done != nil, "an answer nobody read is gone with the sheet")
        #expect(try await Self.opens(vault, with: Self.newPassword))
    }

    @Test(
        "a lock while a password is derived: the unlock screen says to wait, then that it is still the old one",
        arguments: [AwayWork.passwordChangeCheck, .passwordChangeDerivation])
    func lockBeforeTheChange(step: AwayWork) async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let locks = await LockSignal.watching(vault.session)
        let probe = ContextProbe()
        let model = ChangePasswordModel(
            context: ScreenContext(
                session: vault.session, didLock: { probe.context(vault.session).didLock($0) }, locks: locks))
        try await Self.held(at: step, model, in: vault) {
            await vault.session.lock()
            locks.fire()
            model.close()
            #expect(model.unlockNotice == ChangePasswordModel.workingNotice)
        }
        #expect(model.unlockNotice == ChangePasswordModel.lockedBefore && model.done == nil)
        #expect(probe.locks == 1)
        #expect(try await Self.opens(vault, with: TestVault.password))
        model.vaultOpened(withPassword: true)
        #expect(model.unlockNotice == nil)
    }

    @Test("a refusal the vault locked over is said on the unlock screen without what to do on the sheet")
    func refusedAndLocked() async throws {
        let devices = try await TwoDevices.make()
        try await devices.first.session.changePassword(current: TestVault.password, new: Self.newPassword)
        try await devices.first.session.syncAll()
        try await devices.second.session.syncAll()
        let session = devices.second.session
        let accountID = try #require(await session.account?.accountID)
        let model = ChangePasswordModel(context: ContextProbe().context(session))
        Self.fill(model, new: "a third password")
        await devices.second.keychain.onRead { item in
            if item == .deviceRegistryAnchor(accountID: accountID) { await session.lock() }
        }
        await model.change()
        await devices.second.keychain.onRead(nil)
        #expect(model.errorMessage == nil)
        #expect(
            model.unlockNotice
                == "Your account password was already changed on another device, so it was not changed here.")
    }

    @Test("a lock after the change was written: the unlock screen says to use the new one, until it was used")
    func lockAfterTheChange() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let model = ChangePasswordModel(context: ContextProbe().context(vault.session))
        Self.fill(model)
        await model.change()
        await vault.session.lock()
        model.dropOnLock()
        model.close()
        #expect(model.unlockNotice == "Your account password was changed. Unlock Watchword with the new one.")
        model.vaultOpened(withPassword: false)
        #expect(model.unlockNotice != nil, "opened by a face, and never told")
        #expect(try await Self.opens(vault, with: Self.newPassword))
        model.vaultOpened(withPassword: true)
        #expect(model.unlockNotice == nil && model.done == nil)
    }

    @Test("a lock takes what was typed")
    func lockTakesTheForm() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let locks = LockSignal()
        let model = ChangePasswordModel(context: ScreenContext(session: vault.session, locks: locks))
        Self.fill(model)
        locks.fire()
        #expect(model.form == .init() && model.strength == nil)
        #expect(model.unlockNotice == nil, "said of a change nobody asked for")
    }

    /// Off means that the session destroyed the key and forgot the rest, and not that the OS may have.
    @Test(
        "quick unlock is said to be on where the change kept it, and off where it did not",
        arguments: EmulatedDevice.InvalidatedKey.allCases)
    func quickUnlock(_ invalidatedKey: EmulatedDevice.InvalidatedKey) async throws {
        for stays in [true, false] {
            let vault = TestVault(keychain: FakeKeychain(on: EmulatedDevice(invalidatedKey: invalidatedKey)))
            let accountID = try await vault.createAccount().accountID
            try await vault.session.enableQuickUnlock(password: TestVault.password)
            if !stays { await vault.biometrics.set(TestVault.foreignEnrolment) }
            await vault.keychain.forgetChanges()
            let model = ChangePasswordModel(context: ContextProbe().context(vault.session))
            Self.fill(model)
            await model.change()
            let said = try #require(model.done).paragraphs.joined(separator: "\n")
            #expect(said.contains("Biometric unlock is still on.") == stays)
            #expect(said.contains("Biometric unlock is off now.") == !stays)
            #expect(await vault.keychain.hasDeleted(.quickUnlockKey(accountID: accountID)) == !stays)
            #expect(await vault.keychain.hasDeleted(.quickUnlockState(accountID: accountID)) == !stays)
            await vault.session.lock()
            #expect(try await (vault.session.status().quickUnlock == .allowed) == stays, "the sentence is not true")
        }
    }

    @Test("quick unlock that could not be set up again is said to wait for the new password, and does")
    func quickUnlockNotSetUpAgain() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        try await vault.session.enableQuickUnlock(password: TestVault.password)
        let accountID = try #require(await vault.session.account?.accountID)
        await vault.keychain.refuseStores(of: [.quickUnlockKey(accountID: accountID)])
        let model = ChangePasswordModel(context: ContextProbe().context(vault.session))
        Self.fill(model)
        await model.change()
        await vault.keychain.refuseStores(of: [])
        #expect(await !vault.keychain.contains(.quickUnlockKey(accountID: accountID)), "the key of before stayed")
        let said = try #require(model.done).paragraphs
        #expect(said.contains("Biometric unlock works again once you have unlocked Watchword with the new password."))
        #expect(!said.contains { $0.contains("still on") || $0.contains("off now") })
        #expect(
            try await vault.session.status().quickUnlock == .requirePassword(.credentialsChanged),
            "the case is another one")
        #expect(try await Self.opens(vault, with: Self.newPassword))
        #expect(try await vault.session.status().quickUnlock == .allowed, "the sentence is not true")
        #expect(ChangePasswordModel.quickUnlock(after: .requirePassword(.enrolmentChanged)) == .turnedOff)
    }

    @Test("with sync the change is sent at once, and another device asks for the new password after its own sync")
    func synced() async throws {
        let devices = try await TwoDevices.make()
        let model = ChangePasswordModel(context: ContextProbe().context(devices.first.session))
        #expect(model.whatHappens[0].contains("Your other devices should ask for it after their own next sync."))
        Self.fill(model)
        await model.change()
        let done = try #require(model.done)
        #expect(done.sending == .sent)
        #expect(done.paragraphs.contains("The change was saved to your sync storage."))
        let notTaken = try #require(done.paragraphs.first { $0.hasPrefix("If one still does not take") })
        #expect(notTaken.contains("export what is on that device before you set it up again"))

        // What is promised of the other device: the old password until it has synced, then the new one.
        #expect(try await Self.opens(devices.second, with: TestVault.password))
        try await devices.second.session.syncAll()
        await #expect(throws: VaultError.passwordChangedOnAnotherDevice) {
            try await devices.second.session.unlock(password: TestVault.password)
        }
        #expect(try await Self.opens(devices.second, with: Self.newPassword))
    }

    @Test("a sync storage that does not answer leaves the change made, and says it is still to be sent")
    func offline() async throws {
        let transport = ResettableSyncTransport()
        let vault = TestVault(sync: SyncSettings(state: InMemorySyncStateStore(), transport: transport))
        try await vault.createAccount()
        try await vault.session.sync()
        await transport.refuseCreates(under: "")
        let model = ChangePasswordModel(context: ContextProbe().context(vault.session))
        Self.fill(model)
        await model.change()
        let done = try #require(model.done)
        #expect(done.sending == .unconfirmed)
        #expect(done.paragraphs.contains { $0.contains("Choose Sync Now in Settings.") })
        #expect(try await Self.opens(vault, with: Self.newPassword))
    }

    @Test("a change waiting from another device, and a removed device, are refused in words that say what to do")
    func refusals() async throws {
        let devices = try await TwoDevices.make()
        try await devices.first.session.changePassword(current: TestVault.password, new: Self.newPassword)
        try await devices.first.session.syncAll()
        try await devices.second.session.syncAll()
        let model = ChangePasswordModel(context: ContextProbe().context(devices.second.session))
        Self.fill(model, new: "a third password")
        await model.change()
        #expect(model.errorMessage?.contains("already changed on another device, so it was not changed here") == true)
        #expect(model.done == nil)

        let others = try await TwoDevices.make()
        let secondID = try #require(await others.second.session.account?.deviceID)
        try await others.first.session.revokeDevice(secondID, password: .keepPassword(current: TestVault.password))
        try await others.first.session.syncAll()
        try await others.second.session.syncAll()
        let removed = ChangePasswordModel(context: ContextProbe().context(others.second.session))
        Self.fill(removed)
        await removed.change()
        #expect(removed.errorMessage?.hasPrefix("This device has been removed from your account") == true)
        #expect(try await others.second.store.loadAccount()?.credentialGeneration == 0)
    }

    /// The second device changed the password and was then removed on the first, which was not given that password:
    /// whether the change was the person's only they can say. The session refuses to pass over it unasked.
    static func removedAfterAChange() async throws -> TwoDevices {
        let devices = try await TwoDevices.make()
        let secondID = try #require(await devices.second.session.account?.deviceID)
        try await devices.second.session.changePassword(current: TestVault.password, new: "what the other one chose")
        try await devices.second.session.syncAll()
        try await devices.first.session.syncAll()
        try await devices.first.session.revokeDevice(
            secondID, password: .keepPassword(current: TestVault.password))
        try await devices.first.session.syncAll()
        return devices
    }

    @Test("a change by a removed device is asked about with nothing changed; going on makes the change")
    func question() async throws {
        let vault = try await Self.removedAfterAChange().first
        let model = ChangePasswordModel(context: ContextProbe().context(vault.session))
        Self.fill(model, current: "mistyped")
        await model.change()
        #expect(model.isAsking && !model.isWorking && model.errorMessage == nil && model.done == nil)
        #expect(model.form == .init(), "what was typed is on the sheet")
        #expect(try await vault.store.loadAccount()?.credentialGeneration == 0)
        // A second tap of the button that was there does nothing.
        await model.change()
        #expect(model.isAsking && model.errorMessage == nil)

        // Asked once for one sheet: the password is what was wrong.
        await model.changeAnyway()
        #expect(!model.isAsking && model.errorMessage?.contains("was not accepted") == true)
        Self.fill(model)
        await model.change()
        #expect(model.done != nil && !model.isAsking, "\(model.errorMessage ?? "")")
        #expect(try await !Self.opens(vault, with: TestVault.password))
        #expect(try await Self.opens(vault, with: Self.newPassword))
    }

    @Test("it was me: closing the sheet drops what was typed, and the other password opens the vault as the sheet says")
    func questionAnsweredByClosing() async throws {
        let vault = try await Self.removedAfterAChange().first
        let model = ChangePasswordModel(context: ContextProbe().context(vault.session))
        Self.fill(model)
        await model.change()
        #expect(model.isAsking)
        model.close()
        #expect(!model.isAsking)
        await model.changeAnyway()
        #expect(model.done == nil && model.errorMessage == nil, "changed with what a closed sheet had")
        #expect(try await vault.store.loadAccount()?.credentialGeneration == 0)
        #expect(try await Self.opens(vault, with: "what the other one chose"))

        // Opened again before that, the sheet asks again: the answer was that sheet's.
        let other = try await Self.removedAfterAChange().first
        let again = ChangePasswordModel(context: ContextProbe().context(other.session))
        Self.fill(again, current: "mistyped")
        await again.change()
        await again.changeAnyway()
        again.close()
        Self.fill(again)
        await again.change()
        #expect(again.isAsking)
    }

    @Test("a lock while the question stands takes what was typed, and the unlock screen says why nothing was changed")
    func questionAtALock() async throws {
        let vault = try await Self.removedAfterAChange().first
        let model = ChangePasswordModel(context: ContextProbe().context(vault.session))
        Self.fill(model)
        await model.change()
        await vault.session.lock()
        model.dropOnLock()
        #expect(!model.isAsking)
        #expect(
            model.unlockNotice
                == "A device you removed, or one this device does not know, changed your account password, so it was "
                + "not changed here.")
        await model.changeAnyway()
        #expect(model.done == nil && !model.isWorking)
    }

    @Test("a sheet closed, or a vault locked and opened again, before the question comes keeps nothing to go on with")
    func questionThatComesLate() async throws {
        for isClosed in [true, false] {
            let vault = try await Self.removedAfterAChange().first
            let session = vault.session
            let accountID = try #require(await session.account?.accountID)
            let model = ChangePasswordModel(context: ContextProbe().context(session))
            // The anchor is what the question is decided by; what comes while it is read comes before the question.
            let arrivals = Arrivals()
            await vault.keychain.onRead { item in
                guard item == .deviceRegistryAnchor(accountID: accountID), await arrivals.isFirst() else { return }
                if isClosed {
                    await model.close()
                } else {
                    await session.lock()
                    try? await session.unlock(password: TestVault.password, ignoringPasswordChange: true)
                }
            }
            Self.fill(model)
            await model.change()
            await vault.keychain.onRead(nil)
            #expect(!model.isAsking && !model.isWorking && model.done == nil)
            let said = try #require(model.errorMessage)
            #expect(said.contains("so it was not changed here. If that was you, lock Watchword and unlock it"))
            #expect(try await vault.store.loadAccount()?.credentialGeneration == 0)
        }
    }

    @Test("the question says what each answer costs, and quotes nothing")
    func questionWording() {
        let said = ChangePasswordModel.Question.paragraphs.joined(separator: " ")
        #expect(said.contains("Nothing has been changed here yet."))
        #expect(said.contains("choose Cancel, lock Watchword and unlock it with that password"))
        #expect(said.contains("stop syncing with this one"))
        #expect(said.contains("choose \(ChangePasswordModel.Question.goOn)."))
        #expect(
            ErrorWording.message(for: VaultError.passwordChangesPassedOver([])).contains("Nothing was changed here."))
    }

    @Test("each refusal has its sentence, and what has none says which password to try")
    func wording() {
        func said(_ error: any Error, syncs: Bool = true) -> String {
            ChangePasswordModel.refusal(error, syncs: syncs).onTheSheet
        }
        #expect(said(VaultError.deviceRegistryUnavailable).hasSuffix("Choose Sync Now in Settings, then try again."))
        #expect(
            said(VaultError.deviceRegistryUnavailable, syncs: false)
                .hasSuffix("Lock Watchword, unlock it and try again."))
        // A change only the anchor remembers has its password nowhere here until a sync brings it back.
        #expect(said(VaultError.passwordChangedOnAnotherDevice).contains("choose Sync Now in Settings and try again"))
        #expect(!said(VaultError.passwordChangedOnAnotherDevice, syncs: false).contains("Sync Now"))
        // The unlock screen says the fact alone, where there is no sheet to try again on and no Settings.
        let refusals: [any Error] = [
            CryptoError.authenticationFailed, VaultError.passwordChangedOnAnotherDevice, VaultError.deviceRevoked,
            VaultError.passwordChangesPassedOver([]),
            VaultError.deviceRegistryUnavailable, VaultError.locked, RecordStoreError.checkpointIncomplete,
        ]
        for error in refusals {
            for syncs in [true, false] {
                let fact = ChangePasswordModel.refusal(error, syncs: syncs).fact
                #expect(!fact.contains("try again") && !fact.contains("Settings") && !fact.contains("Lock Watchword"))
            }
        }
        #expect(said(VaultError.passwordUnchanged) == "Choose a new password different from the current one.")
        #expect(said(VaultError.passwordTooShort(minimum: 10)) == "Use at least 10 characters.")
        #expect(said(VaultError.locked) == ChangePasswordModel.lockedBefore)
        #expect(said(RecordStoreError.checkpointIncomplete) == ChangePasswordModel.notSaved)
    }

    @Test("nothing typed is printed, whoever prints the form or the model")
    func redacted() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let model = ChangePasswordModel(context: ContextProbe().context(vault.session))
        Self.fill(model)
        var dumped = ""
        dump(model.form, to: &dumped)
        for text in ["\(model.form)", String(reflecting: model.form), dumped, "\(try #require(model.strength))"] {
            #expect(!text.contains(Self.newPassword) && !text.contains(TestVault.password))
        }
    }
}
