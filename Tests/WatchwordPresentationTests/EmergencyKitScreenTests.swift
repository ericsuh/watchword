import Foundation
import SecureMemory
import Testing
import WatchwordCrypto
import WatchwordKit
import WatchwordPresentation
import WatchwordTestSupport

/// The Emergency Kit screen and the hiding of revealed secrets (Z84, Z86, Z95).
@Suite("Screen models: Emergency Kit and revealed secrets")
@MainActor
struct EmergencyKitScreenTests {
    func temporaryRoot() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    }

    /// Settings' kit asks for the account password and the session checks it in the same call (Z86).
    @Test("from Settings the kit needs the account password, which goes once handed over")
    func needsPassword() async throws {
        let vault = TestVault()
        let created = try await vault.createAccount()
        let privacy = ScreenPrivacy()
        let model = EmergencyKitModel(
            context: ContextProbe().context(vault.session), privacy: privacy,
            staging: StagingFixture.files(in: StagingFixture.noDirectory))
        #expect(model.needsPassword && !model.showsSecretKey && !model.isOnboarding)
        await model.open()
        #expect(model.errorMessage == "Enter your account password." && model.kit == nil)
        model.password = "not the password"
        await model.open()
        #expect(model.errorMessage == "Incorrect password." && model.kit == nil && model.password.isEmpty)
        model.password = TestVault.password
        await model.open()
        #expect(model.kit == created && model.showsSecretKey && model.password.isEmpty)
        model.close()
        #expect(model.kit == nil, "the kit outside onboarding goes with the screen")
    }

    /// The review of Z86 (Z131): after a quick unlock the unconfirmed kit no longer opens the vault, and Settings' kit
    /// offered only "Done", so a person who only quick-unlocks stayed unconfirmed until their next password unlock
    /// (F5.1). Settings' kit now offers the confirmation while the account records none.
    @Test("the kit opened from Settings can be confirmed while the account records no confirmation")
    func confirmFromSettings() async throws {
        let vault = TestVault()
        _ = try await vault.createAccount()
        #expect(try await !vault.session.status().emergencyKitConfirmed)
        let model = EmergencyKitModel(
            context: ContextProbe().context(vault.session), privacy: ScreenPrivacy(),
            staging: StagingFixture.files(in: StagingFixture.noDirectory))
        model.password = TestVault.password
        await model.open()
        #expect(model.awaitsConfirmation)
        await model.confirmSaved()
        #expect(model.errorMessage == nil && !model.awaitsConfirmation)
        #expect(try await vault.session.status().emergencyKitConfirmed)
        // Once confirmed, the next opening offers nothing more.
        model.close()
        model.password = TestVault.password
        await model.open()
        #expect(model.kit != nil && !model.awaitsConfirmation)
    }

    /// The PDF goes the export's way: written into the swept folder and removed after the mover (Z84).
    @Test("the PDF is staged in the swept folder as an Emergency Kit, and removed after the save and on lock")
    func stagedPDF() async throws {
        let root = temporaryRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let vault = TestVault()
        let created = try await vault.createAccount()
        let locks = await LockSignal.watching(vault.session)
        defer { locks.stop() }
        let staging = PurposeRecordingStagingFiles(over: StagingFixture.files(in: root))
        let model = EmergencyKitModel(
            context: ScreenContext(session: vault.session, locks: locks), privacy: ScreenPrivacy(), kit: created,
            staging: staging)
        #expect(model.isOnboarding && model.showsSecretKey)
        let render: (EmergencyKit) throws -> SecureBytes = {
            SecureBytes(copying: Array("%PDF \($0.accountID)".utf8))
        }
        let url = try model.stagePDF(render: render)
        #expect(url.lastPathComponent == EmergencyKitModel.filename)
        #expect(try String(contentsOf: url, encoding: .utf8) == "%PDF \(created.accountID)")
        #expect(staging.purposes == [.emergencyKit])
        #expect(staging.base.stagedFiles() == [url])
        model.finishSaving()
        #expect(staging.base.stagedFiles().isEmpty && model.kit == created, "onboarding keeps its kit")
        _ = try model.stagePDF(render: render)
        await vault.session.lock()
        for _ in 0..<1000 where model.kit != nil { await Task.yield() }
        #expect(model.kit == nil && staging.base.stagedFiles().isEmpty)
        #expect(throws: NothingToStage()) { _ = try model.stagePDF(render: render) }
        #expect(EmergencyKitModel.storageWarning.contains("iCloud Drive"))
    }

    /// The review of Z95 (Z130): capture was registered once, for the scenes connected at the first start, and kept
    /// as one flag. An iPad window opened later reported nothing; and with two scenes, the one not captured reporting
    /// "not captured" cleared the flag the captured one had set, so a secret could be revealed while a window was
    /// being recorded. Now each scene reports for itself, and the screen is captured while any connected one is.
    @Test("the screen counts as captured while any connected scene is")
    func captureAcrossScenes() {
        let privacy = ScreenPrivacy()
        let first = AnyHashable(1)
        let second = AnyHashable(2)
        privacy.captureChanged(true, in: first)
        #expect(!privacy.mayReveal)
        privacy.captureChanged(false, in: second)
        #expect(!privacy.mayReveal, "another window's report cleared the capture")
        let concealed = privacy.concealments
        privacy.captureChanged(true, in: second)
        #expect(privacy.concealments == concealed, "already captured: nothing more to hide")
        privacy.sceneDisconnected(first)
        #expect(!privacy.mayReveal)
        privacy.sceneDisconnected(second)
        #expect(privacy.mayReveal, "a closed window's capture no longer counts")
    }

    /// Z95: whoever sees a recording or a shared screen of the unlocked app. A revealed value is hidden at the next
    /// resign-active or capture, and cannot be revealed while the screen is captured.
    @Test("a revealed secret is hidden when the app resigns active or the screen is captured")
    func concealment() async throws {
        let privacy = ScreenPrivacy()
        var revealed = RevealedSecrets<Int>()
        let first = revealed.reveal(1, under: privacy)
        #expect(first && revealed.isRevealed(1, under: privacy))
        privacy.resignedActive()
        #expect(!revealed.isRevealed(1, under: privacy), "an app switch hides it")
        revealed.toggle(1, under: privacy)
        #expect(revealed.isRevealed(1, under: privacy))
        privacy.captureChanged(true)
        #expect(!revealed.isRevealed(1, under: privacy) && !privacy.mayReveal)
        let whileCaptured = revealed.reveal(2, under: privacy)
        #expect(!whileCaptured && !revealed.isRevealed(2, under: privacy), "nothing is revealed while captured")
        privacy.captureChanged(false)
        #expect(!revealed.isRevealed(1, under: privacy), "the end of a capture reveals nothing again")
        let again = revealed.reveal(1, under: privacy)
        #expect(again)
        privacy.captureChanged(false)
        #expect(revealed.isRevealed(1, under: privacy), "a repeated report of no capture hides nothing")
        privacy.locked()
        #expect(!revealed.isRevealed(1, under: privacy))

        let vault = TestVault()
        let kit = try await vault.createAccount()
        let model = EmergencyKitModel(
            context: ContextProbe().context(vault.session), privacy: privacy, kit: kit,
            staging: StagingFixture.files(in: StagingFixture.noDirectory))
        #expect(model.showsSecretKey && model.hiddenReason == nil)
        privacy.resignedActive()
        #expect(!model.showsSecretKey && model.hiddenReason?.contains("background") == true)
        model.revealSecretKey()
        #expect(model.showsSecretKey)
        privacy.captureChanged(true)
        model.revealSecretKey()
        #expect(!model.showsSecretKey && model.hiddenReason?.contains("recorded") == true)
    }
}
