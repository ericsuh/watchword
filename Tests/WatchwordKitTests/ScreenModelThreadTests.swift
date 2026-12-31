import Foundation
import SecureMemory
import Testing
import WatchwordCommonServices
import WatchwordLinuxServices
import WatchwordPresentation
import WatchwordTestSupport

@testable import WatchwordKit

@Suite("Screen models: where the long interchange steps run")
@MainActor
struct ScreenModelThreadTests {
    /// The archive's key derivations (ADR 0008), the password check and the decryption are the longest steps the
    /// screens start: seconds on a phone. Started from the screens' models on the main actor, every one of them goes
    /// through the session's detached work (`runAwayFromSession`), on no actor and so never on the main thread, which
    /// draws the screen and answers the accessibility queries UI tests make (a timed-out query in the first iOS run
    /// raised the question).
    @Test("exporting and restoring an archive from the screen models derive and decrypt off the main thread")
    func archiveStepsRunOffTheMainThread() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        /// Each long step the session ran, and whether on an actor (the main one or another) or on none.
        let log = LockedValue<[(step: AwayWork, onAnActor: Bool)]>([])
        await vault.session.setAwayWorkHook { step, isolation in log.withLock { $0.append((step, isolation != nil)) } }
        defer { Task { await vault.session.setAwayWorkHook(nil) } }

        let export = ExportModel(
            context: ScreenContext(session: vault.session),
            staging: FileStagingFiles(
                temporaryDirectory: FileManager.default.temporaryDirectory
                    .appendingPathComponent("watchword-nothing-staged-\(UUID().uuidString)", isDirectory: true),
                attributes: NoFileAttributePolicy(), names: { UUID() }))
        await export.load()
        export.kind = .archive
        export.password = TestVault.password
        export.passphrase = "garden shed padlock"
        export.passphraseConfirmation = "garden shed padlock"
        await export.export()
        let archive = try #require(export.archiveBytes, "\(export.errorMessage ?? "")")

        let restore = ImportModel(context: ScreenContext(session: vault.session))
        await restore.load()
        restore.archivePassphrase = "garden shed padlock"
        await restore.readArchive(archive)
        #expect(restore.stage == .review, "\(restore.errorMessage ?? "")")

        let entries = log.withLock { $0 }
        let steps = Set(entries.map(\.step))
        #expect(steps.isSuperset(of: [.passwordCheck, .archiveKeyDerivation, .archiveParse, .archiveDerivation]))
        #expect(entries.allSatisfy { !$0.onAnActor }, "\(entries.filter(\.onAnActor).map(\.step)) ran on an actor")
    }
}
