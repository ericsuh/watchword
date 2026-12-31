import Foundation
import Testing
import WatchwordInterchange
import WatchwordModel
import WatchwordTestSupport

@testable import WatchwordKit

/// `lock()` never waits for long work on the session's actor (CLAUDE.md, `VaultSession` invariants), through each
/// public call that does such work: an import file's parse, an archive's parse and key derivation, and the
/// derivations behind an export. A7 chooses the file and its cost; A3, holding the unlocked device, or auto-lock,
/// locks meanwhile. Each test holds the step (`awayWorkHook`) until the test has locked; the call must then end in
/// `locked`, with nothing staged. A step that no longer passes through `awayFromSession` is never reached, and one whose
/// hook is called on the actor says so (`HeldStep.Failure`): the test fails either way. That the work itself is not on
/// the actor is `awayWorkIsNotOnTheActor`'s to check. In the suite "interchange through the session".
extension AdversarialSessionInterchangeTests {
    /// Runs `call`, holds it at `step`, locks, and checks that the lock came first and the call ends in `locked`.
    static func lockWins<T: Sendable>(
        at step: AwayWork, in vault: TestVault, _ call: @escaping @Sendable () async throws -> T
    ) async throws {
        let held = HeldStep()
        await vault.session.setAwayWorkHook { current, isolation in
            if current == step { await held.hold(on: isolation) }
        }
        let result = try await held.during(call) {
            await vault.session.lock()
            #expect(await vault.session.keys == nil)
        }
        #expect(throws: VaultError.locked) { try result.get() }
        #expect(await vault.session.pendingImport == nil)
        await vault.session.setAwayWorkHook(nil)
    }

    static let file = Array(
        """
        Title,URL,Username,Password,Notes,OTPAuth
        Bank,https://bank.example/,wendy,bank-pw,,
        """.utf8)

    @Test("a lock while an import file is parsed takes effect at once, and the preview then fails")
    func lockWinsDuringImportParse() async throws {
        let (vault, personal) = try await Self.vault()
        try await Self.lockWins(at: .importParse, in: vault) {
            try await vault.session.previewImport(Self.file, format: .passwordCSV, into: personal)
        }
    }

    @Test("a lock while an import's entries are compared with the saved items takes effect at once")
    func lockWinsDuringImportReview() async throws {
        let (vault, personal) = try await Self.vault()
        try await vault.session.save(Self.bank(personal))
        try await Self.lockWins(at: .importReview, in: vault) {
            try await vault.session.previewImport(Self.file, format: .passwordCSV, into: personal)
        }
    }

    /// The commit's own review: what each host a merge adds would hide or resemble (Z75).
    @Test("a lock while a merge's added hosts are judged takes effect at once, and nothing is written")
    func lockWinsDuringMergedHostReview() async throws {
        let (vault, personal) = try await Self.vault()
        let session = vault.session
        try await session.save(Self.bank(personal))
        let shop = try await session.save(
            Item(
                vaultID: personal, title: "Shop", scopes: [ServiceScope(host: "shop.example")],
                fields: [
                    Field(kind: .username, label: "Username", value: "wendy"),
                    Field(kind: .password, label: "Password", value: "shop-password"),
                ]))
        let file = Self.cxf(
            items: Self.cxfLogin(
                title: "Shop", urls: ["https://shop.example/", "https://login.bank.example/"], username: "wendy",
                password: "shop-password"))
        let preview = try await session.previewImport(file, format: .credentialExchange, into: personal)
        let match = try #require(preview.matches.first { $0.existingID == shop.id })
        // Confirmed, so that only the lock can be what stops the merge.
        let choices = MergeChoices(hosts: ["login.bank.example"], confirmedHosts: ["login.bank.example"])
        try await Self.lockWins(at: .importReview, in: vault) {
            try await session.commitImport(
                preview.id, decisions: [match.importedID: .merge(into: shop.id, accepting: choices)])
        }
        try await session.unlock(password: TestVault.password)
        #expect(try await session.item(id: shop.id).scopes == shop.scopes)
    }

    @Test("a lock while an archive is parsed, or its key derived, takes effect at once, and the preview then fails")
    func lockWinsDuringArchivePreview() async throws {
        for step in [AwayWork.archiveParse, .archiveDerivation] {
            let (vault, personal) = try await Self.vault()
            try await vault.session.save(Self.bank(personal))
            let archive = try await vault.session.exportArchive(
                vaults: [personal], passphrase: Self.passphrase, password: TestVault.password)
            try await Self.lockWins(at: step, in: vault) {
                try await vault.session.previewArchiveImport(
                    archive.bytes, passphrase: Self.passphrase, into: personal)
            }
        }
    }

    @Test("a lock while an export checks the password, writes its file or derives a key takes effect at once")
    func lockWinsDuringExport() async throws {
        let (vault, personal) = try await Self.vault()
        try await vault.session.save(Self.bank(personal))
        for step in [AwayWork.passwordCheck, .plaintextExport] {
            try await Self.lockWins(at: step, in: vault) {
                try await vault.session.exportPlaintext(.onePUX, vaults: [personal], password: TestVault.password)
            }
            try await vault.session.unlock(password: TestVault.password)
        }
        for step in [AwayWork.passwordCheck, .archiveKeyDerivation, .archiveRestoreCheck] {
            try await Self.lockWins(at: step, in: vault) {
                try await vault.session.exportArchive(
                    vaults: [personal], passphrase: Self.passphrase, password: TestVault.password)
            }
            try await vault.session.unlock(password: TestVault.password)
        }
    }
}
