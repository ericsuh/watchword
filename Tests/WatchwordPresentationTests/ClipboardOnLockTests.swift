import Foundation
import Testing
import WatchwordKit
import WatchwordPresentation
import WatchwordTestSupport

/// What a lock does to a secret the person copied (PRD F5.6; docs/02-architecture.md §10): the call that locked says
/// why, and that decides. One that finds the vault locked says only that.
@Suite("Screen models: a lock and the clipboard")
@MainActor
struct ClipboardOnLockTests {
    /// The app's side of it: what it copied, and what it is told of locks.
    @MainActor
    final class Copied {
        private(set) var text: String? = "a copied password"
        private(set) var reasons: [LockReason] = []

        func didLock(_ reason: LockReason) {
            reasons.append(reason)
            if reason.clearsClipboard { text = nil }
        }
    }

    enum Work: CaseIterable, Sendable { case save, reload }

    /// The person copies a password and leaves the app to paste it. A save, or a list being read, that was under way
    /// ends in `locked`, and it is the same lock.
    @Test("a call that the person's leaving ended takes nothing off the clipboard", arguments: Work.allCases)
    func leftDuringACall(work: Work) async throws {
        let store = ChangingStore()
        let vault = TestVault(store: store)
        try await vault.createAccount()
        let copied = Copied()
        let context = ScreenContext(session: vault.session, didLock: { copied.didLock($0) })
        let leave: @Sendable () async -> Void = {
            if let reason = await vault.session.handle(.enteredBackground) { await copied.didLock(reason) }
        }
        let error: String?
        switch work {
        case .save:
            let model = VaultsModel(context: context)
            await store.beforeCommits([leave])
            _ = await model.create(name: "Household")
            error = model.errorMessage
        case .reload:
            let model = TrashModel(context: context)
            await store.beforeReads([leave])
            await model.load()
            error = model.errorMessage
        }
        #expect(await store.isDone)
        #expect(error == ErrorWording.message(for: VaultError.locked))
        #expect(copied.reasons == [.backgrounded, .found])
        #expect(copied.text != nil)
    }

    @Test("every lock but the one of leaving the app takes a copied secret off the clipboard")
    func reasons() {
        for reason in [LockReason.idleTimeout, .systemSleep, .requested] { #expect(reason.clearsClipboard) }
        for reason in [LockReason.backgrounded, .found] { #expect(!reason.clearsClipboard) }
    }
}
