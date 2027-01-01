import Foundation
import Testing
import WatchwordAutoFill
import WatchwordMatching
import WatchwordModel
import WatchwordTestSupport

@testable import WatchwordKit
@testable import WatchwordPresentation

// The AutoFill extension's screen (docs/02-architecture.md §9.3; docs/04-test-plan.md §6.7): what is answered when
// requests, cancels, closing views and locks overlap, and what a page can be answered with at all.
@MainActor
extension AdversarialAutoFillRequestTests {
    typealias Hold = SteppedAutoFillVault.Hold

    final class Replies {
        private(set) var list: [AutoFillReply] = []
        func take(_ reply: AutoFillReply) { list.append(reply) }

        var releasedAnything: Bool {
            list.contains {
                if case .credential = $0 { return true }
                return false
            }
        }
    }

    /// Hands out one vault after another, as the factory opens a new session for each request.
    actor Vaults {
        private var remaining: [SteppedAutoFillVault]
        init(_ vaults: [SteppedAutoFillVault]) { remaining = vaults }
        func next() -> SteppedAutoFillVault { remaining.removeFirst() }
    }

    /// How a request can end while something is still under way for it.
    enum Ending: CaseIterable {
        case cancel, hostWentAway, secondRequest
    }

    static let libraryPage = AutoFillRequest.list([Fixtures.url("https://library.example.org/login")])
    static let bankSuggestion = AutoFillRequest.identity(
        PasswordIdentityRequest(
            serviceIdentifier: Fixtures.domain("firstbank.co.uk"), user: "40012345",
            recordIdentifier: RecordIdentifier(itemID: Fixtures.bank.id).text))

    /// Everything a person does to have `request` filled.
    static func fill(_ model: AutoFillRequestModel, _ request: AutoFillRequest, _ replies: Replies) async {
        await model.begin(request) { replies.take($0) }.value
        await model.unlock(password: SteppedAutoFillVault.password)
        if let first = model.visibleEntries.first { await model.choose(first.id) }
    }

    /// Threat: a page (A5) starts a request again while the person answers the first, or the person cancels, or takes
    /// the device away (A3), at any moment of a fill. Each call the model makes is held in turn, before and after it
    /// has had its effect; the request ends there, and then the call comes back. Whatever it brings, the ended
    /// request is answered once or, replaced by another, not at all, never with a login, and its vault ends locked.
    @Test("a request that ended is not filled by what was still under way", arguments: Ending.allCases)
    func endedRequestsReleaseNothing(_ ending: Ending) async throws {
        var reached: Set<Hold> = []
        for request in [Self.libraryPage, Self.bankSuggestion] {
            for call in SteppedAutoFillVault.Call.allCases {
                for number in 1...3 {
                    for side in SteppedAutoFillVault.Side.allCases {
                        let hold = Hold(call, number, side)
                        let vault = SteppedAutoFillVault(items: Fixtures.all, hold: hold)
                        let second = SteppedAutoFillVault(items: Fixtures.all)
                        let vaults = Vaults([vault, second])
                        let model = AutoFillRequestModel(openVault: { await vaults.next() })
                        let replies = Replies()
                        let filling = Task {
                            await Self.fill(model, request, replies)
                            await vault.finish()
                        }
                        guard await vault.untilHeld() else {
                            await filling.value
                            #expect(replies.releasedAnything, "\(hold): the fill it was to interrupt did not work")
                            continue
                        }
                        reached.insert(hold)
                        let secondReplies = Replies()
                        switch ending {
                        case .cancel:
                            let locking = model.cancel()
                            // Answered over open keys only while a password is being tried, which can take seconds.
                            #expect(replies.list == (hold.call == .unlock ? [.cancel(.userCanceled)] : []), "\(hold)")
                            await locking.value
                        case .hostWentAway: await model.hostWentAway().value
                        case .secondRequest:
                            await model.begin(Self.libraryPage) { secondReplies.take($0) }.value
                        }
                        await vault.release()
                        await filling.value
                        #expect(await !vault.isUnlocked, "\(hold): left open")
                        guard ending == .secondRequest else {
                            #expect(replies.list == [.cancel(.userCanceled)], "\(hold)")
                            #expect(model.screen == .blank, "\(hold)")
                            continue
                        }
                        #expect(replies.list.isEmpty, "\(hold): an answer to the request that was replaced")
                        // The first request's person may have gone on typing and tapping into the second; nothing the
                        // first left behind is shown there, and it can still be filled, once.
                        if case .unlock = model.screen {
                            await model.unlock(password: SteppedAutoFillVault.password)
                        }
                        if let first = model.visibleEntries.first { await model.choose(first.id) }
                        #expect(
                            secondReplies.list == [
                                .credential(PasswordCredential(user: "pat", password: "library-password"))
                            ], "\(hold)")
                        #expect(await !second.isUnlocked, "\(hold)")
                    }
                }
            }
        }
        // Every call a fill makes was held, on both sides: the snapshot is read for the list and again for the login.
        #expect(Set(reached.map(\.call)) == Set(SteppedAutoFillVault.Call.allCases))
        #expect(reached.count == 14)
    }

    /// Threat: the same moments, with the request ended while its vault is still being opened.
    @Test("a vault that opens after its request ended is not used", arguments: Ending.allCases)
    func endedWhileOpening(_ ending: Ending) async throws {
        let gate = SteppedSleep(noticingCancellation: false)
        let vault = SteppedAutoFillVault(items: Fixtures.all, quickUnlock: .allowed)
        let second = SteppedAutoFillVault(items: Fixtures.all)
        let vaults = Vaults([vault, second])
        let model = AutoFillRequestModel(openVault: {
            let next = await vaults.next()
            if next === vault { try await gate.sleep(.seconds(1)) }
            return next
        })
        await model.appeared().value
        let replies = Replies()
        let opening = model.begin(Self.libraryPage) { replies.take($0) }
        _ = try await gate.next()
        switch ending {
        case .cancel: await model.cancel().value
        case .hostWentAway: await model.hostWentAway().value
        case .secondRequest: await model.begin(Self.libraryPage) { _ in }.value
        }
        await gate.wake()
        await opening.value
        #expect(await vault.calls.isEmpty)
        #expect(await vault.prompts == 0)
        #expect(replies.list == (ending == .secondRequest ? [] : [.cancel(.userCanceled)]))
    }

    /// Threat: a page (A5) asks again as the screen for its last request closes. That request is answered once its vault
    /// is locked, by which time the one context both share is the second's: the late answer would cancel the second.
    @Test(
        "a request whose view is closing does not answer into the next one",
        arguments: SteppedAutoFillVault.Side.allCases, [Ending.cancel, .hostWentAway])
    func requestDuringTheCloseOfAnother(_ side: SteppedAutoFillVault.Side, _ ending: Ending) async throws {
        let first = SteppedAutoFillVault(items: Fixtures.all, hold: Hold(.lock, 1, side))
        let vaults = Vaults([first, SteppedAutoFillVault(items: Fixtures.all)])
        let model = AutoFillRequestModel(openVault: { await vaults.next() })
        let replies = Replies()
        await model.begin(Self.libraryPage) { replies.take($0) }.value
        await model.unlock(password: SteppedAutoFillVault.password)
        let closing = ending == .cancel ? model.cancel() : model.hostWentAway()
        #expect(await first.untilHeld())
        #expect(replies.list.isEmpty, "answered before the vault was locked")
        let secondReplies = Replies()
        await model.begin(Self.libraryPage) { secondReplies.take($0) }.value
        await first.release()
        await closing.value
        #expect(replies.list.isEmpty)
        #expect(await !first.isUnlocked)
        await model.unlock(password: SteppedAutoFillVault.password)
        await model.choose(try #require(model.visibleEntries.first).id)
        #expect(secondReplies.list == [.credential(PasswordCredential(user: "pat", password: "library-password"))])
    }

    /// Threat: the vault locks itself (an unattended device, A3) while a login the person chose is being read. The
    /// choice is void at every point: nothing is handed over until someone unlocks again.
    @Test("a login chosen from a list the vault then locked is not filled")
    func idleLockDuringAChoice() async throws {
        // The first `handle` is the check that locks. `snapshot` 2 and `confirm` 1 are the choice's.
        for hold in [
            Hold(.snapshot, 2, .before), Hold(.snapshot, 2, .after), Hold(.confirm, 1, .before),
            Hold(.confirm, 1, .after),
        ] {
            let vault = SteppedAutoFillVault(items: Fixtures.all, hold: hold)
            let sleep = SteppedSleep()
            let model = AutoFillRequestModel(openVault: { vault }, sleep: { try await sleep.sleep($0) })
            let replies = Replies()
            await model.begin(Self.libraryPage) { replies.take($0) }.value
            await model.unlock(password: SteppedAutoFillVault.password)
            let choice = try #require(model.visibleEntries.first).id
            _ = try await sleep.next()
            let check = try #require(model.idleCheck)
            let choosing = Task { await model.choose(choice) }
            #expect(await vault.untilHeld(), "\(hold)")
            await vault.goIdle()
            await sleep.wake()
            await check.value
            guard case .unlock = model.screen else {
                Issue.record("\(hold): \(model.screen)")
                continue
            }
            await vault.release()
            await choosing.value
            #expect(replies.list.isEmpty, "\(hold)")
            #expect(model.visibleEntries.isEmpty, "\(hold)")
            #expect(!model.isWorking, "\(hold)")
            #expect(await !vault.isUnlocked, "\(hold)")
        }
    }

    /// Threat: a phishing page, a page read on the network, or an app that names nothing (A5, A6). The person does
    /// all they can: unlocks, chooses every login the vault holds by its ID, searches, unlocks again. No sequence ends
    /// in a login, on any of these pages.
    @Test("no sequence of calls fills a page that is not the saved site's")
    func hostilePages() async {
        let pages: [[ServiceIdentifier]] = [
            [], [Fixtures.url("https://amaz0n.com/")], [Fixtures.domain("\u{430}mazon.com")],
            [Fixtures.url("https://amazon.com.evil.example/")], [Fixtures.url("https://amazon-login.example/")],
            [Fixtures.url("http://amazon.com/")], [Fixtures.url("https://amazon.com@evil.example/")],
            [Fixtures.url("https://library.example.org.evil.example/")], [Fixtures.domain("example.org")],
            [Fixtures.url("javascript:location='https://amazon.com'")], [Fixtures.domain("com")],
            // With a saved site named beside the page.
            [Fixtures.url("https://evil.example/"), Fixtures.domain("amazon.com")],
            [Fixtures.domain("amazon.com"), Fixtures.url("http://amazon.com/")],
            [Fixtures.url("https://amaz0n.com/"), Fixtures.domain("library.example.org")],
            [Fixtures.domain("amazon.com/"), Fixtures.domain("amazon.com")],
        ]
        let choices = Fixtures.all.flatMap { item in
            (item.loginNames + [""]).map { PasswordChoice(itemID: item.id, userName: $0) }
        }
        for page in pages {
            let vault = SteppedAutoFillVault(items: Fixtures.all, quickUnlock: .allowed)
            let model = AutoFillRequestModel(openVault: { vault })
            let replies = Replies()
            await model.begin(.list(page)) { replies.take($0) }.value
            for _ in 0..<2 {
                await model.unlock(password: SteppedAutoFillVault.password)
                for choice in choices { await model.choose(choice) }
                model.searchText = "Amazon"
                #expect(model.visibleEntries.isEmpty, "\(page.map(\.identifier))")
                await model.unlockWithBiometrics()
                await model.appeared().value
            }
            #expect(replies.list.isEmpty, "\(page.map(\.identifier))")
            #expect(await !vault.isUnlocked, "\(page.map(\.identifier)): keys kept with nothing to choose")
            await model.cancel().value
            #expect(replies.list == [.cancel(.userCanceled)], "\(page.map(\.identifier))")
        }
    }

    /// Threat: a page of the retailer asks for the console's login, which shares its domain and user name (A5): the
    /// login is in the vault but not in this page's list, and naming it does nothing.
    @Test("a login the list does not show cannot be chosen")
    func choiceNotListed() async throws {
        let vault = SteppedAutoFillVault(items: Fixtures.all)
        let model = AutoFillRequestModel(openVault: { vault })
        let replies = Replies()
        await model.begin(.list([Fixtures.url("https://www.amazon.com/")])) { replies.take($0) }.value
        await model.unlock(password: SteppedAutoFillVault.password)
        #expect(model.visibleEntries.map(\.id.itemID) == [Fixtures.amazonRetail.id])
        let calls = await vault.calls
        await model.choose(PasswordChoice(itemID: Fixtures.awsRoot.id, userName: Fixtures.email))
        await model.choose(PasswordChoice(itemID: Fixtures.amazonRetail.id, userName: "someone else"))
        #expect(await vault.calls == calls)
        #expect(replies.list.isEmpty)
    }

    /// Threat: a suggestion tapped on a page the system does not name (A5). Once other logins share the site, what was
    /// published is not filled, and nothing is listed in its place: the extension could not say for which page.
    @Test("a suggestion that became ambiguous is neither filled nor turned into a list")
    func ambiguousSuggestion() async {
        let suggestion = AutoFillRequest.identity(
            PasswordIdentityRequest(
                serviceIdentifier: Fixtures.domain("amazon.com"), user: Fixtures.email,
                recordIdentifier: RecordIdentifier(itemID: Fixtures.amazonRetail.id).text))
        let vault = SteppedAutoFillVault(items: Fixtures.all)
        let model = AutoFillRequestModel(openVault: { vault })
        let replies = Replies()
        await Self.fill(model, suggestion, replies)
        #expect(replies.list.isEmpty)
        guard case .message(let message) = model.screen else {
            Issue.record("\(model.screen)")
            return
        }
        #expect(message.closing == .userCanceled)
        #expect(await !vault.isUnlocked)
    }
}

// The vault the extension opens for one request, as production puts it together (`VaultSession.autoFillVault`).
extension AdversarialUnlockTests {
    /// Threat: a page starts the extension again and again (A5) while the app's vault stays as it was. One fill over
    /// the app's own store and Keychain changes nothing there, leaves the vault it opened locked, and the app's quick
    /// unlock working.
    @MainActor
    @Test("a fill over the app's vault changes nothing the app has, and locks behind itself")
    func extensionFillsOverTheAppsVault() async throws {
        let (vault, _) = try await Self.enrolled()
        try await vault.session.unlock(password: TestVault.password)
        let personal = try #require(await vault.session.personalVaultID)
        try await vault.session.save(
            Item(
                vaultID: personal, title: "Library", scopes: [ServiceScope(host: "citylibrary.org")],
                fields: [
                    Field(kind: .username, label: "Username", value: "pat"),
                    Field(kind: .password, label: "Password", value: "library-password"),
                ]))
        await vault.session.lock()
        await vault.keychain.forgetChanges()
        let before = try await Shared(vault)
        let opened = VaultSession.autoFillVault(
            store: vault.store, keychain: vault.keychain,
            biometrics: FakeBiometricGate(on: vault.keychain, seenAs: TestVault.foreignEnrolment),
            clock: vault.clock, appVersion: TestVault.appVersion, autoLock: .default(for: .mobile))
        let model = AutoFillRequestModel(openVault: { opened })
        var replies: [AutoFillReply] = []

        await model.begin(.list([ServiceIdentifier("https://citylibrary.org/", kind: .url)])) { replies.append($0) }
            .value
        await model.unlock(password: "not the password")
        guard case .unlock(let unlock) = model.screen else {
            Issue.record("\(model.screen)")
            return
        }
        #expect(unlock.message == "Incorrect password.")
        await model.unlock(password: TestVault.password)
        await model.choose(try #require(model.visibleEntries.first).id)
        #expect(replies == [.credential(PasswordCredential(user: "pat", password: "library-password"))])
        #expect(try await opened.status().state == .locked)
        #expect(await vault.keychain.changes.isEmpty)
        #expect(try await Shared(vault) == before)

        try await vault.relaunched(seed: 41).session.quickUnlock()
    }

    /// Threat: a later mistake in the extension writes through the vault it was given. The ports it is built over
    /// refuse, whatever the role misses, so the factory is held to composing them.
    @Test("the vault the extension is given can write nothing")
    func extensionVaultWritesNothing() async throws {
        let (vault, _) = try await Self.enrolled()
        let before = try await Shared(vault)
        await vault.keychain.forgetChanges()
        let opened = VaultSession.autoFillVault(
            store: vault.store, keychain: vault.keychain,
            biometrics: FakeBiometricGate(on: vault.keychain, seenAs: TestVault.foreignEnrolment),
            clock: vault.clock, appVersion: TestVault.appVersion, autoLock: .default(for: .mac))
        // The extension's role: in the app's, another process's domain state would refuse biometrics.
        #expect(try await opened.status().quickUnlock == .allowed)
        try await opened.unlock(password: TestVault.password)
        let personal = try await opened.credentialSnapshot().defaultVaultID
        await #expect(throws: (any Error).self) {
            try await opened.saveCredentialItem(
                Item(vaultID: personal, title: "New", scopes: [], fields: []), replacing: nil)
        }
        let session = try #require(opened as? VaultSession)
        #expect(session.autoLockSettings == .default(for: .mac), "the app's own, as given")
        await #expect(throws: (any Error).self) {
            try await session.changePassword(current: TestVault.password, new: "a different long password")
        }
        #expect(await vault.keychain.changes.isEmpty)
        #expect(try await Shared(vault) == before)
    }
}
