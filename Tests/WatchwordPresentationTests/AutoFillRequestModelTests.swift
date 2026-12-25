import Foundation
import Testing
import WatchwordAutoFill
import WatchwordCrypto
import WatchwordMatching
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordKit
@testable import WatchwordPresentation

/// Collects what one request was answered with.
@MainActor
final class ReplyProbe {
    private(set) var replies: [AutoFillReply] = []
    func take(_ reply: AutoFillReply) { replies.append(reply) }
}

/// The AutoFill extension's screen (docs/02-architecture.md §9.3; docs/04-test-plan.md §6.7).
/// `AdversarialAutoFillScreenTests` has the interleavings and the hostile pages.
@Suite("AutoFill request model")
@MainActor
struct AutoFillRequestModelTests {
    typealias Fixtures = AutoFillFixtures

    struct NoVault: Error {}

    let probe = ReplyProbe()

    static let library = [Fixtures.domain("library.example.org")]

    func model(_ vault: SteppedAutoFillVault, sleep: SteppedSleep = SteppedSleep()) -> AutoFillRequestModel {
        AutoFillRequestModel(openVault: { vault }, sleep: { try await sleep.sleep($0) })
    }

    /// The model past the unlock, for `request`.
    func unlocked(
        _ vault: SteppedAutoFillVault, _ request: AutoFillRequest = .list(library), sleep: SteppedSleep = SteppedSleep()
    ) async -> AutoFillRequestModel {
        let model = model(vault, sleep: sleep)
        await model.begin(request) { probe.take($0) }.value
        await model.unlock(password: SteppedAutoFillVault.password)
        return model
    }

    func identity(_ item: Item, user: String, host: String) -> AutoFillRequest {
        .identity(
            PasswordIdentityRequest(
                serviceIdentifier: Fixtures.domain(host), user: user,
                recordIdentifier: RecordIdentifier(itemID: item.id).text))
    }

    // MARK: Without an interface

    @Test("a suggestion asked for without an interface needs the person, and nothing else is answered")
    func withoutInterface() async {
        let vault = SteppedAutoFillVault(items: Fixtures.all)
        let model = model(vault)
        let suggestion = identity(Fixtures.library, user: "pat", host: "library.example.org")
        for request in [suggestion, .unsupported, .list(Self.library)] {
            await model.answerWithoutInterface(to: request) { probe.take($0) }.value
        }
        #expect(probe.replies == [.cancel(.userInteractionRequired), .cancel(.failed), .cancel(.failed)])
        #expect(await vault.calls.isEmpty)
        #expect(model.screen == .blank)
    }

    @Test("a request answered without an interface ends the one that was open, which is not answered")
    func withoutInterfaceOverAnOpenRequest() async {
        let vault = SteppedAutoFillVault(items: Fixtures.all)
        let model = await unlocked(vault)
        let second = ReplyProbe()
        await model.answerWithoutInterface(
            to: identity(Fixtures.library, user: "pat", host: "library.example.org")
        ) { second.take($0) }.value
        #expect(second.replies == [.cancel(.userInteractionRequired)])
        #expect(probe.replies.isEmpty)
        #expect(model.screen == .blank)
        #expect(await !vault.isUnlocked)
    }

    @Test("a request this version does not answer fails at once")
    func unsupported() async {
        let vault = SteppedAutoFillVault(items: Fixtures.all)
        let model = model(vault)
        await model.begin(.unsupported) { probe.take($0) }.value
        #expect(probe.replies == [.cancel(.failed)])
        #expect(model.screen == .blank)
        #expect(await vault.calls.isEmpty)
    }

    // MARK: Unlocking

    @Test("a list is shown after the account password, and the login chosen is handed over by a locked vault")
    func fillFromList() async throws {
        let vault = SteppedAutoFillVault(items: Fixtures.all)
        let model = model(vault)
        await model.begin(.list(Self.library)) { probe.take($0) }.value
        #expect(model.screen == .unlock(AutoFillUnlockScreen(message: nil, offersBiometrics: false)))

        await model.unlock(password: "")
        #expect(await !vault.calls.contains(.unlock))
        await model.unlock(password: "not it")
        #expect(
            model.screen == .unlock(AutoFillUnlockScreen(message: "Incorrect password.", offersBiometrics: false)))
        #expect(!model.isWorking)

        await model.unlock(password: SteppedAutoFillVault.password)
        guard case .list(let list) = model.screen else {
            Issue.record("\(model.screen)")
            return
        }
        #expect(list.host == "library.example.org")
        #expect(list.message == nil)
        let entry = try #require(list.entries.first)
        #expect(list.entries.count == 1)
        #expect(entry.title == "Library")
        #expect(entry.userName == "pat")
        #expect(entry.host == "library.example.org")
        #expect(entry.sharedVault == nil)
        #expect(probe.replies.isEmpty)

        await model.choose(entry.id)
        #expect(probe.replies == [.credential(PasswordCredential(user: "pat", password: "library-password"))])
        #expect(await vault.calls.last == .lock)
        #expect(model.screen == .blank)
        await model.hostWentAway().value
        #expect(probe.replies.count == 1)
    }

    @Test("the system's prompt is shown once by itself, when the view is on screen")
    func promptOnce() async {
        let vault = SteppedAutoFillVault(items: Fixtures.all, quickUnlock: .allowed)
        await vault.failUnlocks(with: KeychainError.userCancelled, VaultError.biometricAuthenticationFailed)
        let model = model(vault)
        await model.begin(.list(Self.library)) { probe.take($0) }.value
        #expect(await vault.prompts == 0)
        await model.appeared().value
        #expect(await vault.prompts == 1)
        #expect(model.screen == .unlock(AutoFillUnlockScreen(message: nil, offersBiometrics: true)))
        await model.appeared().value
        #expect(await vault.prompts == 1)
        await model.unlockWithBiometrics()
        #expect(
            model.screen
                == .unlock(
                    AutoFillUnlockScreen(
                        message: "Not recognised. Try again or enter your account password.", offersBiometrics: true)))
        await model.unlockWithBiometrics()
        guard case .list = model.screen else {
            Issue.record("\(model.screen)")
            return
        }
    }

    @Test("a view already on screen prompts as soon as the vault is ready")
    func promptAfterAppearing() async {
        let vault = SteppedAutoFillVault(items: Fixtures.all, quickUnlock: .allowed)
        let model = model(vault)
        await model.appeared().value
        await model.begin(.list(Self.library)) { probe.take($0) }.value
        #expect(await vault.prompts == 1)
        guard case .list = model.screen else {
            Issue.record("\(model.screen)")
            return
        }
    }

    @Test("quick unlock that is refused is not offered, and the password screen says why")
    func quickUnlockRefused() async {
        let vault = SteppedAutoFillVault(quickUnlock: .requirePassword(.appUpdated))
        let model = model(vault)
        await model.appeared().value
        await model.begin(.list(Self.library)) { probe.take($0) }.value
        #expect(await vault.prompts == 0)
        #expect(
            model.screen
                == .unlock(
                    AutoFillUnlockScreen(
                        message: "Watchword was updated. Enter your account password.", offersBiometrics: false)))
    }

    /// Each failure is also the last one the policy allows, or the one that turned quick unlock off.
    @Test(
        "a prompt that took quick unlock away says why the button is gone",
        arguments: [
            (QuickUnlockRefusal.tooManyFailedAttempts, "Too many biometric attempts did not unlock Watchword."),
            (.enrolmentChanged, "Biometric settings changed."),
        ])
    func promptWasTheLast(_ reason: QuickUnlockRefusal, _ words: String) async {
        for error in [KeychainError.userCancelled as any Error, VaultError.biometricAuthenticationFailed] {
            let vault = SteppedAutoFillVault(items: Fixtures.all, quickUnlock: .allowed)
            await vault.failUnlocks(with: error)
            let model = model(vault)
            await model.begin(.list(Self.library)) { probe.take($0) }.value
            await vault.decideQuickUnlock(.requirePassword(reason))
            await model.unlockWithBiometrics()
            guard case .unlock(let unlock) = model.screen else {
                Issue.record("\(model.screen)")
                return
            }
            #expect(unlock.message?.hasPrefix(words) == true, "\(unlock.message ?? "nothing")")
            #expect(unlock.message?.hasSuffix(".") == true)
            #expect(!unlock.offersBiometrics)
            // A wrong password says so all the same.
            await model.unlock(password: "not it")
            #expect(
                model.screen == .unlock(AutoFillUnlockScreen(message: "Incorrect password.", offersBiometrics: false)))
        }
    }

    @Test("a Keychain that fails the prompt leaves the password to try")
    func keychainFailedThePrompt() async {
        let vault = SteppedAutoFillVault(items: Fixtures.all, quickUnlock: .allowed)
        await vault.failUnlocks(with: KeychainError.interactionNotAllowed)
        let model = model(vault)
        await model.begin(.list(Self.library)) { probe.take($0) }.value
        await model.unlockWithBiometrics()
        #expect(
            model.screen
                == .unlock(
                    AutoFillUnlockScreen(
                        message: "Biometric unlock did not work. Enter your account password.", offersBiometrics: true))
        )
    }

    @Test("no prompt follows a password by itself, right or wrong, nor an idle lock")
    func noUnaskedPrompt() async throws {
        let vault = SteppedAutoFillVault(items: Fixtures.all, quickUnlock: .allowed)
        let sleep = SteppedSleep()
        let model = model(vault, sleep: sleep)
        await model.begin(.list(Self.library)) { probe.take($0) }.value
        await model.unlock(password: "not it")
        await model.appeared().value
        #expect(await vault.prompts == 0)
        await model.unlock(password: SteppedAutoFillVault.password)
        _ = try await sleep.next()
        await vault.goIdle()
        let check = try #require(model.idleCheck)
        await sleep.wake()
        await check.value
        guard case .unlock(let unlock) = model.screen else {
            Issue.record("\(model.screen)")
            return
        }
        #expect(unlock.offersBiometrics)
        #expect(await vault.prompts == 0)
    }

    /// The same view serves the next request: one that begins before it is on screen again waits for it.
    @Test("a view that went away is not on screen for the next request")
    func promptWaitsForTheView() async {
        let vault = SteppedAutoFillVault(items: Fixtures.all, quickUnlock: .allowed)
        await vault.failUnlocks(with: KeychainError.userCancelled)
        let model = model(vault)
        await model.appeared().value
        await model.begin(.list(Self.library)) { probe.take($0) }.value
        #expect(await vault.prompts == 1)
        await model.hostWentAway().value
        await model.begin(.list(Self.library)) { probe.take($0) }.value
        #expect(await vault.prompts == 1)
        await model.appeared().value
        #expect(await vault.prompts == 2)
    }

    @Test("a second unlock while one is under way is not made")
    func oneUnlockAtATime() async {
        let vault = SteppedAutoFillVault(items: Fixtures.all, quickUnlock: .allowed, hold: .init(.unlock))
        let model = model(vault)
        await model.begin(.list(Self.library)) { probe.take($0) }.value
        let first = Task { await model.unlock(password: SteppedAutoFillVault.password) }
        #expect(await vault.untilHeld())
        await model.unlock(password: SteppedAutoFillVault.password)
        await model.unlockWithBiometrics()
        await vault.release()
        await first.value
        #expect(await vault.calls.count { $0 == .unlock } == 1)
        #expect(model.visibleEntries.count == 1)
    }

    /// Every refusal the app has to settle ends in one message with one way out, and never offers a password the
    /// extension would refuse too.
    @Test(
        "what only the app can put right sends the person there",
        arguments: [
            VaultError.passwordChangedOnAnotherDevice, .secretKeyMissing, .deviceRegistryUnavailable,
            .accountHeaderRolledBack, .personalVaultMismatch,
        ])
    func openWatchword(_ error: VaultError) async {
        let vault = SteppedAutoFillVault(items: Fixtures.all)
        await vault.failUnlocks(with: error)
        let model = await unlocked(vault)
        guard case .message(let message) = model.screen else {
            Issue.record("\(model.screen)")
            return
        }
        #expect(message.title == "Open Watchword to continue")
        #expect(message.text.contains("Secret Key") == (error == .secretKeyMissing))
        #expect(message.text.contains("another device") == (error == .passwordChangedOnAnotherDevice))
        #expect(!message.text.lowercased().contains("new password"))
        await model.cancel().value
        #expect(probe.replies == [.cancel(.userCanceled)])
    }

    @Test("with no vault to read, or no account in it, the person is sent to the app")
    func noVault() async {
        let absent = AutoFillRequestModel(openVault: { throw NoVault() })
        await absent.begin(.list(Self.library)) { probe.take($0) }.value
        #expect(absent.screen == .message(AutoFillWording.openFirst))
        await absent.cancel().value

        let empty = model(SteppedAutoFillVault(state: .noAccount))
        await empty.begin(.list(Self.library)) { probe.take($0) }.value
        #expect(empty.screen == .message(AutoFillWording.openFirst))
        await empty.cancel().value
        #expect(probe.replies == [.cancel(.userCanceled), .cancel(.userCanceled)])
    }

    /// The first run after an update that changed the database: the extension only reads, so the app has to open it.
    @Test("a database from before an update says to open Watchword once, whenever it is met")
    func databaseBeforeAnUpdate() async {
        let old = RecordStoreError.unsupportedSchemaVersion(1)
        let atOpening = AutoFillRequestModel(openVault: { throw old })
        await atOpening.begin(.list(Self.library)) { probe.take($0) }.value
        let vault = SteppedAutoFillVault(items: Fixtures.all)
        await vault.failUnlocks(with: old)
        let atUnlock = await unlocked(vault)
        let expected = AutoFillMessage(
            title: "Open Watchword first",
            text: "Watchword was updated. Open Watchword once to bring your vault up to date, then try again.",
            closing: .userCanceled)
        #expect(atOpening.screen == .message(expected))
        #expect(atUnlock.screen == .message(expected))
        #expect(await vault.isUnlocked == false)
        #expect(probe.replies.isEmpty)
    }

    /// The app enrolled again between the extension's read of the quick-unlock state and its count of the attempt.
    @Test("quick unlock set up again in the meantime is offered again, not sent to the app")
    func quickUnlockChanged() async {
        let vault = SteppedAutoFillVault(items: Fixtures.all, quickUnlock: .allowed)
        await vault.failUnlocks(with: AutoFillRefusal.quickUnlockChanged)
        let model = model(vault)
        await model.appeared().value
        await model.begin(.list(Self.library)) { probe.take($0) }.value
        #expect(
            model.screen
                == .unlock(
                    AutoFillUnlockScreen(
                        message: "Quick unlock was just set up again in Watchword. Try again or enter your account "
                            + "password.", offersBiometrics: true)))
        await model.unlockWithBiometrics()
        #expect(model.visibleEntries.count == 1)
    }

    // MARK: Lists and refusals

    @Test("a page with nothing saved, over http or unnamed gets a sentence, from a vault locked again")
    func messages() async {
        let cases: [([ServiceIdentifier], String)] = [
            ([Fixtures.domain("knitting.test")], "no login to fill for knitting.test"),
            ([Fixtures.url("http://library.example.org/")], "secure connection"),
            ([], "did not say what it is"),
            ([Fixtures.url("javascript:alert(1)")], "could not be read"),
            ((0...64).map { Fixtures.domain("host\($0).test") }, "names more sites than Watchword checks"),
        ]
        for (identifiers, words) in cases {
            let vault = SteppedAutoFillVault(items: Fixtures.all)
            let model = await unlocked(vault, .list(identifiers))
            guard case .message(let message) = model.screen else {
                Issue.record("\(identifiers.count): \(model.screen)")
                continue
            }
            #expect(message.text.contains(words))
            #expect(message.closing == .userCanceled)
            #expect(await !vault.isUnlocked)
            await model.cancel().value
        }
        #expect(probe.replies == Array(repeating: .cancel(.userCanceled), count: cases.count))
    }

    @Test("an empty list says when something saved could not be read, and names nothing")
    func unreadableItems() async {
        let vault = SteppedAutoFillVault(items: Fixtures.all)
        let words = "Some of what is saved could not be read, so a login may be missing."
        for unreadable in [0, 2] {
            await vault.items.loseItems(unreadable)
            let model = await unlocked(vault, .list([Fixtures.domain("knitting.test")]))
            guard case .message(let message) = model.screen else {
                Issue.record("\(model.screen)")
                return
            }
            #expect(message.text.hasSuffix(words) == (unreadable > 0))
            await model.cancel().value
        }
    }

    @Test("a list for an app is headed with its first domain")
    func listOfAnApp() async {
        let model = await unlocked(
            SteppedAutoFillVault(items: Fixtures.all),
            .list([Fixtures.domain("firstbank.co.uk"), Fixtures.domain("library.example.org")]))
        guard case .list(let list) = model.screen else {
            Issue.record("\(model.screen)")
            return
        }
        #expect(list.host == "firstbank.co.uk")
        #expect(list.entries.count == 2)
    }

    @Test("a login whose user name is its email address is listed once, and one without a title has something to read")
    func sameNameTwice() async {
        var item = Fixtures.library
        item.title = ""
        item.fields = [
            Field(kind: .username, label: "Username", value: "pat@example.com"),
            Field(kind: .email, label: "Email", value: "pat@example.com"),
            Field(kind: .password, label: "Password", value: "library-password"),
        ]
        let model = await unlocked(SteppedAutoFillVault(items: [item]))
        #expect(model.visibleEntries.map(\.userName) == ["pat@example.com"])
        #expect(model.visibleEntries.map(\.title) == ["Untitled"])
    }

    @Test("a look-alike page is named in ASCII beside the saved address, in place of a list")
    func lookAlike() async {
        let vault = SteppedAutoFillVault(items: Fixtures.all)
        let model = await unlocked(vault, .list([Fixtures.url("https://amaz0n.com/login")]))
        guard case .lookAlike(let warning) = model.screen else {
            Issue.record("\(model.screen)")
            return
        }
        #expect(warning.host == "amaz0n.com")
        #expect(warning.resembles == Fixtures.amazonHosts)
        #expect(!warning.explanation.isEmpty)
        #expect(await !vault.isUnlocked)
        await model.cancel().value
        #expect(probe.replies == [.cancel(.userCanceled)])
    }

    @Test("a look-alike in another alphabet is spelled out")
    func lookAlikeInAnotherAlphabet() async {
        let vault = SteppedAutoFillVault(items: Fixtures.all)
        let model = await unlocked(vault, .list([Fixtures.domain("\u{430}mazon.com")]))
        guard case .lookAlike(let warning) = model.screen else {
            Issue.record("\(model.screen)")
            return
        }
        #expect(warning.host == "xn--mazon-3ve.com")
    }

    @Test("a warning gives the reason it has")
    func lookAlikeReasons() async {
        let cases = [
            ("amaz0n.com", "only look like"), ("amazom.com", "spelled almost like"),
            ("amazon.com.evil.example", "the site is evil.example"),
            // Resembles nothing saved, and is not what it looks like.
            ("\u{441}lu\u{44C}.test", "characters from other alphabets"),
        ]
        for (host, words) in cases {
            let model = await unlocked(SteppedAutoFillVault(items: Fixtures.all), .list([Fixtures.domain(host)]))
            guard case .lookAlike(let warning) = model.screen else {
                Issue.record("\(host): \(model.screen)")
                continue
            }
            #expect(warning.explanation.contains(words), "\(host): \(warning.explanation)")
        }
    }

    @Test("a login changed to another site while the list was up is not filled, and the list says so")
    func refusedChoice() async throws {
        let vault = SteppedAutoFillVault(items: [Fixtures.library, other])
        let sleep = SteppedSleep()
        let model = await unlocked(vault, sleep: sleep)
        let firstCheck = model.idleCheck
        #expect(model.visibleEntries.count == 2)
        var moved = Fixtures.library
        moved.scopes = [ServiceScope(host: "elsewhere.example")]
        await vault.items.plant(moved)
        await model.choose(PasswordChoice(itemID: moved.id, userName: "pat"))
        guard case .list(let list) = model.screen else {
            Issue.record("\(model.screen)")
            return
        }
        #expect(list.message == "That login is not for this site.")
        #expect(list.entries.map(\.id.itemID) == [other.id])
        #expect(!model.isWorking)
        #expect(probe.replies.isEmpty)
        // The new list is watched for an idle vault as the first was.
        let check = try #require(model.idleCheck)
        #expect(check != firstCheck)
        #expect(!check.isCancelled)
    }

    @Test("a second choice while one is under way is not made")
    func oneChoiceAtATime() async throws {
        let vault = SteppedAutoFillVault(items: [Fixtures.library, other], hold: .init(.confirm))
        let model = await unlocked(vault)
        let choices = model.visibleEntries.map(\.id)
        let first = Task { await model.choose(choices[0]) }
        #expect(await vault.untilHeld())
        let calls = await vault.calls
        await model.choose(choices[1])
        #expect(await vault.calls == calls)
        await vault.release()
        await first.value
        #expect(probe.replies.count == 1)
    }

    @Test("what was searched for does not narrow the next request's list")
    func searchEndsWithTheRequest() async {
        let model = await unlocked(SteppedAutoFillVault(items: Fixtures.all))
        model.searchText = "First Bank"
        await model.begin(.list(Self.library)) { probe.take($0) }.value
        #expect(model.searchText.isEmpty)
    }

    /// A second login for the library's page.
    let other = login(
        Fixtures.vaultID, "Library, Sam", host: "library.example.org", username: "sam", password: "sam-password")

    @Test("a login of a shared vault names the vault")
    func sharedVault() async {
        var shared = Fixtures.library
        shared.vaultID = Fixtures.sharedVaultID
        let vault = SteppedAutoFillVault(
            items: [shared, other], sharedVaults: [Fixtures.sharedVaultID: Fixtures.sharedVaultName])
        let model = await unlocked(vault)
        #expect(Set(model.visibleEntries.map(\.sharedVault)) == [nil, Fixtures.sharedVaultName])
    }

    @Test("a long list can be searched by title, user name and address, and only the listed logins are")
    func search() async throws {
        var items = (1...8).map { number in
            login(
                Fixtures.vaultID, "Branch \(number)", host: "library.example.org", username: "reader\(number)",
                password: "branch-password")
        }
        let short = await unlocked(SteppedAutoFillVault(items: items))
        short.searchText = "branch 3"
        #expect(short.visibleEntries.count == 8)

        items.append(other)
        items.append(Fixtures.bank)
        let model = await unlocked(SteppedAutoFillVault(items: items))
        #expect(model.visibleEntries.count == 9)
        model.searchText = "BRANCH 3"
        #expect(model.visibleEntries.map(\.title) == ["Branch 3"])
        model.searchText = "reader4"
        #expect(model.visibleEntries.map(\.title) == ["Branch 4"])
        model.searchText = "example.org"
        #expect(model.visibleEntries.count == 9)
        for words in ["First Bank", "branch-password", "sam-password"] {
            model.searchText = words
            #expect(model.visibleEntries.isEmpty, "\(words)")
        }
    }

    // MARK: Suggestions

    @Test("a suggestion is filled after the unlock, with no list")
    func suggestion() async {
        let vault = SteppedAutoFillVault(items: [Fixtures.bank])
        _ = await unlocked(vault, identity(Fixtures.bank, user: "40012345", host: "firstbank.co.uk"))
        #expect(probe.replies == [.credential(PasswordCredential(user: "40012345", password: "bank-password"))])
        #expect(await !vault.isUnlocked)
    }

    @Test("a suggestion that cannot be filled closes with a code of its own")
    func suggestionRefused() async {
        let cases: [(Item, String, AutoFillMessage)] = [
            // Renamed since it was published.
            (Fixtures.bank, "old name", AutoFillWording.suggestionNeedsPage),
            // Gone since.
            (other, "sam", AutoFillWording.suggestion(.unknownRecord)),
        ]
        for (item, user, message) in cases {
            let vault = SteppedAutoFillVault(items: [Fixtures.bank])
            let model = await unlocked(vault, identity(item, user: user, host: item.scopes[0].host))
            #expect(model.screen == .message(message))
            #expect(await !vault.isUnlocked)
            await model.cancel().value
        }
        #expect(probe.replies == [.cancel(.userCanceled), .cancel(.credentialIdentityNotFound)])
        #expect(AutoFillWording.suggestion(.nothingToRelease).closing == .failed)
    }

    /// The Debug-only stand-in for the system asks for these (`UITestAutoFillView`), and the UI tests wait for what each
    /// comes to; those tests run on a Mac only.
    @Test("the UI tests' requests come to what those tests wait for")
    func uiTestRequests() async {
        let item = login(
            Fixtures.vaultID, "Library", host: "citylibrary.org", username: "pat", password: "library-password")
        func screen(_ request: AutoFillRequest) async -> AutoFillScreen {
            await unlocked(SteppedAutoFillVault(items: [item]), request).screen
        }
        func page(_ address: String) -> AutoFillRequest { .list([Fixtures.url(address)]) }
        guard case .list(let list) = await screen(page("https://www.citylibrary.org/login")),
            case .lookAlike(let lookAlike) = await screen(page("https://city1ibrary.org/login")),
            case .message(let insecure) = await screen(page("http://citylibrary.org/login")),
            case .message(let unnamed) = await screen(.list([])),
            case .message(let stale) = await screen(identity(item, user: "someone else", host: "citylibrary.org"))
        else {
            Issue.record("a request came to another screen")
            return
        }
        #expect(list.entries.map(\.title) == ["Library"])
        #expect(lookAlike.host == "city1ibrary.org" && lookAlike.resembles == ["citylibrary.org"])
        #expect(insecure.text.contains("secure connection"))
        #expect(unnamed.text.contains("did not say what it is"))
        #expect(stale.text.contains("out of date"))
        #expect(probe.replies.isEmpty)
        _ = await screen(identity(item, user: "pat", host: "citylibrary.org"))
        #expect(probe.replies == [.credential(PasswordCredential(user: "pat", password: "library-password"))])
    }

    // MARK: Idle

    @Test("a list left alone is taken away when the vault locks, and comes back after another unlock")
    func idle() async throws {
        let vault = SteppedAutoFillVault(items: Fixtures.all)
        let sleep = SteppedSleep()
        let model = await unlocked(vault, sleep: sleep)
        #expect(try await sleep.next() == 15)
        await vault.goIdle()
        let check = try #require(model.idleCheck)
        await sleep.wake()
        await check.value
        #expect(
            model.screen
                == .unlock(AutoFillUnlockScreen(message: AutoFillWording.lockedWhileListing, offersBiometrics: false)))
        #expect(model.visibleEntries.isEmpty)
        #expect(await !vault.isUnlocked)
        await model.unlock(password: SteppedAutoFillVault.password)
        #expect(model.visibleEntries.count == 1)
        #expect(probe.replies.isEmpty)
    }

    @Test("a choice made after a long sleep of the device finds the vault locked")
    func idleAtChoice() async throws {
        let vault = SteppedAutoFillVault(items: Fixtures.all)
        let model = await unlocked(vault)
        await vault.goIdle()
        await model.choose(try #require(model.visibleEntries.first).id)
        #expect(
            model.screen
                == .unlock(AutoFillUnlockScreen(message: AutoFillWording.lockedWhileListing, offersBiometrics: false)))
        #expect(probe.replies.isEmpty)
    }

    // MARK: What is printed

    @Test("a request prints neither the page nor the account")
    func descriptions() {
        let list = AutoFillRequest.list([Fixtures.url("https://library.example.org/reset?token=t0ps3cret")])
        let suggestion = identity(Fixtures.bank, user: "40012345", host: "firstbank.co.uk")
        for request in [list, suggestion] {
            var dumped = ""
            dump(request, to: &dumped)
            for text in ["\(request)", String(reflecting: request), dumped] {
                #expect(!text.contains("t0ps3cret") && !text.contains("40012345"), "\(text)")
            }
        }
        var reply = ""
        dump(AutoFillReply.credential(PasswordCredential(user: "pat", password: "library-password")), to: &reply)
        #expect(!reply.contains("library-password"))
    }
}
