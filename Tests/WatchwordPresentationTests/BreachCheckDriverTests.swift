import Foundation
import Testing
import WatchwordHygiene
import WatchwordKit
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordPresentation

/// The driver's rules as a value (docs/02-architecture.md §13.8): one step at a time, no sooner than the last answer
/// allows, and nothing after a lock.
@Suite("Breach check driver: rules")
struct BreachCheckStateTests {
    static let start = Date(timeIntervalSince1970: 1_800_000_000)
    static let item = UUID(uuid: (1, 2, 3, 4, 5, 6, 0x47, 8, 0x89, 10, 11, 12, 13, 14, 15, 16))
    static let checked = BreachCheckAnswer.step(
        .scanned(item: item, .scanned(breachedPasswords: 0, networkRequests: 1)))

    static func after(_ seconds: TimeInterval) -> Date { start.addingTimeInterval(seconds) }

    /// A state that is asking, as it is just after an unlock.
    static func asking() -> BreachCheckState {
        var state = BreachCheckState()
        #expect(state.record(.vaultOpened) == .ask)
        return state
    }

    @Test("nothing is asked before the vault is opened")
    func inactiveAtFirst() {
        var state = BreachCheckState()
        #expect(state.record(.timerFired) == .none)
        #expect(!state.isActive && !state.isAsking)
    }

    @Test("a finished check, clear, breached or failed, asks for the next at once and is counted")
    func finishedCheckAsksAgain() {
        var state = Self.asking()
        #expect(state.record(.answered(Self.checked, at: Self.start)) == .ask)
        let failed = BreachCheckAnswer.step(.scanned(item: Self.item, .failed(.transport)))
        #expect(state.record(.answered(failed, at: Self.start)) == .ask)
        #expect(state.checksFinished == 2)
    }

    @Test(
        "a date is waited for, between one second and one hour",
        arguments: zip([-50.0, 0, 7, 3600, 604_800], [1.0, 1, 7, 3600, 3600]))
    func waitsAreHeldToBounds(seconds: TimeInterval, expected: TimeInterval) {
        let until = Self.after(seconds)
        for step in [
            HygieneStep.idle(nextFullScanAt: until), .wait(until: until, .pacing), .wait(until: until, .backoff),
            .scanned(item: Self.item, .deferred(until: until)),
        ] {
            var state = Self.asking()
            #expect(state.record(.answered(.step(step), at: Self.start)) == .wait(expected))
            #expect(state.checksFinished == 0)
            #expect(state.record(.timerFired) == .ask)
        }
    }

    @Test(
        "steps that achieve nothing wait twice as long each time, up to ten minutes, until a check finishes",
        arguments: [ScanOutcome.stale, .busy, .nothingToCheck, .interrupted, .locked])
    func stallsBackOff(outcome: ScanOutcome) {
        var state = Self.asking()
        let answer = BreachCheckAnswer.step(.scanned(item: Self.item, outcome))
        for expected in [2.0, 4, 8, 16, 32, 64, 128, 256, 512, 600, 600] {
            #expect(state.record(.answered(answer, at: Self.start)) == .wait(expected))
            #expect(state.record(.timerFired) == .ask)
        }
        #expect(state.record(.answered(Self.checked, at: Self.start)) == .ask)
        #expect(state.record(.answered(answer, at: Self.start)) == .wait(2))
    }

    @Test("steps that throw wait from a minute up to an hour, until one is answered")
    func failuresBackOff() {
        var state = Self.asking()
        for expected in [60.0, 120, 240, 480, 960, 1920, 3600, 3600] {
            #expect(state.record(.answered(.failed, at: Self.start)) == .wait(expected))
            #expect(state.record(.timerFired) == .ask)
        }
        #expect(state.record(.answered(Self.checked, at: Self.start)) == .ask)
        #expect(state.record(.answered(.failed, at: Self.start)) == .wait(60))
    }

    @Test("a wait between two steps that achieve nothing does not make the next one sooner")
    func waitsDoNotEndAStall() {
        var state = Self.asking()
        let stalled = BreachCheckAnswer.step(.scanned(item: Self.item, .stale))
        let paced = BreachCheckAnswer.step(.wait(until: Self.after(1), .pacing))
        for expected in [2.0, 4, 8] {
            #expect(state.record(.answered(stalled, at: Self.start)) == .wait(expected))
            #expect(state.record(.timerFired) == .ask)
            #expect(state.record(.answered(paced, at: Self.start)) == .wait(1))
            #expect(state.record(.timerFired) == .ask)
        }
    }

    @Test("an unlock starts afresh: what stalled or failed before the lock is not waited for")
    func lockResetsTheWaits() {
        let stalled = BreachCheckAnswer.step(.scanned(item: Self.item, .stale))
        for (answer, first) in [(stalled, 2.0), (.failed, 60)] {
            var state = Self.asking()
            for _ in 0..<4 {
                _ = state.record(.answered(answer, at: Self.start))
                #expect(state.record(.timerFired) == .ask)
            }
            #expect(state.record(.answered(answer, at: Self.start)) == .wait(first * 16))
            #expect(state.record(.locked) == .stop)
            #expect(state.record(.vaultOpened) == .ask)
            #expect(state.record(.answered(answer, at: Self.start)) == .wait(first))
        }
    }

    @Test("a vault whose auto-lock is due is asked about again a minute later, each time; the lock ends that")
    func lockDueWaits() {
        var state = Self.asking()
        for _ in 0..<3 {
            #expect(state.record(.answered(.step(.lockDue), at: Self.start)) == .wait(60))
            #expect(state.isActive)
            #expect(state.record(.timerFired) == .ask)
        }
        #expect(state.record(.answered(.step(.lockDue), at: Self.start)) == .wait(60))
        #expect(state.record(.locked) == .stop)
        #expect(state.record(.timerFired) == .none)
        #expect(state.record(.vaultOpened) == .ask)
    }

    @Test("a session without hygiene settings is not asked again, whatever was opened meanwhile")
    func unavailableStops() {
        var state = Self.asking()
        #expect(state.record(.vaultOpened) == .none)
        #expect(state.record(.answered(.unavailable, at: Self.start)) == .stop)
        #expect(!state.isActive)
    }

    @Test("a lock forgets that the vault was changed while a step ran")
    func lockForgetsTheNudge() {
        var state = Self.asking()
        #expect(state.record(.vaultOpened) == .none)
        #expect(state.record(.locked) == .stop)
        #expect(state.record(.answered(Self.checked, at: Self.start)) == .stop)
        #expect(state.record(.vaultOpened) == .ask)
        let idle = BreachCheckAnswer.step(.idle(nextFullScanAt: Self.after(100)))
        #expect(state.record(.answered(idle, at: Self.start)) == .wait(100))
    }

    @Test("a vault opened or changed while a step runs is asked about after it, once, and not beside it")
    func openedWhileAsking() {
        var state = Self.asking()
        #expect(state.record(.vaultOpened) == .none)
        #expect(state.record(.vaultOpened) == .none)
        let idle = BreachCheckAnswer.step(.idle(nextFullScanAt: Self.after(100)))
        #expect(state.record(.answered(idle, at: Self.start)) == .ask)
        #expect(state.record(.answered(idle, at: Self.start)) == .wait(100))
    }

    @Test("a timer that ends while a step runs starts no second one")
    func timerWhileAsking() {
        var state = Self.asking()
        #expect(state.record(.timerFired) == .none)
        #expect(state.isAsking)
    }

    @Test("a vault changed while the driver waits is asked about at once")
    func openedWhileWaiting() {
        var state = Self.asking()
        #expect(
            state.record(.answered(.step(.idle(nextFullScanAt: Self.after(100))), at: Self.start)) == .wait(100))
        #expect(state.record(.vaultOpened) == .ask)
    }

    @Test("a lock stops it, and an answer or a timer from before the lock starts nothing")
    func lockStops() {
        var state = Self.asking()
        #expect(state.record(.locked) == .stop)
        #expect(state.record(.answered(Self.checked, at: Self.start)) == .stop)
        #expect(state.record(.timerFired) == .none)
        #expect(!state.isActive && !state.isAsking)
    }

    @Test("an unlock while a step from before the lock still runs waits for it")
    func unlockWhileAsking() {
        var state = Self.asking()
        #expect(state.record(.locked) == .stop)
        #expect(state.record(.vaultOpened) == .none)
        #expect(state.record(.answered(.locked, at: Self.start)) == .ask)
        #expect(state.isActive)
    }

    @Test("a step that finds the vault locked stops it until the vault is opened")
    func foundLocked() {
        var state = Self.asking()
        #expect(state.record(.answered(.locked, at: Self.start)) == .stop)
        #expect(state.record(.timerFired) == .none)
        #expect(state.record(.vaultOpened) == .ask)
    }

    @Test("errors are told apart: locked, no hygiene settings, anything else")
    func answersFromErrors() {
        #expect(BreachCheckAnswer(VaultError.locked) == .locked)
        #expect(BreachCheckAnswer(VaultError.hygieneNotConfigured) == .unavailable)
        #expect(BreachCheckAnswer(VaultError.hygieneUnavailable) == .failed)
        #expect(BreachCheckAnswer(RecordStoreError.accountAlreadyExists) == .failed)
    }
}

/// The driver over real sessions: a `SteppedSleep` for its timer and the session's own clock, so nothing waits.
@MainActor
struct DrivenVault {
    let fixture: HygieneSessionFixture
    let locks: LockSignal
    let sleep: SteppedSleep
    let driver: BreachCheckDriver

    init(_ fixture: HygieneSessionFixture, sleep: SteppedSleep = SteppedSleep()) async throws {
        self.fixture = fixture
        self.sleep = sleep
        locks = await LockSignal.watching(fixture.session)
        let clock = fixture.clock
        let made = BreachCheckDriver(
            session: fixture.session, locks: locks, now: { await clock.now() }, sleep: { try await sleep.sleep($0) })
        driver = try #require(made)
    }

    /// What the app does once the vault is on screen, or was changed.
    func open() async {
        driver.vaultOpened(lockCount: await fixture.session.lockCount)
    }

    /// How long the driver's timer is for, once it has one; throws if the driver stopped, which has none.
    func nextSleep() async throws -> TimeInterval {
        let driver = driver
        return try await sleep.next(unless: { !driver.state.isActive && !driver.state.isAsking })
    }

    /// Lets time run, one of the driver's timers at a time, until it sleeps for `seconds` or longer. Returns the
    /// sleeps before that one.
    @discardableResult
    func run(untilSleeping seconds: TimeInterval) async throws -> [TimeInterval] {
        var slept: [TimeInterval] = []
        while true {
            let next = try await nextSleep()
            guard next < seconds else { return slept }
            slept.append(next)
            await fixture.clock.advance(by: next)
            await sleep.wake()
        }
    }

    /// Returns once no step is running, or throws if the test is cancelled.
    func settle() async throws {
        while driver.state.isAsking {
            try Task.checkCancellation()
            await Task.yield()
        }
    }
}

@Suite("Breach check driver: over real sessions")
@MainActor
struct BreachCheckDriverTests {
    static let hour: TimeInterval = 3600

    static func vault(
        _ passwords: [String], fixture: HygieneSessionFixture? = nil
    ) async throws -> (HygieneSessionFixture, UUID) {
        let made: HygieneSessionFixture
        if let fixture { made = fixture } else { made = await HygieneSessionFixture() }
        _ = try await made.session.createAccount(password: TestVault.password)
        let personal = try #require(await made.session.personalVaultID)
        for (index, password) in passwords.enumerated() {
            var item = login(personal, "Item \(index)", host: "forum.example", username: "pat", password: password)
            // No site: hosts told apart by a digit would be refused as look-alikes.
            item.scopes = []
            _ = try await made.session.save(item)
        }
        return (made, personal)
    }

    @Test("after an unlock every password is checked with nobody asking, paced, and then left for an hour")
    func checksEverything() async throws {
        let passwords = ["password"] + (1...8).map { "distinct passphrase number \($0)" }
        let (fixture, _) = try await Self.vault(passwords)
        let vault = try await DrivenVault(fixture)
        await vault.open()
        let slept = try await vault.run(untilSleeping: Self.hour)
        #expect(await vault.sleep.durations.last == .seconds(Self.hour))
        #expect(!slept.isEmpty, "nine checks went out with no pause: the burst is five")
        #expect(vault.driver.checksFinished == passwords.count)
        #expect(await fixture.http.requests.count == passwords.count)
        let report = try await fixture.session.hygieneReport()
        #expect(report.totals.itemsAwaitingBreachCheck == 0)
        #expect(report.items.filter { $0.badges.map(\.kind).contains(.breachedPassword) }.count == 1)
        vault.locks.stop()
    }

    @Test("a password changed later is checked when the app says the items changed, and nothing else is sent")
    func checksAChange() async throws {
        let (fixture, personal) = try await Self.vault(["a first passphrase"])
        let vault = try await DrivenVault(fixture)
        await vault.open()
        try await vault.run(untilSleeping: Self.hour)
        await fixture.http.forgetRequests()
        _ = try await fixture.session.save(
            login(personal, "New", host: "new.example", username: "pat", password: "password"))
        await vault.open()
        try await vault.settle()
        try await vault.run(untilSleeping: Self.hour)
        #expect(await fixture.http.requests.map(\.url.path) == ["/range/5BAA6"])
        vault.locks.stop()
    }

    @Test("a change nobody announced is checked within the hour")
    func checksAnUnannouncedChange() async throws {
        let (fixture, personal) = try await Self.vault(["a first passphrase"])
        let vault = try await DrivenVault(fixture)
        await vault.open()
        try await vault.run(untilSleeping: Self.hour)
        await fixture.http.forgetRequests()
        _ = try await fixture.session.save(
            login(personal, "New", host: "new.example", username: "pat", password: "password"))
        await fixture.clock.advance(by: Self.hour)
        await vault.sleep.wake()
        try await vault.run(untilSleeping: Self.hour)
        #expect(await fixture.http.requests.map(\.url.path) == ["/range/5BAA6"])
        vault.locks.stop()
    }

    @Test("offline, requests back off, nothing is called checked, and the screen says a check did not complete")
    func offline() async throws {
        let (fixture, _) = try await Self.vault(["password", "another passphrase", "a third passphrase"])
        await fixture.http.respond { _ in .failure }
        let vault = try await DrivenVault(fixture)
        await vault.open()
        let waits = 24
        for _ in 0..<waits {
            let next = try await vault.nextSleep()
            await fixture.clock.advance(by: next)
            await vault.sleep.wake()
        }
        _ = try await vault.nextSleep()
        let sent = await fixture.http.requests.count
        #expect(sent > 1 && sent <= waits + 1, "\(sent) requests in \(waits) waits: not one after each at most")
        let clock = fixture.clock
        let model = HygieneModel(
            context: ContextProbe().context(fixture.session), breachChecksAvailable: true,
            now: { await clock.now() }, sleep: { _ in })
        await model.load()
        #expect(model.itemsAwaitingBreachCheck == 3)
        #expect(model.oldestBreachCheck == nil)
        #expect(!model.sections.contains { $0.kind == .breached })
        let before = await fixture.http.requests.count
        await model.checkNow()
        #expect(await fixture.http.requests.count == before, "Check Now went past the backoff")
        #expect(
            model.scanStatus
                == "Nothing was checked now; an earlier check did not complete and will be retried.")
        #expect(model.nextCheckAt != nil)
        vault.locks.stop()
    }

    @Test("a relaunch asks the service nothing again: what was checked is in the sealed ledger")
    func relaunch() async throws {
        let (fixture, _) = try await Self.vault(["password", "another passphrase"])
        let vault = try await DrivenVault(fixture)
        await vault.open()
        try await vault.run(untilSleeping: Self.hour)
        await fixture.session.lock()
        await fixture.http.forgetRequests()
        let again = try await DrivenVault(await fixture.relaunched())
        try await again.fixture.session.unlock(password: TestVault.password)
        await again.open()
        try await again.run(untilSleeping: Self.hour)
        #expect(await fixture.http.requests.isEmpty)
        vault.locks.stop()
        again.locks.stop()
    }

    /// A part that is missing or failing costs the report, never the vault: here the device's own records can be
    /// neither read nor written.
    @Test("with a device-local store that fails, the vault, the checks and the report still work, and nothing spins")
    func failingLocalStore() async throws {
        let clock = FakeClock()
        let http = FakeHTTPClient()
        let simulated = SimulatedPwnedPasswords(breached: ["password": 3_861_493])
        await http.respond { simulated.reply(to: $0) }
        let vault = TestVault(
            clock: clock, seed: 913,
            hygiene: HygieneSettings(
                http: http, userAgent: .app(version: "1.0"), localStore: FailingDeviceLocalStore()))
        try await vault.createAccount()
        let personal = try #require(await vault.session.personalVaultID)
        let saved = try await vault.session.save(
            login(personal, "Forum", host: "forum.example", username: "pat", password: "password"))
        let sleep = SteppedSleep()
        let locks = LockSignal()
        let made = BreachCheckDriver(
            session: vault.session, locks: locks, now: { await clock.now() }, sleep: { try await sleep.sleep($0) })
        let driver = try #require(made)
        driver.vaultOpened(lockCount: 0)
        for _ in 0..<8 where try await sleep.next() < Self.hour {
            await clock.advance(by: try await sleep.next())
            await sleep.wake()
        }
        #expect(try await sleep.next() == Self.hour)
        #expect(await http.requests.count == 1)
        #expect(try await vault.session.hygieneReport().totals.itemsNeedingAttention == 1)
        #expect(try await vault.session.item(id: saved.id).title == "Forum")
    }

    /// A part that fails costs the report for now: the vault stays on screen, and the checks go on once it works.
    @Test("an engine that could not start keeps neither the vault from opening nor the driver from trying again")
    func engineThatCouldNotStart() async throws {
        let store = UnreliableScanStore()
        let (fixture, _) = try await Self.vault(["password"], fixture: await HygieneSessionFixture(store: store))
        await fixture.session.lock()
        await store.failScanReads()
        try await fixture.session.unlock(password: TestVault.password)
        let probe = ContextProbe()
        let model = HygieneModel(context: probe.context(fixture.session), breachChecksAvailable: true)
        await model.load()
        #expect(model.errorMessage == ErrorWording.message(for: VaultError.hygieneUnavailable))
        await model.checkNow()
        #expect(model.scanStatus == nil && model.isAvailable && !model.hasReport)
        #expect(probe.locks == 0, "the app was told that the vault locked")

        let vault = try await DrivenVault(fixture)
        await vault.open()
        #expect(try await vault.nextSleep() == 60)
        await vault.sleep.wake()
        try await vault.sleep.asked(2, of: vault.driver)
        #expect(try await vault.nextSleep() == 120)
        await store.onScanRead(nil)
        await vault.sleep.wake()
        try await vault.run(untilSleeping: Self.hour)
        #expect(await fixture.http.requests.count == 1)
        await model.load()
        #expect(model.errorMessage == nil && model.itemsNeedingAttention == 1)
        vault.locks.stop()
    }

    /// The signal's watch is a task of its own on the main actor, so it can run after the next unlock has.
    @Test("a lock heard of only after the next unlock does not stop that unlock's checks; the next lock does")
    func lateSignal() async throws {
        let (fixture, _) = try await Self.vault(["a passphrase of its own"])
        let vault = try await DrivenVault(fixture)
        vault.locks.stop()
        await vault.open()
        try await vault.run(untilSleeping: Self.hour)
        await fixture.session.lock()
        let lock = await fixture.session.lockCount
        try await fixture.session.unlock(password: TestVault.password)
        await vault.open()
        try await vault.run(untilSleeping: Self.hour)
        vault.locks.fire(sessionLock: lock)
        #expect(vault.driver.state.isActive, "a lock that was over stopped the checks")
        #expect(vault.locks.sessionLock == nil)
        vault.locks.fire(sessionLock: lock + 1)
        #expect(!vault.driver.state.isActive)
        await vault.open()
        try await vault.settle()
        // The app's own: it is about to end, or it met the lock itself.
        vault.locks.fire()
        #expect(!vault.driver.state.isActive)
    }

    @Test("the signal of a session's lock says which lock it is")
    func signalNamesTheLock() async throws {
        let (fixture, _) = try await Self.vault([])
        let locks = await LockSignal.watching(fixture.session)
        let probe = SignalProbe(locks)
        locks.register(probe)
        for _ in 0..<2 {
            let heard = probe.heard.count
            await fixture.session.lock()
            while probe.heard.count == heard { try await yield() }
            #expect(probe.heard.last == (await fixture.session.lockCount))
            try await fixture.session.unlock(password: TestVault.password)
        }
        locks.stop()
    }

    @Test("past the idle timeout the driver sends nothing, puts no lock off, and stops with the lock")
    func sendsNothingWhenTheLockIsDue() async throws {
        let fixture = await HygieneSessionFixture(autoLock: AutoLockSettings(idleTimeout: 1))
        _ = try await Self.vault((0..<8).map { "distinct passphrase number \($0)" }, fixture: fixture)
        let vault = try await DrivenVault(fixture)
        await fixture.session.recordActivity()
        await vault.open()
        // The burst is five; the wait after it outlasts the timeout.
        await fixture.clock.advance(by: try await vault.nextSleep())
        let sent = await fixture.http.requests.count
        #expect(sent == 5)
        for _ in 0..<3 {
            await vault.sleep.wake()
            #expect(try await vault.nextSleep() == 60)
            await fixture.clock.advance(by: 60)
        }
        #expect(await fixture.http.requests.count == sent)
        let generation = vault.locks.generation
        #expect(await fixture.session.handle(.tick) == .idleTimeout)
        while vault.locks.generation == generation { try await yield() }
        #expect(!vault.driver.state.isActive)
        vault.locks.stop()
    }

    /// The clock ran ahead and was put right before the app's next tick, so nothing locked and nothing was saved.
    @Test("a lock that was due and did not come leaves the checks going")
    func lockDueNoLonger() async throws {
        let fixture = await HygieneSessionFixture(autoLock: AutoLockSettings(idleTimeout: 60))
        _ = try await Self.vault(["password"], fixture: fixture)
        let vault = try await DrivenVault(fixture)
        await fixture.session.recordActivity()
        await fixture.clock.advance(by: 3600)
        await vault.open()
        #expect(try await vault.nextSleep() == 60)
        #expect(await fixture.http.requests.isEmpty)
        await fixture.clock.advance(by: -3600)
        await vault.sleep.wake()
        try await vault.run(untilSleeping: Self.hour)
        #expect(await fixture.http.requests.count == 1)
        #expect(try await fixture.session.hygieneReport().totals.itemsNeedingAttention == 1)
        vault.locks.stop()
    }

    /// The vault changed while the driver waited, so its timer was replaced; the old one's sleep had already run out
    /// and ends as if never cancelled.
    @Test("only the timer that is running counts: one that was replaced asks nothing")
    func replacedTimer() async throws {
        let sleep = SteppedSleep(noticingCancellation: false)
        let steps = StepCounter()
        let driver = BreachCheckDriver(
            now: { BreachCheckStateTests.start }, sleep: { try await sleep.sleep($0) },
            step: {
                await steps.count()
                return .idle(nextFullScanAt: BreachCheckStateTests.after(100))
            })
        driver.vaultOpened(lockCount: 0)
        try await sleep.asked(1, of: driver)
        driver.vaultOpened(lockCount: 0)
        try await sleep.asked(2, of: driver)
        await sleep.wakeOldest()
        for _ in 0..<1_000 { await Task.yield() }
        #expect(await steps.total == 2)
        await sleep.wakeOldest()
        try await sleep.asked(3, of: driver)
        #expect(await steps.total == 3)
        await sleep.wakeOldest()
        driver.dropOnLock()
    }

    /// The signal calls the driver as it fires, and a cancelled sleep hears of it at once: nothing is waited for.
    @Test("a lock ends the timer, not only what it would have done")
    func lockEndsTheTimer() async throws {
        let sleep = SteppedSleep()
        let cancelled = Flag()
        let locks = LockSignal()
        let driver = BreachCheckDriver(
            locks: locks, now: { BreachCheckStateTests.start },
            sleep: { duration in
                try await withTaskCancellationHandler {
                    try await sleep.sleep(duration)
                } onCancel: {
                    cancelled.set()
                }
            },
            step: { .idle(nextFullScanAt: BreachCheckStateTests.after(100)) })
        driver.vaultOpened(lockCount: 0)
        #expect(try await sleep.next() == 100)
        #expect(!cancelled.isSet)
        locks.fire()
        #expect(cancelled.isSet, "the timer runs on after the lock")
        #expect(!driver.state.isActive)
    }

    @Test("a session with no hygiene settings has no driver")
    func notConfigured() async throws {
        let vault = TestVault()
        #expect(!vault.session.isHygieneConfigured)
        #expect(BreachCheckDriver(session: vault.session, locks: LockSignal()) == nil)
    }
}

/// What the report's screen says about checks: never more than the report and the schedule do.
@Suite("Screen models: what the security report says about checks")
@MainActor
struct BreachCheckWordingTests {
    @Test("Check Now says why it stopped, and calls nothing checked that was not")
    func whyItStopped() {
        let cases: [(Int, Int, Int, HygieneModel.Ending, String)] = [
            (0, 0, 0, .current, "Nothing is waiting to be checked."),
            (0, 0, 1, .current, "Nothing is waiting to be checked; 1 item(s) could not be read."),
            (2, 0, 0, .current, "2 item(s) checked."),
            (2, 1, 0, .current, "2 item(s) checked; 1 check(s) did not complete and will be retried."),
            (0, 1, 0, .afterFailure, "1 check(s) did not complete and will be retried."),
            (0, 0, 0, .afterFailure, "Nothing was checked now; an earlier check did not complete and will be retried."),
            (2, 0, 0, .afterFailure, "2 item(s) checked; an earlier check did not complete and will be retried."),
            (0, 0, 0, .paused, "More are waiting to be checked."),
            (2, 0, 3, .paused, "2 item(s) checked; more are waiting to be checked; 3 item(s) could not be read."),
            (0, 0, 0, .cutShort, "There may be more to check."),
            (2, 0, 0, .cutShort, "2 item(s) checked; there may be more to check."),
        ]
        for (checked, failed, unreadable, ending, expected) in cases {
            let said = HygieneModel.describe(
                checked: checked, failed: failed, unreadable: unreadable, ending: ending)
            #expect(said == expected)
        }
    }

    @Test("the headline says nothing needs attention only once every password was checked, and a lock clears it all")
    func headline() async throws {
        let (fixture, personal) = try await BreachCheckDriverTests.vault(["a passphrase of its own"])
        let clock = fixture.clock
        let model = HygieneModel(
            context: ContextProbe().context(fixture.session), breachChecksAvailable: true,
            now: { await clock.now() }, sleep: { _ in })
        #expect(model.headline == "Not read yet." && !model.isClear)
        await model.load()
        #expect(model.headline == "Nothing found so far." && !model.isClear && model.oldestBreachCheck == nil)
        await model.checkNow()
        #expect(model.headline == "Nothing needs your attention." && model.isClear)
        #expect(model.oldestBreachCheck != nil && model.nextCheckAt != nil)
        _ = try await fixture.session.save(
            login(personal, "Forum", host: "forum.example", username: "pat", password: "password"))
        await model.checkNow()
        #expect(model.headline == "1 item(s) need your attention.")
        model.dropOnLock()
        #expect(model.sections.isEmpty && model.itemsNeedingAttention == 0 && model.itemsAwaitingBreachCheck == 0)
        #expect(model.scanStatus == nil && model.nextCheckAt == nil && model.oldestBreachCheck == nil)
        #expect(model.headline == "Not read yet." && !model.isClear)
    }

    @Test("an item that could not be read is counted, and the report is not clear")
    func unreadableIsNotClear() async throws {
        let store = InMemoryRecordStore()
        let (fixture, _) = try await BreachCheckDriverTests.vault(
            ["a passphrase of its own", "password"], fixture: await HygieneSessionFixture(store: store))
        let breached = try #require(try await fixture.session.items().items.first { $0.title == "Item 1" })
        await fixture.session.lock()
        var row = try #require(await store.allRecords.first { $0.recordID == breached.id && $0.kind == .item })
        row.envelope[row.envelope.count - 1] ^= 1
        await store.tamper(row)
        try await fixture.session.unlock(password: TestVault.password)
        let clock = fixture.clock
        let model = HygieneModel(
            context: ContextProbe().context(fixture.session), breachChecksAvailable: true,
            now: { await clock.now() }, sleep: { _ in })
        await model.checkNow()
        #expect(model.scanStatus == "1 item(s) checked; 1 item(s) could not be read.")
        #expect(model.itemsAwaitingBreachCheck == 0 && model.itemsNeedingAttention == 0)
        #expect(!model.isClear && model.headline == "Nothing found so far.")
        #expect(model.unreadableNote == "1 item(s) could not be read. This report says nothing about them.")
        model.dropOnLock()
        #expect(model.unreadableItems == 0 && model.unreadableNote == nil)
    }

    /// PRD F9.1. What the report does not say is not asked for either, and the headline counts what the sections show.
    @Test("an archived item is in no part of the report and nothing is asked about it, until it is in use again")
    func archivedItemsAreLeftOut() async throws {
        let (fixture, personal) = try await BreachCheckDriverTests.vault(["password", "a passphrase of its own"])
        var item = login(personal, "Old", host: "old.example", username: "pat", password: "123456")
        item.archived = true
        var saved = try await fixture.session.save(item)
        try await fixture.scanUntilIdle()
        #expect(await fixture.http.requests.count == 2)
        let model = HygieneModel(context: ContextProbe().context(fixture.session), breachChecksAvailable: true)
        await model.load()
        let rows = model.sections.flatMap(\.rows)
        #expect(Set(rows.map(\.itemID)).count == model.itemsNeedingAttention && model.itemsNeedingAttention == 1)
        #expect(!rows.contains { $0.title == "Old" || $0.sharedWith.contains("Old") })
        #expect(model.itemsAwaitingBreachCheck == 0)

        saved.archived = false
        _ = try await fixture.session.save(saved)
        try await fixture.scanUntilIdle()
        await model.load()
        #expect(model.itemsNeedingAttention == 2)
        #expect(model.sections.flatMap(\.rows).contains { $0.title == "Old" })
    }

    /// The answer is no range, so the item has a time of its own to wait for, ten minutes, after the scan's backoff,
    /// one minute, is over. The second case's backoff is short enough to sit out, were it any other wait.
    @Test("Check Now sits out neither a backoff nor an item's own time to retry, and says what caused the wait")
    func failedChecksAreNotSatOut() async throws {
        for (backoff, elapsed) in [(60.0, 120.0), (5, 0)] {
            let (fixture, _) = try await BreachCheckDriverTests.vault(
                ["a passphrase of its own"],
                fixture: await HygieneSessionFixture(scanPolicy: ScanPolicy(initialBackoff: backoff)))
            await fixture.http.enqueue(status: 200, body: "not a range")
            let clock = fixture.clock
            let sleeps = SleepRecorder()
            let model = HygieneModel(
                context: ContextProbe().context(fixture.session), breachChecksAvailable: true,
                now: { await clock.now() },
                sleep: {
                    await sleeps.record($0)
                    await clock.advance(by: $0 / .seconds(1))
                })
            await model.checkNow()
            #expect(model.scanStatus == "1 check(s) did not complete and will be retried.", "\(backoff)")
            await clock.advance(by: elapsed)
            await model.checkNow()
            #expect(
                model.scanStatus
                    == "Nothing was checked now; an earlier check did not complete and will be retried.", "\(backoff)")
            #expect(await sleeps.durations.isEmpty && model.nextCheckAt != nil)
            #expect(await fixture.http.requests.count == 1)
        }
    }

    @Test("a Check Now that ends with work left says that there may be more, at its last step or when a lock is due")
    func cutShort() async throws {
        let passwords = (0..<8).map { "distinct passphrase number \($0)" }
        let limit = AutoLockSettings(idleTimeout: 1)
        for (steps, autoLock) in [(5, AutoLockSettings.neverIdle), (200, limit)] {
            let (fixture, _) = try await BreachCheckDriverTests.vault(
                passwords, fixture: await HygieneSessionFixture(autoLock: autoLock))
            await fixture.session.recordActivity()
            let clock = fixture.clock
            let probe = ContextProbe()
            let model = HygieneModel(
                context: probe.context(fixture.session), breachChecksAvailable: true, now: { await clock.now() },
                sleep: { await clock.advance(by: $0 / .seconds(1)) }, maximumSteps: steps)
            await model.checkNow()
            #expect(model.scanStatus == "5 item(s) checked; there may be more to check.")
            #expect(await fixture.http.requests.count == 5)
            #expect(probe.locks == 0 && model.nextCheckAt == nil)
        }
    }

    /// The driver's refresh and the person's own load read at once: the first to begin must not undo the second.
    @Test("a report that was read earlier does not replace a later one")
    func laterReadWins() async throws {
        let (fixture, personal) = try await BreachCheckDriverTests.vault(["a passphrase of its own"])
        let first = Gate()
        let model = HygieneModel(
            context: ContextProbe().context(fixture.session), breachChecksAvailable: true,
            readReport: { session in
                let report = try await session.hygieneReport()
                await first.passOnce()
                return report
            })
        let early = Task { await model.refresh() }
        await first.waitForArrival()
        _ = try await fixture.session.save(
            login(personal, "Forum", host: "forum.example", username: "pat", password: "123456"))
        await model.refresh()
        #expect(model.itemsNeedingAttention == 1)
        await first.open()
        await early.value
        #expect(model.itemsNeedingAttention == 1, "the earlier report replaced the later one")
    }

    @Test("a lock while Check Now sits out a wait ends it, and leaves no status")
    func lockDuringCheckNow() async throws {
        let (fixture, _) = try await BreachCheckDriverTests.vault((0..<8).map { "distinct passphrase number \($0)" })
        let session = fixture.session
        let clock = fixture.clock
        let model = HygieneModel(
            context: ContextProbe().context(session), breachChecksAvailable: true, now: { await clock.now() },
            sleep: { duration in
                await clock.advance(by: duration / .seconds(1))
                await session.lock()
                try await session.unlock(password: TestVault.password)
            })
        await model.checkNow()
        #expect(model.scanStatus == nil && model.nextCheckAt == nil && model.sections.isEmpty)
        #expect(await fixture.http.requests.count < 8, "went on into the next unlock")
    }

    @Test("a lock and an unlock while Check Now's request is held end it: the new unlock's checks are the driver's")
    func lockDuringCheckNowsRequest() async throws {
        let (fixture, _) = try await BreachCheckDriverTests.vault((0..<3).map { "distinct passphrase number \($0)" })
        let clock = fixture.clock
        let probe = ContextProbe()
        let model = HygieneModel(
            context: probe.context(fixture.session), breachChecksAvailable: true, now: { await clock.now() },
            sleep: { await clock.advance(by: $0 / .seconds(1)) })
        await fixture.http.hold()
        var hasEnded = false
        let run = Task {
            await model.checkNow()
            hasEnded = true
        }
        try await fixture.http.waitForHeldRequest(unless: { hasEnded })
        await fixture.session.lock()
        try await fixture.session.unlock(password: TestVault.password)
        await fixture.http.release()
        await run.value
        #expect(await fixture.http.requests.count == 1, "went on into the next unlock")
        #expect(model.scanStatus == nil && !model.hasReport && model.errorMessage == nil)
        #expect(probe.locks == 0, "the app was told of a lock that is over")
    }

    /// `dropOnLock` has run by then, and nothing would drop the status again.
    @Test("a lock as Check Now reads its report leaves no status")
    func lockAtTheEndOfCheckNow() async throws {
        let (fixture, _) = try await BreachCheckDriverTests.vault(["password"])
        let clock = fixture.clock
        let model = HygieneModel(
            context: ContextProbe().context(fixture.session), breachChecksAvailable: true, now: { await clock.now() },
            sleep: { _ in },
            readReport: { session in
                let report = try await session.hygieneReport()
                await session.lock()
                try await session.unlock(password: TestVault.password)
                return report
            })
        await model.checkNow()
        #expect(model.scanStatus == nil && model.nextCheckAt == nil && !model.hasReport)
    }

    @Test("checks that were made are told of though the report after them could not be read")
    func reportFailsAfterChecks() async throws {
        let (fixture, _) = try await BreachCheckDriverTests.vault(["password"])
        let clock = fixture.clock
        let model = HygieneModel(
            context: ContextProbe().context(fixture.session), breachChecksAvailable: true, now: { await clock.now() },
            sleep: { _ in }, readReport: { _ in throw VaultError.hygieneUnavailable })
        await model.checkNow()
        #expect(model.scanStatus == "1 item(s) checked.")
        #expect(model.errorMessage == ErrorWording.message(for: VaultError.hygieneUnavailable) && !model.isClear)
    }
}

/// Lets others run, or throws if the test is cancelled.
func yield() async throws {
    try Task.checkCancellation()
    await Task.yield()
}

extension SteppedSleep {
    /// Returns once `driver` has asked for `count` sleeps, or throws if it stopped before that.
    @MainActor
    func asked(_ count: Int, of driver: BreachCheckDriver) async throws {
        while true {
            // Asked first, as in `next(unless:)`.
            let hasStopped = !driver.state.isActive && !driver.state.isAsking
            if await durations.count >= count { return }
            if hasStopped { throw NobodyWillSleep() }
            try await yield()
        }
    }
}

/// What the signal said of each lock as it told of it.
@MainActor
final class SignalProbe: LockSensitive {
    private let signal: LockSignal
    private(set) var heard: [UInt64?] = []

    init(_ signal: LockSignal) { self.signal = signal }

    func dropOnLock() { heard.append(signal.sessionLock) }
}

/// Set once, from anywhere, without waiting.
final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false

    var isSet: Bool { lock.withLock { value } }

    func set() { lock.withLock { value = true } }
}

/// Holds the first caller until it is opened, and nobody after.
actor Gate {
    private var used = false
    private var held: CheckedContinuation<Void, Never>?
    private var arrivals: [CheckedContinuation<Void, Never>] = []

    func passOnce() async {
        guard !used else { return }
        used = true
        await withCheckedContinuation { continuation in
            held = continuation
            for arrival in arrivals { arrival.resume() }
            arrivals.removeAll()
        }
    }

    func waitForArrival() async {
        guard held == nil else { return }
        await withCheckedContinuation { arrivals.append($0) }
    }

    func open() {
        held?.resume()
        held = nil
    }
}

actor StepCounter {
    private(set) var total = 0

    func count() { total += 1 }
}

struct FailingDeviceLocalStore: DeviceLocalStore {
    struct Failure: Error {}

    func read(_ name: UUID) async throws -> [UInt8]? { throw Failure() }
    func write(_ bytes: [UInt8], as name: UUID) async throws { throw Failure() }
    func delete(_ names: [UUID]) async throws { throw Failure() }
    func deleteAll() async throws { throw Failure() }
}
