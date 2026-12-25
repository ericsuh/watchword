import Foundation
import WatchwordHygiene
import WatchwordKit

/// What asking the session for one step of the breach scan came to (`VaultSession.runHygieneStep()`).
public enum BreachCheckAnswer: Hashable, Sendable {
    case step(HygieneStep)
    /// The vault was locked, before the step or during it.
    case locked
    /// The session has no hygiene settings, and never will in this launch.
    case unavailable
    /// The step threw anything else: the store could not be read, say, or the hygiene engine could not be started
    /// (`VaultError.hygieneUnavailable`). The vault is open, so the driver asks again.
    case failed

    public init(_ error: any Error) {
        switch error {
        case VaultError.locked: self = .locked
        case VaultError.hygieneNotConfigured: self = .unavailable
        default: self = .failed
        }
    }
}

/// What the driver of the breach scan hears of.
public enum BreachCheckEvent: Hashable, Sendable {
    /// The vault's items were read into the app: after an unlock, and after a save, a sync or an import, any of which
    /// can have made a password due (PRD F9.2).
    case vaultOpened
    case locked
    case timerFired
    case answered(BreachCheckAnswer, at: Date)
}

/// What the driver does about an event. Every one but `none` ends the timer that was running.
public enum BreachCheckAction: Hashable, Sendable {
    /// Ask the session for the next step.
    case ask
    /// Ask again after this long.
    case wait(TimeInterval)
    /// Nothing more until the vault is opened, or changed, again.
    case stop
    /// Nothing changes.
    case none
}

/// How long the driver waits where the scan's own schedule does not say. What is checked, and how fast, is
/// `ScanSchedule`'s to decide; these only keep the asking from becoming a loop, or from stopping.
public struct BreachCheckPolicy: Hashable, Sendable {
    /// No wait is shorter: a date already past asks again soon, never at once for ever.
    public var shortestWait: TimeInterval = 1
    /// No wait is longer: a clock that was moved, or a change nobody announced, is noticed within this.
    public var longestWait: TimeInterval = 60 * 60
    /// After a step that achieved nothing though the schedule had named an item; doubled for each since a check last
    /// completed or failed.
    public var firstStall: TimeInterval = 2
    public var longestStall: TimeInterval = 10 * 60
    /// After a step that failed outside the scan; doubled for each in a row.
    public var firstRetry: TimeInterval = 60
    public var longestRetry: TimeInterval = 60 * 60
    /// While the auto-lock is due. The app's next tick or action locks the vault, which ends the wait; if the clock
    /// is put right before one comes, the checks go on.
    public var lockDueWait: TimeInterval = 60

    public init() {}

    public static let standard = BreachCheckPolicy()

    static func doubling(_ first: TimeInterval, times: Int, upTo longest: TimeInterval) -> TimeInterval {
        min(longest, first * Double(UInt64(1) << UInt64(min(max(0, times - 1), 30))))
    }
}

/// The driver's rules as a value (docs/02-architecture.md §13.8): between an unlock and the next lock, the session is
/// asked for the next step of the breach scan again and again, one step at a time: when the last answer's wait is over,
/// or at once when the app says that the vault changed. What is sent is no sooner for it: the session's schedule
/// answers a question that came early with the same date. It owns no timer and no clock; `BreachCheckDriver` acts on
/// what it returns.
///
/// - **One at a time.** While a step is being asked for, an opened vault is remembered (`askAgain`) and asked about
///   once the answer is in. That holds across a lock and an unlock too: a request sent before the lock still runs to
///   its end, and the new unlock's first step waits for it.
/// - **A lock ends it.** An answer that arrives after a lock starts nothing.
public struct BreachCheckState: Hashable, Sendable {
    public let policy: BreachCheckPolicy
    public private(set) var isActive = false
    public private(set) var isAsking = false
    /// Checks that completed or failed since the driver was made: when it moves, a report on screen is out of date.
    public private(set) var checksFinished = 0
    private var askAgain = false
    /// Steps that achieved nothing since a check last completed or failed. A wait between two of them does not count
    /// as an end: a step that stalls after each wait would otherwise never be asked for less often.
    private var stalls = 0
    /// Steps in a row that threw. A lock resets both counts: the next unlock starts afresh.
    private var failures = 0

    public init(policy: BreachCheckPolicy = .standard) {
        self.policy = policy
    }

    public mutating func record(_ event: BreachCheckEvent) -> BreachCheckAction {
        switch event {
        case .vaultOpened:
            isActive = true
            guard !isAsking else {
                askAgain = true
                return .none
            }
            return ask()
        case .locked:
            isActive = false
            askAgain = false
            (stalls, failures) = (0, 0)
            return .stop
        case .timerFired:
            guard isActive, !isAsking else { return .none }
            return ask()
        case .answered(let answer, let now):
            isAsking = false
            guard isActive else { return .stop }
            let next = action(after: answer, now: now)
            guard askAgain, answer != .unavailable else { return next == .ask ? ask() : next }
            askAgain = false
            isActive = true
            return ask()
        }
    }

    private mutating func ask() -> BreachCheckAction {
        isAsking = true
        return .ask
    }

    private mutating func action(after answer: BreachCheckAnswer, now: Date) -> BreachCheckAction {
        guard answer != .failed else {
            failures += 1
            return .wait(
                BreachCheckPolicy.doubling(policy.firstRetry, times: failures, upTo: policy.longestRetry))
        }
        failures = 0
        switch answer {
        case .locked, .unavailable, .failed:
            isActive = false
            return .stop
        case .step(.lockDue):
            return .wait(policy.lockDueWait)
        case .step(.wait(let until, _)), .step(.idle(let until)), .step(.scanned(_, .deferred(let until))):
            return .wait(min(max(until.timeIntervalSince(now), policy.shortestWait), policy.longestWait))
        case .step(.scanned(_, let outcome)):
            switch outcome {
            case .scanned, .failed:
                // The schedule paces what follows: the next answer is a wait when nothing may be sent yet.
                stalls = 0
                checksFinished += 1
                return .ask
            case .locked, .busy, .nothingToCheck, .deferred, .interrupted, .stale:
                stalls += 1
                return .wait(
                    BreachCheckPolicy.doubling(policy.firstStall, times: stalls, upTo: policy.longestStall))
            }
        }
    }
}
