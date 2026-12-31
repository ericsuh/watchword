import Foundation

/// What kind of device the app runs on: a fact the app passes, so that what follows from it is decided here and tested
/// on every platform (ADR 0012, D7).
public enum DeviceClass: Sendable, Hashable, CaseIterable {
    /// An iPhone or an iPad.
    case mobile
    case mac
}

/// Auto-lock settings (PRD F5.5).
public struct AutoLockSettings: Sendable, Hashable, Codable {
    /// Lock after this long without activity.
    public var idleTimeout: TimeInterval
    /// Lock when returning from the background after at least this long (iOS). Zero locks on every backgrounding.
    public var backgroundGracePeriod: TimeInterval
    /// Lock when the screen locks or the Mac sleeps.
    public var lockOnSleep: Bool

    public init(idleTimeout: TimeInterval, backgroundGracePeriod: TimeInterval = 0, lockOnSleep: Bool = true) {
        self.idleTimeout = idleTimeout
        self.backgroundGracePeriod = backgroundGracePeriod
        self.lockOnSleep = lockOnSleep
    }

    /// Five minutes on an iPhone or iPad, ten on a Mac (PRD F5.5).
    public static func `default`(for device: DeviceClass) -> AutoLockSettings {
        switch device {
        case .mobile: AutoLockSettings(idleTimeout: 5 * 60)
        case .mac: AutoLockSettings(idleTimeout: 10 * 60)
        }
    }
}

/// Something that may end an unlocked session.
public enum AutoLockEvent: Sendable, Hashable {
    /// A periodic check while the app is in use.
    case tick
    /// The app moved to the background.
    case enteredBackground
    /// The app is returning to the foreground.
    case enteringForeground
    /// The screen locked or the system is going to sleep.
    case systemSleep
}

/// Why the vault is locked, as the app hears of it (docs/02-architecture.md §10). Only the call that locked it knows,
/// so only that call says one of the first four.
public enum LockReason: Sendable, Hashable {
    case idleTimeout
    case backgrounded
    case systemSleep
    case requested
    /// A call found the vault locked. Why, the call that locked it has said or is about to.
    case found

    /// Whether the app takes a secret it copied off the clipboard: at every lock but the one of leaving the app, which
    /// on iOS is how a person switches to the app they paste into (PRD F5.6: the copy expires by itself).
    public var clearsClipboard: Bool {
        switch self {
        case .idleTimeout, .systemSleep, .requested: true
        case .backgrounded, .found: false
        }
    }
}

/// Auto-lock as a pure function of the clock and the last events (docs/02-architecture.md §10), so it is tested by
/// advancing a fake clock rather than by sleeping (CLAUDE.md, "Tests").
public enum AutoLockPolicy {
    public static func decide(
        event: AutoLockEvent,
        now: Date,
        lastActivity: Date,
        backgroundedAt: Date?,
        settings: AutoLockSettings
    ) -> LockReason? {
        // A clock that moved backwards cannot show that the timeout has *not* elapsed; lock (fail closed).
        if now < lastActivity { return .idleTimeout }
        switch event {
        case .tick:
            return now.timeIntervalSince(lastActivity) >= settings.idleTimeout ? .idleTimeout : nil
        case .enteredBackground:
            return settings.backgroundGracePeriod <= 0 ? .backgrounded : nil
        case .enteringForeground:
            if now.timeIntervalSince(lastActivity) >= settings.idleTimeout { return .idleTimeout }
            guard let backgroundedAt else { return nil }
            if now < backgroundedAt { return .backgrounded }
            return now.timeIntervalSince(backgroundedAt) >= settings.backgroundGracePeriod ? .backgrounded : nil
        case .systemSleep:
            return settings.lockOnSleep ? .systemSleep : nil
        }
    }
}
