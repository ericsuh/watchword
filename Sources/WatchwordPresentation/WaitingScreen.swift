import Foundation

/// A sharing screen that waits, at some of its steps, for the other person's device to go on (docs/02-architecture.md
/// §8.4). Nothing tells this device that it has: the screen looks again (`refreshWhileWaiting`).
@MainActor
public protocol WaitingScreen: AnyObject {
    /// Whether the step on screen is one that the other device ends.
    var isWaiting: Bool { get }
    /// Looks once. Does nothing where the screen does not wait, or runs a step of the person's.
    func refresh() async
}

/// How long a screen waits between two looks.
let waitingScreenInterval = Duration.seconds(2)

/// Looks for the other device's answer every two seconds for as long as `screen` waits, and never once more after it
/// stopped waiting or this was cancelled: a look that comes late takes a finished step back to waiting. A view runs it
/// as the task of `isWaiting`, so that a new wait starts it and the end of one cancels it.
@MainActor
public func refreshWhileWaiting(
    _ screen: some WaitingScreen,
    sleep: @escaping @Sendable (Duration) async throws -> Void = { try await Task.sleep(for: $0) }
) async {
    while screen.isWaiting {
        guard (try? await sleep(waitingScreenInterval)) != nil, !Task.isCancelled, screen.isWaiting else { return }
        await screen.refresh()
    }
}
