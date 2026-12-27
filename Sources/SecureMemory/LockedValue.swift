import Foundation

/// A value only one thread at a time can touch, for the state a `Sendable` type must change without being an actor
/// (ADR 0012, D8.2: a primitive). `Mutex` would do, and needs macOS 15 and iOS 18.
///
/// The value is reached only inside `withLock`, and only a `Sendable` result leaves it, so no reference to unguarded
/// state escapes. The lock is not recursive: `body` must not call `withLock` on the same value, and calls nothing it
/// does not know to be free of that. It lives in `SecureMemory` for the reason `NonceLedger` does (ADR 0001): a
/// thread-safe class is an unchecked `Sendable` claim. It contains no unsafe code, and wipes nothing: key bytes belong
/// in `SecureBytes`.
public final class LockedValue<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T

    public init(_ value: T) {
        self.value = value
    }

    /// Runs `body` on the value while no other call of `withLock` runs, and returns what it returns. A `body` that
    /// throws leaves the value as it had changed it, and the lock free.
    public func withLock<R: Sendable>(_ body: (inout T) throws -> R) rethrows -> R {
        lock.lock()
        defer { lock.unlock() }
        return try body(&value)
    }
}
