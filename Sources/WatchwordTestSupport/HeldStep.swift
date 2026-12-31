/// Holds one long step of a call where it runs until the test lets it go, so that something else can happen meanwhile
/// (docs/04-test-plan.md §2, "A test never holds a thread"). For `VaultSession`'s `awayWorkHook`:
///
///     let held = HeldStep()
///     await session.setAwayWorkHook { step, isolation in
///         if step == .importParse { await held.hold(on: isolation) }
///     }
///     let result = try await held.during { try await session.previewImport(…) } do: { await session.lock() }
///
/// The step waits suspended and gives its thread back. Waiting on the session's actor it would give the actor back too,
/// and `lock()` would go ahead and show nothing: so the hook says where it was called, and on an actor the test fails
/// (`onAnActor`). `meanwhile` must not wait for what only the released step can give, or neither ends. Nothing here
/// depends on how long anything takes. One `HeldStep` holds one step of one call.
public actor HeldStep {
    public enum Failure: Error, Equatable {
        /// A second `during`: its step would not have been held.
        case usedAgain
        /// The call ended and its step had not begun, so nothing was held.
        case neverReached
        /// The step's hook was called on an actor: what is asked of that actor, a lock included, waits for the step.
        case onAnActor
    }

    private var isUsed = false
    private var arrival: Result<Void, Failure>?
    private var isReleased = false
    private var step: CheckedContinuation<Void, Never>?
    private var waiting: [CheckedContinuation<Void, Never>] = []

    public init() {}

    /// For the step: says that it begins, on `isolation` (`#isolation` where the hook is called), and returns after
    /// `release()`. Only the first to come is held: one that should not have come fails its test and does not hang it.
    public func hold(on isolation: (any Actor)?) async {
        guard arrival == nil else { return }
        settle(isolation == nil ? .success(()) : .failure(.onAnActor))
        guard !isReleased else { return }
        await withCheckedContinuation { step = $0 }
    }

    /// Returns once the step is held off every actor; throws if it is on one, or if `callEnded()` came first.
    private func waitUntilHeld() async throws {
        while arrival == nil {
            await withCheckedContinuation { waiting.append($0) }
        }
        try arrival?.get()
    }

    /// Lets the step go on.
    private func release() {
        isReleased = true
        step?.resume()
        step = nil
    }

    /// The call whose step is to be held is over: a wait for a step that never came ends.
    private func callEnded() {
        if arrival == nil { settle(.failure(.neverReached)) }
    }

    private func beginUse() throws {
        guard !isUsed else { throw Failure.usedAgain }
        isUsed = true
    }

    private func settle(_ outcome: Result<Void, Failure>) {
        arrival = outcome
        for waiter in waiting { waiter.resume() }
        waiting.removeAll()
    }

    /// Makes `call`, runs `meanwhile` while its step is held, lets the step go and returns how the call ended. Whatever
    /// fails, the call is over when this returns or throws. Once only: a second time throws `usedAgain`, and makes no
    /// call.
    public func during<T: Sendable>(
        _ call: @escaping @Sendable () async throws -> T, isolation: isolated (any Actor)? = #isolation,
        do meanwhile: () async throws -> Void
    ) async throws -> Result<T, any Error> {
        try await beginUse()
        let work = Task {
            let result: Result<T, any Error>
            do { result = .success(try await call()) } catch { result = .failure(error) }
            await self.callEnded()
            return result
        }
        do {
            try await waitUntilHeld()
            try await meanwhile()
        } catch {
            await release()
            _ = await work.value
            throw error
        }
        await release()
        return await work.value
    }
}
