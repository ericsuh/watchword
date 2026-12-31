import Testing
import WatchwordTestSupport

/// What the tests that hold a session's step rely on (docs/04-test-plan.md §2, "A test never holds a thread"): a step
/// on an actor, and one that never comes, fail the test, and at once.
@Suite("A held step")
struct HeldStepTests {
    /// Stands in for the session: its step runs away from it, on it, or not at all.
    actor Worker {
        enum Way: Sendable { case away, onTheActor, never }

        private(set) var asked = 0
        private(set) var finished = 0

        func ask() { asked += 1 }

        func call(_ way: Way, holding held: HeldStep) async {
            switch way {
            case .away: await Task.detached { await held.hold(on: #isolation) }.value
            case .onTheActor: await held.hold(on: #isolation)
            case .never: break
            }
            finished += 1
        }
    }

    @Test("the call waits at its step while something else happens, and only the first step is held")
    func held() async throws {
        let (worker, held) = (Worker(), HeldStep())
        let result = try await held.during {
            await worker.call(.away, holding: held)
        } do: {
            await worker.ask()
            #expect(await worker.finished == 0)
            await worker.call(.away, holding: held)
            #expect(await worker.finished == 1)
        }
        try result.get()
        #expect(await worker.asked == 1)
        #expect(await worker.finished == 2)
    }

    @Test("a second use fails before it makes its call, which would not be held")
    func usedAgain() async throws {
        let (worker, held) = (Worker(), HeldStep())
        func use() async throws {
            _ = try await held.during {
                await worker.call(.away, holding: held)
            } do: {
                await worker.ask()
            }
        }
        try await use()
        await #expect(throws: HeldStep.Failure.usedAgain) { try await use() }
        #expect(await worker.asked == 1)
        #expect(await worker.finished == 1)
    }

    @Test(
        "a step on an actor, and a call that ends without its step, fail before anything else happens",
        arguments: zip([Worker.Way.onTheActor, .never], [HeldStep.Failure.onAnActor, .neverReached]))
    func notHeld(_ way: Worker.Way, _ failure: HeldStep.Failure) async throws {
        let (worker, held) = (Worker(), HeldStep())
        await #expect(throws: failure) {
            _ = try await held.during {
                await worker.call(way, holding: held)
            } do: {
                await worker.ask()
            }
        }
        #expect(await worker.asked == 0)
        #expect(await worker.finished == 1, "the call was left waiting")
    }
}
