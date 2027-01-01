import Dispatch
import SecureMemory
import Testing

extension PrimitiveConformance {
    /// What everything that shares state through `LockedValue` relies on (ADR 0012, D8.2).
    @Suite("Locked value")
    struct LockedValueTests {
        struct Refused: Error {}

        @Test("a change is there for the next caller, and the body's result is handed back")
        func changesAreKept() {
            let value = LockedValue([1])
            let count = value.withLock { list in
                list.append(2)
                return list.count
            }
            #expect(count == 2)
            #expect(value.withLock { $0 } == [1, 2])
        }

        /// Each round writes what it read plus one, so two rounds that overlapped would lose one. The threads are
        /// `concurrentPerform`'s, not the cooperative pool's.
        @Test("no two bodies run at once: threads that read and write back lose nothing")
        func mutualExclusion() {
            let value = LockedValue(0)
            let threads = 8
            let rounds = 20_000
            DispatchQueue.concurrentPerform(iterations: threads) { _ in
                for _ in 0..<rounds {
                    value.withLock { total in
                        let read = total
                        total = read + 1
                    }
                }
            }
            #expect(value.withLock { $0 } == threads * rounds)
        }

        /// Were the lock still held after the throw, the last line would wait for ever.
        @Test("a body that throws hands its error on, keeps what it had changed, and frees the lock")
        func throwing() {
            let value = LockedValue(0)
            #expect(throws: Refused.self) {
                try value.withLock { total in
                    total = 5
                    throw Refused()
                }
            }
            #expect(value.withLock { $0 } == 5)
        }
    }
}
