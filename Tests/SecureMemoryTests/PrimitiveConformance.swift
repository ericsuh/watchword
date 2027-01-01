import Crypto
import SecureMemory
import Testing
import WatchwordTestSupport

/// The specification of the primitives (ADR 0012, D8.2), which the core uses directly and not through a port: one, and
/// the same on every platform. This half is `SecureMemory`'s own: `SecureBytes` with its CryptoKit bridge, in what holds
/// everywhere and what is best effort; `ConstantTime`; `PBKDF2`; `NonceLedger`; the shared executor; and `LockedValue`.
/// `WatchwordCryptoTests` has the other, of swift-crypto.
///
/// A deterministic primitive is held to vectors that something else computed, each with its source; never to a round trip
/// of our own. No test here is conditional on the platform, so what a run on one shows is asked on the other. The rest
/// of D8.2's list is tested where it is used: the system's clocks and randomness are injected (D8.3), and Foundation's
/// values are held to by the core's own suites.
@Suite("Primitives' conformance: SecureMemory")
enum PrimitiveConformance {}

extension PrimitiveConformance {
    @Suite("Constant-time comparison")
    struct ConstantTimeTests {
        static let contents = (0..<67).map { UInt8(truncatingIfNeeded: $0 &* 37) }

        @Test("equal contents are equal, whatever holds them, and lengths that differ are not")
        func equality() {
            for length in 0...Self.contents.count {
                let bytes = Self.contents.prefix(length)
                #expect(ConstantTime.equal(bytes, Array(bytes)))
                if length > 0 {
                    #expect(!ConstantTime.equal(bytes, bytes.dropLast()))
                    #expect(!ConstantTime.equal(bytes.dropLast(), bytes))
                }
            }
        }

        /// A comparison that looked at less than every bit would call two of these equal.
        @Test("one bit of difference, wherever it is, is a difference")
        func everyBit() {
            for index in Self.contents.indices {
                for bit in 0..<8 {
                    var other = Self.contents
                    other[index] ^= 1 << bit
                    #expect(!ConstantTime.equal(Self.contents, other), "bit \(bit) of byte \(index)")
                }
            }
        }

        /// Differences that cancel out in a sum or an exclusive or.
        @Test("two differences do not cancel out")
        func differencesAccumulate() {
            #expect(!ConstantTime.equal([1, 1] as [UInt8], [2, 2] as [UInt8]))
            #expect(!ConstantTime.equal([1, 2] as [UInt8], [2, 1] as [UInt8]))
        }
    }

    @Suite("PBKDF2-HMAC-SHA256 known answers")
    struct PBKDF2Tests {
        /// RFC 7914 §11, cross-checked against Python's `hashlib.pbkdf2_hmac`.
        @Test(
            "matches the RFC 7914 vectors",
            arguments: [
                (
                    "passwd", "salt", UInt32(1),
                    "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
                        + "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
                ),
                (
                    "Password", "NaCl", UInt32(80_000),
                    "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56"
                        + "a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d"
                ),
            ])
        func knownAnswers(_ password: String, _ salt: String, _ iterations: UInt32, _ expected: String) throws {
            let derived = try PBKDF2.sha256(
                password: SecureBytes(copying: Array(password.utf8)),
                salt: Array(salt.utf8),
                iterations: iterations,
                outputByteCount: 64
            )
            #expect(Array(derived) == [UInt8](hex: expected))
        }

        /// What the RFC's vectors leave out, from Python's `hashlib.pbkdf2_hmac`: a password of the hash's block and one
        /// past it, which HMAC hashes first; an empty one; one holding a zero byte, where a C string would end; and lengths
        /// that are no multiple of the hash's.
        @Test(
            "matches independent vectors for the lengths the RFC's leave out",
            arguments: [
                (
                    [UInt8](repeating: 0x70, count: 64), Array("salt".utf8), 3,
                    "a7eb20b4477a4cc9647a8343af3aa4465322d894"
                ),
                (
                    [UInt8](repeating: 0x70, count: 65), Array("salt".utf8), 3,
                    "9f1b4cba4b646ed9a5d20a3cfa7ef757b162f7073a4578d7e93864f7d91e146f6c"
                ),
                ([], Array(0..<16), 2, "b01769faf6a2ed2eb6258f32dca850daa77c443f81273b0efb782e1023abdb25"),
                (Array("pass\0word".utf8), Array("sa\0lt".utf8), 4096, "89b69d0516f829893c696226650a8687"),
            ] as [([UInt8], [UInt8], UInt32, String)])
        func independentAnswers(_ password: [UInt8], _ salt: [UInt8], _ iterations: UInt32, _ expected: String) throws {
            let output = [UInt8](hex: expected)
            let derived = try PBKDF2.sha256(
                password: SecureBytes(copying: password), salt: salt, iterations: iterations,
                outputByteCount: output.count)
            #expect(derived.unprotectedCopy() == output)
        }

        @Test("rejects zero iterations, an empty salt and an empty output")
        func invalidParameters() {
            let password = SecureBytes(copying: [1])
            #expect(throws: PBKDF2.Failure.invalidParameters) {
                try PBKDF2.sha256(password: password, salt: [1], iterations: 0, outputByteCount: 32)
            }
            #expect(throws: PBKDF2.Failure.invalidParameters) {
                try PBKDF2.sha256(password: password, salt: [], iterations: 1, outputByteCount: 32)
            }
            #expect(throws: PBKDF2.Failure.invalidParameters) {
                try PBKDF2.sha256(password: password, salt: [1], iterations: 1, outputByteCount: 0)
            }
        }
    }

    @Suite("Nonce ledger")
    struct NonceLedgerTests {
        @Test("a nonce is fresh once, then reused; distinct nonces are independent")
        func claims() {
            let ledger = NonceLedger()
            let nonce = [UInt8](repeating: 0xAB, count: 12)
            #expect(ledger.claim(nonce) == .fresh)
            #expect(ledger.claim(nonce) == .reused)
            var other = nonce
            other[11] ^= 1
            #expect(ledger.claim(other) == .fresh)
            other[0] ^= 1
            #expect(ledger.claim(other) == .fresh, "every byte is part of the identity")
            #expect(ledger.count == 3)
        }

        /// The bound NIST SP 800-38D sets is per key; the ledger's own is what keeps its memory bounded.
        @Test("a full ledger gives no nonce, fresh or not")
        func capacity() {
            let ledger = NonceLedger()
            func nonce(_ n: Int) -> [UInt8] { (0..<12).map { $0 < 4 ? UInt8(truncatingIfNeeded: n >> (8 * $0)) : 0 } }
            var refused = 0
            for n in 0..<NonceLedger.capacity where ledger.claim(nonce(n)) != .fresh { refused += 1 }
            #expect(refused == 0)
            #expect(ledger.claim(nonce(NonceLedger.capacity)) == .limitReached)
            #expect(ledger.claim(nonce(0)) == .limitReached)
            #expect(ledger.count == NonceLedger.capacity)
        }

        @Test("concurrent claims of one nonce succeed exactly once")
        func concurrentClaims() async {
            let ledger = NonceLedger()
            let nonce = [UInt8](repeating: 1, count: 12)
            let fresh = await withTaskGroup(of: Bool.self) { group in
                for _ in 0..<64 {
                    group.addTask { ledger.claim(nonce) == .fresh }
                }
                return await group.reduce(0) { $0 + ($1 ? 1 : 0) }
            }
            #expect(fresh == 1)
        }
    }

    /// What `VaultSession.lock()` rests on (docs/02-architecture.md §13.8, review finding L2): code isolated to one actor may
    /// call another synchronously if, and only if, both run on one owner's executor.
    @Suite("Shared executor")
    struct SharedExecutorTests {
        actor Engine: SharesExecutor {
            nonisolated let executorOwner: SerialExecutorOwner
            private(set) var keys = 1

            init(on owner: SerialExecutorOwner) { executorOwner = owner }

            func dropKeys() { keys = 0 }
        }

        actor Session: SharesExecutor {
            nonisolated let executorOwner: SerialExecutorOwner

            init(on owner: SerialExecutorOwner) { executorOwner = owner }

            /// Synchronous: what it did to the engine is done when it returns.
            func lock(_ engine: Engine) -> Int {
                engine.assumeIsolated {
                    $0.dropKeys()
                    return $0.keys
                }
            }
        }

        @Test("an actor changes another's state in one step where they share an executor")
        func shared() async {
            let owner = SerialExecutorOwner()
            let (session, engine) = (Session(on: owner), Engine(on: owner))
            #expect(await engine.keys == 1)
            #expect(await session.lock(engine) == 0)
            #expect(await engine.keys == 0)
        }

        @Test("an actor on another owner's executor is not theirs to touch: it traps")
        func apart() async {
            await #expect(processExitsWith: .failure) {
                _ = await Session(on: SerialExecutorOwner()).lock(Engine(on: SerialExecutorOwner()))
            }
        }
    }
}
