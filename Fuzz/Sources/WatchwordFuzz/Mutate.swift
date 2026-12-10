#if !WATCHWORD_LIBFUZZER
    import Foundation
    import Synchronization

    // The fallback's run (`WatchwordFuzz mutate`, docs/04-test-plan.md §6.8): its arguments, the inputs it reads, the
    // corpus replay and mutations under libFuzzer's two time rules, and the exit status every command ends with. It
    // needs only Foundation and Synchronization, so Tests/ScriptTests/test_fuzz_fallback.py compiles this file alone
    // beside a stand-in target, and runs the budget, the timeout, the watchdog and the statuses in CI without building
    // the harness: on a fake clock (`RunClock`) that the stand-in moves, and once on the real one.

    struct Usage: Error, CustomStringConvertible {
        var description: String { "bad arguments" }
    }

    let usageText = """
        usage: WatchwordFuzz list
               WatchwordFuzz replay <target> <file or directory>...
               WatchwordFuzz mutate <target> <runs | <seconds>s> <seed> [--timeout <seconds>]
                   [--artifact-prefix <prefix>] <file or directory>...
               WatchwordFuzz seeds <corpus directory>

        """

    /// How a `WatchwordFuzz` command ends, which `mise-tasks/fuzz` reports each target by (docs/04-test-plan.md §6.8).
    /// A trap is none of these: it ends the process by its signal, an exit status above 128, and writes nothing.
    enum ExitStatus: Int32 {
        /// Every input named ran, and none was a finding.
        case passed = 0
        /// An input ran past the timeout (written out, under an artifact prefix) or never returned (ended and named by
        /// the watchdog, which exits with this status itself and writes nothing).
        case finding = 1
        /// No input ran: bad arguments, an unknown target, or a path that names no input. (`replay` and `mutate` write
        /// nothing then; `seeds` may have written some files before the error it stopped at.)
        case refused = 2
    }

    /// Runs one command of `WatchwordFuzz` and says how it ended: `passed` or `finding` as `command` returns true or
    /// false, and `refused` when it throws, which it does before any input runs. A path that names no input is printed
    /// alone, any other error with the usage text. The one place a status is chosen: `Replay.main` exits with this for
    /// every command, and the script test runs `mutate` through it, so the statuses the test asserts are the tool's.
    func exitStatus(of command: () throws -> Bool) -> ExitStatus {
        do {
            return try command() ? .passed : .finding
        } catch let error as InputPathError {
            FileHandle.standardError.write(Data("\(error)\n".utf8))
        } catch {
            FileHandle.standardError.write(Data("\(error)\n\(usageText)".utf8))
        }
        return .refused
    }

    /// `WatchwordFuzz mutate <target> <arguments>` once the target is known: builds the run
    /// (`MutateRun(target:arguments:)`), reads its corpus (`files(under:)`), and runs it through `body` with the
    /// mutations `mutations` draws from that corpus for the run's seed; false on a finding. Throws, before any input
    /// runs, on bad arguments or a path that names no input. `Replay.main` and the script test both call it. `grace`
    /// and `clock` are the script test's alone: `Replay.main` passes neither, so the tool runs with the run's 10
    /// seconds and the monotonic clock, and no argument reaches either.
    func mutate(
        target: String, arguments: [String], grace: Duration? = nil, clock: any RunClock = MonotonicClock(),
        mutations: (_ seed: UInt64, _ corpus: [[UInt8]]) -> () -> [UInt8], through body: ([UInt8]) -> Void
    ) throws -> Bool {
        var run = try MutateRun(target: target, arguments: arguments)
        if let grace { run.grace = grace }
        let corpus = try files(under: run.options.paths)
        return run.run(corpus: corpus, clock: clock, next: mutations(run.seed, corpus.map(\.bytes)), through: body)
    }

    /// The clock every time rule of a run reads: the budget before each input, each input's time against the timeout,
    /// and the watchdog's waits. The tool runs on `MonotonicClock`. The script test passes a fake that moves only when
    /// its stand-in target says, so it checks these rules exactly and without waiting (docs/04-test-plan.md §2,
    /// §6.8).
    protocol RunClock: Sendable {
        /// The time since a fixed origin of this clock's.
        func now() -> Duration
        /// Blocks the calling thread (the watchdog's) until `now()` has moved on by at least `duration`.
        func sleep(for duration: Duration)
    }

    /// The real clock: monotonic, so a step of the wall clock neither ends a run early nor stretches it.
    struct MonotonicClock: RunClock {
        private let origin = ContinuousClock.now

        func now() -> Duration { origin.duration(to: .now) }

        func sleep(for duration: Duration) { Thread.sleep(forTimeInterval: seconds(duration)) }
    }

    /// How long `mutate` runs: a number of mutations, which replays exactly, or seconds of wall-clock time (`112s`, a
    /// sixteenth of the nightly's 1800), which is what `mise run fuzz` passes. A count is no time budget: an input of
    /// `amplify` costs several thousand times one of `csv`, so the count the task once derived from its budget ran
    /// `amplify` for 86 minutes and the nightly job into its 90-minute timeout on a slow runner.
    enum Budget: Equatable {
        case mutations(Int)
        case seconds(Int)

        init?(_ text: String) {
            if text.hasSuffix("s") {
                guard let seconds = Int(text.dropLast()), seconds >= 0 else { return nil }
                self = .seconds(seconds)
            } else {
                guard let mutations = Int(text), mutations >= 0 else { return nil }
                self = .mutations(mutations)
            }
        }

        func allowsAnother(after mutations: Int, elapsed: Duration) -> Bool {
            switch self {
            case .mutations(let limit): mutations < limit
            case .seconds(let limit): elapsed < .seconds(limit)
            }
        }
    }

    /// `mutate`'s options, then the corpus paths.
    struct MutateOptions {
        /// libFuzzer's `-timeout`, in seconds: an input that takes longer is a finding, written to `artifactPrefix`,
        /// and one still running 10 seconds after that is ended with the process.
        var timeout: Int?
        var artifactPrefix: String?
        var paths: [String] = []

        init(_ arguments: [String]) throws {
            var remaining = arguments[...]
            while let argument = remaining.popFirst() {
                switch argument {
                case "--timeout":
                    guard let value = remaining.popFirst(), let seconds = Int(value), seconds > 0 else {
                        throw Usage()
                    }
                    timeout = seconds
                case "--artifact-prefix":
                    guard let value = remaining.popFirst() else { throw Usage() }
                    artifactPrefix = value
                default:
                    paths.append(argument)
                }
            }
            guard !paths.isEmpty else { throw Usage() }
        }
    }

    /// A path given to `replay` or `mutate` that names no input: one that does not exist, or a directory with no file
    /// directly inside it. Refused, with exit status 2, before any input runs: a replay run from the wrong directory,
    /// or against an artifact laid out differently once downloaded, would otherwise run nothing and exit 0, which is
    /// what a trap that does not reproduce ends with (docs/04-test-plan.md §6.8).
    struct InputPathError: Error, CustomStringConvertible {
        var path: String
        var problem: String
        var description: String { "\(path): \(problem)" }
    }

    /// The inputs under `paths`, in a stable order: a file named is one input, whatever its length (an empty input is
    /// an input, and libFuzzer writes them out too); a directory named gives the files directly inside it, sorted.
    /// Every path must give at least one (`InputPathError`), so an exit status of 0 always means the inputs named ran.
    /// `replay` and `mutate` both read their inputs this way.
    func files(under paths: [String]) throws -> [(path: String, bytes: [UInt8])] {
        var found: [(path: String, bytes: [UInt8])] = []
        for path in paths {
            var isDirectory: ObjCBool = false
            guard FileManager.default.fileExists(atPath: path, isDirectory: &isDirectory) else {
                throw InputPathError(path: path, problem: "no such file or directory")
            }
            let names =
                isDirectory.boolValue
                ? try FileManager.default.contentsOfDirectory(atPath: path).sorted().map { path + "/" + $0 }
                : [path]
            let before = found.count
            for name in names {
                var isNested: ObjCBool = false
                guard FileManager.default.fileExists(atPath: name, isDirectory: &isNested), !isNested.boolValue
                else { continue }
                found.append((name, Array(try Data(contentsOf: URL(fileURLWithPath: name)))))
            }
            guard found.count > before else { throw InputPathError(path: path, problem: "no files directly inside it") }
        }
        return found
    }

    /// One `mutate` run of one target.
    struct MutateRun {
        var target: String
        var budget: Budget
        var seed: UInt64
        var options: MutateOptions
        /// How long past the timeout an input may run before the watchdog ends the process: 10 seconds, so that once
        /// the corpus has replayed, a run with a time budget ends within its share plus the timeout plus 10 seconds.
        /// The corpus itself replays in full whatever the budget, each seed bounded the same way; today's corpora (at
        /// most 8 seeds, none slower than a second) replay well inside a share. `init(target:arguments:)` leaves it
        /// at this default, which is what `mutate` runs with unless the script test passes a shorter one.
        var grace = Duration.seconds(10)

        /// `mutate`'s arguments after the target: `<budget> <seed> [options] <paths>`. The one way a run is built, by
        /// `mutate` and by the script test alike, so the run the test reads is the run `mutate` makes.
        init(target: String, arguments: [String]) throws {
            guard arguments.count >= 3, let budget = Budget(arguments[0]), let seed = UInt64(arguments[1]) else {
                throw Usage()
            }
            self.target = target
            self.budget = budget
            self.seed = seed
            options = try MutateOptions(Array(arguments[2...]))
        }

        /// Replays `corpus` through `body`, then the mutations `next` makes until `budget` is spent; false when an
        /// input ran past the timeout (a finding, as under libFuzzer). The clock is read before every input, so a time
        /// budget is overrun by at most one input, and with a timeout the watchdog bounds that input. A finding ends
        /// the watch itself; a run without one ends it before printing, so the watchdog cannot cut the line off.
        func run(
            corpus: [(path: String, bytes: [UInt8])], clock: any RunClock, next: () -> [UInt8],
            through body: ([UInt8]) -> Void
        ) -> Bool {
            var inputs = TimedInputs(
                watch: InputWatch(
                    target: target, seed: seed, corpus: corpus.map(\.path), paths: options.paths,
                    timeout: options.timeout, clock: clock),
                artifactPrefix: options.artifactPrefix, grace: grace)
            // The whole corpus, whatever the budget: it is the regression check.
            for (index, (_, bytes)) in corpus.enumerated() where !inputs.run(index, bytes, through: body) {
                return false
            }
            var mutations = 0
            while budget.allowsAnother(after: mutations, elapsed: inputs.elapsed) {
                guard inputs.run(corpus.count + mutations, next(), through: body) else { return false }
                mutations += 1
            }
            inputs.finish()
            print(
                "\(target): replayed \(corpus.count) inputs, then \(mutations) mutations (seed \(seed)) in "
                    + "\(shown(inputs.elapsed)); slowest input \(shown(inputs.slowest))")
            return true
        }
    }

    /// Runs inputs one at a time and times each: one that takes longer than the timeout is reported and written out.
    struct TimedInputs {
        let watch: InputWatch
        let artifactPrefix: String?
        let grace: Duration
        private var watching = false
        /// The value this thread last stored in `watch.position`.
        private var current = -1
        private(set) var slowest = Duration.zero

        init(watch: InputWatch, artifactPrefix: String?, grace: Duration) {
            self.watch = watch
            self.artifactPrefix = artifactPrefix
            self.grace = grace
        }

        var elapsed: Duration { watch.clock.now() - watch.start }

        /// Runs `bytes`, the input at `position` (see `InputWatch.position`), through `body`; false when it took longer
        /// than the timeout, after reporting it and writing it out.
        mutating func run(_ position: Int, _ bytes: [UInt8], through body: ([UInt8]) -> Void) -> Bool {
            let began = watch.clock.now()
            watch.began.store(nanoseconds(began - watch.start), ordering: .relaxed)
            move(to: position)
            if !watching, let timeout = watch.timeout {
                watching = true
                watch.startWatchdog(after: .seconds(timeout) + grace)
            }
            body(bytes)
            let took = watch.clock.now() - began
            slowest = max(slowest, took)
            guard let timeout = watch.timeout, took > .seconds(timeout) else { return true }
            // Claimed before anything is written, so the report is this thread's alone and the watchdog cannot end the
            // process halfway through it.
            finish()
            var message = "\(watch.target): \(watch.name(of: position)) took \(shown(took)), past the timeout of "
            message += "\(timeout)s"
            var replay = watch.replay(of: position)
            if let prefix = artifactPrefix {
                let kind = position < watch.corpus.count ? "seed" : "mutation"
                let path = "\(prefix)timeout-\(kind)-\(watch.index(of: position))"
                if (try? Data(bytes).write(to: URL(fileURLWithPath: path))) != nil {
                    message += " (\(path))"
                    replay = watch.replay(file: path)
                }
            }
            message += ". Replay it, bounded by the same timeout: \(replay)\n"
            FileHandle.standardError.write(Data(message.utf8))
            return false
        }

        /// No input is running any more: the watchdog stands down.
        mutating func finish() {
            if current != .max { move(to: .max) }
        }

        /// Publishes `next` (an input's position, or `.max`: none) as the input running. A compare-exchange from the
        /// value this thread last stored, because the watchdog claims a stuck input the same way: once it has, it is
        /// writing its report and will end the process, so this thread waits for that rather than run on, exit by
        /// itself, or report the input a second time. Releasing, so the `began` stored before it is seen with it.
        private mutating func move(to next: Int) {
            let moved = watch.position.compareExchange(expected: current, desired: next, ordering: .releasing)
            guard moved.exchanged else { InputWatch.awaitEnd() }
            current = next
        }
    }

    /// Which input is running, published for a watchdog thread, because the thread that runs an input cannot report
    /// on itself while it is stuck; and what each input is called and how it is replayed.
    final class InputWatch: Sendable {
        let target: String
        let seed: UInt64
        /// The corpus files in the order they are replayed.
        let corpus: [String]
        /// The paths `mutate` was given. A replay of a mutation needs them again: mutations are drawn from the files
        /// under them.
        let paths: [String]
        let timeout: Int?
        let clock: any RunClock
        /// When the run began, by `clock`.
        let start: Duration
        /// The input running: below `corpus.count`, that corpus seed; from there on, mutation `position -
        /// corpus.count`; `Int.max` once the run is over or an input's report is claimed. Both threads change it only
        /// by compare-exchange, so exactly one of them reports an input (`TimedInputs.move(to:)`).
        let position = Atomic<Int>(-1)
        /// When it began, in nanoseconds after `start`. Stored before `position` (releasing), so a watchdog that has
        /// loaded a position (acquiring) loads that input's start or a later one, never an earlier: it can end an
        /// input late by a sleep's slack, never early.
        let began = Atomic<Int>(0)

        init(target: String, seed: UInt64, corpus: [String], paths: [String], timeout: Int?, clock: any RunClock) {
            self.target = target
            self.seed = seed
            self.corpus = corpus
            self.paths = paths
            self.timeout = timeout
            self.clock = clock
            start = clock.now()
        }

        func index(of position: Int) -> Int {
            position < corpus.count ? position : position - corpus.count
        }

        func name(of position: Int) -> String {
            position < corpus.count
                ? "corpus seed \(position) (\(corpus[position]))"
                : "mutation \(position - corpus.count) (random seed \(seed))"
        }

        /// A `mutate` command that runs the input at `position` again, last, under the same timeout. A mutation's
        /// count runs the mutations before it first, because each is drawn from the same seeded stream; a corpus seed
        /// is replayed alone, as a corpus of one with no mutations.
        func replay(of position: Int) -> String {
            guard position >= corpus.count else { return replay(file: corpus[position]) }
            let count = position - corpus.count + 1
            return "WatchwordFuzz mutate \(target) \(count) \(seed)\(timeoutOption) \(paths.joined(separator: " "))"
        }

        func replay(file: String) -> String {
            "WatchwordFuzz mutate \(target) 0 \(seed)\(timeoutOption) \(file)"
        }

        private var timeoutOption: String { timeout.map { " --timeout \($0)" } ?? "" }

        /// Starts a thread that ends the process, naming the input, should one still be running `limit` after it
        /// began. So no input runs longer than `limit`: once the corpus has replayed, a run with a time budget ends
        /// within its share plus `limit`, and a replay by count cannot hang.
        func startWatchdog(after limit: Duration) {
            Thread.detachNewThread { [self] in
                while true {
                    let running = position.load(ordering: .acquiring)
                    if running == .max { return }
                    let due = Duration.nanoseconds(began.load(ordering: .relaxed)) + limit
                    let left = due - (clock.now() - start)
                    if left > .zero {
                        clock.sleep(for: left)
                        continue
                    }
                    // Claimed, unless the runner has moved on: should the input return now, the runner's thread waits
                    // instead of reporting it too. The report goes straight to the file descriptor (nothing is
                    // buffered), and `_exit` then ends the process without running atexit handlers or flushing stdio
                    // under the input still running.
                    let claim = position.compareExchange(expected: running, desired: .max, ordering: .acquiring)
                    guard claim.exchanged else { continue }
                    FileHandle.standardError.write(
                        Data(
                            """
                            \(target): \(name(of: running)) is still running \(shown(limit)) after it began, past \
                            the timeout of \(timeout ?? 0)s: an input that does not return is a finding. Replay it, \
                            bounded by the same timeout: \(replay(of: running))

                            """.utf8))
                    _exit(ExitStatus.finding.rawValue)
                }
            }
        }

        /// Never returns: the runner's thread once the watchdog has claimed its input, until the watchdog's `_exit`.
        static func awaitEnd() -> Never {
            while true { Thread.sleep(forTimeInterval: 60) }
        }
    }

    /// A duration as the messages print it: seconds to the millisecond, `1.636s`, never `1.6360000000000001s`.
    func shown(_ duration: Duration) -> String {
        String(format: "%.3fs", seconds(duration))
    }

    /// Seconds, to the millisecond.
    func seconds(_ duration: Duration) -> Double {
        let (seconds, attoseconds) = duration.components
        return (Double(seconds) + Double(attoseconds / 1_000_000_000_000_000) / 1000)
    }

    func nanoseconds(_ duration: Duration) -> Int {
        let (seconds, attoseconds) = duration.components
        return Int(seconds) * 1_000_000_000 + Int(attoseconds / 1_000_000_000)
    }
#endif
