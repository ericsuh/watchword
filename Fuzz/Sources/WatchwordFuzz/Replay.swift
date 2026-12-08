#if !WATCHWORD_LIBFUZZER
    import Foundation
    import WatchwordEnvelope
    import WatchwordSync

    /// The harness without libFuzzer: replays inputs through a target, and mutates a corpus blindly.
    ///
    /// Two uses. Reproducing a finding needs no sanitiser build: `WatchwordFuzz replay <target> <file>` runs the one
    /// input and traps where libFuzzer did. And a toolchain with no libFuzzer runtime can still exercise every target:
    /// `mutate` is no substitute for coverage guidance, but it replays the whole corpus and tries a seeded stream of
    /// mutations of it, which is what `mise run fuzz` falls back to.
    @main
    enum Replay {
        static func main() {
            let arguments = Array(CommandLine.arguments.dropFirst())
            do {
                switch arguments.first {
                case "list":
                    for target in FuzzTarget.allCases {
                        print(target.rawValue)
                    }
                case "replay":
                    guard arguments.count >= 3 else { throw Usage() }
                    let target = try target(arguments[1])
                    let inputs = try files(under: Array(arguments[2...]))
                    for (path, bytes) in inputs {
                        print(path)
                        target.run(bytes)
                    }
                    print("\(target.rawValue): replayed \(inputs.count) inputs")
                case "mutate":
                    guard arguments.count >= 5, let budget = Budget(arguments[2]), let seed = UInt64(arguments[3])
                    else { throw Usage() }
                    let target = try target(arguments[1])
                    let options = try MutateOptions(Array(arguments[4...]))
                    if !mutate(target, budget: budget, seed: seed, options: options) { exit(1) }
                case "seeds":
                    guard arguments.count == 2 else { throw Usage() }
                    try writeSeeds(to: URL(fileURLWithPath: arguments[1], isDirectory: true))
                default:
                    throw Usage()
                }
            } catch {
                FileHandle.standardError.write(
                    Data(
                        """
                        \(error)
                        usage: WatchwordFuzz list
                               WatchwordFuzz replay <target> <file or directory>...
                               WatchwordFuzz mutate <target> <runs | <seconds>s> <seed> [--timeout <seconds>]
                                   [--artifact-prefix <prefix>] <file or directory>...
                               WatchwordFuzz seeds <corpus directory>

                        """.utf8))
                exit(2)
            }
        }

        struct Usage: Error, CustomStringConvertible {
            var description: String { "bad arguments" }
        }

        struct UnknownTarget: Error, CustomStringConvertible {
            var name: String
            var description: String { "no target named \(name)" }
        }

        /// How long `mutate` runs: a number of mutations (`240000`), which replays exactly, or seconds of wall-clock
        /// time (`112s`), which is what `mise run fuzz` passes. A count is no time budget: one input of `amplify`
        /// costs a thousand times one of `csv`, so the count the task once derived from its budget ran `amplify` for
        /// 86 minutes and the nightly job into its 90-minute timeout on a slow runner.
        enum Budget {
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
            /// libFuzzer's `-timeout`: an input that takes longer is a finding, written to `artifactPrefix`.
            var timeout: Duration?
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
                        timeout = .seconds(seconds)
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

        /// Replays the corpus through `target`, then mutates it until `budget` is spent; false when an input ran past
        /// the timeout (a finding, as under libFuzzer). The clock is read before every input, so a time budget is
        /// overrun by at most one input, which the timeout bounds; and with both, a deadline thread ends the process
        /// should an input never return at all, so `mise run fuzz` finishes in its budget on any runner.
        private static func mutate(_ target: FuzzTarget, budget: Budget, seed: UInt64, options: MutateOptions) -> Bool {
            let clock = ContinuousClock()
            let start = clock.now
            if case .seconds(let seconds) = budget, let timeout = options.timeout {
                let name = target.rawValue
                let limit = Duration.seconds(seconds) + timeout + .seconds(10)
                Thread.detachNewThread {
                    Thread.sleep(forTimeInterval: Replay.seconds(limit))
                    FileHandle.standardError.write(
                        Data(
                            """
                            \(name): still running \(Replay.seconds(limit))s after it started, past its budget and the \
                            per-input timeout: an input that does not return is a finding (seed \(seed); replay the \
                            mutations by count to find it)

                            """.utf8))
                    exit(1)
                }
            }
            var slowest = Duration.zero
            /// Runs one input; false when it took longer than the timeout, after writing it out.
            func run(_ bytes: [UInt8], _ label: String) -> Bool {
                let began = clock.now
                target.run(bytes)
                let took = began.duration(to: clock.now)
                slowest = max(slowest, took)
                guard let timeout = options.timeout, took > timeout else { return true }
                var message = "\(target.rawValue): \(label) took \(Replay.seconds(took))s, past the timeout of "
                message += "\(Replay.seconds(timeout))s"
                if let prefix = options.artifactPrefix {
                    let path = "\(prefix)timeout-\(label.replacingOccurrences(of: " ", with: "-"))"
                    message += (try? Data(bytes).write(to: URL(fileURLWithPath: path))) != nil ? " (\(path))" : ""
                }
                FileHandle.standardError.write(Data((message + "\n").utf8))
                return false
            }
            let corpus: [(path: String, bytes: [UInt8])]
            do {
                corpus = try files(under: options.paths)
            } catch {
                FileHandle.standardError.write(Data("\(error)\n".utf8))
                return false
            }
            // The whole corpus, whatever the budget: it is the regression check.
            for (index, (_, bytes)) in corpus.enumerated() where !run(bytes, "seed \(index)") {
                return false
            }
            var mutator = Mutator(seed: seed, corpus: corpus.map(\.bytes))
            var mutations = 0
            while budget.allowsAnother(after: mutations, elapsed: start.duration(to: clock.now)) {
                guard run(mutator.next(), "mutation \(mutations)") else { return false }
                mutations += 1
            }
            print(
                "\(target.rawValue): replayed \(corpus.count) inputs, then \(mutations) mutations (seed \(seed)) in "
                    + "\(seconds(start.duration(to: clock.now)))s; slowest input \(seconds(slowest))s")
            return true
        }

        /// Seconds, to the millisecond.
        static func seconds(_ duration: Duration) -> Double {
            let (seconds, attoseconds) = duration.components
            return (Double(seconds) + Double(attoseconds / 1_000_000_000_000_000) / 1000)
        }

        private static func target(_ name: String) throws -> FuzzTarget {
            guard let target = FuzzTarget(rawValue: name) else { throw UnknownTarget(name: name) }
            return target
        }

        /// The files named, and the files directly inside the directories named, in a stable order.
        private static func files(under paths: [String]) throws -> [(path: String, bytes: [UInt8])] {
            var found: [(String, [UInt8])] = []
            for path in paths {
                var isDirectory: ObjCBool = false
                guard FileManager.default.fileExists(atPath: path, isDirectory: &isDirectory) else { continue }
                let names =
                    isDirectory.boolValue
                    ? try FileManager.default.contentsOfDirectory(atPath: path).sorted().map { path + "/" + $0 }
                    : [path]
                for name in names {
                    var isNested: ObjCBool = false
                    guard FileManager.default.fileExists(atPath: name, isDirectory: &isNested), !isNested.boolValue
                    else { continue }
                    found.append((name, Array(try Data(contentsOf: URL(fileURLWithPath: name)))))
                }
            }
            return found
        }

        /// Writes one valid input for each binary format into `<directory>/<target>/`, built with the formats' own
        /// writers, so a run starts from inputs that get past the first checks. The text formats' seeds are written by
        /// hand and committed beside them.
        private static func writeSeeds(to directory: URL) throws {
            let context = FuzzTarget.envelopeContext
            let header = try EnvelopeHeader(
                kind: context.kind, keyID: context.keyID, nonce: [UInt8](0..<12), aad: context.canonicalAAD())
            let envelope = try Envelope(header: header, ciphertext: [UInt8](repeating: 0xAB, count: 48)).serialized()
            let author = UUID(uuid: (3, 3, 3, 3, 3, 3, 0x43, 3, 0x83, 3, 3, 3, 3, 3, 3, 3))
            // A deletion names no key.
            let zero = UUID(uuid: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
            let payload = SyncPayload(
                kind: .segment, vaultID: context.vaultID, author: author, number: 1, vector: [author: 2],
                entries: [
                    SyncEntry(
                        recordID: context.recordID, kind: .item, keyID: context.keyID, version: 7, device: author,
                        envelope: envelope),
                    SyncEntry(
                        recordID: author, kind: .item, keyID: zero, version: 2, device: author,
                        envelope: nil, erasure: [1, 2, 3]),
                ]
            ).encoded()
            let signed = SignedObject(signature: [UInt8](repeating: 0x5A, count: 64), envelope: envelope).serialized()
            // For `amplify`: a format byte, a two-byte repeat count, and the unit that is repeated.
            func recipe(_ format: UInt8, _ count: UInt16, _ unit: String) -> [UInt8] {
                [format, UInt8(count >> 8), UInt8(count & 0xFF)] + Array(unit.utf8)
            }
            let login =
                #"{"categoryUuid":"001","overview":{"title":"t","url":"https://example.com"},"details":{"loginFields":"#
                + #"[{"designation":"username","value":"u"},{"designation":"password","value":"p"}],"notesPlain":"n"}}"#
            let credential =
                #"{"title":"t","scope":{"urls":["https://example.com/x"]},"credentials":[{"type":"basic-auth","#
                + #""username":{"fieldType":"string","value":"u"},"password":{"fieldType":"concealed-string","#
                + #""value":"p"}},{"type":"note","content":{"fieldType":"string","value":"n"}}]}"#
            let seeds: [(FuzzTarget, String, [UInt8])] = [
                (.envelope, "item-envelope", envelope), (.syncPayload, "segment", payload),
                (.signedObject, "signed-envelope", signed),
                (.amplify, "csv-rows", recipe(0, 64, "t,https://example.com/login,u,p,n,GEZDGNBVGY3TQOJQ,a,b,c,d")),
                (.amplify, "csv-short-cells", recipe(0, .max, "a,a,a,a,a,a,a,a,a,a")),
                (.amplify, "1pux-items", recipe(1, 64, login)),
                (.amplify, "1pux-urls-repeated", recipe(2, .max, "https://a.bc")),
                (.amplify, "1pux-urls-refused", recipe(2, 4_096, "intranet")),
                (.amplify, "1pux-fields", recipe(3, .max, #"{"value":{"string":"a"}}"#)),
                (
                    .amplify, "1pux-fields-typed",
                    recipe(3, 256, #"{"title":"t","id":"i","value":{"totp":"GEZDGNBVGY3TQOJQ"}}"#)
                ),
                (.amplify, "cxf-items", recipe(4, 64, credential)),
            ]
            for (target, name, bytes) in seeds {
                let folder = directory.appendingPathComponent(target.rawValue, isDirectory: true)
                try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
                try Data(bytes).write(to: folder.appendingPathComponent(name))
                print("wrote \(target.rawValue)/\(name) (\(bytes.count) bytes)")
            }
        }
    }

    /// Blind mutations of a corpus: truncation, repetition, removal, splicing and byte changes, biased towards the
    /// bytes that carry structure in the formats under test.
    struct Mutator {
        private static let interesting: [UInt8] = [
            0x00, 0x22, 0x2C, 0x0A, 0x0D, 0x5B, 0x5D, 0x7B, 0x7D, 0x5C, 0xFF, 0x80, 0x50, 0x4B, 0x3A, 0x2F, 0x25, 0x40,
        ]

        private var generator: FuzzGenerator
        private let corpus: [[UInt8]]

        init(seed: UInt64, corpus: [[UInt8]]) {
            generator = FuzzGenerator(seed: seed)
            self.corpus = corpus.isEmpty ? [[]] : corpus
        }

        mutating func next() -> [UInt8] {
            var bytes = corpus.randomElement(using: &generator)!
            for _ in 0..<Int.random(in: 1...3, using: &generator) {
                switch Int.random(in: 0..<7, using: &generator) {
                case 0:
                    bytes = Array(bytes[..<Int.random(in: 0...bytes.count, using: &generator)])
                case 1 where !bytes.isEmpty:
                    let start = Int.random(in: 0..<bytes.count, using: &generator)
                    let end = min(bytes.count, start + Int.random(in: 1...64, using: &generator))
                    bytes.insert(contentsOf: bytes[start..<end], at: Int.random(in: 0...bytes.count, using: &generator))
                case 2 where !bytes.isEmpty:
                    let start = Int.random(in: 0..<bytes.count, using: &generator)
                    bytes.removeSubrange(start..<min(bytes.count, start + Int.random(in: 1...16, using: &generator)))
                case 3:
                    let other = corpus.randomElement(using: &generator)!
                    let cut = Int.random(in: 0...bytes.count, using: &generator)
                    bytes = Array(bytes[..<cut]) + other[Int.random(in: 0...other.count, using: &generator)...]
                case 4:
                    bytes.insert(
                        Mutator.interesting.randomElement(using: &generator)!,
                        at: Int.random(in: 0...bytes.count, using: &generator))
                default:
                    guard !bytes.isEmpty else { continue }
                    bytes[Int.random(in: bytes.indices, using: &generator)] =
                        Bool.random(using: &generator)
                        ? Mutator.interesting.randomElement(using: &generator)!
                        : UInt8.random(in: 0...255, using: &generator)
                }
            }
            return bytes
        }
    }
#endif
