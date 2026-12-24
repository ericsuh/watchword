import Foundation
import Testing
import WatchwordKit
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// Hostile sync metadata (docs/10-sync-correctness.md §6, docs/04-test-plan.md §6.4).
///
/// The adversary throughout is **an insider device**: one of the account's own devices gone wrong, or — from
/// milestone 4 — a current member of a shared vault (A4, docs/02-architecture.md §2). It holds the vault key and a
/// trusted signing key, so it can publish *any* item payload that decodes, in a record whose version passes the
/// engine's plausibility check. Sealing and signing prove who wrote the record, not that what it says about history is
/// true: every stamp, vector, line ID and conflict inside it is a claim. What it may do is what any writer may —
/// replace values, remove fields and lines, discard what it resolves. What it must not be able to do is crash a
/// reader, make a merge cost more than the payload limit allows, make two honest devices disagree for good, or make an
/// honest device's data disappear by any route other than those.
@Suite("Adversarial: sync log, item metadata", .tags(.adversarial))
struct AdversarialItemMergeTests {
    static let vault = UUID(uuidString: "0A0A0A0A-0000-4000-8000-00000000000A")!
    static let honest = UUID(uuidString: "D0000000-0000-4000-8000-0000000000A0")!
    static let other = UUID(uuidString: "D0000000-0000-4000-8000-0000000000B0")!
    static let insider = UUID(uuidString: "D0000000-0000-4000-8000-0000000000E0")!
    static let itemID = UUID(uuidString: "17E00000-0000-4000-8000-0000000000EE")!
    static let username = UUID(uuidString: "F1000000-0000-4000-8000-000000000001")!
    static let password = UUID(uuidString: "F1000000-0000-4000-8000-000000000002")!

    /// An honest item at version 1, written by the honest device.
    static func base(notes: String = "first\nsecond\nthird") -> Item {
        ItemMerge.stamped(
            Item(
                id: itemID, vaultID: vault, title: "Bank", scopes: [ServiceScope(host: "firstbank.co.uk")],
                fields: [
                    Field(id: username, kind: .username, label: "Username", value: "pat"),
                    Field(id: password, kind: .password, label: "Password", value: "honest-password"),
                ],
                notes: notes, createdAt: Date(timeIntervalSince1970: 1_800_000_000),
                modifiedAt: Date(timeIntervalSince1970: 1_800_000_000), version: 1),
            previous: nil, revision: Revision(version: 1, device: honest))
    }

    /// An edit, as the vault makes one.
    static func edit(_ previous: Item, by device: UUID, at version: UInt64, _ change: (inout Item) -> Void) -> Item {
        countedEdit(previous, by: device, at: version, change).edited
    }

    /// `edit`, and the work it did (`MergeWork`).
    static func countedEdit(
        _ previous: Item, by device: UUID, at version: UInt64, _ change: (inout Item) -> Void
    ) -> (edited: Item, work: MergeWork) {
        var item = previous
        change(&item)
        item.version = version
        item.modifiedAt = Date(timeIntervalSince1970: 1_800_000_000 + Double(version))
        if previous.fields != item.fields {
            item.history.insert(
                ItemHistoryEntry(replacedAt: item.modifiedAt, version: previous.version, fields: previous.fields), at: 0
            )
        }
        // The line nonce is drawn as the vault draws it, from a seed so that the test is the same on every run.
        var generator = SeededGenerator(seed: version ^ 0x4E0C_E5EE_D000_0000)
        var work = MergeWork()
        let edited = ItemMerge.stamped(
            item, previous: previous, previousOrigin: origin(previous),
            revision: Revision(version: version, device: device), using: &generator, work: &work)
        return (edited, work)
    }

    /// The row an item was read from. Who wrote it matters only for an item without sync metadata.
    static func origin(_ item: Item) -> Revision {
        Revision(version: item.version, device: insider)
    }

    static func merge(_ a: Item, _ b: Item) -> Item {
        ItemMerge.merge(a, origin: origin(a), b, origin: origin(b))
    }

    /// Whether `item.notes`, the text a person reads and edits, is its visible lines in document order, byte for
    /// byte (docs/10-sync-correctness.md §2). The lines are joined, not `item.notes` split: a hostile line's text may
    /// be empty or hold a U+000A, and `NoteText.join` keeps two texts of one ID as one line holding one.
    static func notesShowLines(_ item: Item) -> Bool {
        let lines = NoteText.ordered(item.noteLines).filter { !$0.removed }.map { Array($0.text.utf8) }
        return Array(item.notes.utf8) == Array(lines.joined(separator: [0x0A]))
    }

    static func stamp(_ version: UInt64, _ device: UUID, seen: [UUID: UInt64] = [:]) -> GroupStamp {
        GroupStamp(revision: Revision(version: version, device: device), seen: VersionVector(seen))
    }

    /// Every field value an item holds anywhere a person can get it back from.
    static func fieldValues(_ item: Item) -> Set<String> {
        var values = Set(item.fields.map(\.value) + item.history.flatMap(\.fields).map(\.value))
        for conflict in Array(item.conflicts.values.joined()) + item.retainedValues {
            if case .field(let field?) = conflict.value { values.insert(field.value) }
        }
        return values
    }

    // MARK: - Counted work

    /// `merge`, and the work it did (`MergeWork`). The cost of a merge is asserted with these counts, never with a
    /// clock: a time limit measured how busy the machine was as much as the merge, failing a correct merge under load
    /// and passing a regressed one on an idle machine. Each cost test checks the counts against a stated function of
    /// the input and against the counts on an input twice the size, so a step that grows faster than it may fails on
    /// every machine, every run. The counts are exact functions of the input — none depends on the order a set iterates
    /// in (`countsDoNotDependOnHashOrder`, `coverageOrderIsCanonical`) — so the inputs need only be large enough to
    /// tell the growth rates apart: the counted checks run on records an eighth of the payload limit's size and twice
    /// that (`costScales`), and the payload limit itself in one merge per record, checked for what it keeps. The counts
    /// see only charged work: `countedWorkHasNoBypass` holds the plumbing (who makes a counter, who passes it on), not
    /// the charging, so a self-contained helper that charges nothing is invisible to both, and a review of a new step
    /// asks what it charges (docs/10-sync-correctness.md §6).
    static func countedMerge(_ a: Item, _ b: Item) -> (merged: Item, work: MergeWork) {
        var work = MergeWork()
        let merged = ItemMerge.merge(a, origin: origin(a), b, origin: origin(b), work: &work)
        return (merged, work)
    }

    /// A resolution of `group` choosing the value shown, written by the honest device, and the work it did.
    static func countedResolve(_ item: Item, _ group: ItemGroup, at version: UInt64) -> (
        resolved: Item, work: MergeWork
    ) {
        var work = MergeWork()
        let resolved = ItemMerge.resolve(
            item, group: group, choosing: item.value(of: group)!, origin: origin(item),
            revision: Revision(version: version, device: honest), work: &work)
        return (resolved, work)
    }

    /// A permanent deletion of `item` by a device that had seen none of it, applied to it, and the work it did: the
    /// item is kept, trashed, which writes two values into registers the record may have filled.
    static func countedSettle(_ item: Item) -> (settlement: ItemMerge.Settlement, work: MergeWork) {
        var work = MergeWork()
        let erasure = ItemErasure(
            seen: VersionVector([other: 1]), row: item.version, device: other, date: Date(timeIntervalSince1970: 0))
        let settlement = ItemMerge.settle(item, origin: origin(item), against: ItemErasures([erasure]), work: &work)
        return (settlement, work)
    }

    /// What the payload-limit sizes of a cost test's records are divided by for its counted checks: an eighth, which
    /// is large enough for a pairwise or `n²` step to outgrow every linear one and small enough that the doubled
    /// records stay quick (a record twice the payload limit, merged pairwise, took minutes in a debug build). The
    /// nightly run (`WATCHWORD_LONG_TESTS`) also runs them at the payload limit and twice it.
    static var costScales: [Int] { TestEnvironment.isLongRun ? [8, 1] : [8] }

    /// Whether a count grew as a linear or `n log n` step may when its input doubled: at most two and a half times.
    static func growsLinearly(_ count: Int, doubled: Int) -> Bool {
        count > 0 && 2 * doubled <= 5 * count
    }

    /// Whether a count grew as a pairwise step may when its input doubled: at most four and a half times.
    static func growsPairwise(_ count: Int, doubled: Int) -> Bool {
        count > 0 && 2 * doubled <= 9 * count
    }

    /// Checks every count of `work` that a doubled input may grow linearly against `doubled`'s, and the read's
    /// coverage checks against a pairwise growth: the counts that are zero for both (no notes, no checks) are not
    /// asked to grow.
    static func expectGrowth(
        _ work: MergeWork, _ doubled: MergeWork, _ comment: String, sourceLocation: SourceLocation = #_sourceLocation
    ) {
        let linear: [(String, KeyPath<MergeWork, Int>)] = [
            ("line steps", \.lineSteps), ("join comparisons", \.joinComparisons), ("entries packed", \.packedEntries),
            ("value steps", \.valueSteps),
        ]
        for (name, count) in linear where work[keyPath: count] > 0 || doubled[keyPath: count] > 0 {
            #expect(
                growsLinearly(work[keyPath: count], doubled: doubled[keyPath: count]),
                "\(comment): \(work[keyPath: count]) \(name), then \(doubled[keyPath: count]) for twice the input",
                sourceLocation: sourceLocation)
        }
        if work.readComparisons > 0 || doubled.readComparisons > 0 {
            #expect(
                growsPairwise(work.readComparisons, doubled: doubled.readComparisons),
                "\(comment): \(work.readComparisons) read comparisons, then \(doubled.readComparisons) doubled",
                sourceLocation: sourceLocation)
        }
    }

    /// What ordering, joining, reading, editing and writing the note lines of `items` may cost
    /// (`NoteText.ordered(_:work:)` and the rest), for an operation that orders them `orderings` times: a merge reads
    /// each item and orders the union (three), an edit reads the item and orders it before and after (three). One
    /// ordering of `n` lines costs at most `n·(2⌈log2 n⌉ + 4)`, and joining copies of one ID a step per copy and per
    /// piece of text and the sort of the `p` pieces; reading takes three passes over the lines, writing one, and an
    /// edit five more over the old and new lines (`edit`, `commonLines`). `n` counts both the lines an item holds and
    /// the lines of its text, so the edited text is in it. So `k·(2·sorting(n) + 5n + p + sorting(p)) + 9n`, and an
    /// edit's table of `cells`: `n log n`, never pairwise.
    static func lineBound(_ items: [Item], orderings: Int = 3, cells: Int = 0) -> Int {
        let lines = items.flatMap(\.noteLines)
        let n = lines.count + items.reduce(0) { $0 + NoteText.lines(of: $1.notes).count }
        let p = lines.reduce(0) { $0 + $1.text.utf8.reduce(1) { $0 + ($1 == UInt8(ascii: "\n") ? 1 : 0) } }
        return orderings * (2 * MergeWork.sorting(n) + 5 * n + p + MergeWork.sorting(p)) + 9 * n + cells
    }

    /// The table an edit from `previous`'s notes to `edited`'s may fill (`NoteText.commonLines`): only when the lines
    /// that changed, `o` old by `m` new at most, make four million cells or fewer.
    static func cellBound(_ previous: Item, _ edited: Item) -> Int {
        let (o, m) = (NoteText.lines(of: previous.notes).count, NoteText.lines(of: edited.notes).count)
        return min((o + 1) * (m + 1), 4_000_000 + o + m + 1)
    }

    /// Per group, the distinct vectors of an item's stamps, at most the record's version: what the merge compares.
    static func vectors(_ item: Item) -> [ItemGroup: Set<VersionVector>] {
        var result: [ItemGroup: Set<VersionVector>] = [:]
        for (group, stamp) in item.revisions { result[group, default: []].insert(stamp.clamped(to: item.version).seen) }
        for (group, values) in item.conflicts {
            for value in values { result[group, default: []].insert(value.stamp.clamped(to: item.version).seen) }
        }
        return result
    }

    /// Reading checks each pair of distinct vectors of a group at most once (`ItemState.maximal`): `x·(x−1)/2` for a
    /// group of `x`. Pairwise by design (the values nothing supersedes, in three or more dimensions); the payload limit
    /// (SEC9) bounds the number of values. A deletion applied to an item checks its two values against each register
    /// it writes to again (`settle`): one more vector in each, which the `+ 1` allows.
    static func readComparisonBound(_ items: [Item]) -> Int {
        // Typed steps: Swift 6.1 (Xcode 16.4, no longer supported) could not type-check this as one closure chain.
        var bound = 0
        for item in items {
            for group in vectors(item).values {
                let count: Int = group.count
                bound += (count + 1) * count / 2
            }
        }
        return bound
    }

    /// Joining checks each pair of distinct vectors of a group, one from each read, at most once, the lighter against
    /// the heavier (`ItemState.joined`): at most `x·y` for groups of `x` and `y` distinct vectors.
    static func joinComparisonBound(_ a: Item, _ b: Item) -> Int {
        let (inA, inB) = (vectors(a), vectors(b))
        var bound = 0
        for (group, vectors) in inA {
            let other: Int = inB[group]?.count ?? 0
            bound += vectors.count * other
        }
        return bound
    }

    /// Each distinct vector laid out, its entries numbered and sorted, once when its item is read and once when two
    /// are joined: twice `e + sorting(e)` for each distinct vector of `e` entries of the items.
    static func packingBound(_ items: [Item]) -> Int {
        var bound = 0
        for item in items {
            for vector in vectors(item).values.joined() {
                let entries: Int = vector.entries.count
                bound += entries + MergeWork.sorting(entries)
            }
        }
        return 2 * bound
    }

    /// A check walks at most the entries of both vectors (`ItemState.Packed.isStrictlyCovered`): every check, times
    /// twice the longest vector of the items.
    static func walkBound(_ work: MergeWork, _ items: [Item]) -> Int {
        var longest = 0
        for item in items {
            for vector in vectors(item).values.joined() { longest = max(longest, vector.entries.count) }
        }
        return (work.readComparisons + work.joinComparisons) * 2 * longest
    }

    /// What an item holds, as the merge reads it: a step for each group value, field, stamp, conflict, retained value,
    /// discard, field-order ID, history entry and writer, and one for each entry of every vector (stamps, discards,
    /// the clock).
    static func size(_ item: Item) -> Int {
        func vector(_ vector: VersionVector) -> Int { 1 + vector.entries.count }
        var size = ItemGroup.attributes.count + item.fields.count + (item.fieldOrder?.count ?? 0) + vector(item.clock)
        size += item.revisions.values.reduce(0) { $0 + 1 + vector($1.seen) }
        size += item.conflicts.values.joined().reduce(0) { $0 + 1 + vector($1.stamp.seen) }
        size += item.retainedValues.reduce(0) { $0 + 1 + vector($1.stamp.seen) }
        size += item.discards.values.joined().reduce(0) { $0 + 1 + vector($1.seen) }
        size += item.history.reduce(0) { $0 + 1 + $1.writtenBy.count }
        return size
    }

    /// What reading, joining, editing, resolving and writing `items` may cost apart from their note lines and
    /// coverage checks (`MergeWork.valueSteps`): each part of an item is charged at most six times — read, clamped,
    /// unioned into the clock, joined, arranged and written — and each sort `sorting(n)` (in all, no more than six
    /// sorts of everything). So `6·(S + sorting(S))` for `S` the items' size: linear in the payload, up to sorting.
    static func valueBound(_ items: [Item]) -> Int {
        let size = items.reduce(0) { $0 + Self.size($1) }
        return 6 * (size + MergeWork.sorting(size))
    }

    /// Checks every count of `work` against its bound, for an operation on `items` (its inputs and its result).
    static func expectWithinBounds(
        _ work: MergeWork, _ items: [Item], lineBound lines: Int? = nil, _ comment: String,
        sourceLocation: SourceLocation = #_sourceLocation
    ) {
        let (a, b) = (items[0], items.count > 1 ? items[1] : items[0])
        let checks: [(String, Int, Int)] = [
            ("read comparisons", work.readComparisons, readComparisonBound(items)),
            ("join comparisons", work.joinComparisons, joinComparisonBound(a, b)),
            ("entries packed", work.packedEntries, packingBound(items)),
            ("entries walked", work.entriesWalked, walkBound(work, items)),
            ("value steps", work.valueSteps, valueBound(items)),
            ("line steps", work.lineSteps, lines ?? lineBound(items)),
        ]
        for (name, count, bound) in checks {
            #expect(count <= bound, "\(comment): \(count) \(name), at most \(bound)", sourceLocation: sourceLocation)
        }
    }

    /// Threat: none from a record itself; this guards the guard. The bounds on counted work stand for what the
    /// insider's record (A4, any payload within the limit) costs only if the merge's steps charge the counter they are
    /// given. A step that called an uncounted copy of itself, or an entry point that makes and discards its own
    /// counter, would do its work off the books: folding copies of one note line through such a copy brought back Y32's
    /// quadratic join with every count in bounds and every ratio linear (review of PR #31), and so would a function
    /// reference to an entry point (`let union = NoteText.merge`, `.map(NoteText.ordered)`: review of PR #31, round 2),
    /// and so would a counter other than the caller's — `.init()`, `MergeWork.init()` or a copy of the caller's counter
    /// charged in its place (round 3). So the module's sources are read, and three rules are held (`SourceScan.check`):
    /// a `MergeWork` is made only in a public or package declaration (an entry point), spelt `MergeWork()`, and the
    /// type is named nowhere else but as the parameter `work: inout MergeWork` and in its charges; every declaration
    /// that takes `work: inout MergeWork` charges only that counter (`work` used only as `&work`, a count or a label,
    /// and every `work:` argument exactly `&work`); and it uses an entry point only in calls that pass the counter on,
    /// so that the call is the counted overload, or would not compile. This holds the plumbing, not the charging: a
    /// self-contained helper that does its work without charging it makes no counter and calls no entry point, and is
    /// invisible here and to the count bounds (docs/10-sync-correctness.md §6). `linesUnderOneID`'s lower bound on what
    /// joining the copies charges is the one guard against that for Y32's step.
    @Test("the merge's counters are made only at entry points, and every use of an entry point passes one on")
    func countedWorkHasNoBypass() throws {
        let sources = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("Sources/WatchwordSync")
        let names = try FileManager.default.contentsOfDirectory(atPath: sources.path).filter { $0.hasSuffix(".swift") }
        let files = try names.sorted().map {
            (name: $0, source: try String(contentsOf: sources.appendingPathComponent($0), encoding: .utf8))
        }
        let findings = SourceScan.check(files)
        for violation in findings.violations { Issue.record("\(violation)") }
        // The scan found what it is about, so a reading that stopped matching fails rather than passes.
        #expect(findings.counters > 0, "no counter found: the scan no longer reads the sources")
        let expectedCounted: Set = [
            "ItemState", "joined", "maximal", "item", "arranged", "shown", "retain", "coverage", "ordered", "merge",
            "join", "read", "edit", "initial", "commonLines", "stamped", "resolve", "settle", "sortedCanonically",
        ]
        #expect(expectedCounted.isSubset(of: findings.counted), "\(findings.counted)")
        let expectedEntryPoints: Set = [
            "ordered", "merge", "text", "initial", "read", "edit", "stamped", "resolve", "canonical", "effectiveClock",
            "isCovered", "settle", "attributedValues", "reattributed", "conflicts",
        ]
        #expect(expectedEntryPoints.isSubset(of: findings.entryPoints), "\(findings.entryPoints)")
    }

    /// A module of two entry points and their counted forms, as `NoteText` has them, with a counted `union` whose body
    /// is `union`, and a counted `ItemState.joined` whose body is `joined`.
    static func sourceFixture(union: String, joined: String) -> [(name: String, source: String)] {
        let noteText = """
            public enum NoteText {
                public static func merge(_ a: [NoteLine], _ b: [NoteLine]) -> [NoteLine] {
                    var work = MergeWork()
                    return merge(a, b, work: &work)
                }

                static func merge(_ a: [NoteLine], _ b: [NoteLine], work: inout MergeWork) -> [NoteLine] {
                    ordered(a + b, work: &work)
                }

                public static func ordered(_ lines: [NoteLine]) -> [NoteLine] {
                    var work = MergeWork()
                    return ordered(lines, work: &work)
                }

                static func ordered(_ lines: [NoteLine], work: inout MergeWork) -> [NoteLine] {
                    work.lineSteps += lines.count
                    return lines.sorted { $0.id < $1.id }
                }
            }

            extension NoteText {
                static func union(_ lists: [[NoteLine]], work: inout MergeWork) -> [NoteLine] {
                    \(union)
                }
            }
            """
        let itemState = """
            struct ItemState {
                var lines: [NoteLine]

                func joined(_ other: ItemState, work: inout MergeWork) -> ItemState {
                    var result = self
                    \(joined)
                    return result
                }
            }
            """
        return [("NoteText.swift", noteText), ("ItemState.swift", itemState)]
    }

    /// Threat: as `countedWorkHasNoBypass`'s. A check that only ever passes shows nothing: these snippets are the
    /// bypasses it exists to refuse — a direct call of the uncounted entry point, the review's mutant M2 (a function
    /// reference to it, called later), the reference passed to `reduce` and `map`, qualified or bare, a counter
    /// made in an internal function, and every other counter a step could charge in place of its caller's (round 3: a
    /// new one spelt `.init()`, `MergeWork.init()` or `type(of: work).init()`; a copy, under another name, under the
    /// counter's own name or through `.self`; the counter handed to a helper under another label, or copied by a
    /// generic one) — and one that passes the counter on, which it must let through. A scanner that
    /// stopped seeing calls or references would pass the module's sources and fail here.
    @Test("the source check refuses every way of using an entry point without its counter, and passes the counted one")
    func sourceCheckFlagsBypasses() {
        let countedUnion = "lists.reduce([]) { merge($0, $1, work: &work) }"
        let countedJoin = "result.lines = NoteText.merge(lines, other.lines, work: &work)"
        let passing = SourceScan.check(Self.sourceFixture(union: countedUnion, joined: countedJoin))
        #expect(passing.violations.isEmpty, "\(passing.violations)")
        #expect(passing.counters == 2)
        #expect(passing.entryPoints == ["merge", "ordered"], "\(passing.entryPoints)")
        #expect(passing.counted == ["merge", "ordered", "union", "joined"], "\(passing.counted)")

        let bypasses: [(name: String, union: String, joined: String, flagged: String)] = [
            ("a direct call", countedUnion, "result.lines = NoteText.merge(lines, other.lines)", "joined uses merge("),
            (
                "M2, a reference called later", countedUnion,
                """
                let union: ([NoteLine], [NoteLine]) -> [NoteLine] = NoteText.merge
                if lines != other.lines { result.lines = union(lines, other.lines) }
                """,
                "joined uses a reference to merge"
            ),
            (
                "a qualified reference to reduce", countedUnion,
                "result.lines = [lines, other.lines].reduce([], NoteText.merge)", "joined uses a reference to merge"
            ),
            (
                "a qualified reference to map", countedUnion,
                "result.lines = [lines + other.lines].map(NoteText.ordered).last ?? []",
                "joined uses a reference to ordered"
            ),
            ("a bare reference", "lists.reduce([], merge)", countedJoin, "union uses a reference to merge"),
            (
                "a reference through Self", "lists.reduce([], Self.merge)", countedJoin,
                "union uses a reference to merge"
            ),
            (
                "a bare reference bound to a name", "let fold = merge\nreturn lists.reduce([], fold)", countedJoin,
                "union uses a reference to merge"
            ),
            (
                "a counter made in an internal function",
                "var counter = MergeWork()\nreturn lists.reduce([]) { merge($0, $1, work: &counter) }", countedJoin,
                "a MergeWork made in union"
            ),
            (
                "a counter made as .init() of a declared type",
                "var scratch: MergeWork = .init()\nreturn lists.reduce([]) { merge($0, $1, work: &scratch) }",
                countedJoin, "union names MergeWork"
            ),
            (
                "a counter made as MergeWork.init()",
                "var scratch = MergeWork.init()\nreturn lists.reduce([]) { merge($0, $1, work: &scratch) }",
                countedJoin, "union names MergeWork"
            ),
            (
                "a copy of the caller's counter",
                "var scratch = work\nreturn lists.reduce([]) { merge($0, $1, work: &scratch) }", countedJoin,
                "union uses its counter"
            ),
            (
                "a copy under the counter's own name",
                "var work = work\nreturn lists.reduce([]) { merge($0, $1, work: &work) }", countedJoin,
                "union uses its counter"
            ),
            (
                "a counter made from the counter's type",
                "var scratch = type(of: work).init()\nreturn lists.reduce([]) { merge($0, $1, work: &scratch) }",
                countedJoin, "union uses its counter"
            ),
            (
                "a copy through .self",
                "var scratch = work.self\nreturn lists.reduce([]) { merge($0, $1, work: &scratch) }", countedJoin,
                "union uses its counter"
            ),
            (
                "the counter handed to a helper under another label",
                """
                func fold(_ lists: [[NoteLine]], counter: inout MergeWork) -> [NoteLine] {
                    lists.reduce([]) { merge($0, $1, work: &counter) }
                }
                return fold(lists, counter: &work)
                """,
                countedJoin, "union names MergeWork"
            ),
            (
                "a generic helper that copies the counter",
                """
                func scratch<T>(_ value: inout T, _ body: (inout T) -> [NoteLine]) -> [NoteLine] {
                    var copy = value
                    return body(&copy)
                }
                return scratch(&work) { counter in lists.reduce([]) { merge($0, $1, work: &counter) } }
                """,
                countedJoin, "union passes work: &counter"
            ),
        ]
        for bypass in bypasses {
            let findings = SourceScan.check(Self.sourceFixture(union: bypass.union, joined: bypass.joined))
            #expect(
                findings.violations.contains { $0.contains(bypass.flagged) },
                "\(bypass.name): \(findings.violations)")
        }
    }

    /// Three devices whose identifiers sort `a`, `b`, `c` by their first eight bytes and `c`, `b`, `a` by their last
    /// eight, so an order that read the halves the wrong way round is seen.
    static let tieDevices = (
        a: UUID(uuidString: "A0000000-0000-4000-8000-00000000000C")!,
        b: UUID(uuidString: "B0000000-0000-4000-8000-00000000000B")!,
        c: UUID(uuidString: "C0000000-0000-4000-8000-00000000000A")!
    )

    /// A title written by `device` at `version`, having seen `seen`: one value per vector.
    static func tieValue(_ version: UInt64, _ device: UUID, seen: [UUID: UInt64]) -> ConflictingValue {
        ConflictingValue(stamp: stamp(version, device, seen: seen), value: .title("\(device) \(version)"))
    }

    /// Threat: none from a record by itself; this guards the guard, as `countedWorkHasNoBypass` does. The cost tests
    /// hold counts to exact equalities and ratios, which stand only if every count is a function of the record. The
    /// coverage checks stop at the first vector found to cover, so a count depended on which of two vectors of equal
    /// weight a set happened to give first: {a:2, b:1} and {a:1, c:2} weigh three, {a:1, b:1} two and only the first
    /// covers it, and reading them cost two checks in one run and three in another (review of PR #31, round 3). An
    /// insider's record with such ties (A4, any payload within the limit) would make a cost test pass or fail by the
    /// run, the flake a clock had. The same values are read here from sets built in every order and at several
    /// capacities, each kept alive so that the next set's storage, and with it its hash seed, differs; every count
    /// must be the same, and the one the canonical order gives: vectors are tried by weight, then by their
    /// `CanonicalWriter` bytes, {a:1, c:2} before {a:2, b:1}, so the lightest is checked against both (three checks,
    /// each walking two entries of it). The join of the lightest with the other two is counted the same way.
    @Test("the coverage checks count the same whatever order a set gives the values in")
    func countsDoNotDependOnHashOrder() {
        let (a, b, c) = Self.tieDevices
        let heavy = [Self.tieValue(2, a, seen: [a: 2, b: 1]), Self.tieValue(2, c, seen: [a: 1, c: 2])]
        let light = Self.tieValue(1, b, seen: [a: 1, b: 1])
        let values = heavy + [light]
        let orders = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]].map { $0.map { values[$0] } }
        var kept: [Set<VersionVector>] = []
        var readCounts: Set<[Int]> = []
        var joinCounts: Set<[Int]> = []
        for round in 0..<32 {
            for (index, order) in orders.enumerated() {
                var candidates = Set<ConflictingValue>(minimumCapacity: [0, 4, 16, 64][(round + index) % 4])
                for value in order { candidates.insert(value) }
                var work = MergeWork()
                let maximal = ItemState.maximal(candidates, work: &work)
                #expect(Set(maximal) == Set(heavy), "round \(round), order \(index)")
                readCounts.insert([work.readComparisons, work.entriesWalked, work.packedEntries, work.valueSteps])

                let others = order.filter { $0 != light }
                var joinWork = MergeWork()
                let joined = ItemState.joined([light], others, work: &joinWork)
                #expect(Set(joined) == Set(heavy), "round \(round), order \(index)")
                joinCounts.insert([
                    joinWork.joinComparisons, joinWork.entriesWalked, joinWork.packedEntries, joinWork.valueSteps,
                ])
                // Holds storage the merge's own sets were in, so the next ones are laid out elsewhere.
                kept.append(Set(order.map(\.stamp.seen)))
                kept.append(Set(others.map(\.stamp.seen)))
            }
        }
        #expect(kept.count == 32 * orders.count * 2)
        #expect(readCounts.count == 1, "read: \(readCounts)")
        #expect(readCounts.first?.prefix(2) == [3, 4], "read: \(readCounts)")
        #expect(joinCounts.count == 1, "join: \(joinCounts)")
        #expect(joinCounts.first?.prefix(2) == [2, 4], "join: \(joinCounts)")
    }

    /// Threat: as `countsDoNotDependOnHashOrder`'s. That test sees the order only through hashing, which a run need
    /// not vary; this one hands `ItemState.heaviestFirst` the same vectors in many orders, with no set between, and
    /// holds the result to an order written from `CanonicalWriter` itself: heaviest first, then by the vectors' bytes.
    /// Among the vectors of weight three are two naming the same devices with different counts, one of one entry and
    /// one of three, so an order that compared only devices, or only lengths, is seen.
    @Test("vectors are tried heaviest first, then in CanonicalWriter byte order, whatever order they come in")
    func coverageOrderIsCanonical() {
        let (a, b, c) = Self.tieDevices
        let vectors = [
            [a: 2, b: 1], [a: 1, b: 2], [a: 1, c: 2], [b: 3], [a: 1, b: 1, c: 1], [a: 1, b: 1], [c: 2], [a: 5],
        ].map { VersionVector($0) }
        func weight(_ vector: VersionVector) -> UInt64 { vector.entries.values.reduce(0, +) }
        func bytes(_ vector: VersionVector) -> [UInt8] {
            var writer = CanonicalWriter()
            writer.append(vector)
            return writer.bytes
        }
        let expected = vectors.sorted { x, y in
            weight(x) != weight(y) ? weight(x) > weight(y) : bytes(x).lexicographicallyPrecedes(bytes(y))
        }
        #expect(expected.count == Set(expected).count)
        var generator = SeededGenerator(seed: 0x7E5_0DE5)
        let inputs = [vectors, vectors.reversed()] + (0..<200).map { _ in vectors.shuffled(using: &generator) }
        for input in inputs {
            var packing = ItemState.Packing()
            let order = ItemState.heaviestFirst(input, packing: &packing).map(\.vector)
            #expect(order == expected, "from \(input)")
        }
    }

    // MARK: - Counters

    /// Threat: the insider writes stamps, a clock and line IDs whose counts are far above the record's own version —
    /// up to `UInt64.max` — so that arithmetic on them traps, or so that its values claim to have seen every write any
    /// device will ever make: nothing an honest device writes afterwards could then supersede them, and the insider's
    /// value would sit in the item as a conflict no edit or resolution can clear.
    @Test("counts above the record's version are read as the record's version: no trap, and later edits supersede")
    func absurdCounters() {
        let base = Self.base()
        var hostile = Self.edit(base, by: Self.insider, at: 2) { $0.title = "Planted" }
        let everything = Dictionary(
            uniqueKeysWithValues: [Self.honest, Self.other, Self.insider].map { ($0, UInt64.max) })
        hostile.clock = VersionVector(everything)
        hostile.revisions[.title] = Self.stamp(.max, Self.honest, seen: everything)
        hostile.revisions[.fieldOrder] = Self.stamp(.max, Self.insider, seen: everything)
        hostile.conflicts[.archived] = [
            ConflictingValue(stamp: Self.stamp(.max - 1, Self.other, seen: everything), value: .archived(true))
        ]
        hostile.retainedValues = [
            ConflictingValue(stamp: Self.stamp(.max, Self.insider, seen: everything), value: .title("Kept"))
        ]
        hostile.discards[.title] = [ItemDiscard(revision: nil, seen: VersionVector(everything))]
        hostile.noteLines.append(
            NoteLine(
                id: NoteLine.ID(revision: Revision(version: .max, device: Self.honest), index: .max),
                after: NoteLine.ID(revision: Revision(version: .max, device: Self.other), index: .max),
                text: "planted line"))

        let read = ItemMerge.canonical(hostile, origin: Self.origin(hostile))
        #expect(read.clock.entries.values.allSatisfy { $0 <= 2 })
        #expect(
            read.revisions.values.allSatisfy {
                $0.revision.version <= 2 && $0.seen.entries.values.allSatisfy { $0 <= 2 }
            })
        #expect(read.noteLines.allSatisfy { $0.id.revision.version <= 2 && ($0.after?.revision.version ?? 0) <= 2 })
        #expect(ItemMerge.canonical(read, origin: Self.origin(read)) == read)

        // The honest device merges it, then renames the item and archives it: both supersede the insider's claims.
        let concurrent = Self.edit(base, by: Self.honest, at: 2) { $0.fields[1].value = "changed-meanwhile" }
        let merged = ItemMerge.written(Self.merge(concurrent, hostile), as: Revision(version: 3, device: Self.honest))
        #expect(merged.field(.password)?.value == "changed-meanwhile")
        let edited = Self.edit(merged, by: Self.honest, at: 4) {
            $0.title = "Renamed after"
            $0.archived = false
        }
        let everywhere = Self.merge(edited, hostile)
        #expect(everywhere == edited, "the insider's version adds nothing to one written after seeing it")
        #expect(everywhere.title == "Renamed after" && !everywhere.hasConflicts)
        // And the next edit's lines do not land on the planted line.
        let noted = Self.edit(edited, by: Self.honest, at: 5) { $0.notes += "\nmy recovery phrase" }
        #expect(noted.notes.hasSuffix("my recovery phrase") && noted.notes.contains("planted line"))
    }

    /// Threat: the insider knows the honest device's ID and the vault's version, so it knows the revision the honest
    /// device's *next* edit will carry. It publishes note lines — marked removed, which wins a join — under the line
    /// IDs that revision would use, in a record at or above that version (the engine lets a version jump by 2^20), so
    /// that clamping to the record's version does not touch them. If the person types into the notes before their
    /// device has merged that record, the new lines would take exactly the planted IDs and merge into removed lines:
    /// what they typed gone from every device, with no conflict and no trace (review finding Y21, and Y33 for the
    /// offline case the first fix missed).
    ///
    /// A line ID carries a nonce drawn for the edit, so the insider cannot name a line it has not seen. Here it plants
    /// under nonce zero and a thousand guesses.
    @Test("removed lines planted under the IDs of a device's next edits do not erase what the person types")
    func plantedLineIDs() {
        let base = Self.base(notes: "one")
        var hostile = Self.edit(base, by: Self.insider, at: 3) { $0.archived = true }
        for version in UInt64(2)...4 {
            for index in UInt32(0)..<4 {
                for nonce in [UInt64(0), 1, .max] + (0..<1_000).map({ UInt64($0) &* 0x9E37_79B9_7F4A_7C15 }) {
                    hostile.noteLines.append(
                        NoteLine(
                            id: NoteLine.ID(
                                revision: Revision(version: version, device: Self.honest), index: index, nonce: nonce),
                            after: hostile.noteLines[0].id, text: "", removed: true))
                }
            }
        }
        // The victim typed before seeing the insider's record, at exactly the revision the insider aimed at.
        let offline = Self.edit(base, by: Self.honest, at: 2) {
            $0.notes = "one\nmy recovery phrase\nand a second line"
        }
        #expect(offline.noteLines.contains { $0.id.revision == Revision(version: 2, device: Self.honest) })
        for merged in [Self.merge(offline, hostile), Self.merge(hostile, offline)] {
            #expect(merged.notes == "one\nmy recovery phrase\nand a second line")
        }
        // The same at the insider's own version, and after merging its record: the next edits keep what is typed.
        let level = Self.edit(base, by: Self.honest, at: 3) { $0.notes = "one\nmy recovery phrase" }
        #expect(Self.merge(level, hostile).notes == "one\nmy recovery phrase")
        let seen = ItemMerge.written(Self.merge(offline, hostile), as: Revision(version: 4, device: Self.honest))
        let after = Self.edit(seen, by: Self.honest, at: 5) { $0.notes += "\nand a third" }
        #expect(after.notes.hasSuffix("and a second line\nand a third"))
        #expect(Self.merge(after, hostile).notes == after.notes)
        // What the insider may do, as any writer may: remove a line it has seen, by the ID it now knows.
        var removal = Self.edit(offline, by: Self.insider, at: 6) { $0.notes = "one\nand a second line" }
        removal.notes = NoteText.text(removal.noteLines)
        #expect(Self.merge(offline, removal).notes == "one\nand a second line")
    }

    // MARK: - Structure

    /// Threat: the insider writes note lines that no honest edit could: anchors that form a cycle or point at
    /// nothing, a line anchored on itself, one ID given several times with different texts and anchors, and a chain
    /// thousands deep — to make ordering loop or recurse without end, to make two devices order the same lines
    /// differently, or to have an honest line dropped as a "duplicate", or to make reading or editing the notes cost
    /// more than `n log n` in the lines. The work of the merge, of an edit of one line and of an edit that rewrites
    /// every line is counted (`MergeWork`) against stated bounds and against a chain twice as deep, not timed.
    @Test("cyclic, dangling and repeated note lines are ordered the same everywhere, and none is dropped")
    func noteLineStructure() {
        let base = Self.base()
        let lines = Self.structuredLines(base, depth: 5_000)
        var hostile = Self.edit(base, by: Self.insider, at: 2) { $0.archived = true }
        hostile.noteLines = lines

        let forwards = NoteText.ordered(lines)
        #expect(NoteText.ordered(lines.reversed()) == forwards && NoteText.ordered(forwards) == forwards)
        #expect(Set(forwards.map(\.id)).count == forwards.count && forwards.count == Set(lines.map(\.id)).count)
        let honest = Self.edit(base, by: Self.honest, at: 2) { $0.notes += "\nfourth" }
        let (merged, work) = Self.countedMerge(honest, hostile)
        #expect(merged == Self.merge(hostile, honest))
        #expect(Self.merge(merged, hostile) == merged && Self.merge(merged, honest) == merged)
        let text = NoteText.lines(of: merged.notes)
        for expected in [
            "first", "second", "third", "fourth", "cycle a", "cycle b", "anchored on itself", "anchored on nothing",
            "one ID, first text", "one ID, second text", "not what was written", "deep 5009",
        ] {
            #expect(text.contains(expected), "\(expected) is missing")
        }
        // The item is still editable, and the edit keeps everything else.
        func fourth(_ item: inout Item) { item.notes = item.notes.replacingOccurrences(of: "fourth", with: "4th") }
        let (edited, editWork) = Self.countedEdit(merged, by: Self.honest, at: 4, fourth)
        #expect(NoteText.lines(of: edited.notes).count == text.count && edited.notes.contains("4th"))
        // Every line rewritten: too many changed lines to compare, so all are replaced, none kept.
        func rewrite(_ item: inout Item) {
            item.notes = NoteText.lines(of: item.notes).map { $0 + "!" }.joined(separator: "\n")
        }
        let (rewritten, rewriteWork) = Self.countedEdit(merged, by: Self.honest, at: 4, rewrite)
        #expect(NoteText.lines(of: rewritten.notes).allSatisfy { $0.hasSuffix("!") })

        // What each cost, against its bound and against a chain twice as deep.
        var deeper = hostile
        deeper.noteLines = Self.structuredLines(base, depth: 10_000)
        let doubled = Self.countedMerge(honest, deeper)
        let doubledEdit = Self.countedEdit(doubled.merged, by: Self.honest, at: 4, fourth)
        let doubledRewrite = Self.countedEdit(doubled.merged, by: Self.honest, at: 4, rewrite)
        Self.expectWithinBounds(work, [honest, hostile], "merge")
        Self.expectWithinBounds(doubled.work, [honest, deeper], "merge, doubled")
        Self.expectGrowth(work, doubled.work, "merge")
        func expectEdit(
            _ name: String, _ edit: (edited: Item, work: MergeWork), doubled edit2: (edited: Item, work: MergeWork)
        ) {
            let cells = Self.cellBound(merged, edit.edited)
            let lines = Self.lineBound([merged, edit.edited], cells: cells)
            Self.expectWithinBounds(edit.work, [merged, edit.edited], lineBound: lines, name)
            let doubledCells = Self.cellBound(doubled.merged, edit2.edited)
            let doubledLines = Self.lineBound([doubled.merged, edit2.edited], cells: doubledCells)
            Self.expectWithinBounds(
                edit2.work, [doubled.merged, edit2.edited], lineBound: doubledLines, "\(name), doubled")
            Self.expectGrowth(edit.work, edit2.work, name)
        }
        expectEdit("edit", (edited, editWork), doubled: doubledEdit)
        expectEdit("rewrite", (rewritten, rewriteWork), doubled: doubledRewrite)
    }

    /// The hostile note lines of `noteLineStructure`, with a chain `depth` lines deep.
    static func structuredLines(_ base: Item, depth: UInt32) -> [NoteLine] {
        func id(_ version: UInt64, _ index: UInt32) -> NoteLine.ID {
            NoteLine.ID(revision: Revision(version: version, device: Self.insider), index: index)
        }
        var lines = base.noteLines
        lines += [
            NoteLine(id: id(2, 0), after: id(2, 1), text: "cycle a"),
            NoteLine(id: id(2, 1), after: id(2, 0), text: "cycle b"),
            NoteLine(id: id(2, 2), after: id(2, 2), text: "anchored on itself"),
            NoteLine(id: id(2, 3), after: id(9, 9), text: "anchored on nothing"),
            NoteLine(id: id(2, 4), after: nil, text: "one ID, first text"),
            NoteLine(id: id(2, 4), after: base.noteLines[0].id, text: "one ID, second text"),
            // An honest line's ID, reused with another text.
            NoteLine(id: base.noteLines[1].id, after: base.noteLines[2].id, text: "not what was written"),
        ]
        var previous = id(2, 4)
        for index in UInt32(10)..<(10 + depth) {
            lines.append(NoteLine(id: id(2, index), after: previous, text: "deep \(index)"))
            previous = id(2, index)
        }
        return lines
    }

    /// Threat: the insider files values where they do not belong — a title among the conflicts of a group it made up,
    /// one field's contents under another field's group, a removal under an attribute, an arrangement of the fields as
    /// a "conflict", a second spelling of a field's group. Applying a value by its type rather than by the group it is
    /// filed under put the planted title in place of the honest one *under the honest device's stamp*, so the next
    /// merge kept it as that device's own write (review finding Y20).
    @Test("values filed under groups they do not belong to are not read")
    func valuesUnderTheWrongGroup() {
        let base = Self.base()
        let honest = Self.edit(base, by: Self.honest, at: 2) { $0.title = "Honest rename" }
        var hostile = Self.edit(base, by: Self.insider, at: 2) { $0.archived = true }
        let stamp = Self.stamp(2, Self.insider, seen: [Self.honest: 1, Self.insider: 2])
        let planted = Field(id: Self.password, kind: .password, label: "Password", value: "planted-password")
        hostile.conflicts = [
            ItemGroup(rawValue: "zzz"): [ConflictingValue(stamp: stamp, value: .title("Planted"))],
            .tags: [ConflictingValue(stamp: stamp, value: .title("Planted"))],
            .field(Self.username): [ConflictingValue(stamp: stamp, value: .field(planted))],
            .title: [ConflictingValue(stamp: stamp, value: .field(nil))],
            .fieldOrder: [ConflictingValue(stamp: stamp, value: .fieldOrder([]))],
            ItemGroup(rawValue: "field." + Self.password.uuidString.lowercased()): [
                ConflictingValue(stamp: stamp, value: .field(planted))
            ],
        ]
        hostile.revisions[ItemGroup(rawValue: "nonsense")] = stamp
        hostile.retainedValues = [ConflictingValue(stamp: stamp, value: .field(nil))]
        hostile.discards[ItemGroup(rawValue: "zzz")] = [
            ItemDiscard(revision: nil, seen: VersionVector([Self.honest: 2]))
        ]

        for merged in [Self.merge(honest, hostile), Self.merge(hostile, honest)] {
            #expect(merged.title == "Honest rename")
            #expect(merged.revisions[.title]?.revision == Revision(version: 2, device: Self.honest))
            #expect(merged.field(.password)?.value == "honest-password" && merged.field(.username)?.value == "pat")
            #expect(merged.archived, "what the insider did write as itself is merged")
            #expect(merged.conflicts.isEmpty && merged.retainedValues.isEmpty && merged.discards.isEmpty)
            #expect(merged.revisions.keys.allSatisfy { $0.isKnown })
            #expect(!Self.fieldValues(merged).contains("planted-password"))
        }
    }

    /// Threat: the insider repeats identifiers — one field ID twice in `fields`, one device twice in a version vector
    /// under two spellings, one stamp on two values, two stamps each claiming to have seen the other — where the
    /// reader keeps "the first" or "the last" in an order that differs from run to run, so two devices (or one device
    /// twice) read different items from the same bytes; or where two values each superseded by the other both vanish.
    @Test("repeated identifiers are read one way, and values that claim to supersede each other are both kept")
    func repeatedIdentifiers() throws {
        let base = Self.base()
        var hostile = Self.edit(base, by: Self.insider, at: 2) { $0.archived = true }
        hostile.fields.append(Field(id: Self.password, kind: .password, label: "Password", value: "second-copy"))
        hostile.fieldOrder = [Self.password, Self.password, Self.username, Self.password]
        // Each claims the other's revision; neither has seen more than the other.
        let mutual: [UUID: UInt64] = [Self.honest: 2, Self.other: 2, Self.insider: 2]
        hostile.revisions[.title] = Self.stamp(2, Self.other, seen: mutual)
        hostile.title = "One"
        hostile.conflicts[.title] = [
            ConflictingValue(stamp: Self.stamp(2, Self.honest, seen: mutual), value: .title("Other")),
            ConflictingValue(stamp: Self.stamp(2, Self.honest, seen: mutual), value: .title("Other")),
            // One stamp, two values.
            ConflictingValue(stamp: Self.stamp(2, Self.other, seen: mutual), value: .title("One again")),
        ]
        let read = ItemMerge.canonical(hostile, origin: Self.origin(hostile))
        #expect(read.fields.map(\.id) == [Self.password, Self.username])
        #expect(read.field(.password)?.value == "honest-password", "the first of a repeated field")
        #expect(read.fieldOrder == [Self.password, Self.username])
        #expect(Set([read.title] + (read.conflicts[.title] ?? []).map { "\($0.value)" }).count == 3)
        #expect(
            Set(ItemMerge.conflicts(of: read)[.title]?.map(\.value) ?? []).union([.title(read.title)]) == [
                .title("One"), .title("Other"), .title("One again"),
            ])
        // Read again from its bytes, and merged with itself, it is the same item every time.
        let bytes = try JSONEncoder().encode(hostile)
        for _ in 0..<8 {
            let again = try JSONDecoder().decode(Item.self, from: bytes)
            #expect(ItemMerge.canonical(again, origin: Self.origin(again)) == read)
        }
        #expect(Self.merge(hostile, hostile) == read && Self.merge(read, hostile) == read)

        // One device under two spellings in a vector: the higher count, whichever comes first.
        let spelled = "{\"\(Self.honest.uuidString)\":3,\"\(Self.honest.uuidString.lowercased())\":7}"
        for _ in 0..<8 {
            #expect(try JSONDecoder().decode(VersionVector.self, from: Data(spelled.utf8)).entries == [Self.honest: 7])
        }
    }

    // MARK: - Size

    /// Threat: the insider fills a record to the payload limit with conflicting values — thousands of values of one
    /// group, none of which supersedes another; dozens whose vectors are each as long as the limit allows, incomparable
    /// or each covering the next; thousands under one vector; thousands beside thousands of discards — so that
    /// finding the values nothing supersedes, which compares values pairwise, or anything else the merge, an edit, a
    /// resolution or a deletion does with them, takes minutes on every device at every sync. The payload limit (SEC9)
    /// is the bound; within it each must stay quick (in an optimised build, about what decoding the payload costs:
    /// docs/10-sync-correctness.md §6). Quick is asserted as counted work (`MergeWork`), not time: at most one check
    /// per pair of distinct vectors of a group (values sharing a vector are one vector), each check walking at most
    /// both vectors, each vector laid out once per read and join, everything else a constant number of times per part
    /// of the item up to sorting; and on a record with twice the values (or twice the devices per vector) the checks
    /// grow as pairs do and everything else as the payload does. The counts are exact functions of the record, so
    /// they are taken on records an eighth of the payload limit's size and twice that (`costScales`; the nightly run
    /// adds the payload limit), where a pairwise or `n²` step already outgrows the linear ones; each record at the
    /// payload limit is merged once, for what the merge must keep.
    @Test("a record full of conflicting values merges quickly, and loses none of an honest device's")
    func enormousMetadata() throws {
        let base = Self.base()
        let honest = Self.edit(base, by: Self.honest, at: 2) { $0.fields[1].value = "changed-meanwhile" }
        let records: [(name: String, record: (Int) -> Item, count: Int)] = [
            ("wide", { Self.wide(base, values: $0) }, 3_600),
            ("deep", { Self.deep(base, devices: $0) }, 900),
            ("chain", { Self.chain(base, devices: $0) }, 900),
            ("one vector", { Self.sharingOneVector(base, values: $0) }, 2_800),
            ("discards", { Self.withDiscards(base, values: $0) }, 2_000),
        ]
        // At the payload limit: the merge keeps every value of the honest device's.
        for (name, record, count) in records {
            let hostile = record(count)
            let size = try ItemCodec.encode(hostile).count
            #expect(size > 700_000 && size <= 1 << 20, "\(name): close to the payload limit (\(size) bytes)")
            let merged = Self.merge(honest, hostile)
            #expect(merged.field(.password)?.value == "changed-meanwhile", "\(name)")
            #expect(
                Self.fieldValues(merged).isSuperset(of: ["pat", "changed-meanwhile", "honest-password"]), "\(name)")
        }

        for scale in Self.costScales {
            var counted: [String: (once: MergeWork, doubled: MergeWork)] = [:]
            for (name, record, count) in records {
                let (hostile, label) = (record(count / scale), "\(name), 1/\(scale)")
                let (merged, operations) = Self.operations(honest, hostile)
                let doubled = Self.operations(honest, record(2 * (count / scale))).operations
                for (operation, twice) in zip(operations, doubled) {
                    Self.expectWithinBounds(operation.work, operation.items, "\(label), \(operation.name)")
                    Self.expectWithinBounds(twice.work, twice.items, "\(label), \(operation.name), doubled")
                    Self.expectGrowth(operation.work, twice.work, "\(label), \(operation.name)")
                }
                counted[name] = (operations[0].work, doubled[0].work)

                // The laws, on the merge and resolution just counted: no further merge of the record's size.
                #expect(merged == Self.merge(hostile, honest), "\(label)")
                #expect(Self.merge(merged, hostile) == merged && Self.merge(merged, merged) == merged, "\(label)")
                #expect(merged.field(.password)?.value == "changed-meanwhile", "\(label)")
                // Still an item a person can edit and resolve.
                let resolved = operations[1].items[1]
                #expect(!resolved.hasConflicts, "\(label)")
                #expect(Self.merge(resolved, hostile) == resolved, "\(label): resolved for good")
            }

            // Twice the devices in every vector: the same checks, the layout grows with the vectors. Where the
            // vectors name the same devices (`chain`), each check that finds a value covered walks both to the end,
            // so the walk grows with the vectors, and no faster (the rest of the item's checks walk a fixed few
            // entries).
            for name in ["deep", "chain"] {
                let (once, doubled) = try #require(counted[name])
                #expect(doubled.readComparisons == once.readComparisons, "\(name), 1/\(scale)")
                #expect(doubled.joinComparisons == once.joinComparisons, "\(name), 1/\(scale)")
            }
            let (once, doubled) = try #require(counted["chain"])
            #expect(
                doubled.entriesWalked > once.entriesWalked
                    && Self.growsLinearly(once.entriesWalked, doubled: doubled.entriesWalked),
                "chain, 1/\(scale): \(once.entriesWalked) entries walked, then \(doubled.entriesWalked) doubled")
            // Twice the values under one vector: no more checks, and the layout as before (one vector is one vector).
            let shared = try #require(counted["one vector"])
            #expect(shared.doubled.readComparisons == shared.once.readComparisons)
            #expect(shared.doubled.joinComparisons == shared.once.joinComparisons)
            #expect(shared.doubled.packedEntries == shared.once.packedEntries)
        }
    }

    /// The merge of `honest` and `hostile`, and what four operations cost: the merge, then on its result a
    /// resolution and an edit of the group `hostile` filled and a deletion applied. Each comes with the items its
    /// bounds are stated over (its inputs, or its input and its result) and its counted work.
    static func operations(_ honest: Item, _ hostile: Item) -> (
        merged: Item, operations: [(name: String, items: [Item], work: MergeWork)]
    ) {
        let (merged, mergeWork) = countedMerge(honest, hostile)
        let group = hostileGroup(hostile)
        let (resolved, resolveWork) = countedResolve(merged, group, at: 9_001)
        let (edited, editWork) = countedEdit(merged, by: Self.honest, at: 9_001) { item in
            if group == .title {
                item.title = "edited"
            } else if group == .tags {
                item.tags = ["edited"]
            } else if let index = item.fields.firstIndex(where: { $0.id == group.fieldID }) {
                item.fields[index].value = "edited"
            }
        }
        let (settlement, settleWork) = countedSettle(merged)
        guard case .kept(let kept) = settlement else { preconditionFailure("a deletion that had seen nothing erased") }
        return (
            merged,
            [
                ("merge", [honest, hostile], mergeWork), ("resolve", [merged, resolved], resolveWork),
                ("edit", [merged, edited], editWork), ("delete", [merged, kept], settleWork),
            ]
        )
    }

    /// The group a hostile record filled: the one with the most conflicting values.
    static func hostileGroup(_ hostile: Item) -> ItemGroup {
        hostile.conflicts.max { $0.value.count < $1.value.count }!.key
    }

    static func device(_ n: Int) -> UUID {
        UUID(
            uuid: (
                0xDD, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, UInt8(n >> 16 & 0xFF), UInt8(n >> 8 & 0xFF),
                UInt8(n & 0xFF)
            ))
    }

    /// Thousands of values of one group whose vectors differ in weight and none of which covers another, so that
    /// each must be checked against all the heavier ones.
    static func wide(_ base: Item, values count: Int) -> Item {
        var wide = Self.edit(base, by: Self.insider, at: 9_000) { $0.archived = true }
        wide.conflicts[.tags] = (0..<count).map { n in
            ConflictingValue(
                stamp: Self.stamp(2, device(n), seen: [device(0): UInt64(n + 1), device(1): UInt64(2 * (count - n))]),
                value: .tags(["t\(n)"]))
        }
        return wide
    }

    /// Thousands of values of one group under one stamp, as one write that set them all would claim: one vector, so
    /// nothing to compare however many there are.
    static func sharingOneVector(_ base: Item, values count: Int) -> Item {
        var shared = Self.edit(base, by: Self.insider, at: 9_000) { $0.archived = true }
        let stamp = Self.stamp(2, Self.other, seen: [device(0): 1, device(1): 1, device(2): 1])
        shared.conflicts[.tags] = (0..<count).map { ConflictingValue(stamp: stamp, value: .tags(["t\($0)"])) }
        return shared
    }

    /// A few dozen values whose vectors name `devices` devices each, every one incomparable with the rest.
    static func deep(_ base: Item, devices: Int) -> Item {
        var deep = Self.edit(base, by: Self.insider, at: 9_000) { $0.archived = true }
        deep.conflicts[.title] = (0..<24).map { n in
            var seen: [UUID: UInt64] = [:]
            for other in 0..<devices { seen[device(other)] = other % 24 == n ? 2 : 1 }
            return ConflictingValue(stamp: Self.stamp(2, device(n), seen: seen), value: .title("t\(n)"))
        }
        return deep
    }

    /// A field nobody wrote, which the `chain` record fills.
    static let chainField = UUID(uuidString: "F1000000-0000-4000-8000-0000000000C0")!

    /// A few dozen values of a field the record does not otherwise hold, whose vectors all name the same `devices`
    /// devices, each count one higher than the last's: each covers every lighter one, so each check that finds a value
    /// covered walks both vectors to the end, the same steps whatever order hashing lays the devices out in.
    static func chain(_ base: Item, devices: Int) -> Item {
        var chain = Self.edit(base, by: Self.insider, at: 9_000) { $0.archived = true }
        chain.conflicts[.field(chainField)] = (0..<24).map { n in
            var seen: [UUID: UInt64] = [:]
            for other in 0..<devices { seen[device(other)] = UInt64(n + 1) }
            let field = Field(id: chainField, kind: .text, label: "Chain", value: "c\(n)")
            return ConflictingValue(stamp: Self.stamp(2, device(n), seen: seen), value: .field(field))
        }
        return chain
    }

    /// The `wide` record's values of one group with as many discards of that group beside them, none covering any
    /// of the values: an edit of the group retains every value, and each is checked against what the discards cover.
    static func withDiscards(_ base: Item, values count: Int) -> Item {
        var item = wide(base, values: count)
        item.discards[.tags] = (0..<count).map { n in
            ItemDiscard(
                revision: Revision(version: 3, device: device(100_000 + n)),
                seen: VersionVector([device(100_000 + n): 3]))
        }
        return item
    }

    /// Threat: the insider fills a record to the payload limit with note lines that all carry one ID, or a handful
    /// of IDs, each copy with a different text. Copies of one ID are joined, keeping every text; joining them one at
    /// a time re-split and re-sorted everything joined so far at each step, so one such record cost each honest
    /// device ten to twenty seconds of CPU *every time it read the item* (optimised), and a few hundred of them kept
    /// sync busy for an hour (review finding Y32). Reading must stay linear in the payload, up to a sort: its work is
    /// counted (`MergeWork`: every copy and text piece joined, every line ordered, read and written) against a stated
    /// bound and against a record with twice the copies, not timed, on records an eighth of the payload limit's size
    /// (`costScales`; the record at the payload limit is merged once, for the lines it must keep). And the count must
    /// hold the join itself (`joinCharge`): a fold that joined the copies through a helper that charges nothing
    /// would keep every count in bounds and every ratio linear (review of PR #31, round 2, mutant M1).
    @Test("a record full of note lines under one ID, or a few, is read in linear time and loses no honest line")
    func linesUnderOneID() throws {
        let base = Self.base()
        let honest = Self.edit(base, by: Self.honest, at: 2) { $0.notes += "\nfourth" }
        for ids in [1, 5] {
            // At the payload limit: every line kept, and still an item a person can edit.
            let hostile = Self.copiesOfIDs(base, ids: ids, lines: 6_000)
            let size = try ItemCodec.encode(hostile).count
            #expect(size > 700_000, "close to the payload limit (\(size) bytes)")
            let merged = Self.merge(honest, hostile)
            let lines = Set(NoteText.lines(of: merged.notes))
            #expect(lines.isSuperset(of: ["first", "second", "third", "fourth", "t0", "t5999"]))
            #expect(lines.count == 6_004 && merged.noteLines.count == honest.noteLines.count + ids)
            let edited = Self.edit(merged, by: Self.honest, at: 4) {
                $0.notes = $0.notes.replacingOccurrences(of: "fourth", with: "4th")
            }
            #expect(NoteText.lines(of: edited.notes).contains("4th"))

            for scale in Self.costScales {
                let label = "\(ids) IDs, 1/\(scale)"
                let small = Self.copiesOfIDs(base, ids: ids, lines: 6_000 / scale)
                let (merged, work) = Self.countedMerge(honest, small)
                let doubled = Self.copiesOfIDs(base, ids: ids, lines: 2 * (6_000 / scale))
                let doubledWork = Self.countedMerge(honest, doubled).work
                Self.expectWithinBounds(work, [honest, small], label)
                Self.expectWithinBounds(doubledWork, [honest, doubled], "\(label), doubled")
                Self.expectGrowth(work, doubledWork, label)
                for (count, item) in [(work.lineSteps, small), (doubledWork.lineSteps, doubled)] {
                    #expect(
                        count >= Self.joinCharge(item), "\(label): \(count) line steps, the join alone charges more")
                }
                #expect(merged == Self.merge(small, honest), "\(label)")
                #expect(Self.merge(merged, small) == merged && Self.merge(merged, merged) == merged, "\(label)")
                #expect(Set(NoteText.lines(of: merged.notes)).count == 6_000 / scale + 4, "\(label)")
            }
        }
    }

    /// What joining the copies of each note-line ID of `item` charges (`NoteText.join(_:work:)`): each copy, each piece
    /// of text it splits off, and the sort of the distinct pieces. Reading `item` joins them, so a merge of it charges
    /// at least this. A lower bound, unlike the others: it fails when charged work goes missing, which is what an
    /// uncounted fold of the copies (Y32 brought back off the books) does.
    static func joinCharge(_ item: Item) -> Int {
        Dictionary(grouping: item.noteLines, by: \.id).values.filter { $0.count > 1 }.reduce(0) { total, copies in
            let pieces = copies.flatMap {
                $0.text.utf8.split(separator: UInt8(ascii: "\n"), omittingEmptySubsequences: false)
            }
            return total + copies.count + pieces.count + MergeWork.sorting(Set(pieces.map(Array.init)).count)
        }
    }

    /// `lines` note lines under `ids` IDs of the insider's, each copy with its own text.
    static func copiesOfIDs(_ base: Item, ids: Int, lines: Int) -> Item {
        var hostile = Self.edit(base, by: Self.insider, at: 2) { $0.archived = true }
        hostile.noteLines += (0..<lines).map { n in
            NoteLine(
                id: NoteLine.ID(revision: Revision(version: 2, device: Self.insider), index: UInt32(n % ids)),
                after: n < 50 ? base.noteLines[n % base.noteLines.count].id : nil, text: "t\(n)")
        }
        return hostile
    }

    /// Threat: the insider writes stamps that no `GroupStamp.init` produces — a vector that does not contain the
    /// stamp's own revision (a stamp decodes as it was encoded) — on a value it files among the retained ones. A
    /// resolution discards what the person had before them *by revision*; a value whose vector hid its revision was
    /// removed where the person resolved and came back with the next merge, so an explicit discard (F7.7) did not
    /// hold and the resolved version did not contain the one it was made on (review finding Y34).
    @Test("a stamp that omits its own revision is read as containing it: a resolution discards the value for good")
    func stampsThatOmitTheirRevision() throws {
        let base = Self.base()
        let honest = Self.edit(base, by: Self.honest, at: 2) { $0.fields[1].value = "mine" }
        var hostile = Self.edit(base, by: Self.insider, at: 2) { $0.fields[1].value = "theirs" }
        let json = """
            {"stamp":{"revision":{"version":1,"device":"\(Self.other.uuidString)"},"seen":{"\(Self.honest.uuidString)":1}},
             "value":{"field":{"_0":{"id":"\(Self.password.uuidString)","kind":"password","label":"Password","value":"planted","meta":{}}}}}
            """
        let planted = try JSONDecoder().decode(ConflictingValue.self, from: Data(json.utf8))
        #expect(!planted.stamp.seen.contains(planted.stamp.revision), "decoded as written")
        hostile.retainedValues = [planted]
        let merged = ItemMerge.written(Self.merge(honest, hostile), as: Revision(version: 3, device: Self.honest))
        #expect(merged.retainedValues.count == 1 && merged.hasConflicts)
        let group = ItemGroup.field(Self.password)
        let resolved = ItemMerge.resolve(
            merged, group: group, choosing: merged.value(of: group)!, origin: Self.origin(merged),
            revision: Revision(version: 4, device: Self.honest))
        #expect(resolved.retainedValues.isEmpty && !resolved.hasConflicts)
        for other in [merged, hostile, honest] {
            let again = Self.merge(resolved, other)
            #expect(again == resolved, "the discard holds against every copy that still has the value")
        }
    }

    // MARK: - Laws on anything

    /// Threat: the insider writes metadata chosen so that the merge is no longer a join — the result depends on the
    /// order two honest devices happen to receive versions in, and they never agree (each writes its result, the other
    /// merges it into something else, for ever) — or so that merging its record makes an honest value disappear with
    /// no value claiming to have replaced it. Or its record claims `notes` that are not its lines, so that a device
    /// shows the person that text while the honest lines survive only in `noteLines`, which nobody reads: a line kept
    /// where the person cannot see it is lost to them (PRD F7.7).
    ///
    /// Random records are built from honest ones by replacing stamps, clocks, conflicts, retained values, discards,
    /// note lines, field lists and orders with arbitrary ones drawn from a small pool (so identifiers collide), at
    /// record versions from 1 to 2^62. Whatever they hold, read as every device reads them, they obey the laws.
    @Test(
        "on arbitrary metadata the merge is still commutative, associative and idempotent, and drops nothing unclaimed")
    func lawsOnHostileMetadata() {
        let seed = TestEnvironment.seed(fallback: 0xBAD_17E3)
        var generator = SeededGenerator(seed: seed)
        for round in 0..<TestEnvironment.iterations(standard: 150, long: 10_000) {
            let honest = Self.honestVersions(using: &generator)
            let items = (0..<3).map { _ in
                Self.hostile(from: honest.randomElement(using: &generator)!, using: &generator)
            }
            let (a, b, c) = (items[0], items[1], items[2])
            let context = "seed \(seed), round \(round)"
            for item in items {
                let read = ItemMerge.canonical(item, origin: Self.origin(item))
                #expect(
                    ItemMerge.canonical(read, origin: Self.origin(read)) == read, "\(context): reading is not stable")
                #expect(Self.merge(item, item) == read, "\(context): not idempotent")
                #expect(Self.notesShowLines(read), "\(context): a record as read: the notes are not the lines shown")
            }
            let ab = Self.merge(a, b)
            #expect(ab == Self.merge(b, a), "\(context): not commutative")
            #expect(
                Self.merge(ab, a) == ab && Self.merge(ab, b) == ab, "\(context): a merge does not contain its inputs")
            let left = Self.merge(ab, c)
            #expect(left == Self.merge(a, Self.merge(b, c)), "\(context): not associative")
            #expect(left == Self.merge(Self.merge(a, c), b), "\(context): not associative")
            for (what, result) in [("a merge", ab), ("a merge of three", left)] {
                #expect(Self.notesShowLines(result), "\(context): \(what): the notes are not the lines shown")
            }

            // An honest version merged with a hostile one: every honest value is still there, unless a value of the
            // same group in the hostile record claims to have seen more than its writer had.
            let mine = honest.randomElement(using: &generator)!
            let merged = Self.merge(mine, a)
            let hostile = ItemMerge.canonical(a, origin: Self.origin(a))
            for (group, stamp) in mine.revisions where group != .fieldOrder {
                let candidates =
                    [ConflictingValue(stamp: stamp, value: mine.value(of: group)!)] + (mine.conflicts[group] ?? [])
                let theirs =
                    (hostile.revisions[group].map { [$0] } ?? []) + (hostile.conflicts[group] ?? []).map(\.stamp)
                for candidate in candidates where !theirs.contains(where: { $0.supersedes(candidate.stamp) }) {
                    let kept = [merged.value(of: group)!] + (merged.conflicts[group] ?? []).map(\.value)
                    #expect(kept.contains(candidate.value), "\(context): \(group.rawValue) lost an honest value")
                }
            }
            // Updates made on a hostile record contain it, as they contain an honest one: an edit, a resolution, and
            // a deletion that did not cover it, which is the same join whichever side of a merge it is applied to.
            let next = Revision(version: hostile.version + 1, device: Self.honest)
            var draft = hostile
            draft.title = "renamed after"
            draft.notes += "\nadded after"
            draft.version = next.version
            var nonces = SeededGenerator(seed: UInt64(round))
            let edited = ItemMerge.stamped(
                draft, previous: a, previousOrigin: Self.origin(a), revision: next, using: &nonces)
            #expect(Self.merge(edited, a) == edited, "\(context): an edit does not contain its predecessor")
            #expect(Self.notesShowLines(edited), "\(context): an edit: the notes are not the lines shown")
            #expect(edited.title == "renamed after" && edited.conflicts[.title] == nil, "\(context): edit not shown")
            #expect(
                Array(edited.notes.utf8) == Array(draft.notes.utf8),
                "\(context): the notes saved are not the notes typed")
            for (group, values) in ItemMerge.conflicts(of: hostile) {
                let chosen = values.randomElement(using: &generator)!.value
                let resolved = ItemMerge.resolve(
                    hostile, group: group, choosing: chosen, origin: Self.origin(hostile), revision: next)
                #expect(
                    Self.merge(resolved, a) == resolved, "\(context): a resolution does not contain its predecessor")
                #expect(resolved.value(of: group) == chosen, "\(context): a resolution does not show the choice")
                #expect(
                    !resolved.retainedValues.contains { ItemMerge.group(of: $0.value) == group },
                    "\(context): a resolution left retained values")
            }
            let erasure = ItemErasure(
                seen: VersionVector([Self.honest: [0, 1, 2].randomElement(using: &generator)!]),
                row: [1, 2, 9].randomElement(using: &generator)!, device: Self.other,
                date: Date(timeIntervalSince1970: 7))
            func settled(_ item: Item) -> Item? {
                switch ItemMerge.settle(item, origin: Self.origin(item), against: erasure) {
                case .erase: return nil
                case .keep: return ItemMerge.canonical(item, origin: Self.origin(item))
                case .kept(let kept):
                    // Written above the row and the tombstone, as `ItemRecordMerger` writes it.
                    let above = max(item.version, erasure.revision.version) + 1
                    return ItemMerge.written(kept, as: Revision(version: above, device: Self.honest))
                }
            }
            if let keptA = settled(a), let keptB = settled(b), let keptBoth = settled(ab) {
                #expect(
                    [keptA, keptB, keptBoth].allSatisfy(Self.notesShowLines),
                    "\(context): a copy kept after a deletion: the notes are not the lines shown")
                #expect(Self.merge(keptA, a) == keptA, "\(context): a deletion kept less than it was applied to")
                #expect(settled(keptA) == keptA, "\(context): settling twice is not settling once")
                #expect(
                    ItemMerge.sameState(keptBoth, Self.merge(keptA, keptB)),
                    "\(context): settling does not commute with merging")
            }
            // Every entry kept, and every write that recorded it (S43): an entry gains writers, never loses one.
            var writers: [ItemHistoryEntry: Set<Revision>] = [:]
            for entry in merged.history {
                writers[ItemState.content(of: entry), default: []].formUnion(entry.writtenBy)
            }
            for entry in mine.history {
                #expect(
                    writers[ItemState.content(of: entry)]?.isSuperset(of: entry.writtenBy) == true,
                    "\(context): history shortened")
            }
            // Each honest line as an instance, by its ID, as the law tests' oracle checks lines (`MergeModel`): with
            // two lines of one text, a set of texts cannot see one of them dropped. Where the hostile copy reused the
            // ID with another text, the join keeps both texts, one per line (`NoteText.join`), so the honest bytes
            // are one of that instance's lines. Bytes, not `String` ==, which would take two spellings for one (Y31).
            let removed = Set(hostile.noteLines.filter { $0.removed || !$0.removedBy.isEmpty }.map(\.id))
            var shown: [NoteLine.ID: [[UInt8]]] = [:]
            for line in NoteText.ordered(merged.noteLines) where !line.removed {
                shown[line.id] = line.text.utf8.split(separator: 0x0A, omittingEmptySubsequences: false).map(Array.init)
            }
            for line in mine.noteLines where !line.removed && !removed.contains(line.id) {
                #expect(
                    shown[line.id]?.contains(Array(line.text.utf8)) == true,
                    "\(context): a note line was dropped that nothing removed")
            }
            // And the person is shown those lines: whatever `notes` the hostile record claims, the merge's text is its
            // lines (as `MergeModel.checkNotesShowLines` checks every stored copy in the law tests).
            #expect(Self.notesShowLines(merged), "\(context): the notes are not the lines shown")
        }
    }

    /// A few honest versions of one item: edits by two devices, merged or not.
    static func honestVersions(using generator: inout SeededGenerator) -> [Item] {
        var model = MergeFixtureModel()
        for _ in 0..<Int.random(in: 1...6, using: &generator) { model.step(using: &generator) }
        return model.versions
    }

    struct MergeFixtureModel {
        var copies: [Item]
        var versions: [Item]
        var next: UInt64 = 2

        init() {
            let base = AdversarialItemMergeTests.base()
            copies = [base, base]
            versions = [base]
        }

        mutating func step(using generator: inout SeededGenerator) {
            typealias T = AdversarialItemMergeTests
            let index = Int.random(in: 0..<2, using: &generator)
            let device = [T.honest, T.other][index]
            let word = "w\(next)"
            switch Int.random(in: 0..<7, using: &generator) {
            case 0: copies[index] = T.edit(copies[index], by: device, at: next) { $0.title = word }
            case 1:
                copies[index] = T.edit(copies[index], by: device, at: next) {
                    if !$0.fields.isEmpty { $0.fields[0].value = word }
                }
            case 2: copies[index] = T.edit(copies[index], by: device, at: next) { $0.notes += "\n" + word }
            case 3:
                copies[index] = T.edit(copies[index], by: device, at: next) {
                    if $0.fields.count > 1 { $0.fields.removeLast() }
                }
            case 4: copies[index] = T.edit(copies[index], by: device, at: next) { $0.fields.reverse() }
            case 5:
                copies[index] = T.edit(copies[index], by: device, at: next) {
                    $0.trashedAt = $0.trashedAt == nil ? Date(timeIntervalSince1970: 1_800_000_500) : nil
                }
            default:
                copies[index] = ItemMerge.written(
                    T.merge(copies[index], copies[1 - index]), as: Revision(version: next, device: device))
            }
            next += 1
            versions.append(copies[index])
        }
    }

    /// `item` with its sync metadata replaced, in part, by arbitrary claims.
    static func hostile(from item: Item, using generator: inout SeededGenerator) -> Item {
        var item = item
        let devices = [honest, other, insider, ItemMerge.zeroDevice]
        let counts: [UInt64] = [0, 1, 2, 3, 5, 8, item.version, item.version + 1, 1 << 62, .max]
        item.version = [1, 3, 9, 1 << 62].randomElement(using: &generator)!
        func revision(_ g: inout SeededGenerator) -> Revision {
            Revision(version: counts.randomElement(using: &g)!, device: devices.randomElement(using: &g)!)
        }
        func vector(_ g: inout SeededGenerator) -> VersionVector {
            var entries: [UUID: UInt64] = [:]
            for device in devices where Bool.random(using: &g) { entries[device] = counts.randomElement(using: &g)! }
            return VersionVector(entries)
        }
        func stamp(_ g: inout SeededGenerator) -> GroupStamp {
            var stamp = GroupStamp(revision: revision(&g), seen: vector(&g))
            // As a stamp decodes: its vector need not contain its own revision (review finding Y34).
            if Int.random(in: 0..<3, using: &g) == 0 { stamp.seen = vector(&g) }
            return stamp
        }
        // Two spellings of one text, equal as `String`s and different in bytes (review finding Y31), among the others.
        let words = ["hostile-0", "hostile-1", "caf\u{E9}", "cafe\u{301}"]
        let fieldIDs = [username, password, UUID(uuidString: "F1000000-0000-4000-8000-000000000003")!]
        func field(_ g: inout SeededGenerator) -> Field {
            Field(
                id: fieldIDs.randomElement(using: &g)!, kind: .text,
                label: ["L", "\u{E9}", "e\u{301}"].randomElement(using: &g)!,
                value: words.randomElement(using: &g)!,
                meta: Int.random(in: 0..<4, using: &g) == 0 ? [words.randomElement(using: &g)!: "m"] : [:])
        }
        func value(_ g: inout SeededGenerator) -> ItemGroupValue {
            switch Int.random(in: 0..<10, using: &g) {
            case 0: return .title(words.randomElement(using: &g)!)
            case 1: return .tags((["a\nb", "a", "b"] + words).randomElement(using: &g).map { [$0] } ?? [])
            case 2:
                var scope = ServiceScope(host: "h\(Int.random(in: 0..<2, using: &g)).example.com")
                if Bool.random(using: &g) { scope.host = words.randomElement(using: &g)! }
                return .scopes([scope])
            case 3: return .archived(Bool.random(using: &g))
            case 4: return .trashedAt(Bool.random(using: &g) ? Date(timeIntervalSince1970: 5) : nil)
            case 5: return .keptAfterDeletion(Bool.random(using: &g))
            case 6: return .excludedFromSuggestions(Bool.random(using: &g))
            case 7: return .fieldOrder(fieldIDs.shuffled(using: &g))
            case 8: return .field(nil)
            default: return .field(field(&g))
            }
        }
        let groups =
            ItemGroup.attributes + fieldIDs.map(ItemGroup.field) + [
                ItemGroup(rawValue: "zzz"), ItemGroup(rawValue: "field." + password.uuidString.lowercased()),
            ]
        func conflict(_ g: inout SeededGenerator) -> ConflictingValue {
            ConflictingValue(stamp: stamp(&g), value: value(&g))
        }
        if Bool.random(using: &generator) { item.clock = vector(&generator) }
        for group in groups {
            switch Int.random(in: 0..<6, using: &generator) {
            case 0: item.revisions[group] = stamp(&generator)
            case 1: item.revisions[group] = nil
            case 2:
                // Values of the right kind for the group as often as not, so that they are read and compete.
                item.conflicts[group] = (0..<Int.random(in: 1...4, using: &generator)).map { _ in
                    var planted = conflict(&generator)
                    if Bool.random(using: &generator), let own = item.value(of: group) {
                        planted.value = Bool.random(using: &generator) ? own : planted.value
                        if case .title = own { planted.value = .title(words.randomElement(using: &generator)!) }
                        if case .field = own {
                            planted.value = .field(
                                Field(
                                    id: group.fieldID ?? username, kind: .text, label: "L",
                                    value: words.randomElement(using: &generator)!))
                        }
                    }
                    return planted
                }
            case 3:
                // Discards that name a writer or none, several to a group as often as not (S43).
                item.discards[group] = (0..<Int.random(in: 1...3, using: &generator)).map { _ in
                    ItemDiscard(
                        revision: Bool.random(using: &generator) ? revision(&generator) : nil, seen: vector(&generator))
                }
            default: break
            }
        }
        if Bool.random(using: &generator) {
            item.retainedValues = (0..<Int.random(in: 0...4, using: &generator)).map { _ in conflict(&generator) }
        }
        if Bool.random(using: &generator) {
            item.fields += (0..<Int.random(in: 0...2, using: &generator)).map { _ in field(&generator) }
            item.fields.shuffle(using: &generator)
        }
        switch Int.random(in: 0..<3, using: &generator) {
        case 0: item.fieldOrder = nil
        case 1: item.fieldOrder = (fieldIDs + fieldIDs).shuffled(using: &generator)
        default: break
        }
        if Bool.random(using: &generator) {
            let ids = (0..<4).map { _ in
                NoteLine.ID(
                    revision: revision(&generator), index: UInt32.random(in: 0..<2, using: &generator),
                    nonce: UInt64.random(in: 0..<2, using: &generator))
            }
            item.noteLines += (0..<Int.random(in: 1...6, using: &generator)).map { _ in
                NoteLine(
                    id: ids.randomElement(using: &generator)!,
                    after: Bool.random(using: &generator)
                        ? ids.randomElement(using: &generator)! : item.noteLines.randomElement(using: &generator)?.id,
                    text: (["x", "y", "x\ny", ""] + words).randomElement(using: &generator)!,
                    removed: Int.random(in: 0..<4, using: &generator) == 0,
                    // Removals that name writers, on removed lines and on shown ones (S32).
                    removedBy: Int.random(in: 0..<4, using: &generator) == 0
                        ? (0..<Int.random(in: 1...2, using: &generator)).map { _ in revision(&generator) } : [])
            }
            if Bool.random(using: &generator) { item.noteLines.shuffle(using: &generator) }
            if Int.random(in: 0..<4, using: &generator) == 0 { item.notes = "claimed, not what the lines say" }
        }
        if Int.random(in: 0..<4, using: &generator) == 0 {
            item.history.append(
                ItemHistoryEntry(
                    replacedAt: Date(timeIntervalSince1970: Double(Int.random(in: 0..<3, using: &generator))),
                    version: counts.randomElement(using: &generator)!, fields: [field(&generator)],
                    writtenBy: (0..<Int.random(in: 0...2, using: &generator)).map { _ in revision(&generator) }))
            // The same entry again, naming other writers, as often as not.
            if Bool.random(using: &generator), var copy = item.history.last {
                copy.writtenBy = [revision(&generator)]
                item.history.append(copy)
            }
        }
        return item
    }

    // MARK: - Erasure summaries

    /// Threat: the insider publishes a tombstone whose erasure summary is not what an honest deletion writes: bytes
    /// that do not decode; a vector naming `UInt64.max`, so that the version of the copy kept after the deletion —
    /// computed from it — overflows and traps every device holding the item, at every launch (review finding Y24); a
    /// vector that claims more than the row it says it erased could hold. None may crash, and none may erase anything:
    /// a summary that is not plausible has seen nothing, so every version is kept.
    @Test("an erasure summary that overflows, lies or does not decode erases nothing and traps nothing")
    func hostileErasureSummaries() async throws {
        let keys = FakeAccountKeys(seed: 21)
        await keys.addVaultKey(vaultID: Self.vault)
        let keyring = FakeSyncKeyring(deviceID: Self.honest, keys: keys)
        let merger = ItemRecordMerger(sealer: keyring, deviceID: Self.honest)
        let item = Self.edit(Self.base(), by: Self.honest, at: 2) { $0.fields[1].value = "kept-password" }
        let row = try await keyring.sealItem(item)
        let everything = "{\"\(Self.honest.uuidString)\":18446744073709551615}"
        let summaries: [[UInt8]] = [
            [], [0xFF, 0x00], Array("null".utf8), Array("[]".utf8), Array(everything.utf8),
            Array(
                "{\"seen\":\(everything),\"row\":18446744073709551615,\"device\":\"\(Self.insider.uuidString)\"}".utf8),
            Array("{\"seen\":\(everything),\"row\":3,\"device\":\"\(Self.insider.uuidString)\"}".utf8),
            Array("{\"seen\":{},\"row\":-1,\"device\":\"\(Self.insider.uuidString)\"}".utf8),
            Array("{\"seen\":{\"not a device\":1},\"row\":9,\"device\":\"\(Self.insider.uuidString)\"}".utf8),
        ]
        // Each arrives on a tombstone just above the row, as a deletion of it is stamped; the copy kept is written
        // above that tombstone, which the engine names (Y28), whatever the summary says.
        let tombstone = row.version + 1
        for summary in summaries {
            #expect(ItemErasure(summary: summary) == .void)
            #expect(ItemErasures(summary: summary) == ItemErasures([.void]))
            guard case .replace(let kept) = try await merger.resolveErasure(summary, of: row, above: tombstone) else {
                Issue.record("a summary that has seen nothing erased or ignored a version")
                continue
            }
            let opened = try await keyring.openItem(kept)
            #expect(opened.field(.password)?.value == "kept-password" && opened.isTrashed && opened.keptAfterDeletion)
            #expect(!opened.isTrashedByPerson && kept.version == tombstone + 1)
        }
        // A plausible summary from the insider, on the tombstone it names, erases what it claims to have seen — a
        // deletion is a writer's to make — and nothing more: an edit above what it names is kept, above the tombstone.
        let plausible = try ItemErasure(
            seen: VersionVector([Self.honest: 1]), row: 1 << 40, device: Self.insider,
            date: Date(timeIntervalSince1970: 1)
        ).summary()
        guard case .replace(let kept) = try await merger.resolveErasure(plausible, of: row, above: (1 << 40) + 1)
        else {
            Issue.record("an edit the summary does not name was not kept")
            return
        }
        #expect(kept.version == (1 << 40) + 2)
        #expect(try await keyring.openItem(kept).field(.password)?.value == "kept-password")
        // On a tombstone below the row it names, it is not believed at all: it has seen nothing, and the copy is
        // written just above the tombstone.
        guard case .replace(let exact) = try await merger.resolveErasure(plausible, of: row, above: 7) else {
            Issue.record("an edit the summary does not name was not kept")
            return
        }
        #expect(exact.version == 8)
        let opened = try await keyring.openItem(exact)
        #expect(opened.revisions[.trashedAt]?.revision == ItemErasure.void.revision, "the summary was not believed")
    }

    /// Threat: the insider publishes a tombstone at an ordinary version whose summary says the row it erased was at
    /// version 2^40. A version kept after a deletion is written above the row the summary names, so every device
    /// holding an edit the summary does not cover writes its copy at 2^40 + 2: the vault's versions have jumped by more
    /// than the engine lets any *received* version jump (review finding U5 — repeat it and the versions run out).
    ///
    /// The engine now passes the tombstone's stamp to `RecordMerger.resolveErasure`, and `ItemRecordMerger` believes
    /// no summary that names a row above it and writes just above the tombstone (docs/06-adversarial-review.md §H,
    /// Y28, fixed when the sync-core workstream merged).
    @Test("a tombstone whose summary names a far higher row does not raise the vault's versions")
    func tombstoneNamingAHigherRow() async throws {
        let keys = FakeAccountKeys(seed: 22)
        await keys.addVaultKey(vaultID: Self.vault)
        await keys.trust(device: Self.insider)
        await keys.trust(device: Self.honest)
        let transport = InMemorySyncTransport()
        let writer = SyncTestClient(deviceID: Self.insider, vaultID: Self.vault, keys: keys, transport: transport)
        let reader = SyncTestClient(deviceID: Self.honest, vaultID: Self.vault, keys: keys, transport: transport)
        let item = try await writer.save(
            Item(
                id: Self.itemID, vaultID: Self.vault, title: "Bank", scopes: [],
                fields: [Field(id: Self.password, kind: .password, label: "Password", value: "one")]))
        try await writer.sync()
        try await reader.sync()
        try await reader.edit(item.id) { $0.fields[0].value = "typed on the honest device" }

        let key = RecordKey(recordID: item.id, kind: .item)
        let summary = try ItemErasure(
            seen: VersionVector([Self.insider: 1]), row: 1 << 40, device: Self.insider,
            date: Date(timeIntervalSince1970: 1)
        ).summary()
        let payload = SyncPayload(
            kind: .segment, vaultID: Self.vault, author: Self.insider, number: 2, vector: [:],
            entries: [
                .tombstone(key, stamp: RecordStamp(version: 2, device: Self.insider, deleted: true), erasure: summary)
            ])
        let envelope = try await writer.keyring.seal(payload.encoded(), at: payload.location)
        let signature = try await writer.keyring.sign(envelope, at: payload.location)
        try await transport.create(
            payload.location.name, contents: SignedObject(signature: signature, envelope: envelope).serialized())

        let report = try await reader.sync()
        #expect(report.rejected.isEmpty)
        let kept = try #require(await reader.store.record(key))
        #expect(try await reader.item(item.id).fields[0].value == "typed on the honest device")
        #expect(kept.version <= 2 + SyncTestClient.configuration.maximumVersionJump)
        #expect(kept.version == 3, "just above the tombstone")
    }

    // MARK: - Size, at the engine

    static func clients(seed: UInt64, _ devices: [UUID]) async -> [SyncTestClient] {
        let keys = FakeAccountKeys(seed: seed)
        await keys.addVaultKey(vaultID: vault)
        for device in devices { await keys.trust(device: device) }
        let transport = InMemorySyncTransport()
        return devices.map { SyncTestClient(deviceID: $0, vaultID: vault, keys: keys, transport: transport) }
    }

    /// Threat: the insider publishes one version of an item whose clock names thousands of made-up devices. A clock is
    /// a claim like any other, and the merge joins it into every honest copy (it cannot truncate: that is not a join).
    /// When a person then deletes the item — or the 30-day purge does it for them — the tombstone's erasure summary
    /// carried that whole clock: over the 64 KiB a reader accepts, so every other device refused the deleting
    /// device's segment with `erasureTooLarge`, at every sync, and that device's stream stopped there for good.
    /// Nothing it wrote afterwards, in any item, reached anyone (review finding Y36).
    ///
    /// A summary that would not fit now says the deleting device had seen nothing: the tombstone is accepted, erases
    /// nothing elsewhere, and the stream carries on.
    @Test("deleting an item whose clock names thousands of devices does not stop the deleting device's stream")
    func enormousClockAndDeletion() async throws {
        let clients = await Self.clients(seed: 23, [Self.insider, Self.honest, Self.other])
        let (writer, deleter, reader) = (clients[0], clients[1], clients[2])
        var junk = Self.base()
        var claimed: [UUID: UInt64] = [:]
        for n in 0..<2_000 {
            claimed[UUID(uuid: (0xDD, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, UInt8(n >> 8), UInt8(n & 0xFF)))] = 1
        }
        junk.clock = VersionVector(claimed)
        let row = try await writer.keyring.sealItem(junk)
        try await writer.sessionStore.commit(StoreChange(upserts: [row]))
        try await writer.sync()
        try await deleter.sync()
        try await reader.sync()

        // What the merger used to hand the engine, and what it hands it now.
        let held = try #require(await deleter.store.record(row.key))
        let whole = try ItemErasure(
            seen: ItemMerge.effectiveClock(junk, origin: Revision(version: 1, device: Self.insider)), row: 1,
            device: Self.honest, date: junk.modifiedAt
        ).summary()
        #expect(whole.count > SyncPayload.maximumErasureLength, "the clock does not fit in a summary")
        let summary = try await ItemRecordMerger(sealer: deleter.keyring, deviceID: Self.honest)
            .erasureSummary(of: held)
        #expect(summary.count <= SyncPayload.maximumErasureLength)
        let erasure = ItemErasure(summary: summary, tombstone: 2)
        #expect(erasure.seen.isEmpty && erasure.row == 1 && erasure.device == Self.honest)

        try await deleter.delete(junk.id)
        try await deleter.sync()
        let later = try await deleter.save(
            Item(vaultID: Self.vault, title: "Written after the deletion", scopes: [], fields: []))
        try await deleter.sync()

        for _ in 0..<2 {
            let report = try await reader.sync()
            #expect(report.rejected.isEmpty && report.waiting.isEmpty)
        }
        #expect(try await reader.item(later.id).title == "Written after the deletion")
        // The deletion claimed to have seen nothing, so it erased nothing here: the item is kept, in the trash, and
        // is not one the purge removes — the direction that loses no data.
        let kept = try await reader.item(junk.id)
        #expect(kept.isTrashed && kept.keptAfterDeletion && !kept.isTrashedByPerson)
        #expect(kept.field(.password)?.value == "honest-password")
        // And every device settles on that.
        try await writer.sync()
        try await deleter.sync()
        for client in clients {
            let report = try await client.sync()
            #expect(report.rejected.isEmpty && report.waiting.isEmpty)
        }
    }

    /// Threat: none is needed — two honest devices each write long notes into one item without seeing the other's
    /// (each version fits the payload limit, SEC9; their join does not) — and an insider (A4) can arrange it at will.
    /// The merger cannot seal the join, so it throws; the engine rejects the whole object that carried the remote
    /// version, and because a stream is merged strictly in sequence, every later segment from that device is never
    /// applied on the device that could not merge: unrelated items stop arriving, silently and for good.
    ///
    /// The merger says which failure this is (`ItemMergeError.resultNotSealable`), and the engine sets that one
    /// entry aside — keeps the local version, quarantines the remote one (PRD F7.7) — and carries on with the stream
    /// (docs/06-adversarial-review.md §H, Y37).
    @Test("two versions whose merge is over the payload limit do not stop the stream that carried one of them")
    func mergeOverThePayloadLimit() async throws {
        let clients = await Self.clients(seed: 24, [Self.honest, Self.other, Self.insider])
        let (first, reader, second) = (clients[0], clients[1], clients[2])
        let item = try await first.save(
            Item(id: Self.itemID, vaultID: Self.vault, title: "Bank", scopes: [], fields: [], notes: "start"))
        for client in clients { try await client.sync() }
        for client in clients { try await client.sync() }
        try await second.edit(item.id) { $0.notes = String(repeating: "c", count: 505_000) }
        try await first.edit(item.id) { $0.notes = String(repeating: "a", count: 30_000) }
        try await second.sync()
        try await reader.sync()
        let local = try #require(await reader.store.record(RecordKey(recordID: item.id, kind: .item)))
        let remote = try #require(await first.store.record(RecordKey(recordID: item.id, kind: .item)))
        try await first.sync()
        let unrelated = try await first.save(
            Item(vaultID: Self.vault, title: "Unrelated, written afterwards", scopes: [], fields: []))
        try await first.sync()

        await #expect(throws: ItemMergeError.resultNotSealable(item.id)) {
            _ = try await ItemRecordMerger(sealer: reader.keyring, deviceID: Self.other)
                .merge(local: local, remote: remote)
        }
        var report = SyncReport()
        for _ in 0..<2 { report = try await reader.sync() }
        let arrived = try await reader.items()[unrelated.id] != nil
        // Neither version is lost meanwhile: each device still holds its own.
        #expect(try await reader.item(item.id).notes.count == 505_000)
        #expect(try await first.item(item.id).notes.count == 30_000)
        #expect(report.rejected.isEmpty && report.waiting.isEmpty)
        #expect(arrived, "an unrelated item written afterwards arrives")
        // The version that could not be merged is kept, for the person to look at.
        let kept = try await reader.syncState.quarantined(vaultID: Self.vault)
        #expect(kept.contains { $0.recordID == item.id && $0.device == Self.honest })
    }

    /// Threat: the insider, or a sealer that does not check an item against its row, hands the merger two records
    /// that open to different items. `ItemMerge.merge` traps on that by design; a trap reachable from a record on the
    /// transport is a crash loop.
    @Test("records that open to different items are refused with a typed error, not trapped on")
    func mismatchedIdentity() async throws {
        struct LooseSealer: ItemSealer {
            let items: [UInt64: Item]
            var admissionEpoch: [UInt8] { [] }
            func openItem(_ row: StoredRecord) async throws -> Item { items[row.version]! }
            func admitItem(_ row: StoredRecord) async throws -> Item { try await openItem(row) }
            func sealItem(_ item: Item) async throws -> StoredRecord {
                StoredRecord(
                    recordID: item.id, kind: .item, vaultID: item.vaultID, keyID: UUID(), version: item.version,
                    deviceID: AdversarialItemMergeTests.honest, envelope: [])
            }
        }
        let local = Self.base()
        var foreign = Self.edit(local, by: Self.insider, at: 2) { $0.title = "Another item" }
        foreign.id = UUID()
        let sealer = LooseSealer(items: [1: local, 2: foreign])
        let merger = ItemRecordMerger(sealer: sealer, deviceID: Self.honest)
        let (localRow, foreignRow) = (try await sealer.sealItem(local), try await sealer.sealItem(foreign))
        var relabelled = foreignRow
        relabelled.recordID = local.id
        await #expect(throws: ItemMergeError.identityMismatch(local.id)) {
            _ = try await merger.merge(local: localRow, remote: relabelled)
        }
        await #expect(throws: ItemMergeError.identityMismatch(local.id)) {
            _ = try await merger.resolveErasure([], of: relabelled, above: relabelled.version + 1)
        }
    }
}

/// A reading of Swift source just deep enough for `countedWorkHasNoBypass`: comments and string literals blanked
/// (an interpolation stays code), braces matched, and each function's and initialiser's signature, body, calls and
/// references found. It is not a parser: what it cannot read it reports nothing about, which the test's own
/// expectations about what it found, and the snippets it must flag (`sourceCheckFlagsBypasses`), turn into a failure.
struct SourceScan {
    /// A function or initialiser with a body.
    struct Declaration {
        let file: String
        /// The function's base name, or the type an initialiser makes.
        let name: String
        /// From the start of the line the keyword is on to the body.
        let signature: String
        /// The offsets of the body, braces included.
        let body: Range<Int>
        let makesCounter: Bool
        let calls: [Call]
        /// Each use of the name `work` in the body that is not the counter passed on as `&work`, a count read or
        /// charged (`work.valueSteps`), or an argument label followed by exactly `&work`: meaningful for a counted
        /// declaration, whose counter is the caller's.
        let counterMisuses: [String]

        var isEntryPoint: Bool { signature.contains("public ") || signature.contains("package ") }
        var isCounted: Bool { signature.contains("work: inout MergeWork") }
    }

    /// A use of a function: a call, unqualified or qualified by `Self` or one of the merge's types (other receivers
    /// are values, whose methods are another type's), with its arguments' text; or a reference to one that is not
    /// called where it is named (`= NoteText.merge`, `.map(NoteText.ordered)`, a bare `merge` passed as a value),
    /// which is called later, by whatever it was handed to, without a counter.
    struct Call {
        let name: String
        let arguments: String
        let isReference: Bool

        var passesCounter: Bool { !isReference && arguments.contains("work:") }
        var description: String { isReference ? "a reference to \(name)" : "\(name)(\(arguments))" }
    }

    /// What `check` found.
    struct Findings {
        /// Each counter made outside an entry point, and each use of an entry point by a counted declaration that does
        /// not pass the counter on.
        var violations: [String] = []
        /// The names of the counted declarations and of the entry points, and the number of counters, so that a test
        /// can tell a scan that found what it is about from one that stopped reading.
        var counted: Set<String> = []
        var entryPoints: Set<String> = []
        var counters = 0
    }

    /// The qualifiers whose members are the merge's own functions.
    static let qualifiers: Set = ["Self", "NoteText", "ItemMerge", "ItemState"]

    /// A counter's static charges, the one member of the type a step may name (`MergeWork.sorting(n)`).
    static let charges: Set = ["sorting", "steps"]

    /// How a use of the name `MergeWork` reads: the forms a counted module may use, and anything else.
    enum TypeUse {
        /// `struct MergeWork` or `extension MergeWork`.
        case declaration
        /// A parameter `work: inout MergeWork`, labelled and named `work`.
        case parameter
        /// `MergeWork()`: a new counter.
        case counter
        /// `MergeWork.sorting(` or `MergeWork.steps(`.
        case charge
        /// Any other: `MergeWork.init()`, a type annotation (`let scratch: MergeWork = .init()`), a parameter under
        /// another name or label, an argument to the initialiser, a metatype.
        case other
    }

    /// The source with every comment and string literal's text replaced by spaces.
    let code: [UInt8]

    init(_ source: String) {
        var code = Array(source.utf8)
        let (quote, slash, star, backslash, newline) = (
            UInt8(ascii: "\""), UInt8(ascii: "/"), UInt8(ascii: "*"), UInt8(ascii: "\\"), UInt8(ascii: "\n")
        )
        var index = 0
        // Interpolations open: for each, the parentheses open inside it and whether its string is multi-line.
        var interpolations: [(depth: Int, multiline: Bool)] = []
        var inString: Bool? = nil  // nil: code; otherwise whether the string is multi-line
        func blank(_ range: Range<Int>) { for i in range where code[i] != newline { code[i] = UInt8(ascii: " ") } }
        func starts(_ text: String, at i: Int) -> Bool { code[i...].starts(with: Array(text.utf8)) }
        while index < code.count {
            if let multiline = inString {
                if code[index] == backslash, index + 1 < code.count {
                    if code[index + 1] == UInt8(ascii: "(") {
                        interpolations.append((0, multiline))
                        inString = nil
                        index += 2
                        continue
                    }
                    blank(index..<index + 2)
                    index += 2
                } else if multiline ? starts("\"\"\"", at: index) : code[index] == quote {
                    inString = nil
                    index += multiline ? 3 : 1
                } else {
                    blank(index..<index + 1)
                    index += 1
                }
                continue
            }
            if starts("//", at: index) {
                let end = code[index...].firstIndex(of: newline) ?? code.count
                blank(index..<end)
                index = end
            } else if code[index] == slash, index + 1 < code.count, code[index + 1] == star {
                let end = (index + 2..<code.count).first { starts("*/", at: $0) }.map { $0 + 2 } ?? code.count
                blank(index..<end)
                index = end
            } else if starts("\"\"\"", at: index) {
                inString = true
                index += 3
            } else if code[index] == quote {
                inString = false
                index += 1
            } else {
                if var open = interpolations.last {
                    if code[index] == UInt8(ascii: "(") {
                        open.depth += 1
                        interpolations[interpolations.count - 1] = open
                    } else if code[index] == UInt8(ascii: ")") {
                        if open.depth == 0 {
                            interpolations.removeLast()
                            inString = open.multiline
                        } else {
                            open.depth -= 1
                            interpolations[interpolations.count - 1] = open
                        }
                    }
                }
                index += 1
            }
        }
        self.code = code
    }

    /// Where `text` occurs in the code.
    func occurrences(of text: String) -> [Int] {
        let pattern = Array(text.utf8)
        return (0..<max(0, code.count - pattern.count + 1)).filter { code[$0...].starts(with: pattern) }
    }

    func text(_ range: Range<Int>) -> String { String(decoding: code[range], as: UTF8.self) }

    /// The line `offset` is on, without its indentation, for a finding's message.
    func line(at offset: Int) -> String {
        let start = code[..<offset].lastIndex(of: UInt8(ascii: "\n")).map { $0 + 1 } ?? 0
        let end = code[offset...].firstIndex(of: UInt8(ascii: "\n")) ?? code.count
        return String(text(start..<end).drop { $0 == " " })
    }

    /// The first offset at or after `offset` that is not a space or a line break.
    func skippingSpaces(from offset: Int) -> Int {
        var index = offset
        while index < code.count, Self.isSpace(code[index]) { index += 1 }
        return index
    }

    /// Whether the code at `offset` is `text` and the identifier there ends with it.
    func startsWord(_ text: String, at offset: Int) -> Bool {
        let end = offset + text.utf8.count
        return code[offset...].starts(with: Array(text.utf8)) && (end >= code.count || !Self.isIdentifier(code[end]))
    }

    /// How the name `MergeWork` that starts at `start` and ends at `end` is used.
    func typeUse(start: Int, end: Int) -> TypeUse {
        let next = skippingSpaces(from: end)
        if let previous = identifier(endingBefore: start) {
            if previous.name == "struct" || previous.name == "extension" { return .declaration }
            if previous.name == "inout" {
                // `( work: inout MergeWork` or `, work: inout MergeWork`: one name, `work`, which is also the label.
                var colon = previous.start
                while colon > 0, Self.isSpace(code[colon - 1]) { colon -= 1 }
                guard colon > 0, code[colon - 1] == UInt8(ascii: ":"),
                    let name = identifier(endingBefore: colon - 1), name.name == "work"
                else { return .other }
                var before = name.start
                while before > 0, Self.isSpace(code[before - 1]) { before -= 1 }
                let opener = before > 0 ? code[before - 1] : 0
                return opener == UInt8(ascii: "(") || opener == UInt8(ascii: ",") ? .parameter : .other
            }
        }
        guard next < code.count else { return .other }
        if code[next] == UInt8(ascii: "(") {
            let inside = skippingSpaces(from: next + 1)
            return inside < code.count && code[inside] == UInt8(ascii: ")") ? .counter : .other
        }
        if code[next] == UInt8(ascii: "."), let member = identifiers(in: next + 1..<min(code.count, next + 64)).first,
            member.start == next + 1, Self.charges.contains(member.name),
            skippingSpaces(from: member.end) < code.count, code[skippingSpaces(from: member.end)] == UInt8(ascii: "(")
        {
            return .charge
        }
        return .other
    }

    /// The uses of the name `work` in `range` that are not the caller's counter: anything but `&work`, a count
    /// (`work.` and a name other than `self`), a parameter's label (`work: inout`) and an argument labelled `work:`
    /// whose value is exactly `&work`. A labelled argument with any other value is reported as passing that value.
    func counterMisuses(in range: Range<Int>) -> [String] {
        var result: [String] = []
        for word in identifiers(in: range) where word.name == "work" {
            var before = word.start
            while before > 0, Self.isSpace(code[before - 1]) { before -= 1 }
            let previous = before > 0 ? code[before - 1] : 0
            // A member of another value (`other.work`) is not the counter.
            if previous == UInt8(ascii: ".") { continue }
            let next = skippingSpaces(from: word.end)
            if next < code.count, code[next] == UInt8(ascii: ":") {
                let value = skippingSpaces(from: next + 1)
                if startsWord("inout", at: value) { continue }
                if code[value...].starts(with: Array("&work".utf8)), value + 5 < code.count,
                    !Self.isIdentifier(code[value + 5]), code[value + 5] != UInt8(ascii: ".")
                {
                    continue
                }
                let argumentEnd =
                    code[value...].firstIndex {
                        $0 == UInt8(ascii: ",") || $0 == UInt8(ascii: ")") || $0 == UInt8(ascii: "\n")
                    } ?? code.count
                result.append("passes work: \(text(value..<argumentEnd)), not its own counter")
                continue
            }
            if previous == UInt8(ascii: "&") { continue }
            if next < code.count, code[next] == UInt8(ascii: "."),
                let member = identifiers(in: next + 1..<min(code.count, next + 64)).first, member.start == next + 1,
                member.name != "self"
            {
                continue
            }
            result.append("uses its counter other than as &work, a count or a label: \(line(at: word.start))")
        }
        return result
    }

    static func isIdentifier(_ byte: UInt8) -> Bool {
        (byte >= UInt8(ascii: "a") && byte <= UInt8(ascii: "z"))
            || (byte >= UInt8(ascii: "A") && byte <= UInt8(ascii: "Z"))
            || (byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9")) || byte == UInt8(ascii: "_")
    }

    static func isSpace(_ byte: UInt8) -> Bool {
        byte == UInt8(ascii: " ") || byte == UInt8(ascii: "\n")
    }

    /// The identifier that ends just before `end`, skipping spaces, and where it starts.
    func identifier(endingBefore end: Int) -> (name: String, start: Int)? {
        var end = end
        while end > 0, Self.isSpace(code[end - 1]) { end -= 1 }
        var start = end
        while start > 0, Self.isIdentifier(code[start - 1]) { start -= 1 }
        return start < end ? (text(start..<end), start) : nil
    }

    /// The identifiers in `range`, each with where it starts and ends.
    func identifiers(in range: Range<Int>) -> [(name: String, start: Int, end: Int)] {
        var result: [(String, Int, Int)] = []
        var index = range.lowerBound
        while index < range.upperBound {
            guard Self.isIdentifier(code[index]), index == 0 || !Self.isIdentifier(code[index - 1]) else {
                index += 1
                continue
            }
            var end = index
            while end < range.upperBound, Self.isIdentifier(code[end]) { end += 1 }
            result.append((text(index..<end), index, end))
            index = end
        }
        return result
    }

    /// The offset just past the bracket that closes the one at `open`.
    func closing(_ open: Int, _ opening: UInt8, _ closing: UInt8) -> Int {
        var depth = 0
        for index in open..<code.count {
            if code[index] == opening { depth += 1 }
            if code[index] == closing {
                depth -= 1
                if depth == 0 { return index + 1 }
            }
        }
        return code.count
    }

    /// Every name the source binds as a value anywhere: after `let`, `var` and `for` (tuples included), a closure's
    /// parameters (`{ a, b in`), and a function's or initialiser's parameters, labels included. A bare name that is
    /// none of these can only be a function; one that is any of them, anywhere in the file, is not taken for one.
    var boundNames: Set<String> {
        var names: Set<String> = []
        let words = identifiers(in: 0..<code.count)
        for (position, word) in words.enumerated() {
            switch word.name {
            case "let", "var", "for":
                var next = word.end
                while next < code.count, Self.isSpace(code[next]) { next += 1 }
                if next < code.count, code[next] == UInt8(ascii: "(") {
                    let close = closing(next, UInt8(ascii: "("), UInt8(ascii: ")"))
                    names.formUnion(identifiers(in: next..<close).map(\.name))
                } else if position + 1 < words.count, words[position + 1].start == next {
                    names.insert(words[position + 1].name)
                }
            case "in":
                // A closure's parameters: everything between its brace and `in`, on one line.
                let line = (code[..<word.start].lastIndex(of: UInt8(ascii: "\n")) ?? -1) + 1
                guard let brace = code[line..<word.start].lastIndex(of: UInt8(ascii: "{")) else { continue }
                let parameters = text((brace + 1)..<word.start)
                let allowed = parameters.utf8.allSatisfy {
                    Self.isIdentifier($0) || $0 == UInt8(ascii: " ") || $0 == UInt8(ascii: ",")
                        || $0 == UInt8(ascii: "(") || $0 == UInt8(ascii: ")")
                }
                if allowed { names.formUnion(identifiers(in: (brace + 1)..<word.start).map(\.name)) }
            case "func", "init":
                // Each parameter's label and name: what comes before the colon in each part of the list.
                guard let open = code[word.end...].firstIndex(of: UInt8(ascii: "(")) else { continue }
                let close = closing(open, UInt8(ascii: "("), UInt8(ascii: ")"))
                var depth = 0
                var beforeColon = true
                var part = open + 1
                for index in (open + 1)..<max(open + 1, close - 1) {
                    switch code[index] {
                    case UInt8(ascii: "("), UInt8(ascii: "["), UInt8(ascii: "<"): depth += 1
                    case UInt8(ascii: ")"), UInt8(ascii: "]"), UInt8(ascii: ">"): depth -= 1
                    case UInt8(ascii: ":") where depth == 0 && beforeColon:
                        names.formUnion(identifiers(in: part..<index).map(\.name))
                        beforeColon = false
                    case UInt8(ascii: ",") where depth == 0:
                        beforeColon = true
                        part = index + 1
                    default: break
                    }
                }
            default: break
            }
        }
        return names
    }

    /// Every function and initialiser with a body.
    func declarations(file: String) -> [Declaration] {
        var result: [Declaration] = []
        let bound = boundNames
        // Open braces: where each one's header starts, and where it is.
        var open: [(header: Int, brace: Int)] = []
        var headerStart = 0
        for index in code.indices {
            if code[index] == UInt8(ascii: "{") {
                open.append((headerStart, index))
                headerStart = index + 1
            } else if code[index] == UInt8(ascii: "}") {
                headerStart = index + 1
                guard let block = open.popLast() else { continue }
                let header = text(block.header..<block.brace)
                guard let (name, keyword) = declared(in: header, enclosing: open) else { continue }
                let line = code[..<(block.header + keyword)].lastIndex(of: UInt8(ascii: "\n")).map { $0 + 1 } ?? 0
                let body = block.brace..<(index + 1)
                result.append(
                    Declaration(
                        file: file, name: name, signature: text(line..<block.brace), body: body,
                        makesCounter: text(body).contains("MergeWork()"), calls: calls(in: body, bound: bound),
                        counterMisuses: counterMisuses(in: body)))
            }
        }
        return result
    }

    /// The name a block's header declares and where its keyword is, if it declares a function or an initialiser.
    func declared(in header: String, enclosing: [(header: Int, brace: Int)]) -> (String, Int)? {
        let bytes = Array(header.utf8)
        func word(_ word: String, at index: Int) -> Bool {
            bytes[index...].starts(with: Array(word.utf8)) && (index == 0 || !Self.isIdentifier(bytes[index - 1]))
                && (index == 0 || bytes[index - 1] != UInt8(ascii: "."))
        }
        guard
            let keyword = bytes.indices.last(where: {
                word("func ", at: $0) || word("init(", at: $0) || word("init<", at: $0)
            })
        else { return nil }
        if word("func ", at: keyword) {
            let name = bytes[(keyword + 5)...].prefix(while: Self.isIdentifier)
            return name.isEmpty ? nil : (String(decoding: name, as: UTF8.self), keyword)
        }
        // An initialiser makes the type it is declared in.
        for block in enclosing.reversed() {
            let outer = Array(text(block.header..<block.brace).utf8)
            for kind in ["struct ", "enum ", "class ", "actor ", "extension "] {
                guard let at = outer.indices.last(where: { outer[$0...].starts(with: Array(kind.utf8)) }) else {
                    continue
                }
                let name = outer[(at + kind.utf8.count)...].prefix(while: Self.isIdentifier)
                return (String(decoding: name, as: UTF8.self), keyword)
            }
        }
        return nil
    }

    /// The calls and references in `range` this test checks. A name followed by `(` is a call. A name not followed
    /// by `(` is a reference if it is qualified by one of `qualifiers`, or if it is bare, not a label (`name:`), not
    /// a receiver (`name.`), not declared here (`func name`), and not one of `bound`.
    func calls(in range: Range<Int>, bound: Set<String>) -> [Call] {
        var result: [Call] = []
        for word in identifiers(in: range) {
            var next = word.end
            while next < range.upperBound, code[next] == UInt8(ascii: " ") { next += 1 }
            var before = word.start
            while before > 0, Self.isSpace(code[before - 1]) { before -= 1 }
            let qualified = before > 0 && code[before - 1] == UInt8(ascii: ".")
            if qualified {
                guard let qualifier = identifier(endingBefore: before - 1), Self.qualifiers.contains(qualifier.name)
                else { continue }
            } else if let previous = identifier(endingBefore: word.start), previous.name == "func" {
                continue
            }
            if next < range.upperBound, code[next] == UInt8(ascii: "(") {
                let close = closing(next, UInt8(ascii: "("), UInt8(ascii: ")"))
                result.append(
                    Call(name: word.name, arguments: text((next + 1)..<max(next + 1, close - 1)), isReference: false))
                continue
            }
            if !qualified {
                let following = next < range.upperBound ? code[next] : UInt8(ascii: " ")
                guard following != UInt8(ascii: ":"), following != UInt8(ascii: "."), !bound.contains(word.name)
                else { continue }
            }
            result.append(Call(name: word.name, arguments: "", isReference: true))
        }
        return result
    }

    /// The source check of `countedWorkHasNoBypass` over `files` (name, source). A counted step charges its caller's
    /// counter and no other, so:
    /// - the type `MergeWork` is named only as a parameter `work: inout MergeWork`, as `MergeWork()` (a new counter)
    ///   in a public or package declaration (an entry point), in its charges (`MergeWork.sorting(`,
    ///   `MergeWork.steps(`) and in its own declaration: `.init()`, `MergeWork.init()` or a counter under another
    ///   name would otherwise be a counter the check does not see (review of PR #31, round 3);
    /// - in a declaration that takes `work: inout MergeWork` (a counted one), `work` is used only as `&work`, as a
    ///   count (`work.valueSteps`) or as a label, and every `work:` argument is exactly `&work`, so no copy of the
    ///   counter, under its own name or another, is charged in its place;
    /// - a counted declaration uses an entry point only in calls that pass the counter on. An entry point is a
    ///   declaration that makes a counter, or one that uses an entry point without passing a counter (it does that
    ///   work uncounted).
    static func check(_ files: [(name: String, source: String)]) -> Findings {
        var findings = Findings()
        var declarations: [Declaration] = []
        for (file, source) in files {
            let scan = SourceScan(source)
            let found = scan.declarations(file: file)
            declarations += found
            for word in scan.identifiers(in: 0..<scan.code.count) where word.name == "MergeWork" {
                // The innermost declaration whose body holds it.
                let enclosing = found.filter { $0.body.contains(word.start) }.min { $0.body.count < $1.body.count }
                let name = enclosing?.name ?? "no declaration"
                switch scan.typeUse(start: word.start, end: word.end) {
                case .declaration, .parameter, .charge:
                    continue
                case .counter:
                    findings.counters += 1
                    if enclosing?.isEntryPoint != true {
                        findings.violations.append("\(file): a MergeWork made in \(name), not an entry point")
                    }
                case .other:
                    findings.violations.append(
                        "\(file): \(name) names MergeWork other than as `work: inout MergeWork`, `MergeWork()` at "
                            + "an entry point, or its charges: \(scan.line(at: word.start))")
                }
            }
        }
        var entryPoints = Set(declarations.filter(\.makesCounter).map(\.name))
        var grew = true
        while grew {
            grew = false
            for declaration in declarations where !entryPoints.contains(declaration.name) {
                if declaration.calls.contains(where: { entryPoints.contains($0.name) && !$0.passesCounter }) {
                    entryPoints.insert(declaration.name)
                    grew = true
                }
            }
        }
        let counted = declarations.filter(\.isCounted)
        for declaration in counted {
            for misuse in declaration.counterMisuses {
                findings.violations.append("\(declaration.file): \(declaration.name) \(misuse)")
            }
            for call in declaration.calls where entryPoints.contains(call.name) && !call.passesCounter {
                findings.violations.append(
                    "\(declaration.file): \(declaration.name) uses \(call.description) without passing its counter")
            }
        }
        findings.counted = Set(counted.map(\.name))
        findings.entryPoints = entryPoints
        return findings
    }
}
