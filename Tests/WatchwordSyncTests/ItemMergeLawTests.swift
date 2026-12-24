import Foundation
import Testing
import WatchwordModel
import WatchwordTestSupport

@testable import WatchwordSync

/// The laws convergence rests on, under random histories (docs/10-sync-correctness.md §7, docs/04-test-plan.md §3).
///
/// Several devices each make stamped edits of every kind on their own copy of one item — field edits, additions,
/// removals, reorders, title, tags, scopes, notes line edits, trash, restore, conflict resolution, permanent deletion
/// — and exchange versions at random (`MergeModel`). At every step the copy written is checked against the
/// specification of a multi-value register, worked out from the true history rather than from the item's metadata;
/// every update is checked to contain the version it was made on; and at the end:
///
/// - for versions `a`, `b`, `c` any device stored, `merge` is commutative, associative and idempotent, and a merge
///   contains its inputs — compared as the whole item that is sealed, not a projection of it;
/// - the same versions delivered in any order, with repeats, give the same item;
/// - once everything has been exchanged, every device holds the same item, and nothing a person typed is gone unless
///   a person discarded it (PRD F7.7).
///
/// Named `LongRunning…` so the nightly `test:long` run widens it (`WATCHWORD_LONG_TESTS`) and varies it
/// (`WATCHWORD_TEST_SEED`); a failure names its seed, run and history.
@Suite("Item merge laws under random histories")
struct LongRunningItemMergeLawTests {
    @Test(
        "random histories keep the specification, the semilattice laws, convergence and everything typed",
        arguments: [1, 2, 3, 4])
    func randomHistories(_ run: UInt64) {
        let seed = TestEnvironment.seed(fallback: 0x17E3_5EED) &+ run
        var generator = SeededGenerator(seed: seed)
        let histories = TestEnvironment.iterations(standard: 40, long: 1_500)
        // The cases counted below are made, not hoped for (CLAUDE.md, "Tests"): one history in every run reaches each
        // of them by construction and is checked like the random ones; the random histories add more. Its checks draw
        // from a generator of their own, so the histories `generator` draws are the ones each seed always drew.
        var coverage = SeededGenerator(seed: seed ^ 0xC0FE_C0FE_C0FE_C0FE)
        var scripted = Self.everyCase(context: "seed \(seed), the history that reaches every case")
        #expect(
            scripted.conflictsSeen > 0 && scripted.resolutions > 0 && scripted.erased > 0
                && scripted.keptAfterDeletion > 0 && scripted.mergesWritten > 0,
            "the scripted history no longer reaches every case it exists for")
        Self.checkHistory(&scripted, using: &coverage)
        var conflicts = scripted.conflictsSeen
        var resolutions = scripted.resolutions
        var erased = scripted.erased
        var kept = scripted.keptAfterDeletion
        var merges = scripted.mergesWritten
        var failures = scripted.failures
        for history in 0..<histories where failures.isEmpty {
            let devices = Int.random(in: 2...4, using: &generator)
            var model = MergeModel(devices: devices)
            model.context = "seed \(seed), history \(history)"
            for _ in 0..<Int.random(in: 4...40, using: &generator) {
                let index = Int.random(in: 0..<devices, using: &generator)
                if Int.random(in: 0..<100, using: &generator) < 30 {
                    model.receive(at: index, from: Int.random(in: 0..<devices, using: &generator))
                } else {
                    let operation = Self.operations.randomElement(using: &generator)!
                    model.perform(operation, by: index) { Int.random(in: 0..<$0, using: &generator) }
                }
            }

            Self.checkHistory(&model, using: &generator)
            failures = model.failures
            conflicts += model.conflictsSeen
            resolutions += model.resolutions
            erased += model.erased
            kept += model.keptAfterDeletion
            merges += model.mergesWritten
        }
        #expect(failures.isEmpty, "\(failures.joined(separator: "\n"))")
        // The histories reached the cases the laws are hardest in (the scripted one, by construction).
        #expect(conflicts > 0 && resolutions > 0 && erased > 0 && kept > 0 && merges > 0)
    }

    /// The laws a restore's carry rests on (`ItemMerge.reattributed`; docs/10-sync-correctness.md §9; review of round
    /// 13), under the same random histories. The model's last device is the earlier ID; at a random point its copy is
    /// backed up (`a`), with `published` the most of its writes any other copy had seen by then (what its stream can
    /// have carried) and `given` a bound drawn at or below it (a state that says too little). Then the history goes
    /// on, the earlier ID included: old hardware still running, which publishes `a2`, a version that contains `a`.
    ///
    /// `checkReattribution` checks, against every version the other devices stored before the backup: the carry
    /// commutes with merges but for a field order's tie, where only the carry made before the merge gives what every
    /// device holding the pulled version holds (L1 and Z210, the restored ID drawn at random); it is idempotent, keeps
    /// supersession and coverage, and (with `given`) never rewrites a third device's part (M1). Then, for versions `b`
    /// other devices stored after it, `R(a)`, `a2` and `b` merged in every order give one item, holding every value
    /// `a2 ⊔ b` holds (M2's case: nothing old hardware published is lost beside the carry). The field order is the
    /// exception, and is left out: it is one register whose latest write wins, and the carry's renamed copy of the
    /// same write can win over `a2`'s with the same field IDs.
    ///
    /// The counts asserted are the cases the laws exist for, so that a change to the model cannot leave them untested:
    /// a backup holding something to carry (`renamed`), a third device's part that had seen the earlier ID above
    /// `given` (`raised`, which the code before M1 rewrote), and old hardware that went on to publish a version
    /// containing the backup (`continued`).
    @Test(
        "a restore's carry is a renaming: it commutes with merges and never rewrites another device",
        arguments: [1, 2, 3, 4])
    func reattribution(_ run: UInt64) {
        let seed = TestEnvironment.seed(fallback: 0x4EA7_7EED) &+ run
        var generator = SeededGenerator(seed: seed)
        let histories = TestEnvironment.iterations(standard: 60, long: 1_000)
        // The cases counted below are made, not hoped for (CLAUDE.md, "Tests"): one history in every run reaches each
        // of them by construction and is checked like the random ones; the random histories add more. It draws from a
        // generator of its own, so the histories `generator` draws are the ones each seed always drew.
        var coverage = SeededGenerator(seed: seed ^ 0xC0FE_C0FE_C0FE_C0FE)
        let (start, scriptedPublished) = Self.everyCarryCase(
            context: "seed \(seed), the history that reaches every case")
        var scripted = start
        let made = Self.checkCarry(
            &scripted, published: scriptedPublished, given: 0, restored: MergeModel.restoredDevice(using: &coverage),
            continuing: Self.continueEveryCarryCase, using: &coverage)
        #expect(
            made.renamed && made.raised && made.continued,
            "the scripted history no longer reaches every case it exists for: \(made)")
        var renamed = made.renamed ? 1 : 0
        var raised = made.raised ? 1 : 0
        var continued = made.continued ? 1 : 0
        var tied = made.tied ? 1 : 0
        var failures = scripted.failures
        for history in 0..<histories where failures.isEmpty {
            let devices = Int.random(in: 2...4, using: &generator)
            let earlier = devices - 1
            var model = MergeModel(devices: devices)
            model.context = "seed \(seed), history \(history)"
            var published: UInt64 = 0
            for _ in 0..<Int.random(in: 6...36, using: &generator) {
                Self.randomStep(&model, using: &generator)
                published = max(published, model.seenByOthers(of: earlier))
            }
            guard model.replicas[earlier].item != nil, model.replicas[earlier].origin != nil else { continue }
            // Half the time no state at all (lost with the restore, or one that does not verify, A8): nothing published.
            let given = Bool.random(using: &generator) ? 0 : UInt64.random(in: 0...published, using: &generator)
            let restored = MergeModel.restoredDevice(using: &generator)
            let found = Self.checkCarry(
                &model, published: published, given: given, restored: restored,
                continuing: { model, generator in
                    // Old hardware goes on under the earlier ID, and the others with it.
                    for _ in 0..<Int.random(in: 2...20, using: &generator) {
                        Self.randomStep(&model, using: &generator)
                    }
                }, using: &generator)
            if found.renamed { renamed += 1 }
            if found.raised { raised += 1 }
            if found.tied { tied += 1 }
            if found.continued { continued += 1 }
            failures = model.failures
        }
        #expect(failures.isEmpty, "\(failures.joined(separator: "\n"))")
        // Ties (`tied`) are rare under random histories and not asserted here; the exhaustive exploration meets them.
        #expect(
            renamed > 0 && raised > 0 && continued > 0,
            "renamed \(renamed), raised \(raised), continued \(continued), tied \(tied)")
    }

    /// One random step of a history: a device receives another's copy, or makes an edit of a random kind.
    static func randomStep(_ model: inout MergeModel, using generator: inout SeededGenerator) {
        let devices = model.replicas.count
        let index = Int.random(in: 0..<devices, using: &generator)
        if Int.random(in: 0..<100, using: &generator) < 45 {
            model.receive(at: index, from: Int.random(in: 0..<devices, using: &generator))
        } else {
            let operation = Self.operations.randomElement(using: &generator)!
            model.perform(operation, by: index) { Int.random(in: 0..<$0, using: &generator) }
        }
    }

    /// The checks of `reattribution` on one history: the earlier ID (the model's last device) is backed up now and
    /// restored as `restored`, its carry checked against what the others stored; then the history goes on
    /// (`continuing`), and old hardware's later version, the carry and each later version of another device must
    /// merge to one item in every order, losing nothing old hardware published. Returns which cases it reached.
    static func checkCarry(
        _ model: inout MergeModel, published: UInt64, given: UInt64, restored: UUID,
        continuing: (inout MergeModel, inout SeededGenerator) -> Void, using generator: inout SeededGenerator
    ) -> (renamed: Bool, raised: Bool, tied: Bool, continued: Bool) {
        let earlier = model.replicas.count - 1
        let device = model.replicas[earlier].device
        guard let item = model.replicas[earlier].item, let origin = model.replicas[earlier].origin else {
            return (false, false, false, false)
        }
        let backup = MergeModel.Version(item: item, origin: origin)
        let before = model.versions.filter { $0.origin.device != device }
        let found = model.checkReattribution(
            backup, of: device, published: published, given: given, others: before, restored: restored)

        let stored = model.versions.count
        continuing(&model, &generator)
        guard let later = model.replicas[earlier].item, let laterOrigin = model.replicas[earlier].origin else {
            return (found.renamed, found.raised, found.tied, false)
        }
        let a2 = MergeModel.Version(item: later, origin: laterOrigin)
        guard MergeModel.join(a2, backup).item == a2.item else {
            return (found.renamed, found.raised, found.tied, false)
        }
        let carried = MergeModel.carried(backup, from: device, above: published, to: restored)
        let after = model.versions[stored...].filter { $0.origin.device != device }
        for b in after.shuffled(using: &generator).prefix(4) {
            let orders = [
                [carried, a2, b], [carried, b, a2], [a2, carried, b], [a2, b, carried], [b, carried, a2],
                [b, a2, carried],
            ]
            let results = Set(orders.compactMap(MergeModel.fold))
            if results.count != 1 { model.fail("the carry, old hardware's version and another's do not converge") }
            // Every attributed value but the field order's, whose encoding is tagged 2 (`attributedValues`).
            func values(_ item: Item, _ origin: Revision) -> Set<AttributedValue> {
                Set(
                    ItemMerge.attributedValues(item, origin: origin).filter {
                        $0.bytes.count < 8 || $0.bytes[7] != 2
                    })
            }
            let joined = MergeModel.join(a2, b)
            guard let result = results.first else { continue }
            let lost = values(joined.item, joined.origin).subtracting(
                values(result, Revision(version: result.version, device: ItemMerge.zeroDevice)))
            if !lost.isEmpty {
                model.fail("merged with the carry, values old hardware published are gone: \(lost.map(\.revision))")
            }
        }
        return (found.renamed, found.raised, found.tied, true)
    }

    /// A history before a backup that reaches every case `reattribution` counts, by construction, on three devices
    /// (the last the earlier ID): the earlier ID retitles the item; a third device receives that and edits a field
    /// (a part that has seen the earlier ID above a bound of 0: `raised`); the earlier ID receives it and retitles
    /// again, which nobody else sees (something to carry: `renamed`). Returns it with what the others had seen of the
    /// earlier ID (`published`).
    static func everyCarryCase(context: String) -> (MergeModel, UInt64) {
        var model = MergeModel(devices: 3)
        model.context = context
        model.perform(.setTitle, by: 2) { _ in 0 }
        model.receive(at: 0, from: 2)
        model.perform(.setField, by: 0) { _ in 0 }
        model.receive(at: 2, from: 0)
        let published = model.seenByOthers(of: 2)
        model.perform(.setTitle, by: 2) { _ in 0 }
        return (model, published)
    }

    /// After the backup: old hardware edits a field under the earlier ID (a version containing the backup:
    /// `continued`), and the second device receives the third's, a later version of another device to merge with.
    static func continueEveryCarryCase(_ model: inout MergeModel, _ generator: inout SeededGenerator) {
        model.perform(.setField, by: 2) { _ in 1 }
        model.receive(at: 1, from: 0)
    }

    /// The checks every history ends with: the laws on random triples of the versions stored, the same versions in
    /// other orders with repeats, then everything exchanged, converged and nothing typed lost.
    static func checkHistory(_ model: inout MergeModel, using generator: inout SeededGenerator) {
        let versions = model.versions
        for _ in 0..<12 {
            model.checkLaws(
                versions.randomElement(using: &generator)!, versions.randomElement(using: &generator)!,
                versions.randomElement(using: &generator)!)
        }
        // The same set of versions, delivered in different orders and with repeats, to three more devices.
        let delivered = (0..<Int.random(in: 2...6, using: &generator)).map { _ in
            versions.randomElement(using: &generator)!
        }
        let reference = MergeModel.fold(delivered)
        for _ in 0..<3 {
            let repeats = (0..<3).map { _ in delivered.randomElement(using: &generator)! }
            if MergeModel.fold((delivered + repeats).shuffled(using: &generator)) != reference {
                model.fail("the same versions in another order, with repeats, gave another item")
            }
        }

        if !model.settleAll() { model.fail("devices kept changing after exchanging everything") }
        model.checkConverged()
    }

    /// A history that reaches every case `randomHistories` counts, by construction: two devices retitle the item
    /// concurrently and one merges the other's (a merge written, holding a conflict); it resolves the conflict, trashes
    /// the item and deletes it permanently (an erasure) while the other edits a field it never saw trashed; that edit
    /// reaches the deleting device, which keeps it after the deletion.
    static func everyCase(context: String) -> MergeModel {
        var model = MergeModel(devices: 2)
        model.context = context
        model.perform(.setTitle, by: 0) { _ in 0 }
        model.perform(.setTitle, by: 1) { _ in 0 }
        model.receive(at: 0, from: 1)
        model.perform(.resolve, by: 0) { _ in 0 }
        model.perform(.trash, by: 0) { _ in 0 }
        model.perform(.setField, by: 1) { _ in 0 }
        model.perform(.delete, by: 0) { _ in 0 }
        model.receive(at: 0, from: 1)
        return model
    }

    /// Edits of every kind; the kinds that only matter once something else has happened are drawn more often.
    static let operations: [MergeModel.Operation] =
        MergeModel.Operation.allCases + [.setField, .setField, .setField, .trash, .resolve, .resolve, .delete, .delete]
}
