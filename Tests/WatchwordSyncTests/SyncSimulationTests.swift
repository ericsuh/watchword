import Foundation
import Testing
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// Milestone 3's exit criterion (docs/03-implementation-plan.md; docs/04-test-plan.md §3, F7.x): N devices, random
/// partitions, concurrent edits and deletions, an eventually consistent server that reorders and duplicates listings,
/// devices locking and unlocking — and after the partition heals, every device holds the same items.
///
/// Named `LongRunning…` so the nightly `test:long` run picks it up with `WATCHWORD_LONG_TESTS=1`, which widens the
/// schedule, and `WATCHWORD_TEST_SEED`, which varies it; a failing nightly is replayed with its seed.
@Suite("Multi-device sync simulation")
struct LongRunningSyncSimulationTests {
    @Test("devices converge under random schedules, partitions, delays, locks and offline edits", arguments: [1, 2, 3])
    func convergence(_ run: UInt64) async throws {
        let seed = TestEnvironment.seed(fallback: 0x5EED_0000) &+ run
        var generator = SeededGenerator(seed: seed)
        let deviceCount = TestEnvironment.iterations(standard: 3, long: 5)
        let steps = TestEnvironment.iterations(standard: 300, long: 2_500)

        let server = SimulatedServer(seed: seed, maximumVisibilityDelay: 4, duplicateListings: true)
        let keys = FakeAccountKeys(seed: seed)
        await keys.addVaultKey(vaultID: Household.vault)
        var configuration = SyncTestClient.configuration
        configuration.snapshotThreshold = 6
        var devices: [SyncTestClient] = []
        for _ in 0..<deviceCount {
            let id = UUID.random(using: &generator)
            await keys.trust(device: id)
            devices.append(
                SyncTestClient(
                    deviceID: id, vaultID: Household.vault, keys: keys, transport: await server.transport(for: id),
                    configuration: configuration))
        }

        // A stray object under the vault's prefix that nobody can verify.
        let stray = UUID.random(using: &generator)
        await server.plant(
            SyncObjectLocation.segment(vaultID: Household.vault, author: stray, sequence: 1).name, contents: [1, 2, 3])

        var itemIDs: [UUID] = []
        var secrets: [String] = []
        // Every field value any device saved, by item; and the items someone erased (explicitly).
        var savedValues: [UUID: Set<String>] = [:]
        var erased: Set<UUID> = []
        var savedStates: [Int: SyncState] = [:]
        var locked: Set<Int> = []
        var rejections: [SyncRejection] = []
        var plantedCopies = 0
        var forkedNames: Set<String> = []
        var forksMerged: Set<String> = []
        // Someone with the store (A1) plants a junk copy beside an object: a conflict version, or a renamed file
        // (§7.5). It must cost a check and change nothing. The names are never empty: the stray is one of them.
        func plantJunkCopy(at step: Int, using generator: inout SeededGenerator) async {
            let names = await server.allObjects.keys.sorted()
            guard !names.isEmpty else { return }
            let name = names[Int.random(in: 0..<names.count, using: &generator)]
            await server.plantCopy(name, contents: [UInt8(truncatingIfNeeded: step), 0x4A, 0x55, 0x4E, 0x4B])
            plantedCopies += 1
        }
        // The coverage the run asserts is made, not hoped for: one junk copy at a seeded step in every run, whatever
        // the rolls (a roll of 59 adds more). Drawn from a generator of its own, so it draws nothing from `generator`;
        // the copy can still shift the server's own listing draws, and so which branch a later roll takes: a seed
        // replays on this tree, not the schedule it drew before.
        var coverage = SeededGenerator(seed: seed ^ 0xC0FE_C0FE_C0FE_C0FE)
        let copyStep = Int.random(in: (steps / 4)..<(steps * 3 / 4), using: &coverage)
        for step in 0..<steps {
            await server.advance()
            if step == copyStep { await plantJunkCopy(at: step, using: &coverage) }
            let index = Int.random(in: 0..<deviceCount, using: &generator)
            let device = devices[index]
            let roll = Int.random(in: 0..<100, using: &generator)
            // Opened only when the step needs them: decrypting every item at every step dominated the run time.
            let existing = (10..<49).contains(roll) && !locked.contains(index) ? try await device.items() : [:]
            switch roll {
            case 0..<10 where !locked.contains(index):
                let secret = "s3cret-\(seed)-\(step)"
                secrets.append(secret)
                let item = try await device.save(
                    Household.login(UUID.random(using: &generator), title: "Title-\(step)", password: secret))
                itemIDs.append(item.id)
                savedValues[item.id, default: []].formUnion(item.fields.map(\.value))
            case 10..<45 where !locked.contains(index) && !existing.isEmpty:
                let id = existing.keys.sorted { $0.precedes($1) }[Int.random(in: 0..<existing.count, using: &generator)]
                var edited = existing[id]!
                ItemMergeTests.randomEdit(&edited, using: &generator)
                let saved = try await device.save(edited)
                savedValues[id, default: []].formUnion(saved.fields.map(\.value))
            case 45..<49 where !locked.contains(index) && !existing.isEmpty:
                let id = existing.keys.sorted { $0.precedes($1) }[Int.random(in: 0..<existing.count, using: &generator)]
                try await device.delete(id)
                erased.insert(id)
            case 49..<55:
                // Offline about a third of the time it is decided.
                let target = Int.random(in: 0..<deviceCount, using: &generator)
                await server.setOffline(devices[target].deviceID, Int.random(in: 0..<3, using: &generator) == 0)
            case 55..<58 where !locked.contains(index):
                locked.insert(index)
                await device.keyring.lock()
            case 58:
                // Now and then the device's sync state is rolled back (a restored backup): it must recover.
                if let saved = savedStates[index] {
                    await device.syncState.tamper(saved)
                } else if let current = await device.state() {
                    savedStates[index] = current
                }
            case 59:
                await plantJunkCopy(at: step, using: &generator)
            case 60 where !locked.contains(index):
                // The device's stream forks: a second, validly signed copy of its newest segment, carrying what it
                // holds of its own writing now, as an installation restored from a backup would publish it.
                if let sequence = await device.state()?.lastPublishedSequence, sequence > 0 {
                    let name = SyncObjectLocation.segment(
                        vaultID: Household.vault, author: await device.deviceID, sequence: sequence
                    ).name
                    if await server.allObjects[name] != nil {
                        let id = await device.deviceID
                        let rows = await device.store.records(in: Household.vault, kind: .item).filter {
                            $0.deviceID == id
                        }
                        await server.plantCopy(name, contents: try await device.signedSegment(sequence, carrying: rows))
                        forkedNames.insert(name)
                    }
                }
            default:
                // A locked device syncs (download only) or is unlocked first, as the person returns to it.
                if locked.contains(index), Bool.random(using: &generator) {
                    locked.remove(index)
                    await device.keyring.unlock()
                }
                let report = try await device.sync()
                rejections += report.rejected
                forksMerged.formUnion(report.forkedObjects)
            }
        }

        // Heal: everyone online and unlocked, everything visible, sync until nothing changes.
        await server.heal()
        for device in devices { await device.keyring.unlock() }
        var settled = false
        for _ in 0..<16 where !settled {
            settled = true
            await server.heal()
            for device in devices {
                let report = try await device.sync()
                rejections += report.rejected
                forksMerged.formUnion(report.forkedObjects)
                #expect(report.quarantined.isEmpty)
                if report.applied > 0 || report.segmentsWritten > 0 || report.snapshotsWritten > 0 { settled = false }
            }
        }
        #expect(settled, "seed \(seed): devices kept changing after the partition healed")
        // The schedule did exercise conflict copies (by construction, `copyStep`), and only names that were forked
        // were merged as forks.
        #expect(plantedCopies > 0 && forksMerged.isSubset(of: forkedNames), "seed \(seed)")
        for device in devices {
            #expect(await device.state()?.handOnOwed == false, "seed \(seed): a fork was never handed on")
        }
        // The stray object is the only thing an honest run rejects.
        #expect(
            rejections.allSatisfy { $0.reason == .format(.badMagic) || $0.reason == .format(.truncated) },
            "seed \(seed): an honest run rejected \(rejections)")

        let reference = try await devices[0].items().mapValues(MergeFixtures.current)
        for device in devices.dropFirst() {
            let mine = try await device.items().mapValues(MergeFixtures.current)
            #expect(mine == reference, "seed \(seed)")
        }

        // Nothing anyone typed was lost: every field value saved for an item nobody erased is still in it on every
        // device — shown, kept as a conflict, retained after an edit settled one, or in its history (PRD F7.7).
        for device in devices {
            let items = try await device.items()
            for (id, values) in savedValues where !erased.contains(id) {
                guard let item = items[id] else {
                    Issue.record("seed \(seed): item \(id) disappeared though nobody erased it")
                    continue
                }
                var present = Set(item.fields.map(\.value))
                present.formUnion(item.history.flatMap(\.fields).map(\.value))
                for conflict in Array(item.conflicts.values.joined()) + item.retainedValues {
                    if case .field(let field?) = conflict.value { present.insert(field.value) }
                }
                let lost = values.subtracting(present)
                #expect(lost.isEmpty, "seed \(seed): values lost from \(id): \(lost)")
            }
        }

        // A device that joins now, from whatever snapshots and segments remain, sees the same vault.
        let late = UUID.random(using: &generator)
        await keys.trust(device: late)
        let joiner = SyncTestClient(
            deviceID: late, vaultID: Household.vault, keys: keys, transport: await server.transport(for: late),
            configuration: configuration)
        let joined = try await joiner.sync()
        #expect(
            joined.rejected.count == 1 && Set(joined.waiting.keys).isSubset(of: [stray]),
            "seed \(seed): \(joined.rejected) \(joined.waiting)")
        #expect(try await joiner.items().mapValues(MergeFixtures.current) == reference, "seed \(seed)")

        // Transports carry ciphertext only (F7.3): no title or password the run wrote appears in any object.
        let objects = await server.allObjects.values
        for secret in secrets.prefix(50) + ["Title-"] {
            let needle = Array(secret.utf8)
            for bytes in objects {
                let found =
                    bytes.count >= needle.count
                    && (0...(bytes.count - needle.count)).contains {
                        bytes[$0..<($0 + needle.count)].elementsEqual(needle)
                    }
                #expect(!found, "seed \(seed): \(secret) reached the transport")
            }
        }
    }

    /// The store is reset in the middle of a random schedule, more than once (docs/02-architecture.md §7.10): devices
    /// go on editing, deleting and syncing, some offline across the reset, and each device's person answers the
    /// question at some later, random moment, or only at the end. Until a device is answered it uploads no snapshot;
    /// afterwards every device holds the same items, nothing anyone typed is lost, and a device that joins from
    /// what the store then holds sees the same vault.
    ///
    /// Run 3 also resets the store before the random schedule starts, at a moment it makes: one device has merged the
    /// others' streams and published nothing (see below).
    @Test("devices converge after the store is reset mid-run and their people answer at random", arguments: [1, 2, 3])
    func resetConvergence(_ run: UInt64) async throws {
        let seed = TestEnvironment.seed(fallback: 0x5E5E_0000) &+ run
        var generator = SeededGenerator(seed: seed)
        let deviceCount = TestEnvironment.iterations(standard: 3, long: 5)
        let publishFirst = run == 3 ? deviceCount - 1 : deviceCount
        let steps = TestEnvironment.iterations(standard: 240, long: 2_000)
        let resets = Set((1...2).map { _ in Int.random(in: (steps / 5)..<(steps * 4 / 5), using: &generator) })

        let server = SimulatedServer(seed: seed, maximumVisibilityDelay: 3, duplicateListings: true)
        let keys = FakeAccountKeys(seed: seed)
        await keys.addVaultKey(vaultID: Household.vault)
        var configuration = SyncTestClient.configuration
        configuration.snapshotThreshold = 6
        var devices: [SyncTestClient] = []
        for _ in 0..<deviceCount {
            let id = UUID.random(using: &generator)
            await keys.trust(device: id)
            devices.append(
                SyncTestClient(
                    deviceID: id, vaultID: Household.vault, keys: keys, transport: await server.transport(for: id),
                    configuration: configuration))
        }

        var savedValues: [UUID: Set<String>] = [:]
        var erased: Set<UUID> = []
        // Devices whose last sync said the store lacks what they hold: their person has a question to answer.
        var asked: Set<Int> = []
        var answers = 0
        var rejections: [SyncRejection] = []
        // The coverage runs 1 and 2 assert (somebody is asked, and answers) is made, not hoped for: every device
        // publishes before the loop, whatever the rolls. After a reset, each device's first sync with a listing then
        // finds its own newest segment gone and its own stream lacking (SR19), and is suspicious in that same sync,
        // before it could write a snapshot (none is written while suspicious and unanswered). So after a reset nobody
        // writes a snapshot until someone hands on, a suspicion ends only when a listed snapshot stands for what was
        // lacking, and the first one to end is ended by an answer: a roll below that reached the transport, or the
        // heal, which syncs every device and answers each one still asked. Both are counted. The coverage draws
        // nothing from `generator`, but the items it adds change which branch later rolls take: a seed replays on this
        // tree, not the schedule it drew before.
        var coverage = SeededGenerator(seed: seed ^ 0xC0FE_C0FE_C0FE_C0FE)
        for (index, device) in devices.prefix(publishFirst).enumerated() {
            let first = try await device.save(
                Household.login(UUID.random(using: &coverage), title: "Title-first-\(index)", password: "p-first"))
            savedValues[first.id, default: []].formUnion(first.fields.map(\.value))
            let published = try await device.sync()
            try #require(
                published.segmentsWritten > 0, "seed \(seed): device \(index) published nothing before the first reset")
        }
        // Run 3 breaks that premise on purpose, for the interleaving it excludes: its last device merges the others'
        // streams, publishing nothing (one segment each is below any snapshot, so it owes no acknowledgement), and
        // then the store is reset. That device is not asked: nothing of its own is missing. It goes on publishing
        // into the emptied store and may write an ordinary snapshot that covers the others' streams and ends their
        // suspicions unanswered, so run 3 asserts no answer; convergence and nothing lost are checked as in the
        // others. At random this was rare: a device acknowledges the first snapshot it merges, and so has published.
        if publishFirst < deviceCount {
            let reader = devices[publishFirst]
            await server.heal()
            let read = try await reader.sync()
            let state = try #require(await reader.state(), "seed \(seed)")
            let readerID = await reader.deviceID
            try #require(
                read.segmentsWritten == 0 && state.lastPublishedSequence == 0
                    && state.merged.filter { $0.key != readerID && $0.value > 0 }.count == publishFirst,
                "seed \(seed): the reader published, or did not merge every other stream, before the reset")
            await server.removeEverything()
        }
        for step in 0..<steps {
            await server.advance()
            if resets.contains(step) { await server.removeEverything() }
            let index = Int.random(in: 0..<deviceCount, using: &generator)
            let device = devices[index]
            let roll = Int.random(in: 0..<100, using: &generator)
            let existing = (10..<49).contains(roll) ? try await device.items() : [:]
            switch roll {
            case 0..<10:
                let item = try await device.save(
                    Household.login(UUID.random(using: &generator), title: "Title-\(step)", password: "p-\(step)"))
                savedValues[item.id, default: []].formUnion(item.fields.map(\.value))
            case 10..<45 where !existing.isEmpty:
                let id = existing.keys.sorted { $0.precedes($1) }[Int.random(in: 0..<existing.count, using: &generator)]
                var edited = existing[id]!
                ItemMergeTests.randomEdit(&edited, using: &generator)
                let saved = try await device.save(edited)
                savedValues[id, default: []].formUnion(saved.fields.map(\.value))
            case 45..<49 where !existing.isEmpty:
                let id = existing.keys.sorted { $0.precedes($1) }[Int.random(in: 0..<existing.count, using: &generator)]
                try await device.delete(id)
                erased.insert(id)
            case 49..<56:
                let target = Int.random(in: 0..<deviceCount, using: &generator)
                await server.setOffline(devices[target].deviceID, Int.random(in: 0..<3, using: &generator) == 0)
            case 56..<62 where asked.contains(index):
                // The person says yes.
                let report = try await device.engine.sync(handingOn: true)
                rejections += report.rejected
                if !report.transportUnavailable {
                    #expect(!report.storeLacksObjects, "seed \(seed): still lacking after the upload")
                    asked.remove(index)
                    answers += 1
                }
            default:
                let report = try await device.sync(reconcile: roll == 99)
                rejections += report.rejected
                if report.storeLacksObjects {
                    #expect(report.snapshotsWritten == 0 && report.collected == 0, "seed \(seed): uploaded unasked")
                    asked.insert(index)
                } else if !report.transportUnavailable {
                    asked.remove(index)
                }
            }
        }

        // Heal: everyone online, everything visible; every person who is asked answers; sync until nothing changes.
        var settled = false
        for _ in 0..<24 where !settled {
            settled = true
            await server.heal()
            for device in devices {
                var report = try await device.sync()
                if report.storeLacksObjects {
                    report = try await device.engine.sync(handingOn: true)
                    answers += 1
                    settled = false
                }
                rejections += report.rejected
                #expect(report.quarantined.isEmpty && !report.storeLacksObjects, "seed \(seed)")
                if report.applied > 0 || report.segmentsWritten > 0 || report.snapshotsWritten > 0 { settled = false }
            }
        }
        #expect(settled, "seed \(seed): devices kept changing after the partition healed")
        #expect(rejections.isEmpty, "seed \(seed): an honest run rejected \(rejections)")
        if publishFirst == deviceCount { #expect(answers > 0, "seed \(seed): the schedule never asked anyone") }

        let reference = try await devices[0].items().mapValues(MergeFixtures.current)
        for device in devices.dropFirst() {
            #expect(try await device.items().mapValues(MergeFixtures.current) == reference, "seed \(seed)")
        }
        for device in devices {
            let items = try await device.items()
            for (id, values) in savedValues where !erased.contains(id) {
                guard let item = items[id] else {
                    Issue.record("seed \(seed): item \(id) disappeared though nobody erased it")
                    continue
                }
                var present = Set(item.fields.map(\.value))
                present.formUnion(item.history.flatMap(\.fields).map(\.value))
                for conflict in Array(item.conflicts.values.joined()) + item.retainedValues {
                    if case .field(let field?) = conflict.value { present.insert(field.value) }
                }
                let lost = values.subtracting(present)
                #expect(lost.isEmpty, "seed \(seed): values lost from \(id): \(lost)")
            }
            #expect(try await device.sync().waiting.isEmpty, "seed \(seed): a stream is still waited for")
        }

        // A device that joins now, from what the store holds after the resets, sees the same vault.
        let late = UUID.random(using: &generator)
        await keys.trust(device: late)
        let joiner = SyncTestClient(
            deviceID: late, vaultID: Household.vault, keys: keys, transport: await server.transport(for: late),
            configuration: configuration)
        let joined = try await joiner.sync()
        #expect(joined.rejected.isEmpty && joined.waiting.isEmpty, "seed \(seed): \(joined.waiting)")
        #expect(try await joiner.items().mapValues(MergeFixtures.current) == reference, "seed \(seed)")
    }
}

extension UUID {
    static func random(using generator: inout SeededGenerator) -> UUID {
        let a = generator.next()
        let b = generator.next()
        let bytes =
            (0..<8).map { UInt8(truncatingIfNeeded: a >> (8 * $0)) }
            + (0..<8).map {
                UInt8(truncatingIfNeeded: b >> (8 * $0))
            }
        return UUID(
            uuid: (
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6] & 0x0F | 0x40, bytes[7],
                bytes[8] & 0x3F | 0x80, bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
            ))
    }
}
