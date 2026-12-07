import Foundation
import Testing
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

/// The band engine's delivery model (docs/adr/0011-state-based-sync.md, "Tests", P1 and P2), over random histories:
/// several devices edit, create, delete and sync through a store that drops, duplicates and reorders listings, and
/// sometimes takes a compare-and-swap away; then fresh readers fold the bands that store holds, together with random
/// earlier versions of them, in random subsets and orders, until each has seen every current band.
///
/// What is checked, exactly (open question 1 of the ADR, `docs/10-sync-correctness.md` §5):
///
/// - **P1, without permanent deletion: exact.** Every reader, whatever subset of earlier bands it saw and in whatever
///   order, holds exactly the items the settled devices hold, as `MergeFixtures.current` compares them.
/// - **With permanent deletion.** (a) The erasures every reader and device holds are the same: their join is exact
///   (`ItemErasures` is a set, joined by union). (b) Safety: nothing any device saved of an item nobody erased is
///   missing anywhere (P2). (c) Convergence once kept versions are republished: a reader may keep more or less covered
///   content beside a kept edit than another, depending on order (§5); once every reader has published its bands
///   (a version kept after a deletion is its own write) and every device and reader has synced until nothing is
///   written, all hold the same items. How many readers differed before republishing is printed, not asserted.
/// - **Revocation.** Part way through, a device is revoked (two in a long run) and the rest carry on without it. A
///   revoked device's bands are never fetched again (ADR 0011, departure 5), so what it saved counts as kept only where
///   a device still trusted held it at the revocation: that work must then survive everywhere, carried on in the
///   bands of the devices that read it (the hand-on), and no device or fresh reader fetches a revoked device's band
///   after the revocation, let alone accepts one. What only the revoked device held is printed, not asserted.
/// - **Kinds passed over (review Info D).** Every other device is of the later version and records scan status
///   (`scanStatus`, joined by `StatusJoinMerger`); the rest are of the earlier version and pass it over: they keep it
///   in the stash, several carriers' entries of one record side by side, and hand on a revoked carrier's. Part way
///   through, one of them upgrades and joins what it kept. Every observation a trusted device held at a revocation, in
///   its store or its stash, must reach every device, every fresh reader of either version, and a reader that carries
///   the kind.
///
/// Named `LongRunning…` so the nightly widens it (`WATCHWORD_LONG_TESTS=1`) and varies it (`WATCHWORD_TEST_SEED`).
@Suite("Band sync delivery model")
struct LongRunningBandSyncSimulationTests {
    @Test("P1: any subset and order of delivered bands gives the same join, and nothing is lost", arguments: [1, 2, 3])
    func withoutDeletion(_ run: UInt64) async throws {
        try await simulate(run: run, deletions: false)
    }

    @Test(
        "with deletions: erasures join exactly, nothing unseen is erased, readers converge once republished",
        arguments: [1, 2, 3])
    func withDeletion(_ run: UInt64) async throws {
        try await simulate(run: run, deletions: true)
    }

    func simulate(run: UInt64, deletions: Bool) async throws {
        let seed = TestEnvironment.seed(fallback: 0xBA4D_0000) &+ run &+ (deletions ? 100 : 0)
        var generator = SeededGenerator(seed: seed)
        let deviceCount = TestEnvironment.iterations(standard: 3, long: 5)
        let steps = TestEnvironment.iterations(standard: 160, long: 1_500)
        let readerCount = TestEnvironment.iterations(standard: 3, long: 8)
        let bandCount = 8
        let keys = FakeAccountKeys(seed: seed)
        await keys.addVaultKey(vaultID: BandHousehold.vault)
        let base = InMemoryBandTransport(conflictBehaviour: run % 2 == 0 ? .keepBoth : .refuse)
        var devices: [BandTestClient] = []
        var views: [HostileBandTransport] = []
        for index in 0..<deviceCount {
            let id = UUID.random(using: &generator)
            await keys.trust(device: id)
            let view = HostileBandTransport(
                base: base, seed: seed &+ UInt64(index), duplicatesAndReorders: true, dropPercent: 20)
            views.append(view)
            devices.append(
                BandTestClient(
                    deviceID: id, vaultID: BandHousehold.vault, keys: keys, transport: view, bandCount: bandCount,
                    carriesScanStatus: index % 2 == 0))
        }

        var savedValues: [UUID: Set<String>] = [:]
        var savedBy: [Int: [UUID: Set<String>]] = [:]
        var live = Array(0..<deviceCount)
        var revoked: Set<UUID> = []
        var droppedWithRevoked = 0
        let revocations = min(deviceCount - 1, TestEnvironment.iterations(standard: 1, long: 2))
        let revocationSteps = (1...revocations).map { steps * $0 / (revocations + 1) }
        var erased: Set<UUID> = []
        var lostCompareAndSwaps = 0
        var rollbacks = 0
        var statusGenerator = SeededGenerator(seed: seed ^ 0x5CA7)
        var savedStatus: [UUID: Set<UInt8>] = [:]
        var statusBy: [Int: [UUID: Set<UInt8>]] = [:]
        var droppedStatusWithRevoked = 0
        var fetchesAtRevocation: [UUID: Int] = [:]
        let upgradeStep = steps * 2 / 3
        var upgraded = false
        for step in 0..<steps {
            if revocationSteps.contains(step) {
                // A device is revoked without warning: what a trusted device held of its work at that moment is kept,
                // in its store or, for a kind it passes over, in its stash.
                let gone = live.remove(at: Int.random(in: 0..<live.count, using: &generator))
                var held: [UUID: Set<String>] = [:]
                var heldStatus: [UUID: Set<UInt8>] = [:]
                for other in live {
                    held.merge(try await presentValues(devices[other])) { $0.union($1) }
                    heldStatus.merge(try await devices[other].heldObservations()) { $0.union($1) }
                }
                for (id, values) in savedBy[gone] ?? [:] {
                    let unheld = values.subtracting(held[id] ?? [])
                    droppedWithRevoked += unheld.count
                    savedValues[id]?.subtract(unheld)
                }
                for (id, observations) in statusBy[gone] ?? [:] {
                    let unheld = observations.subtracting(heldStatus[id] ?? [])
                    droppedStatusWithRevoked += unheld.count
                    savedStatus[id]?.subtract(unheld)
                }
                await keys.retire(device: devices[gone].deviceID)
                revoked.insert(devices[gone].deviceID)
                fetchesAtRevocation[devices[gone].deviceID] = await fetches(of: devices[gone].deviceID, in: views)
            }
            if step == upgradeStep, !upgraded {
                // A device of the earlier version upgrades, and joins what it kept of the kind it learns.
                for index in live where !(await devices[index].carriesScanStatus) {
                    await devices[index].upgrade()
                    upgraded = true
                    break
                }
            }
            let index = live[Int.random(in: 0..<live.count, using: &generator)]
            let device = devices[index]
            let roll = Int.random(in: 0..<100, using: &generator)
            let existing = (10..<50).contains(roll) ? try await device.items() : [:]
            switch roll {
            case 0..<10:
                let item = try await device.save(
                    Household.login(
                        UUID.random(using: &generator), title: "Title-\(step)", password: "pw-\(seed)-\(step)"))
                savedValues[item.id, default: []].formUnion(item.fields.map(\.value))
                savedBy[index, default: [:]][item.id, default: []].formUnion(item.fields.map(\.value))
            case 10..<45 where !existing.isEmpty:
                let id = existing.keys.sorted { $0.precedes($1) }[Int.random(in: 0..<existing.count, using: &generator)]
                var edited = existing[id]!
                ItemMergeTests.randomEdit(&edited, using: &generator)
                let saved = try await device.save(edited)
                savedValues[id, default: []].formUnion(saved.fields.map(\.value))
                savedBy[index, default: [:]][id, default: []].formUnion(saved.fields.map(\.value))
            case 45..<50 where deletions && !existing.isEmpty:
                let id = existing.keys.sorted { $0.precedes($1) }[Int.random(in: 0..<existing.count, using: &generator)]
                try await device.delete(id)
                erased.insert(id)
            case 50..<55:
                try await device.pull()
            case 55..<58:
                lostCompareAndSwaps += try await device.publish().lostCompareAndSwap
            case 58..<62:
                // A second installation of this device (restored over itself) writes one of its bands meanwhile.
                let rows = await device.store.records(in: BandHousehold.vault, kind: .item)
                if let row = rows.first {
                    let band = try await device.band(of: row.recordID)
                    let racing = try await device.signedBand(
                        index: band, counter: (try await device.state().counter) + 1,
                        records: [BandRecord(key: row.key, row: row, erasure: nil)])
                    await views[index].raceNextPut(
                        BandLocation(vaultID: BandHousehold.vault, device: device.deviceID, index: band).name,
                        with: racing)
                }
            default:
                lostCompareAndSwaps += try await device.sync().lostCompareAndSwap
            }
            // Beside that, from a generator of its own (so the histories above stay as they were), a device of the
            // later version sometimes records a check: of an item it holds, or of a record another device checked.
            if await device.carriesScanStatus, Int.random(in: 0..<100, using: &statusGenerator) < 12 {
                let items = try await device.items().keys.sorted { $0.precedes($1) }
                let known = savedStatus.keys.sorted { $0.precedes($1) }
                let id =
                    (Bool.random(using: &statusGenerator) ? items : known).randomElement(using: &statusGenerator)
                    ?? UUID.random(using: &statusGenerator)
                let observations = try await device.observe(
                    UInt8.random(in: 0...255, using: &statusGenerator), of: id)
                savedStatus[id, default: []].formUnion(observations)
                statusBy[index, default: [:]][id, default: []].formUnion(observations)
            }
        }

        // Heal, and sync until nothing is written anywhere.
        for view in views { await view.heal() }
        devices = live.map { devices[$0] }
        let household = BandHousehold(keys: keys, base: base, devices: devices)
        try await household.settle(maximumRounds: 16)
        let reference = try await BandHousehold.current(devices[0])
        let referenceErasures = try await devices[0].state().erasures
        for device in devices.dropFirst() {
            #expect(try await BandHousehold.current(device) == reference, "seed \(seed): devices differ")
            #expect(try await device.state().erasures == referenceErasures, "seed \(seed)")
        }
        try await expectNothingLost(devices, savedValues: savedValues, erased: erased, seed: seed)
        try await expectObservations(devices, savedStatus: savedStatus, seed: seed)

        // Fresh readers fold the store's bands and random earlier versions of them, in random subsets and orders.
        let histories = await base.allHistories
        var readers: [BandTestClient] = []
        var differedBeforeRepublishing = 0
        for readerIndex in 0..<readerCount {
            let id = UUID.random(using: &generator)
            await keys.trust(device: id)
            let view = HostileBandTransport(
                base: base, seed: seed &+ 1_000 &+ UInt64(readerIndex), duplicatesAndReorders: true, dropPercent: 60)
            await view.serveStale(history: histories, percent: 40)
            // Readers of both versions: the earlier passes scan status over, the later joins it.
            let reader = BandTestClient(
                deviceID: id, vaultID: BandHousehold.vault, keys: keys, transport: view, bandCount: bandCount,
                carriesScanStatus: readerIndex % 2 == 1)
            views.append(view)
            for _ in 0..<Int.random(in: 1...12, using: &generator) {
                rollbacks += try await reader.pull().rollbacks.count
            }
            await view.heal()
            var rounds = 0
            while try await reader.pull().fetched > 0 {
                rounds += 1
                if rounds > 8 { break }
            }
            let held = try await BandHousehold.current(reader)
            let acceptedRevoked = try await reader.state().accepted.keys.filter {
                BandLocation(name: $0).map { revoked.contains($0.device) } ?? false
            }
            #expect(acceptedRevoked.isEmpty, "seed \(seed): a reader accepted a revoked device's band")
            #expect(try await reader.state().erasures == referenceErasures, "seed \(seed): erasures differ")
            if deletions {
                if held != reference { differedBeforeRepublishing += 1 }
            } else {
                #expect(held == reference, "seed \(seed): reader \(readerIndex) folded another state")
            }
            readers.append(reader)
        }
        try await expectNothingLost(readers, savedValues: savedValues, erased: erased, seed: seed)
        try await expectObservations(readers, savedStatus: savedStatus, seed: seed)
        // No device and no reader fetched a revoked device's band after its revocation (ADR 0011, departure 5).
        for (gone, before) in fetchesAtRevocation {
            #expect(await fetches(of: gone, in: views) == before, "seed \(seed): a revoked device's band was fetched")
        }
        // The run did exercise what it is about: items, stale bands joined and reported, and (on a store that
        // refuses them) compare-and-swaps lost to a second installation.
        #expect(reference.count >= 5 && rollbacks > 0, "seed \(seed): \(reference.count) items, \(rollbacks) rollbacks")
        #expect(revoked.count == revocations && revocations >= 1, "seed \(seed)")
        // ... and scan status, passed over by the earlier version into its stash.
        let keptByReader = try await readers[0].state().stash.count
        #expect(!savedStatus.isEmpty && keptByReader > 0, "seed \(seed): no scan status passed over")
        print(
            "band delivery model, seed \(seed): \(revoked.count) devices revoked, \(droppedWithRevoked) values and "
                + "\(droppedStatusWithRevoked) observations held only by a revoked device, \(savedStatus.count) "
                + "records with scan status, \(keptByReader) stash slots in an earlier reader, upgraded: \(upgraded)")
        if run % 2 == 1 { #expect(lostCompareAndSwaps > 0, "seed \(seed)") }

        if deletions {
            // Every reader publishes (it enrols), and everyone syncs until nothing is written: one state everywhere.
            try await household.settle(devices + readers, maximumRounds: 16)
            let settled = try await BandHousehold.current(devices[0])
            for client in devices + readers {
                #expect(try await BandHousehold.current(client) == settled, "seed \(seed): did not converge")
            }
            try await expectNothingLost(devices + readers, savedValues: savedValues, erased: erased, seed: seed)
            try await expectObservations(devices + readers, savedStatus: savedStatus, seed: seed)
            print(
                "band delivery model, seed \(seed): \(erased.count) items erased, \(differedBeforeRepublishing) of "
                    + "\(readerCount) readers differed from the devices before republishing")
        }
    }

    /// P2: nothing anyone saved of an item nobody erased is missing: shown, kept as a conflict, retained after an
    /// edit settled one, or in its history (PRD F7.7).
    func expectNothingLost(
        _ clients: [BandTestClient], savedValues: [UUID: Set<String>], erased: Set<UUID>, seed: UInt64
    ) async throws {
        for client in clients {
            let present = try await presentValues(client)
            for (id, values) in savedValues where !erased.contains(id) && !values.isEmpty {
                guard let held = present[id] else {
                    Issue.record("seed \(seed): item \(id) disappeared though nobody erased it")
                    continue
                }
                let lost = values.subtracting(held)
                #expect(lost.isEmpty, "seed \(seed): values lost from \(id): \(lost)")
            }
        }
    }

    /// Every observation that counts as kept is held by every client: in its store if it carries scan status, and in
    /// its stash, every carrier's entries side by side, if it passes it over.
    func expectObservations(_ clients: [BandTestClient], savedStatus: [UUID: Set<UInt8>], seed: UInt64) async throws {
        for client in clients {
            let held = try await client.heldObservations()
            for (id, observations) in savedStatus {
                let lost = observations.subtracting(held[id] ?? [])
                #expect(lost.isEmpty, "seed \(seed): observations of \(id) lost: \(lost.sorted())")
            }
        }
    }

    /// How many fetches of `device`'s band names `views` have served.
    func fetches(of device: UUID, in views: [HostileBandTransport]) async -> Int {
        let prefix = BandLocation.prefix(BandHousehold.vault, device: device)
        var count = 0
        for view in views {
            for (name, fetched) in await view.fetchCounts where name.hasPrefix(prefix) { count += fetched }
        }
        return count
    }

    /// Every field value a client holds of each item: shown, in its history, kept as a conflict or retained.
    func presentValues(_ client: BandTestClient) async throws -> [UUID: Set<String>] {
        var present: [UUID: Set<String>] = [:]
        for (id, item) in try await client.items() {
            var values = Set(item.fields.map(\.value))
            values.formUnion(item.history.flatMap(\.fields).map(\.value))
            for conflict in Array(item.conflicts.values.joined()) + item.retainedValues {
                if case .field(let field?) = conflict.value { values.insert(field.value) }
            }
            present[id] = values
        }
        return present
    }
}
