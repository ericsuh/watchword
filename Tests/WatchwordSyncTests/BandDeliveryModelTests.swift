import Foundation
import Testing
import WatchwordModel
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

private typealias H = BandHousehold

/// A small household over the real engine, for histories run to the end one by one (docs/10-sync-correctness.md §8):
/// two items in two bands, a device whose every step can be stopped or interleaved with something else, and a second
/// device. Each edit puts a field of its own into an item, an *atom*, which no merge of honest edits takes out, so what
/// a store or a file holds is a set of atoms and a loss is an atom that is gone.
actor DeliveryWorld {
    /// What can happen between two steps of the first device's syncs.
    enum Event: String, CaseIterable, Sendable {
        /// The person edits an item on this device, in the middle of a sync or between two.
        case editHere
        /// The other device edits both items and syncs, the second at once with this device's edit of it, so that this
        /// device comes to hold a merge of its own writing. Until it has heard of a key change the other device seals
        /// under the old key.
        case editThere
        /// The other device takes in what there is and deletes an item for good.
        case deleteThere
        /// The vault gets a new key, and this device hears of it at its next question.
        case newKey
        /// The other device and its files are put back to what they were at the start. It edits and deletes nothing
        /// after that: a second write under a number that somebody saw it use is the limit docs/10 §8 states.
        case putBackThere
        /// The other device stops counting, and never comes back.
        case lose
        /// This device dies, and starts again.
        case die
        /// This device dies, and is put back to what it was at the start: its items and its band state.
        case putBack
        /// Another running copy of this installation, as it is at this step, edits an item and syncs, and is gone.
        case copyRuns
        /// Until this device's next pull is over, its listing lacks its own band of the first item.
        case ownBandHidden
    }

    static let items = [
        UUID(uuidString: "11111111-0000-4000-8000-000000000001")!,
        UUID(uuidString: "11111111-0000-4000-8000-000000000002")!,
    ]

    let house: BandHousehold
    /// The first device, under the ID it goes by now.
    private(set) var device: BandTestClient
    private let original: BandTestClient
    private let hostile: HostileBandTransport
    /// Every ID the first device has gone by, and its running copies: all of them count, and their files stay.
    private var lives: [BandTestClient]
    private var mayLoseItsID = false
    private var ownBandIsHidden = false
    let other: BandTestClient
    let gate = BandStepGate()
    private let backup: BandDeviceBackup
    private let otherBackup: BandDeviceBackup
    private let otherFiles: [String: [UInt8]]
    private let firstKey: UUID
    private var atomsMade: UInt8 = 0
    private var otherCounts = true
    private var otherWentBack = false
    /// The atoms that somebody who counts could still give: in a store, or in a file of a device that counts.
    private var available: Set<UInt8> = []
    /// The atoms a person deleted.
    private var discarded: Set<UInt8> = []
    private var ownFiles: Set<UInt8> = []
    private(set) var eventsHappened = 0
    private(set) var failures: [String] = []

    static func make() async throws -> DeliveryWorld {
        let house = await H.make(2, bandCount: 2)
        let hostile = HostileBandTransport(base: house.base)
        let device = await house.device(H.deviceIDs[0], transport: hostile, bandCount: 2)
        for (index, client) in [device, house.devices[1]].enumerated() { try await client.save(H.login(items[index])) }
        try await house.settle([device, house.devices[1]])
        let world = DeliveryWorld(
            house: house, device: device, hostile: hostile, backup: try await device.backup(),
            otherBackup: try await house.devices[1].backup(),
            otherFiles: await house.base.allObjects.filter { $0.key.contains(house.devices[1].deviceID.uuidString) },
            firstKey: try await device.keyring.currentKeyID(vaultID: H.vault))
        // The sync that follows has something to take in and something to send.
        try await world.edit(world.other, item: 0)
        try await world.other.sync()
        try await world.edit(world.device, item: 1)
        await world.gate.watching { try await world.look() }
        return world
    }

    private init(
        house: BandHousehold, device: BandTestClient, hostile: HostileBandTransport, backup: BandDeviceBackup,
        otherBackup: BandDeviceBackup, otherFiles: [String: [UInt8]], firstKey: UUID
    ) {
        self.house = house
        self.device = device
        self.hostile = hostile
        original = device
        lives = [device]
        self.backup = backup
        self.otherBackup = otherBackup
        self.otherFiles = otherFiles
        self.firstKey = firstKey
        other = house.devices[1]
    }

    // MARK: What happens

    private func edit(_ client: BandTestClient, item: Int) async throws {
        guard try await client.items()[Self.items[item]] != nil else { return }
        atomsMade += 1
        let atom = atomsMade
        try await client.edit(Self.items[item]) {
            $0.fields.append(Field(id: H.fieldID(100 + atom), kind: .text, label: "\(atom)", value: "\(atom)"))
        }
        available.insert(atom)
    }

    func happen(_ event: Event) async throws {
        eventsHappened += 1
        switch event {
        case .editHere:
            try await edit(device, item: 0)
        case .editThere:
            guard otherCounts, !otherWentBack else { return }
            try await asTheOther {
                try await self.edit(self.other, item: 0)
                try await self.edit(self.other, item: 1)
                try await self.other.sync()
            }
        case .deleteThere:
            guard otherCounts, !otherWentBack else { return }
            try await asTheOther {
                try await self.other.pull()
                let seen = try await self.atoms(ofStoreOf: self.other, item: 1)
                await self.discard(seen)
                try await self.other.delete(Self.items[1])
                try await self.other.publish()
            }
        case .newKey:
            guard try await device.keyring.currentKeyID(vaultID: H.vault) == firstKey else { return }
            await house.keys.addVaultKey(vaultID: H.vault)
        case .putBackThere:
            guard otherCounts else { return }
            otherWentBack = true
            try await other.restore(otherBackup)
            for (name, contents) in otherFiles { await house.base.tamper(name, contents: contents) }
            available = try await stillAvailable()
        case .lose:
            guard otherCounts else { return }
            otherCounts = false
            await house.keys.revoke(device: other.deviceID)
            available = try await stillAvailable()
        case .die:
            break
        case .putBack:
            device = original
            try await device.restore(backup)
            mayLoseItsID = true
            available = try await stillAvailable()
        case .copyRuns:
            mayLoseItsID = true
            let now = try await device.backup()
            var copy = BandTestClient(
                deviceID: device.deviceID, vaultID: H.vault, keys: house.keys, transport: house.base, bandCount: 2)
            try await copy.restore(now)
            try await edit(copy, item: 0)
            for _ in 0..<2 {
                do {
                    try await copy.syncResealing()
                    return
                } catch BandSyncError.olderCopy {
                    copy = try await renewed(copy)
                }
            }
            failures.append("a running copy took itself for an older one twice")
        case .ownBandHidden:
            let band = try await device.band(of: Self.items[0])
            await hostile.drop([BandLocation(vaultID: H.vault, device: device.deviceID, index: band).name])
            ownBandIsHidden = true
        }
    }

    /// `client` under a new ID, as the session makes it once the engine says it is an older copy.
    private func renewed(_ client: BandTestClient) async throws -> BandTestClient {
        if !mayLoseItsID { failures.append("an ID given up, and nothing was put back or copied") }
        let id = UUID(uuid: (0xD1, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, UInt8(lives.count)))
        let new = try await house.takeOver(client, as: id)
        lives.append(new)
        return new
    }

    private func showOwnBand() async {
        await hostile.heal()
        ownBandIsHidden = false
    }

    private func discard(_ atoms: Set<UInt8>) { discarded.formUnion(atoms) }

    /// The other device goes by the first key until the end of the history.
    private func asTheOther(_ act: @Sendable () async throws -> Void) async throws {
        let current = try await device.keyring.currentKeyID(vaultID: H.vault)
        await house.keys.useVaultKey(firstKey, vaultID: H.vault)
        try await act()
        await house.keys.useVaultKey(current, vaultID: H.vault)
    }

    // MARK: What is there

    private static func atoms(of item: Item) -> Set<UInt8> {
        Set(item.fields.compactMap { UInt8($0.label) })
    }

    private func atoms(ofStoreOf client: BandTestClient, item: Int? = nil) async throws -> Set<UInt8> {
        var atoms: Set<UInt8> = []
        for (id, held) in try await client.items() where item == nil || id == Self.items[item!] {
            atoms.formUnion(Self.atoms(of: held))
        }
        return atoms
    }

    /// The atoms in the files of every ID the first device has gone by.
    private func atomsInOwnFiles(under keyID: UUID? = nil) async throws -> Set<UInt8> {
        var atoms: Set<UInt8> = []
        for life in lives { atoms.formUnion(try await self.atoms(inFilesOf: life, under: keyID)) }
        return atoms
    }

    /// The atoms in `client`'s files, under any key or under `keyID` alone.
    private func atoms(inFilesOf client: BandTestClient, under keyID: UUID? = nil) async throws -> Set<UInt8> {
        var atoms: Set<UInt8> = []
        for index in 0..<2 {
            guard let band = try await house.publishedBand(of: client, index: index, under: keyID) else { continue }
            for row in band.records.compactMap(\.row) where keyID == nil || row.keyID == keyID {
                atoms.formUnion(Self.atoms(of: try await client.keyring.openItem(row)))
            }
        }
        return atoms
    }

    private func stillAvailable() async throws -> Set<UInt8> {
        var atoms = try await atoms(ofStoreOf: device).union(atomsInOwnFiles())
        if otherCounts { atoms.formUnion(try await self.atoms(ofStoreOf: other).union(self.atoms(inFilesOf: other))) }
        return atoms
    }

    /// Before every step: this device's files never hold less than they did (rule 2).
    private func look() async throws {
        let now = try await atomsInOwnFiles()
        let gone = ownFiles.subtracting(now).subtracting(discarded)
        if !gone.isEmpty { failures.append("gone from this device's files: \(gone.sorted())") }
        ownFiles = now
    }

    // MARK: A run

    /// One sync of the first device in a new process, as the session runs it. `false` if it died, or went on under a
    /// new ID.
    private func sync() async throws -> Bool {
        await gate.start()
        let engine = device.restarted(gate: gate)
        let hadGoneBack = otherWentBack
        do {
            try await engine.pull()
            await showOwnBand()
            try await device.resealItems()
            let before = eventsHappened
            try await engine.publish()
            try await look()
            // Rule 3: nothing is marked, so all it holds is in files that count, under the key that counts.
            // A file put back after this sync read it is the next sync's to find.
            guard eventsHappened == before, otherWentBack == hadGoneBack, try await device.state().dirtyBands.isEmpty
            else { return true }
            let keyID = try await device.keyring.currentKeyID(vaultID: H.vault)
            var offered = try await atomsInOwnFiles(under: keyID)
            if otherCounts { offered.formUnion(try await atoms(inFilesOf: other, under: keyID)) }
            let missing = try await atoms(ofStoreOf: device).subtracting(offered).subtracting(discarded)
            if !missing.isEmpty { failures.append("nothing marked, and nowhere to be read: \(missing.sorted())") }
            return true
        } catch is BandStepGate.Died {
            await showOwnBand()
            return false
        } catch BandSyncError.olderCopy {
            await showOwnBand()
            device = try await renewed(device)
            return false
        }
    }

    /// Runs `syncs` syncs of the first device with `history` happening at its steps, then lets everybody who counts
    /// sync until nobody has anything to write, and looks with the eyes of a device that has the newest key and no
    /// other. Returns how many steps the syncs took, and whether all of `history` happened in them.
    func run(_ history: [(event: Event, step: Int)], syncs: Int) async throws -> (steps: Int, complete: Bool) {
        for (event, step) in history {
            await gate.put(.happens { try await self.happen(event) }, before: step)
            if event == .die || event == .putBack { await gate.put(.dies, before: step) }
        }
        var done = 0
        while done < syncs { if try await sync() { done += 1 } }
        let steps = await gate.steps
        let complete = await gate.waiting == 0
        await gate.end()
        guard complete else { return (steps, false) }

        var quiet = false
        var everyone: [BandTestClient] = []
        for _ in 0..<8 where !quiet {
            quiet = true
            everyone = otherCounts ? [device, other] : [device]
            for client in everyone {
                do {
                    if try await !client.syncResealing().bandsWritten.isEmpty { quiet = false }
                } catch BandSyncError.olderCopy where client.deviceID == device.deviceID {
                    device = try await renewed(device)
                    quiet = false
                }
                if ownBandIsHidden {
                    await showOwnBand()
                    quiet = false
                }
            }
        }
        if !quiet { failures.append("never quiet") }
        let keyID = try await device.keyring.currentKeyID(vaultID: H.vault)
        let newcomer = try await house.newcomer(only: keyID)
        let seen = Set(newcomer.items.values.flatMap { Self.atoms(of: $0) })
        let lost = available.subtracting(discarded).subtracting(seen)
        if !lost.isEmpty { failures.append("lost: \(lost.sorted())") }
        for client in everyone {
            let held = try await atoms(ofStoreOf: client)
            if held != seen { failures.append("a device holds \(held.sorted()), a new one \(seen.sorted())") }
        }
        return (steps, true)
    }
}

/// Every history of one event, at every step of two syncs, and histories of two events: every one of them in the
/// nightly run, about one in eight otherwise, and a share of those of three, another share with each night's seed. A
/// history's events happen in the order given, each before the step given, several before one step included.
///
/// Left out: a third device; a store that keeps both of two writes at once (this one refuses the later, as CloudKit
/// does; `BandIdentityTests` has the other kind); a file that has not settled; and a write of a device put back with its
/// folder under a number it had used.
@Suite("Band delivery, every small history")
struct LongRunningBandDeliveryModelTests {
    typealias Event = DeliveryWorld.Event

    /// More steps than any history has in which the last event still finds one.
    static let steps = 40

    /// Runs `events` at choices of steps that never go back, and returns how many histories there were: the last event
    /// at every step from that of the one before it, each earlier one at every `stride`th, from an offset that differs
    /// between histories. The last event of a row that finds no step left ends the row: no later step has one.
    private func runAll(_ events: [Event], stride: Int = 1, offset: Int = 0, after chosen: [Int] = []) async throws
        -> Int
    {
        let first = chosen.last ?? 1
        guard chosen.count == events.count - 1 else {
            var runs = 0
            let start = first + (offset + chosen.reduce(0, +)) % stride
            for step in Swift.stride(from: start, to: Self.steps, by: stride) {
                let more = try await runAll(events, stride: stride, offset: offset, after: chosen + [step])
                if more == 0 { break }
                runs += more
            }
            return runs
        }
        for step in first... {
            let world = try await DeliveryWorld.make()
            let history = zip(events, chosen + [step]).map { (event: $0, step: $1) }
            guard try await world.run(history, syncs: 2).complete else { return step - first }
            let failures = await world.failures
            try #require(failures.isEmpty, "\(history): \(failures)")
        }
        return 0
    }

    @Test("one event, at every step", arguments: Event.allCases)
    func one(_ event: Event) async throws {
        #expect(try await runAll([event]) >= 15)
    }

    @Test("two events, in every order, at every two steps or a share of them", arguments: Event.allCases)
    func two(_ first: Event) async throws {
        let stride = TestEnvironment.iterations(standard: 8, long: 1)
        var runs = 0
        for (index, second) in Event.allCases.enumerated() {
            runs += try await runAll([first, second], stride: stride, offset: 5 * index)
        }
        #expect(runs * stride >= 6 * 100, "\(runs) histories")
    }

    /// Nightly, a share of them that moves with the seed. Otherwise the ones that no row sealed again covers for: a
    /// deletion under the old key after the key change, and one more event.
    @Test("three events, a share of them", arguments: TestEnvironment.isLongRun ? Event.allCases : [.newKey])
    func three(_ first: Event) async throws {
        let offset = Int(truncatingIfNeeded: TestEnvironment.seed(fallback: 0) % 1_000)
        let seconds = TestEnvironment.isLongRun ? Event.allCases : [.deleteThere]
        let stride = TestEnvironment.iterations(standard: 16, long: 24)
        for second in seconds {
            for third in Event.allCases {
                _ = try await runAll([first, second, third], stride: stride, offset: offset)
            }
        }
    }
}
