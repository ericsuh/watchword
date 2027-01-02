import Foundation
import WatchwordEnvelope
import WatchwordModel
import WatchwordStore
import WatchwordSync

/// A device that was given one vault key and no other, as an invitee is: a band or a record sealed under another key is
/// one it cannot read (docs/02-architecture.md §7.11, rule 3: what counts as readable is what such a device reads).
public struct OneKeyBandKeyring: BandKeyring, ItemSealer {
    public let base: FakeSyncKeyring
    public let only: UUID
    private var pass: any BandKeyring

    public init(base: FakeSyncKeyring, only: UUID) {
        self.base = base
        self.only = only
        pass = base
    }

    public func bound() async -> any BandKeyring {
        var bound = self
        bound.pass = await base.bound()
        return bound
    }

    public func currentKeyID(vaultID: UUID) async throws -> UUID { only }

    public func sealBand(_ payload: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try await pass.sealBand(payload, context: context)
    }

    public func openBand(_ envelope: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        guard context.keyID == only else { throw SyncKeyringError.unknownKey(context.keyID) }
        return try await pass.openBand(envelope, context: context)
    }

    public func signBand(_ message: [UInt8], author: UUID) async throws -> [UInt8] {
        try await pass.signBand(message, author: author)
    }

    public func verifyBand(_ signature: [UInt8], over message: [UInt8], author: UUID, vaultID: UUID) async throws {
        try await base.verifyBand(signature, over: message, author: author, vaultID: vaultID)
    }

    public func trustedAuthors(vaultID: UUID) async throws -> BandTrust {
        await base.trustedAuthors(vaultID: vaultID)
    }

    public func verificationEpoch(vaultID: UUID) async throws -> [UInt8] {
        await base.verificationEpoch(vaultID: vaultID)
    }

    private func requireHeld(_ record: StoredRecord) throws {
        guard record.keyID == only else { throw SyncKeyringError.unknownKey(record.keyID) }
    }

    public func openItem(_ record: StoredRecord) async throws -> Item {
        try requireHeld(record)
        return try await base.openItem(record)
    }

    public func admitItem(_ record: StoredRecord) async throws -> Item {
        try requireHeld(record)
        return try await base.admitItem(record)
    }

    public func sealItem(_ item: Item) async throws -> StoredRecord { try await base.sealItem(item) }
    public nonisolated func rowDoesNotOpen(_ error: any Error) -> Bool { base.rowDoesNotOpen(error) }
    public var admissionEpoch: [UInt8] { get async { base.admissionEpoch } }
}

/// Where a device's sync can be stopped, and what else can happen meanwhile: every commit to its record store, every
/// save of its band state, every upload, and every question that decides what a pass does (which key, whose bands) is a
/// step. Before a step happens, whatever a test put there happens first, and a test can make the device die there: that
/// step and every later one fail, until the device is started again. So "the process died between the store's commit
/// and the state's save" is one step number, and a test can go through them all.
public actor BandStepGate {
    /// What a device that died answers to everything. A failure of local storage, so that the engine throws it and
    /// does nothing more (`StorageFailure`).
    public struct Died: StorageFailure, Equatable {
        public init() {}
    }

    /// What happens before a step: something else in the world, or this device's end.
    public enum Event: Sendable {
        case happens(@Sendable () async throws -> Void)
        case dies
    }

    /// The steps taken since this gate was made, over every start of the device.
    public private(set) var steps = 0
    private var dead = false
    private var script: [(step: Int, event: Event)] = []
    private var watch: (@Sendable () async throws -> Void)?

    public init() {}

    /// Runs `watch` before every step, ahead of what the test put there: what holds after each step holds before the
    /// next.
    public func watching(_ watch: @escaping @Sendable () async throws -> Void) {
        self.watch = watch
    }

    /// Puts `event` before step `step` (counted from 1 over every start); events before one step happen in this order.
    public func put(_ event: Event, before step: Int) {
        script.append((step, event))
    }

    /// How many events have not happened yet.
    public var waiting: Int { script.count }

    /// Starts the device again.
    public func start() {
        dead = false
    }

    /// Lets go of everything it was given. What a test puts here usually holds the world that holds the gate, and so
    /// neither would ever be freed: a test that makes many worlds ends each one's gate.
    public func end() {
        script = []
        watch = nil
    }

    func step() async throws {
        guard !dead else { throw Died() }
        steps += 1
        try await watch?()
        while let next = script.first, next.step <= steps {
            script.removeFirst()
            switch next.event {
            case .dies:
                dead = true
                throw Died()
            case .happens(let event):
                try await event()
            }
        }
    }
}

/// A record store whose commits are steps of a `BandStepGate`.
public struct SteppedRecordStore: RecordStore {
    public let base: InMemoryRecordStore
    public let gate: BandStepGate

    public init(base: InMemoryRecordStore, gate: BandStepGate) {
        self.base = base
        self.gate = gate
    }

    public func loadAccount() async throws -> AccountRecord? { await base.loadAccount() }
    public func record(_ key: RecordKey) async throws -> StoredRecord? { await base.record(key) }
    public func records(in vaultID: UUID, kind: EnvelopeKind) async throws -> [StoredRecord] {
        await base.records(in: vaultID, kind: kind)
    }
    public func commit(_ change: StoreChange) async throws {
        try await gate.step()
        try await base.commit(change)
    }
    public func eraseAll() async throws { await base.eraseAll() }
}

/// A band state store whose saves are steps of a `BandStepGate`.
public struct SteppedBandStateStore: BandStateStore {
    public let base: InMemoryBandStateStore
    public let gate: BandStepGate

    public init(base: InMemoryBandStateStore, gate: BandStepGate) {
        self.base = base
        self.gate = gate
    }

    public func loadBandState(vaultID: UUID, set: BandSet) async throws -> BandSyncState? {
        await base.loadBandState(vaultID: vaultID, set: set)
    }

    public func saveBandState(_ state: BandSyncState) async throws {
        try await gate.step()
        await base.saveBandState(state)
    }
}

/// A band transport whose uploads are steps of a `BandStepGate`.
public struct SteppedBandTransport: BandTransport {
    public let base: any BandTransport
    public let gate: BandStepGate

    public init(base: any BandTransport, gate: BandStepGate) {
        self.base = base
        self.gate = gate
    }

    public func list(prefix: String) async throws -> [BandListingEntry] { try await base.list(prefix: prefix) }

    public func fetch(_ name: String, maximumLength: Int, maximumCopies: Int) async throws -> BandFetch? {
        try await base.fetch(name, maximumLength: maximumLength, maximumCopies: maximumCopies)
    }

    public func put(_ name: String, contents: [UInt8], expecting: BandChangeToken?) async throws -> BandWrite {
        try await gate.step()
        return try await base.put(name, contents: contents, expecting: expecting)
    }
}

/// A keyring whose questions about the vault (the current key, whose bands count) are steps of a `BandStepGate`.
public struct SteppedBandKeyring: BandKeyring {
    public let base: any BandKeyring
    public let gate: BandStepGate

    public init(base: any BandKeyring, gate: BandStepGate) {
        self.base = base
        self.gate = gate
    }

    public func bound() async -> any BandKeyring { SteppedBandKeyring(base: await base.bound(), gate: gate) }

    public func currentKeyID(vaultID: UUID) async throws -> UUID {
        try await gate.step()
        return try await base.currentKeyID(vaultID: vaultID)
    }

    public func trustedAuthors(vaultID: UUID) async throws -> BandTrust {
        try await gate.step()
        return try await base.trustedAuthors(vaultID: vaultID)
    }

    public func sealBand(_ payload: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try await base.sealBand(payload, context: context)
    }

    public func openBand(_ envelope: [UInt8], context: EnvelopeContext) async throws -> [UInt8] {
        try await base.openBand(envelope, context: context)
    }

    public func signBand(_ message: [UInt8], author: UUID) async throws -> [UInt8] {
        try await base.signBand(message, author: author)
    }

    public func verifyBand(_ signature: [UInt8], over message: [UInt8], author: UUID, vaultID: UUID) async throws {
        try await base.verifyBand(signature, over: message, author: author, vaultID: vaultID)
    }

    public func verificationEpoch(vaultID: UUID) async throws -> [UInt8] {
        try await base.verificationEpoch(vaultID: vaultID)
    }
}

extension BandTestClient {
    /// A new process of this device: an engine with nothing in memory over the same store, state and transport, each of
    /// whose commits, saves, uploads and questions is a step of `gate`. With `uploads`, its uploads are that gate's
    /// steps instead, so that a test can count them alone.
    public nonisolated func restarted(
        gate: BandStepGate, uploads: BandStepGate? = nil, transport: (any BandTransport)? = nil,
        keyring: (any BandKeyring)? = nil,
        configure: (inout BandSyncConfiguration) -> Void = { _ in }
    ) -> BandSyncEngine {
        var configuration = BandSyncConfiguration(schemaVersions: Self.schemaVersions, bandCount: bandCount)
        configure(&configuration)
        return BandSyncEngine(
            vaultID: vaultID, deviceID: deviceID, store: SteppedRecordStore(base: store, gate: gate),
            stateStore: SteppedBandStateStore(base: stateStore, gate: gate),
            transport: SteppedBandTransport(base: transport ?? self.transport, gate: uploads ?? gate),
            keyring: SteppedBandKeyring(base: keyring ?? self.keyring, gate: gate),
            merger: FakeItemMerger(keyring: self.keyring), configuration: configuration)
    }

    /// Seals every item again that is not under the vault's current key, each as one write of this device that changes
    /// nothing in it: what the session does after a key change, between the pull and the publish (ADR 0007).
    public func resealItems() async throws {
        let current = try await keyring.currentKeyID(vaultID: vaultID)
        for row in await store.records(in: vaultID, kind: .item) where row.keyID != current {
            let item = ItemMerge.written(
                try await keyring.openItem(row), as: Revision(version: row.version + 1, device: deviceID))
            var change = StoreChange(upserts: [try await keyring.sealItem(item)])
            change.expectations[row.key] = .asRead(row)
            try await store.commit(change)
        }
    }

    /// A sync as the session runs one in a vault whose key may have changed: pull, seal again, publish.
    @discardableResult
    public func syncResealing() async throws -> BandSyncReport {
        var report = try await pull()
        try await resealItems()
        let published = try await publish()
        report.bandsWritten += published.bandsWritten
        report.uploadedBytes += published.uploadedBytes
        return report
    }
}

extension BandHousehold {
    /// The items a device made now reads from the transport, and how many bands it had to leave. With `only`, it holds
    /// that vault key and no other, as an invitee does; without, every key. It writes nothing.
    public func newcomer(_ id: UUID = deviceIDs[2], only keyID: UUID? = nil) async throws -> (
        items: [UUID: Item], report: BandSyncReport
    ) {
        let client = await device(id, bandCount: devices.first?.bandCount ?? 32)
        guard let keyID else {
            let report = try await client.pull()
            return (try await client.items(), report)
        }
        let keyring = OneKeyBandKeyring(base: client.keyring, only: keyID)
        let engine = BandSyncEngine(
            vaultID: Self.vault, deviceID: id, store: client.store, stateStore: client.stateStore,
            transport: client.transport, keyring: keyring, merger: ItemRecordMerger(sealer: keyring, deviceID: id),
            configuration: BandSyncConfiguration(
                schemaVersions: BandTestClient.schemaVersions, bandCount: client.bandCount))
        let report = try await engine.pull()
        return (try await client.items(), report)
    }
}
