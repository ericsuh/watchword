import Foundation
import WatchwordModel

/// The replicated state of one item, as the merge sees it (docs/10-sync-correctness.md §2): a product of
/// join-semilattices, one per component, so that `joined` is commutative, associative and idempotent and devices that
/// have received the same versions hold the same item, whatever order they arrived in.
///
/// | Component | Lattice | Join |
/// | --- | --- | --- |
/// | `registers` | per group, an antichain of stamped values under `GroupStamp.supersedes` | union, then the maximal ones |
/// | `order` | a chain: the latest reorder | the later of the two |
/// | `clock` | version vectors | entry-wise maximum |
/// | `lines` | per line ID, `NoteText.join` (removals with their writers) | union, joined line by line |
/// | `history` | per entry, the set of writes that recorded it | union, then union per entry |
/// | `retained`, `discards` | a set that grows, less what a growing set of discards covers | union less the covered; union |
/// | `createdAt`, `modifiedAt` | chains | earliest; latest |
///
/// `Item` is the stored form of the same thing: `init(_:origin:work:)` reads one, `item(work:)` writes one, and the
/// round trip is the identity on anything this code wrote. Reading is also where a record's metadata is first
/// interpreted, so it is where the bounds are applied (§6 of that document): counts are clamped to the record's own
/// version, values filed under a group they do not belong to are not read, and repeated identifiers are joined rather
/// than picked from. Every step takes the caller's `MergeWork` (below), so what a merge costs is counted.
struct ItemState {
    /// The latest arrangement of the fields and who made it (a last-writer-wins register).
    struct FieldOrder: Hashable {
        var stamp: GroupStamp
        var ids: [UUID]

        /// The later of two arrangements: by revision, which follows causality between honest writes (a write's
        /// version is above everything its writer had seen), then by a fixed order, so that it is a maximum in a
        /// total order — a join — whatever the stamps hold.
        static func later(_ x: FieldOrder, _ y: FieldOrder) -> FieldOrder {
            if x == y { return x }
            if x.stamp.revision != y.stamp.revision { return x.stamp.revision < y.stamp.revision ? y : x }
            let (bytesX, bytesY) = (x.canonicalBytes, y.canonicalBytes)
            return bytesX.lexicographicallyPrecedes(bytesY) ? y : x
        }

        private var canonicalBytes: [UInt8] {
            var writer = CanonicalWriter()
            writer.append(UInt64(ids.count))
            for id in ids { writer.append(id) }
            writer.append(stamp.seen)
            return writer.bytes
        }
    }

    /// Identity and the plain attributes (`id`, `vaultID`, `version`, `createdAt`, `modifiedAt`); everything else in
    /// it is overwritten by `item`.
    var base: Item
    /// Every value no other value of its group supersedes; never empty for a group it lists.
    var registers: [ItemGroup: [ConflictingValue]]
    var order: FieldOrder
    var clock: VersionVector
    /// One line per ID, in document order.
    var lines: [NoteLine]
    /// Each entry (without `writtenBy`) and the writes that recorded it, never empty (review finding S43).
    var history: [ItemHistoryEntry: Set<Revision>]
    var retained: Set<ConflictingValue>
    /// Per group, every resolution's discard, each naming its writer (review finding S43).
    var discards: [ItemGroup: Set<ItemDiscard>]

    // MARK: - Reading

    /// The state `item` holds, read from a record written as `origin` (its version and device). Counted in `work`
    /// (`MergeWork`): each part read, each vector clamped or unioned into the clock, the coverage checks of `maximal`,
    /// and the note lines.
    init(_ item: Item, origin: Revision, work: inout MergeWork) {
        let limit = origin.version
        var steps = 0
        // An item from before sync has no clock; the row it was read from stands in for its one write.
        let legacy = item.clock.isEmpty
        var clock = legacy ? VersionVector([origin.device: origin.version]) : item.clock.clamped(to: limit)
        steps += MergeWork.steps(item.clock)
        // A group without a stamp, in an item that has sync metadata, was written before anything the item records.
        let fallback = legacy ? GroupStamp(revision: origin, seen: clock) : ItemMerge.zeroStamp
        func stamp(_ group: ItemGroup) -> GroupStamp {
            guard let stamp = item.revisions[group] else { return fallback }
            steps += MergeWork.steps(stamp.seen)
            return stamp.clamped(to: limit)
        }

        var registers: [ItemGroup: [ConflictingValue]] = [:]
        for group in ItemGroup.attributes where group != .fieldOrder {
            guard let value = item.value(of: group) else { continue }
            registers[group] = [ConflictingValue(stamp: stamp(group), value: value)]
        }
        // A field ID given twice is one field: the first.
        var present: Set<UUID> = []
        steps += item.fields.count
        for field in item.fields where present.insert(field.id).inserted {
            let group = ItemGroup.field(field.id)
            registers[group] = [ConflictingValue(stamp: stamp(group), value: .field(field))]
        }
        // A stamp for a field that is not present records its removal.
        steps += item.revisions.count
        for (group, removal) in item.revisions {
            guard let id = group.fieldID, group.isKnown, !present.contains(id) else { continue }
            steps += MergeWork.steps(removal.seen)
            registers[group] = [ConflictingValue(stamp: removal.clamped(to: limit), value: .field(nil))]
        }
        for (group, values) in item.conflicts where group.isKnown && group != .fieldOrder {
            var candidates = Set(registers[group] ?? [])
            steps += values.count
            for conflict in values where ItemMerge.belongs(conflict.value, to: group) {
                steps += MergeWork.steps(conflict.stamp.seen)
                candidates.insert(conflict.clamped(to: limit))
            }
            if !candidates.isEmpty { registers[group] = Self.maximal(candidates, work: &work) }
        }
        self.registers = registers

        var listed: Set<UUID> = []
        let ids = item.fieldOrder ?? item.fields.map(\.id)
        steps += ids.count
        order = FieldOrder(stamp: stamp(.fieldOrder), ids: ids.filter { listed.insert($0).inserted })

        // A discard, or a history entry, that names no writer is the work of the record that carries it (S43).
        var discards: [ItemGroup: Set<ItemDiscard>] = [:]
        for (group, list) in item.discards where group.isKnown && group != .fieldOrder {
            for discard in list {
                steps += MergeWork.steps(discard.seen)
                let seen = discard.seen.clamped(to: limit)
                guard !seen.isEmpty else { continue }
                let revision = (discard.revision ?? origin).clamped(to: limit)
                discards[group, default: []].insert(ItemDiscard(revision: revision, seen: seen))
            }
        }
        self.discards = discards
        let coverage = Self.coverage(discards, work: &work)
        retained = []
        for value in item.retainedValues {
            steps += MergeWork.steps(value.stamp.seen)
            let value = value.clamped(to: limit)
            guard let group = ItemMerge.group(of: value.value), group != .fieldOrder,
                !Self.covers(coverage[group], value)
            else { continue }
            retained.insert(value)
        }

        // The clock contains everything the item holds: every stamp in it was written on a copy the item descends
        // from. Between honest devices this changes nothing; it is what lets the next edit supersede all of it.
        for values in registers.values {
            for value in values {
                steps += MergeWork.steps(value.stamp.seen)
                clock.formUnion(value.stamp.seen)
            }
        }
        steps += MergeWork.steps(order.stamp.seen)
        clock.formUnion(order.stamp.seen)
        for value in retained {
            steps += MergeWork.steps(value.stamp.seen)
            clock.formUnion(value.stamp.seen)
        }
        self.clock = clock

        lines = NoteText.ordered(
            item.noteLines.isEmpty
                ? NoteText.initial(item.notes, revision: origin, work: &work)
                : NoteText.read(item.noteLines, origin: origin, work: &work),
            work: &work)
        var history: [ItemHistoryEntry: Set<Revision>] = [:]
        for entry in item.history {
            steps += 1 + entry.writtenBy.count
            let writers = entry.writtenBy.isEmpty ? [origin] : entry.writtenBy.map { $0.clamped(to: limit) }
            history[Self.content(of: entry), default: []].formUnion(writers)
        }
        self.history = history
        base = item
        work.valueSteps += steps
    }

    // MARK: - The join

    /// The least state that contains both. Counted in `work` (`MergeWork`): each group compared and joined, each
    /// vector joined, the note lines, and each history entry, discard and retained value of both.
    func joined(_ other: ItemState, work: inout MergeWork) -> ItemState {
        var result = self
        var steps = other.registers.count
        for (group, values) in other.registers {
            guard let mine = registers[group] else {
                result.registers[group] = values
                continue
            }
            // Most groups are the same on both sides.
            if mine.count == 1, mine == values { continue }
            steps += mine.count + values.count
            result.registers[group] = Self.joined(mine, values, work: &work)
        }
        steps += order.ids.count + other.order.ids.count
        result.order = FieldOrder.later(order, other.order)
        steps += MergeWork.steps(clock) + MergeWork.steps(other.clock)
        result.clock = clock.merging(other.clock)
        if lines != other.lines { result.lines = NoteText.merge(lines, other.lines, work: &work) }
        // Both histories, whole: merging never shortens a history (PRD F1.4, F7.7), and every write that recorded an
        // entry is kept with it.
        steps += history.count + other.history.count
        if history != other.history { result.history = history.merging(other.history) { $0.union($1) } }
        steps += discards.count + other.discards.count
        if discards != other.discards {
            for (group, list) in other.discards { steps += list.count + (discards[group]?.count ?? 0) }
            result.discards = discards.merging(other.discards) { $0.union($1) }
        }
        if retained != other.retained || discards != other.discards {
            let coverage = Self.coverage(result.discards, work: &work)
            steps += retained.count + other.retained.count
            result.retained = retained.union(other.retained).filter { value in
                !Self.covers(ItemMerge.group(of: value.value).flatMap { coverage[$0] }, value)
            }
        }
        result.base.createdAt = min(base.createdAt, other.base.createdAt)
        result.base.modifiedAt = max(base.modifiedAt, other.base.modifiedAt)
        result.base.version = max(base.version, other.base.version)
        work.valueSteps += steps
        return result
    }

    /// The values no other value supersedes. `supersedes` is a strict partial order on the stamps' vectors, so this
    /// is the set of maximal elements, and taking it of a union is a join. Values with the same vector are compared
    /// once; a vector can only be covered by a heavier one, and only the uncovered ones need checking against.
    ///
    /// Counted in `work`: each coverage check (`readComparisons`) and the steps of its walk (`entriesWalked`), at most
    /// one check per pair of distinct vectors; each entry laid out for checking (`packedEntries`), each distinct vector
    /// once; and the values and the sort by weight (`valueSteps`). The vectors are checked in `heaviestFirst`'s order,
    /// which is a function of their content, so the first check that finds a vector covered, and so every count, is
    /// the same whatever order the set iterates in.
    static func maximal(_ candidates: Set<ConflictingValue>, work: inout MergeWork) -> [ConflictingValue] {
        guard candidates.count > 1 else { return Array(candidates) }
        work.valueSteps += candidates.count
        let vectors = Set(candidates.map(\.stamp.seen))
        guard vectors.count > 1 else { return Array(candidates) }
        var packing = Packing()
        let byWeight = Self.heaviestFirst(vectors, packing: &packing)
        var uncovered: [Packed] = []
        var covered: Set<VersionVector> = []
        var comparisons = 0
        var walked = 0
        for vector in byWeight {
            let isCovered = uncovered.contains { other in
                comparisons += 1
                return vector.isStrictlyCovered(by: other, walked: &walked)
            }
            if isCovered {
                covered.insert(vector.vector)
            } else {
                uncovered.append(vector)
            }
        }
        work.readComparisons += comparisons
        work.entriesWalked += walked
        work.packedEntries += packing.entries
        work.valueSteps += MergeWork.sorting(byWeight.count) + candidates.count
        return candidates.filter { !covered.contains($0.stamp.seen) }
    }

    /// `maximal` of the union of two sets that are each already maximal: a value can then only be superseded by one
    /// from the other set, and two equal sets need no comparing at all.
    ///
    /// Counted in `work` as `maximal` is (`joinComparisons`): a pair of vectors, one from each side, is checked at most
    /// once (only the lighter can be covered), each side in `heaviestFirst`'s order.
    static func joined(_ a: [ConflictingValue], _ b: [ConflictingValue], work: inout MergeWork) -> [ConflictingValue] {
        work.valueSteps += a.count + b.count
        let (setA, setB) = (Set(a), Set(b))
        if setA == setB { return a }
        var packing = Packing()
        let vectorsA = Self.heaviestFirst(Set(a.map(\.stamp.seen)), packing: &packing)
        let vectorsB = Self.heaviestFirst(Set(b.map(\.stamp.seen)), packing: &packing)
        work.packedEntries += packing.entries
        work.valueSteps += MergeWork.sorting(vectorsA.count) + MergeWork.sorting(vectorsB.count) + a.count + b.count
        func covered(_ vectors: [Packed], by others: [Packed]) -> Set<VersionVector> {
            var result: Set<VersionVector> = []
            for vector in vectors {
                // `others` is heaviest first, and only a heavier vector can cover.
                for other in others {
                    guard vector.weight < other.weight else { break }
                    work.joinComparisons += 1
                    if vector.isStrictlyCovered(by: other, walked: &work.entriesWalked) {
                        result.insert(vector.vector)
                        break
                    }
                }
            }
            return result
        }
        let (coveredA, coveredB) = (covered(vectorsA, by: vectorsB), covered(vectorsB, by: vectorsA))
        return Array(
            setA.filter { !coveredA.contains($0.stamp.seen) }.union(setB.filter { !coveredB.contains($0.stamp.seen) }))
    }

    /// `vectors` laid out for checking (`Packing`), heaviest first, and vectors of equal weight in the order of their
    /// `CanonicalWriter` bytes (`Packed.precedes`): a total order on the vectors' content, never the order a set
    /// iterates in. Which vectors a check finds covered does not depend on it — a vector is covered only by a heavier
    /// one, so vectors of equal weight never cover each other — but which check finds it, and so what the merge's
    /// coverage checks count (`MergeWork`), does: in the order a set happened to iterate in, the same item cost a
    /// different number of checks in different runs (review of PR #31, round 3). The caller charges the sort.
    static func heaviestFirst(_ vectors: some Collection<VersionVector>, packing: inout Packing) -> [Packed] {
        vectors.map { packing.pack($0) }.sorted { x, y in x.weight != y.weight ? y.weight < x.weight : x.precedes(y) }
    }

    /// A version vector laid out for comparing with many others: its entries in the order of their devices' bytes, as
    /// `CanonicalWriter` writes them, so that coverage is one pass over two arrays with no hashing, and the steps of
    /// that pass are a function of the two vectors alone. Comparing is the one step of a merge that is not linear in
    /// the size of the item (docs/10-sync-correctness.md §6), so it is the one worth making cheap.
    struct Packed {
        let vector: VersionVector
        let weight: Weight
        let devices: [DeviceKey]
        let counts: [UInt64]

        /// Whether `other` strictly covers this vector, adding to `walked` each step of the walk (an entry of this
        /// vector, or one of `other`'s passed over): at most the entries of both.
        func isStrictlyCovered(by other: Packed, walked: inout Int) -> Bool {
            guard weight < other.weight, devices.count <= other.devices.count else { return false }
            var index = 0
            var steps = 0
            defer { walked += steps }
            for (device, count) in zip(devices, counts) {
                steps += 1
                while index < other.devices.count, other.devices[index] < device {
                    index += 1
                    steps += 1
                }
                guard index < other.devices.count, other.devices[index] == device, other.counts[index] >= count
                else { return false }
                index += 1
            }
            return true
        }

        /// Whether this vector's `CanonicalWriter` bytes come before `other`'s: fewer entries first, then entry by
        /// entry, the device's bytes and then the count. A total order on vectors, since two vectors with the same
        /// entries are the same vector.
        func precedes(_ other: Packed) -> Bool {
            if devices.count != other.devices.count { return devices.count < other.devices.count }
            for index in devices.indices {
                if devices[index] != other.devices[index] { return devices[index] < other.devices[index] }
                if counts[index] != other.counts[index] { return counts[index] < other.counts[index] }
            }
            return false
        }
    }

    /// A device's sixteen bytes as two big-endian halves, so that comparing keys compares the bytes as `UUID.precedes`
    /// and `CanonicalWriter` do, without hashing or allocating.
    struct DeviceKey: Comparable {
        let high: UInt64
        let low: UInt64

        init(_ device: UUID) {
            let u = device.uuid
            high =
                UInt64(u.0) << 56 | UInt64(u.1) << 48 | UInt64(u.2) << 40 | UInt64(u.3) << 32
                | UInt64(u.4) << 24 | UInt64(u.5) << 16 | UInt64(u.6) << 8 | UInt64(u.7)
            low =
                UInt64(u.8) << 56 | UInt64(u.9) << 48 | UInt64(u.10) << 40 | UInt64(u.11) << 32
                | UInt64(u.12) << 24 | UInt64(u.13) << 16 | UInt64(u.14) << 8 | UInt64(u.15)
        }

        static func < (lhs: DeviceKey, rhs: DeviceKey) -> Bool {
            lhs.high != rhs.high ? lhs.high < rhs.high : lhs.low < rhs.low
        }
    }

    /// Lays vectors out for checking: each vector's entries keyed by device (`DeviceKey`) and sorted.
    struct Packing {
        /// The entries packed so far, and the sort of each vector's (`MergeWork.packedEntries`).
        private(set) var entries = 0

        mutating func pack(_ vector: VersionVector) -> Packed {
            self.entries += vector.entries.count + MergeWork.sorting(vector.entries.count)
            var entries: [(device: DeviceKey, count: UInt64)] = []
            entries.reserveCapacity(vector.entries.count)
            for (device, count) in vector.entries { entries.append((DeviceKey(device), count)) }
            entries.sort { $0.device < $1.device }
            return Packed(
                vector: vector, weight: Weight(vector), devices: entries.map(\.device), counts: entries.map(\.count))
        }
    }

    /// The sum of a vector's counts, in 128 bits: strictly greater for a vector that strictly covers another.
    struct Weight: Comparable {
        var high: UInt64 = 0
        var low: UInt64 = 0

        init(_ vector: VersionVector) {
            for count in vector.entries.values {
                let (sum, overflow) = low.addingReportingOverflow(count)
                low = sum
                if overflow { high &+= 1 }
            }
        }

        static func < (lhs: Weight, rhs: Weight) -> Bool {
            lhs.high != rhs.high ? lhs.high < rhs.high : lhs.low < rhs.low
        }
    }

    /// Whether one of a group's resolutions, by what it had before it, discarded `value`: whether the join of their
    /// vectors (`coverage`) contains its revision, which is the same thing, since a vector contains a revision when
    /// its entry for the device is at least the version, and the join takes the greatest entry.
    static func covers(_ coverage: VersionVector?, _ value: ConflictingValue) -> Bool {
        coverage?.contains(value.stamp.revision) ?? false
    }

    /// Per group, the join of every discard's vector: what the group's resolutions had, between them, before them.
    static func coverage(_ discards: [ItemGroup: Set<ItemDiscard>], work: inout MergeWork)
        -> [ItemGroup: VersionVector]
    {
        discards.mapValues { coverage(of: $0, work: &work) }
    }

    static func coverage(of discards: Set<ItemDiscard>, work: inout MergeWork) -> VersionVector {
        discards.reduce(into: VersionVector()) { coverage, discard in
            work.valueSteps += MergeWork.steps(discard.seen)
            coverage.formUnion(discard.seen)
        }
    }

    /// An entry as the history is keyed: without the writes that recorded it.
    static func content(of entry: ItemHistoryEntry) -> ItemHistoryEntry {
        guard !entry.writtenBy.isEmpty else { return entry }
        var entry = entry
        entry.writtenBy = []
        return entry
    }

    /// Records `entry` as written by `revision`, unless the history holds it already: an entry carried over from the
    /// version an edit was made on is not that edit's.
    mutating func record(_ entry: ItemHistoryEntry, by revision: Revision) {
        let content = Self.content(of: entry)
        if history[content] == nil { history[content] = [revision] }
    }

    // MARK: - Updates

    /// The value shown for `group`, if the item has any.
    func shown(_ group: ItemGroup, work: inout MergeWork) -> ConflictingValue? {
        registers[group].flatMap { Self.arranged($0, work: &work).shown }
    }

    /// Keeps values an edit superseded without the person choosing to discard them (PRD F7.7), except those a
    /// resolution of their group discarded. Each group's coverage is computed once, not once per value: a record can
    /// hold thousands of values and thousands of discards in one group, and computing it per value cost their product.
    mutating func retain(_ values: some Collection<ConflictingValue>, work: inout MergeWork) {
        var coverages: [ItemGroup: VersionVector?] = [:]
        work.valueSteps += values.count
        for value in values {
            guard value.value != .field(nil), let group = ItemMerge.group(of: value.value) else { continue }
            let coverage: VersionVector?
            if let known = coverages[group] {
                coverage = known
            } else {
                coverage = discards[group].map { Self.coverage(of: $0, work: &work) }
                coverages[group] = coverage
            }
            guard !Self.covers(coverage, value) else { continue }
            retained.insert(value)
        }
    }

    // MARK: - Writing

    /// The stored form. Counted in `work` (`MergeWork`): each value arranged and each sort, and the note lines
    /// written out as text.
    func item(work: inout MergeWork) -> Item {
        var item = base
        var fields: [UUID: Field] = [:]
        item.revisions = [:]
        item.conflicts = [:]
        for (group, values) in registers {
            let (shown, others) = Self.arranged(values, work: &work)
            guard let shown else { continue }
            item.revisions[group] = shown.stamp
            if !others.isEmpty { item.conflicts[group] = others }
            switch shown.value {
            case .title(let title): item.title = title
            case .scopes(let scopes): item.scopes = scopes
            case .tags(let tags): item.tags = tags
            case .archived(let archived): item.archived = archived
            case .trashedAt(let date): item.trashedAt = date
            case .keptAfterDeletion(let kept): item.keptAfterDeletion = kept
            case .excludedFromSuggestions(let excluded): item.excludedFromSuggestions = excluded
            case .field(let field?): fields[field.id] = field
            case .field(nil), .fieldOrder: break
            }
        }
        item.revisions[.fieldOrder] = order.stamp
        item.fieldOrder = order.ids
        item.fields = Self.arranged(fields, order: order.ids, work: &work)
        item.clock = clock
        item.noteLines = lines
        work.lineSteps += lines.count
        item.notes = lines.filter { !$0.removed }.map(\.text).joined(separator: "\n")
        var steps = history.count + MergeWork.sorting(history.count)
        item.history = Self.sorted(
            history.map { entry, writers in
                steps += writers.count + MergeWork.sorting(writers.count)
                var entry = entry
                entry.writtenBy = writers.sorted()
                return entry
            })
        item.retainedValues = ItemMerge.sortedCanonically(retained, work: &work)
        item.discards = discards.mapValues { discards in
            steps += discards.count + MergeWork.sorting(discards.count)
            return Self.sorted(discards)
        }
        work.valueSteps += steps
        return item
    }

    /// Which of a group's values is shown, and the others in a fixed order. A deletion (a removed field, a trashed
    /// item) is shown first, so a deletion and a concurrent edit resolve to the deletion with the edit kept; then the
    /// later revision; then a fixed order. A function of the set alone, so every device shows the same one.
    static func arranged(_ values: [ConflictingValue], work: inout MergeWork)
        -> (shown: ConflictingValue?, others: [ConflictingValue])
    {
        guard values.count > 1 else { return (values.first, []) }
        var sorted = ItemMerge.sortedCanonically(values, work: &work)
        work.valueSteps += values.count
        let index = sorted.lastIndex { ItemMerge.isDeletion($0.value) } ?? sorted.count - 1
        let shown = sorted.remove(at: index)
        return (shown, sorted)
    }

    /// The fields in the stored order, then any it does not list (added on another device since), by ID.
    static func arranged(_ fields: [UUID: Field], order: [UUID], work: inout MergeWork) -> [Field] {
        work.valueSteps += fields.count
        return arranged(Set(fields.keys), order: order, work: &work).compactMap { fields[$0] }
    }

    static func arranged(_ present: Set<UUID>, order: [UUID], work: inout MergeWork) -> [UUID] {
        var remaining = present
        var result = order.filter { remaining.remove($0) != nil }
        work.valueSteps += order.count + remaining.count + MergeWork.sorting(remaining.count)
        result += remaining.sorted { $0.precedes($1) }
        return result
    }

    /// A group's discards in a fixed order: by revision, then by what they had seen (`CanonicalWriter`).
    static func sorted(_ discards: Set<ItemDiscard>) -> [ItemDiscard] {
        guard discards.count > 1 else { return Array(discards) }
        func bytes(_ discard: ItemDiscard) -> [UInt8] {
            var writer = CanonicalWriter()
            writer.append(discard.seen)
            return writer.bytes
        }
        return discards.sorted { x, y in
            let (revisionX, revisionY) = (
                x.revision ?? ItemMerge.zeroStamp.revision, y.revision ?? ItemMerge.zeroStamp.revision
            )
            if revisionX != revisionY { return revisionX < revisionY }
            return bytes(x).lexicographicallyPrecedes(bytes(y))
        }
    }

    /// Newest first, in a fixed order. Entries differ in content (`content(of:)`), which is all this compares.
    static func sorted(_ history: some Collection<ItemHistoryEntry>) -> [ItemHistoryEntry] {
        guard history.count > 1 else { return Array(history) }
        // Entries replaced at the same time by the same version are told apart by their fields; that is rare, so the
        // encoding is made only then.
        func bytes(_ entry: ItemHistoryEntry) -> [UInt8] {
            var writer = CanonicalWriter()
            for field in entry.fields { writer.append(field) }
            return writer.bytes
        }
        return history.sorted { x, y in
            if x.replacedAt != y.replacedAt { return x.replacedAt > y.replacedAt }
            if x.version != y.version { return x.version > y.version }
            return bytes(y).lexicographicallyPrecedes(bytes(x))
        }
    }
}

// MARK: - Counted work

/// The work a merge does where crafted metadata decides how much there is, counted (docs/10-sync-correctness.md §6).
///
/// The adversarial suite asserts the merge's cost with these counts against stated functions of the input and against
/// the counts on a doubled input, never with a clock: a clock measures the machine as much as the code, so a time
/// limit failed a correct merge on a loaded machine and passed a regressed one on an idle one. Every count is a
/// function of the input alone, the same on every machine and run: a sort is charged `sorting(n)`, not its comparator
/// calls, whose number depends on the order hashing lays the input out in; and where a step goes through elements in
/// an order and may stop early (the coverage checks, and their walks over two vectors), the order is a total order on
/// the elements' content (`ItemState.heaviestFirst`, `ItemState.Packed`), never the order a set or dictionary
/// iterates in, which differs between runs and between sets holding the same elements.
///
/// There is one implementation of each step, and it takes the counter: a `MergeWork` is made only by a public entry
/// point (`ItemMerge.merge`, `NoteText.ordered`, ...), which makes one, calls the counted function and discards the
/// count, and no counted function uses an entry point but in a call that passes its counter on (a function reference
/// to one cannot). Production pays an integer add per step. The adversarial suite reads this module's sources to hold
/// both halves of that: the plumbing, not the charging. A step is counted only if it charges what it does, and a
/// self-contained helper that charges nothing is invisible to the source check and to the count bounds alike, so a new
/// step is reviewed for what it charges.
struct MergeWork: Hashable, Sendable {
    /// Note lines: each line read, given to, placed, popped and checked for a cycle while ordering
    /// (`NoteText.ordered(_:work:)`); each copy and text piece joined (`NoteText.join(_:work:)`); each line split,
    /// compared and LCS table cell filled by an edit (`NoteText.edit`); each line written out as text; and
    /// `sorting(n)` for each sort.
    var lineSteps = 0
    /// Checks of whether one stamp vector strictly covers another within one set of values: reading an item, and
    /// applying a deletion (`ItemState.maximal`). The one step of a merge that is not linear in the size of the item,
    /// at most once per pair of distinct vectors of a group.
    var readComparisons = 0
    /// The same checks while joining two read items: at most once per pair of distinct vectors of a group, one from
    /// each, since only the lighter of two can be covered (`ItemState.joined(_:_:work:)`).
    var joinComparisons = 0
    /// Vector entries laid out for those checks, each distinct vector once per read or join (`ItemState.Packing`).
    var packedEntries = 0
    /// Steps of those checks' walks over the two vectors (`ItemState.Packed.isStrictlyCovered`): at most the entries
    /// of both per check, each vector's devices in byte order.
    var entriesWalked = 0
    /// Everything else an item holds, read, joined, edited and written (`ItemState`): a step per group value, field,
    /// stamp, conflict, retained value, discard, field-order ID, history entry and writer, one per entry of a vector
    /// each time one is clamped, unioned or joined, and `sorting(n)` for each sort.
    var valueSteps = 0

    init() {}

    /// What a sort of `count` elements is charged: `count·⌈log2 count⌉`.
    static func sorting(_ count: Int) -> Int {
        count < 2 ? 0 : count * (Int.bitWidth - (count - 1).leadingZeroBitCount)
    }

    /// What reading, clamping or unioning one vector is charged: a step, and one per entry.
    static func steps(_ vector: VersionVector) -> Int {
        1 + vector.entries.count
    }
}

/// An encoding of sync metadata that is injective and the same on every platform, for ordering values identically on
/// every device. Everything is length-prefixed or fixed-width and collections are written in byte order, so it never
/// depends on hashing order, a locale, or how a JSON encoder escapes a string.
struct CanonicalWriter {
    private(set) var bytes: [UInt8] = []

    mutating func append(_ value: UInt64) {
        for shift in stride(from: 56, through: 0, by: -8) { bytes.append(UInt8(truncatingIfNeeded: value >> shift)) }
    }

    mutating func append(_ value: Bool) {
        bytes.append(value ? 1 : 0)
    }

    mutating func append(_ value: String) {
        append(UInt64(value.utf8.count))
        bytes.append(contentsOf: value.utf8)
    }

    mutating func append(_ value: UUID) {
        bytes.append(contentsOf: value.byteArray)
    }

    mutating func append(_ value: Date?) {
        guard let value else {
            bytes.append(0)
            return
        }
        bytes.append(1)
        let seconds = value.timeIntervalSinceReferenceDate
        // One encoding per value `==` tells apart: zero has two bit patterns and "not a number" many.
        append(seconds == 0 ? 0 : seconds.isNaN ? Double.nan.bitPattern : seconds.bitPattern)
    }

    mutating func append(sorted strings: some Collection<String>) {
        append(UInt64(strings.count))
        for string in strings.map({ Array($0.utf8) }).sorted(by: { $0.lexicographicallyPrecedes($1) }) {
            append(UInt64(string.count))
            bytes.append(contentsOf: string)
        }
    }

    mutating func append(_ field: Field) {
        append(field.id)
        append(field.kind.rawValue)
        append(field.label)
        append(field.value)
        append(UInt64(field.meta.count))
        let meta = field.meta.map { (key: Array($0.key.utf8), value: $0.value) }
        for entry in meta.sorted(by: { $0.key.lexicographicallyPrecedes($1.key) }) {
            append(UInt64(entry.key.count))
            bytes.append(contentsOf: entry.key)
            append(entry.value)
        }
    }

    mutating func append(_ vector: VersionVector) {
        append(UInt64(vector.entries.count))
        for (device, count) in vector.entries.sorted(by: { $0.key.precedes($1.key) }) {
            append(device)
            append(count)
        }
    }

    mutating func append(_ value: ItemGroupValue) {
        switch value {
        case .title(let title):
            bytes.append(1)
            append(title)
        case .scopes(let scopes):
            bytes.append(2)
            append(UInt64(scopes.count))
            for scope in scopes {
                append(scope.host)
                append(scope.includeSubdomains)
                append(sorted: scope.excludedHosts)
            }
        case .tags(let tags):
            bytes.append(3)
            append(sorted: tags)
        case .archived(let archived):
            bytes.append(4)
            append(archived)
        case .trashedAt(let date):
            bytes.append(5)
            append(date)
        case .keptAfterDeletion(let kept):
            bytes.append(6)
            append(kept)
        case .excludedFromSuggestions(let excluded):
            bytes.append(7)
            append(excluded)
        case .fieldOrder(let ids):
            bytes.append(8)
            append(UInt64(ids.count))
            for id in ids { append(id) }
        case .field(let field):
            bytes.append(9)
            append(field != nil)
            if let field { append(field) }
        }
    }
}
