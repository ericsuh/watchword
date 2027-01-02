import Foundation
import Testing
import WatchwordEnvelope
import WatchwordStore
import WatchwordTestSupport

@testable import WatchwordSync

@Suite("Band format")
struct BandFormatTests {
    static let vault = SyncFixtures.vault
    static let device = SyncFixtures.deviceA

    static func record(_ n: UInt8, live: Bool = true, erased: Bool = false) -> BandRecord {
        let id = UUID(uuid: (n, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, n))
        let key = RecordKey(recordID: id, kind: .item)
        let row =
            live
            ? StoredRecord(
                recordID: id, kind: .item, vaultID: vault, keyID: SyncFixtures.deviceC, version: UInt64(n) + 1,
                deviceID: SyncFixtures.deviceB, envelope: Array(repeating: n, count: Int(n) + 3)) : nil
        let erasure =
            erased
            ? Erasure(stamp: RecordStamp(version: UInt64(n) + 7, device: device, deleted: true), summary: [n, n]) : nil
        return BandRecord(key: key, row: row, erasure: erasure)
    }

    static func payload(
        records: [BandRecord] = [record(1), record(2, erased: true), record(3, live: false, erased: true)]
    )
        -> BandPayload
    {
        BandPayload(
            vaultID: vault, device: device, index: 5, bandCount: 16, counter: 42,
            counters: (0..<16).map { $0 == 5 ? 42 : UInt64($0) }, records: records)
    }

    @Test("a band round-trips in one canonical encoding, whatever order its records were given in")
    func roundTrip() throws {
        let band = Self.payload()
        let bytes = band.encoded()
        let parsed = try BandPayload.parse(bytes, allowedKinds: [.item])
        #expect(parsed.records.count == 3 && parsed.counter == 42 && parsed.counters == band.counters)
        #expect(parsed.encoded() == bytes)
        #expect(Self.payload(records: band.records.reversed()).encoded() == bytes)
        #expect(Set(parsed.records) == Set(band.records))
    }

    @Test("a band out of canonical order, with bytes after it, truncated or of a later format is refused")
    func hostileBytes() throws {
        let bytes = Self.payload().encoded()
        #expect(throws: BandFormatError.trailingBytes) { try BandPayload.parse(bytes + [1], allowedKinds: [.item]) }
        #expect(throws: BandFormatError.truncated) {
            try BandPayload.parse(Array(bytes.dropLast()), allowedKinds: [.item])
        }
        var later = bytes
        later[4] = 2
        #expect(throws: BandFormatError.laterFormat(2)) { try BandPayload.parse(later, allowedKinds: [.item]) }
        // Two records swapped: the encoder sorts, so swap the encoded records by hand.
        let one = Self.payload(records: [Self.record(1)]).encoded()
        let two = Self.payload(records: [Self.record(2)]).encoded()
        let header = 4 + 1 + 16 + 16 + 2 + 2 + 8 + 16 * 8
        var swapped = Array(one[..<header]) + SyncPayload.littleEndian(UInt32(2))
        swapped += Array(two[(header + 4)...]) + Array(one[(header + 4)...])
        #expect(throws: BandFormatError.notCanonical) { try BandPayload.parse(swapped, allowedKinds: [.item]) }
        var huge = Array(one[..<header]) + SyncPayload.littleEndian(UInt32.max)
        huge += Array(one[(header + 4)...])
        #expect(throws: BandFormatError.countTooLarge) { try BandPayload.parse(huge, allowedKinds: [.item]) }
    }

    /// Review finding NEW-6: a writer that cannot join two versions of one record and kind carries both on, so a band
    /// may hold several entries of one slot. They are encoded in byte order, each once, and read back as they were;
    /// a band that repeats an entry or puts two out of order has two encodings and is refused (A4 sealing its own).
    @Test("several entries of one record and kind are encoded in byte order, each once, and read back")
    func severalEntriesPerSlot() throws {
        let live = Self.record(1)
        let erased = Self.record(1, live: false, erased: true)
        let header = 4 + 1 + 16 + 16 + 2 + 2 + 8 + 16 * 8
        let bodies = [live, erased].map { Array(Self.payload(records: [$0]).encoded()[(header + 4)...]) }
        let both = Self.payload(records: [erased, live]).encoded()
        let prefix = Array(both[..<header]) + SyncPayload.littleEndian(UInt32(2))
        let ascending = bodies.sorted { $0.lexicographicallyPrecedes($1) }
        #expect(both == prefix + ascending[0] + ascending[1])
        #expect(Self.payload(records: [live, erased, live]).encoded() == both)
        let reread = try BandPayload.parse(both, allowedKinds: [.item])
        #expect(Set(reread.records) == [live, erased] && reread.records.count == 2)
        #expect(throws: BandFormatError.notCanonical) {
            try BandPayload.parse(prefix + ascending[1] + ascending[0], allowedKinds: [.item])
        }
        #expect(throws: BandFormatError.notCanonical) {
            try BandPayload.parse(prefix + ascending[0] + ascending[0], allowedKinds: [.item])
        }
        var status = Self.record(2, erased: true)
        status.key.kind = .scanStatus
        status.row?.kind = .scanStatus
        let reread2 = try BandPayload.parse(Self.payload(records: [status]).encoded(), allowedKinds: [.item])
        let kept = try #require(reread2.passedOverRecords.first)
        var twice = Self.payload(records: [status])
        twice.passedOverRecords = [kept]
        #expect(twice.encoded() == Self.payload(records: [status]).encoded())
        // Read again as a record of its kind once this device carries it: the same record.
        #expect(try BandPayload.record(kept, kind: .scanStatus, vaultID: Self.vault) == status)
        #expect(throws: BandFormatError.malformedEntry) {
            try BandPayload.record(kept, kind: .item, vaultID: Self.vault)
        }
    }

    @Test("an unknown ignorable kind is passed over and an unknown critical kind refuses the band (ADR 0009)")
    func unknownKinds() throws {
        var ignorable = Self.record(4)
        ignorable.key.kind = .scanStatus
        ignorable.row?.kind = .scanStatus
        let passed = try BandPayload.parse(
            Self.payload(records: [Self.record(1), ignorable]).encoded(), allowedKinds: [.item])
        #expect(passed.records.count == 1 && passed.passedOver == 1)
        // Kept byte for byte (review finding N5): a band written with it again is the band it came from, and a reader
        // that carries the kind reads the record itself.
        let opaque = try #require(passed.passedOverRecords.first)
        #expect(opaque.recordID == ignorable.key.recordID && opaque.rawKind == EnvelopeKind.scanStatus.rawValue)
        #expect(opaque.version == ignorable.row?.version)
        let original = Self.payload(records: [Self.record(1), Self.record(9), ignorable]).encoded()
        let reread = try BandPayload.parse(original, allowedKinds: [.item])
        #expect(reread.encoded() == original)
        let carried = try BandPayload.parse(original, allowedKinds: [.item, .scanStatus])
        #expect(carried.passedOver == 0 && carried.records.contains(ignorable))
        var erasedOnly = Self.record(6, live: false, erased: true)
        erasedOnly.key.kind = .scanStatus
        let erased = try BandPayload.parse(Self.payload(records: [erasedOnly]).encoded(), allowedKinds: [.item])
        #expect(erased.passedOverRecords.map(\.version) == [erasedOnly.erasure?.stamp.version])
        var critical = Self.record(4)
        critical.key.kind = .vaultMetadata
        critical.row?.kind = .vaultMetadata
        #expect(throws: BandFormatError.unsupportedRecordKind(EnvelopeKind.vaultMetadata.rawValue)) {
            try BandPayload.parse(Self.payload(records: [critical]).encoded(), allowedKinds: [.item])
        }
    }

    /// A kind this version knows and that is never a record (a segment, a snapshot, a band, a key wrap): a newer
    /// version would not carry it either, so the band is malformed, not of a later version (review finding 18).
    @Test(
        "a known kind that is never a record refuses the band as malformed, not as needing a newer version",
        arguments: [EnvelopeKind.vaultKeyWrap, .logSegment, .snapshot, .syncBand])
    func knownKindThatIsNoRecord(_ kind: EnvelopeKind) throws {
        var record = Self.record(4)
        record.key.kind = kind
        record.row?.kind = kind
        #expect(throws: BandFormatError.notARecordKind(kind.rawValue)) {
            try BandPayload.parse(Self.payload(records: [record]).encoded(), allowedKinds: [.item])
        }
        #expect(!BandSyncEngine.isLaterFormat(BandFormatError.notARecordKind(kind.rawValue)))
    }

    /// Review finding R7-1: the default `maximumBandLength` is derived from the envelope cap so that the publish's size
    /// check, made on the plaintext under `BandSyncEngine.sealingOverhead`, admits only what seals. The largest
    /// plaintext it admits makes, at the highest counter and with the longest signature, an envelope at the cap and a
    /// band at the limit; one byte more is what `Envelope.init` (every sealer's last step) refuses.
    @Test("the default band limit leaves exactly sealing's overhead below the envelope cap", arguments: [false, true])
    func defaultLimitSealsWhatItAdmits(_ scaled: Bool) throws {
        let cap = scaled ? 256 << 10 : Envelope.maximumLength
        let limit =
            scaled
            ? CappedBandKeyring.maximumBandLength(forCap: cap)
            : BandSyncConfiguration(schemaVersions: [.item: 1...1]).maximumBandLength
        #expect(limit == cap + BandObject.maximumSignatureLength + BandObject.containerLength)
        let location = BandLocation(vaultID: Self.vault, device: Self.device, index: 31)
        let keyID = SyncFixtures.deviceC
        let room = limit - BandSyncEngine.sealingOverhead(at: location, keyID: keyID, bandCount: 32)
        let context = location.envelopeContext(keyID: keyID, bandCount: 32, counter: .max)
        let header = try EnvelopeHeader(
            kind: .syncBand, keyID: keyID, nonce: Array(repeating: 1, count: EnvelopeHeader.nonceLength),
            aad: context.canonicalAAD())
        let ciphertext = [UInt8](repeating: 0, count: room + Envelope.tagLength)
        let envelope = try Envelope(header: header, ciphertext: ciphertext).serialized()
        #expect(envelope.count == cap)
        let band = BandObject(
            bandCount: 32, counter: .max, signature: Array(repeating: 2, count: BandObject.maximumSignatureLength),
            envelope: envelope)
        #expect(band.serialized().count == limit)
        if !scaled {
            #expect(throws: EnvelopeError.tooLarge(cap + 1)) {
                try Envelope(header: header, ciphertext: ciphertext + [0])
            }
        }
    }

    /// Review finding R8-2: the publish decides a band too large from the store's records before fetching its own copy,
    /// by measuring the encoding instead of building it. That is sound only while the measure is the encoding's length,
    /// for every band count and every mix of live versions and erasures. The engine measures with this same function
    /// (review finding R9-4), so the two cannot drift apart.
    @Test("a band's encoded length is its header and each entry's measured length", arguments: [1, 16, 32, 256])
    func encodedLengthIsMeasured(_ bandCount: Int) {
        let records = [Self.record(1), Self.record(2, erased: true), Self.record(3, live: false, erased: true)]
        for count in 0...records.count {
            let chosen = Array(records.prefix(count))
            let payload = BandPayload(
                vaultID: Self.vault, device: Self.device, index: 0, bandCount: bandCount, counter: .max,
                counters: Array(repeating: .max, count: bandCount), records: chosen)
            #expect(payload.encoded().count == BandPayload.measuredLength(of: chosen, bandCount: bandCount))
        }
    }

    @Test("band names parse exactly")
    func names() {
        let band = BandLocation(vaultID: Self.vault, device: Self.device, index: 7)
        #expect(band.name == "vault/\(Self.vault.uuidString)/band/\(Self.device.uuidString)/07")
        #expect(BandLocation(name: band.name) == band)
        #expect(BandLocation(name: BandLocation(vaultID: Self.vault, device: Self.device, index: 31).name)?.index == 31)
        for bad in [
            band.name.replacingOccurrences(of: "/07", with: "/7"),
            band.name.replacingOccurrences(of: "/07", with: "/007"),
            band.name.replacingOccurrences(of: "/07", with: "/256"),
            band.name.lowercased(),
            band.name + "/",
            band.name.replacingOccurrences(of: "/band/", with: "/log/"),
            band.name.replacingOccurrences(of: "/band/", with: "/retired/"),
            band.name.replacingOccurrences(of: "/band/", with: "/Scan/"),
        ] {
            #expect(BandLocation(name: bad) == nil, "\(bad)")
        }
    }

    /// The two sets (ADR 0011, "Two sets"): each has names of its own, and a context of its own, so a band of one under
    /// a name of the other is not what that name says.
    @Test("a band's set is in its name and in its context")
    func sets() {
        let items = BandLocation(vaultID: Self.vault, device: Self.device, index: 2)
        let scans = BandLocation(vaultID: Self.vault, device: Self.device, index: 2, set: .scanStatus)
        #expect(scans.name == "vault/\(Self.vault.uuidString)/scan/\(Self.device.uuidString)/02")
        #expect(BandLocation(name: scans.name) == scans && BandLocation(name: items.name) == items)
        #expect(items.name != scans.name && items != scans)
        #expect(!scans.name.hasPrefix(BandLocation.prefix(Self.vault)))
        #expect(
            items.envelopeContext(keyID: Self.vault, bandCount: 4, counter: 1)
                != scans.envelopeContext(keyID: Self.vault, bandCount: 4, counter: 1))
        #expect(BandSet.allCases.map(\.bandCount) == [32, 4])
        // Every kind a band carries is in exactly one set, and the sets say the same of it.
        for kind in BandPayload.recordKinds {
            #expect(BandSet.allCases.filter { $0.kinds.contains(kind) } == [BandSet(of: kind)].compactMap { $0 })
        }
    }

    /// The container's format and band count are outside the signature, so a parse takes them as they are (§7.11, rule
    /// 6): whether this version reads them is judged only once the signature and the envelope's context vouch for them
    /// (`AdversarialBandLaterFormatTests`).
    @Test("a band's container round-trips, and a later format or another count parses with its own")
    func container() throws {
        let object = BandObject(bandCount: 32, counter: 9, signature: [7, 7], envelope: [1, 2, 3])
        #expect(try BandObject.parse(object.serialized()) == object)
        var later = object.serialized()
        later[4] = 9
        let ofLater = try BandObject.parse(later)
        #expect(ofLater.format == 9 && ofLater.envelope == object.envelope && ofLater.serialized() == later)
        var odd = object.serialized()
        odd[5] = 33
        #expect(try BandObject.parse(odd).bandCount == 33)
    }

    /// Merge gate r3 on PR #24. A band remembered refused for its bytes is read again only when its token or the
    /// refusal epoch moves, so each value a refusal is checked against must move the epoch's bytes, whichever it is,
    /// and two different sets of values never give the same bytes.
    @Test("the refusal epoch's inputs each move its bytes, and the encoding is injective")
    func refusalInputsMoveTheEpoch() {
        let base = BandRefusalInputs(
            configuration: BandSyncConfiguration(schemaVersions: [.item: 1...1, .scanStatus: 2...2]))
        var variants: [BandRefusalInputs] = [base]
        func vary(_ change: (inout BandRefusalInputs) -> Void) {
            var inputs = base
            change(&inputs)
            variants.append(inputs)
        }
        vary { $0.bandFormat += 1 }
        vary { $0.envelopeVersion += 1 }
        vary { $0.maximumEnvelopeLength += 1 }
        vary { $0.maximumSignatureLength += 1 }
        vary { $0.maximumBandLength += 1 }
        vary { $0.maximumCopiesPerBand += 1 }
        vary { $0.maximumEntryEnvelopeLength += 1 }
        vary { $0.maximumErasureLength += 1 }
        vary { $0.maximumVersion -= 1 }
        vary { $0.recordKinds.insert(200) }
        vary { $0.ignorableKinds = 10...126 }
        vary { $0.ignorableKinds = 11...127 }
        // Both ends of a kind's range: a build that learns a later version, one that drops an earlier one, and one that
        // moved from the one to the other.
        vary { $0.schemaVersions[EnvelopeKind.item.rawValue] = 1...2 }
        vary { $0.schemaVersions[EnvelopeKind.item.rawValue] = 2...2 }
        vary { $0.schemaVersions[EnvelopeKind.item.rawValue] = 0...1 }
        vary { $0.schemaVersions[EnvelopeKind.vaultMetadata.rawValue] = 1...1 }
        // The same number under another field, and a kind moved from one list to the other.
        vary {
            ($0.maximumEntryEnvelopeLength, $0.maximumErasureLength) =
                ($0.maximumErasureLength, $0.maximumEntryEnvelopeLength)
        }
        vary {
            $0.recordKinds.insert(EnvelopeKind.vaultKeyWrap.rawValue)
            $0.schemaVersions[EnvelopeKind.scanStatus.rawValue] = nil
        }
        #expect(Set(variants).count == variants.count, "two variants are the same inputs")
        #expect(Set(variants.map(\.bytes)).count == variants.count, "an input does not move the epoch")
        // A set's order is not an input.
        var reordered = base
        reordered.schemaVersions = Dictionary(uniqueKeysWithValues: base.schemaVersions.reversed())
        reordered.recordKinds = Set(base.recordKinds.reversed())
        #expect(reordered.bytes == base.bytes)
    }

    /// Merge gate r3 on PR #24. The refusal epoch's inputs are the values the checks enforce, not copies beside them:
    /// read from the same constants and settings, and here checked against the refusals themselves (an entry's envelope
    /// and erasure summary one byte over their caps, a container's signature one byte over its allowance, an envelope
    /// of the next header version).
    @Test("the refusal epoch's inputs are the values the band and envelope checks enforce")
    func refusalInputsAreTheValuesEnforced() throws {
        var configuration = BandSyncConfiguration(schemaVersions: [.item: 2...3], bandCount: 16)
        configuration.maximumBandLength = 12_345
        configuration.maximumVersion = 1 << 40
        configuration.maximumCopiesPerBand = 7
        let inputs = BandRefusalInputs(configuration: configuration)
        #expect(inputs.bandFormat == BandFormat.version && inputs.envelopeVersion == EnvelopeHeader.currentVersion)
        #expect(inputs.maximumEnvelopeLength == Envelope.maximumLength)
        #expect(inputs.maximumBandLength == 12_345 && inputs.maximumVersion == 1 << 40)
        #expect(inputs.maximumCopiesPerBand == 7)
        #expect(inputs.schemaVersions == [EnvelopeKind.item.rawValue: 2...3])
        #expect(inputs.recordKinds == Set(BandPayload.recordKinds.map(\.rawValue)))
        #expect(inputs.ignorableKinds == EnvelopeKind.ignorableRawValues)

        let header = 4 + 1 + 16 + 16 + 2 + 2 + 8 + 16 * 8 + 4
        func patched(_ record: BandRecord, at offset: Int, length: Int) -> [UInt8] {
            var bytes = Self.payload(records: [record]).encoded()
            bytes.replaceSubrange(
                (header + offset)..<(header + offset + 4), with: SyncPayload.littleEndian(UInt32(length)))
            return bytes
        }
        // A live entry's envelope length follows its ID, kind, flags, key ID, version and writer.
        let live = Self.record(1)
        let entryCap = inputs.maximumEntryEnvelopeLength
        #expect(throws: BandFormatError.entryTooLarge(entryCap + 1)) {
            try BandPayload.parse(
                patched(live, at: 16 + 1 + 1 + 16 + 8 + 16, length: entryCap + 1), allowedKinds: [.item])
        }
        #expect(throws: BandFormatError.truncated) {
            try BandPayload.parse(patched(live, at: 16 + 1 + 1 + 16 + 8 + 16, length: entryCap), allowedKinds: [.item])
        }
        // An erasure's summary length follows its ID, kind, flags, stamp version and device.
        let erased = Self.record(3, live: false, erased: true)
        let erasureCap = inputs.maximumErasureLength
        #expect(throws: BandFormatError.erasureTooLarge(erasureCap + 1)) {
            try BandPayload.parse(
                patched(erased, at: 16 + 1 + 1 + 8 + 16, length: erasureCap + 1), allowedKinds: [.item])
        }
        #expect(throws: BandFormatError.truncated) {
            try BandPayload.parse(patched(erased, at: 16 + 1 + 1 + 8 + 16, length: erasureCap), allowedKinds: [.item])
        }
        let signatureCap = inputs.maximumSignatureLength
        let over = BandObject(
            bandCount: 16, counter: 1, signature: Array(repeating: 1, count: signatureCap + 1), envelope: [1])
        #expect(throws: BandFormatError.signatureTooLong(signatureCap + 1)) { try BandObject.parse(over.serialized()) }
        var at = over
        at.signature.removeLast()
        #expect(try BandObject.parse(at.serialized()) == at)
        let next = try EnvelopeHeader(
            version: inputs.envelopeVersion + 1, kind: .syncBand, keyID: UUID(), nonce: Array(repeating: 0, count: 12),
            aad: [])
        #expect(throws: EnvelopeError.unsupportedVersion(inputs.envelopeVersion + 1)) {
            try EnvelopeHeader.parse(next.serialized(), expecting: .syncBand)
        }
    }
}

/// P5 (docs/adr/0011-state-based-sync.md, "Tests"; docs/02-architecture.md §7.11, rule 2): the band assignment is
/// total and fixed. Every record ID maps to exactly one band in 0 to N − 1 for its vault, whatever the key, the device
/// or the time.
@Suite("Band assignment (P5)")
struct BandAssignmentTests {
    /// The assignment is part of the format: a build that placed a record elsewhere would write a band without what the
    /// band before it held. Known answers, worked by hand: the last byte of the record ID exclusive-or that of the
    /// vault ID, kept to the low bits of the count.
    @Test("a record's band is the low bits of the two IDs' last bytes, mixed")
    func knownAnswers() throws {
        let vault = try #require(UUID(uuidString: "00000000-0000-4000-8000-00000000003C"))
        let answers: [(record: String, in16: Int, in32: Int, in256: Int)] = [
            ("00000000-0000-4000-8000-000000000000", 0xC, 0x1C, 0x3C),
            ("00000000-0000-4000-8000-0000000000FF", 0x3, 0x03, 0xC3),
            ("FFFFFFFF-FFFF-4FFF-BFFF-FFFFFFFFFF3C", 0x0, 0x00, 0x00),
            ("00000000-0000-4000-8000-00000000A7E5", 0x9, 0x19, 0xD9),
        ]
        for answer in answers {
            let id = try #require(UUID(uuidString: answer.record))
            #expect(BandFormat.band(of: id, vaultID: vault, bandCount: 16) == answer.in16)
            #expect(BandFormat.band(of: id, vaultID: vault, bandCount: 32) == answer.in32)
            #expect(BandFormat.band(of: id, vaultID: vault, bandCount: 256) == answer.in256)
        }
    }

    @Test(
        "every record falls in one band below N, every band is used, and none holds far more than its share",
        arguments: [4, 16, 32, 64])
    func totalAndEven(_ count: Int) {
        var generator = SeededGenerator(seed: TestEnvironment.seed(fallback: 0x5BA4D) &+ UInt64(count))
        var held: [Int: Int] = [:]
        for _ in 0..<(count * 100) {
            let id = UUID.random(using: &generator)
            held[BandFormat.band(of: id, vaultID: SyncFixtures.vault, bandCount: count), default: 0] += 1
        }
        #expect(Set(held.keys) == Set(0..<count))
        // 100 expected in each; 200 is ten standard deviations away, so no seed of a fair assignment comes near it.
        #expect(held.values.allSatisfy { $0 < 200 })
    }

    @Test("two vaults' assignments of the same records differ where their IDs do")
    func mixedWithTheVault() throws {
        let first = try #require(UUID(uuidString: "00000000-0000-4000-8000-000000000001"))
        let second = try #require(UUID(uuidString: "00000000-0000-4000-8000-000000000002"))
        var generator = SeededGenerator(seed: 0x0A55)
        for _ in 0..<50 {
            let id = UUID.random(using: &generator)
            #expect(
                BandFormat.band(of: id, vaultID: first, bandCount: 32)
                    != BandFormat.band(of: id, vaultID: second, bandCount: 32))
        }
    }
}
