import Foundation
import Testing
import WatchwordCrypto
import WatchwordModel
import WatchwordSharing
import WatchwordTestSupport

@testable import WatchwordKit

/// What a device remembers of each stream of a shared vault (docs/02-architecture.md §8.10): whose a stream is, what
/// is filed through it, and that both are a function of the segments recorded, whatever order they came in and
/// whether or not each opened (review findings Z51, Z157).
@Suite("Shared vaults: the stream index")
struct SharedStreamIndexTests {
    static let device = UUID()
    static let victim = UUID()
    static let insider = UUID()

    static func version(_ number: UInt64) -> VersionKey {
        VersionKey(
            recordID: UUID(uuid: (1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, UInt8(number))), kind: 0, version: number
        )
    }

    static func value(_ number: UInt8) -> SharedStreamIndex.ValueKey {
        SharedStreamIndex.ValueKey(device: device, digest: [UInt8](repeating: number, count: 32))
    }

    static func segment(_ number: UInt8, by account: UUID, _ reading: SharedStreamIndex.Reading = .read)
        -> SharedStreamIndex.Segment
    {
        SharedStreamIndex.Segment(
            digest: [UInt8](repeating: number, count: 32), account: account,
            entries: reading == .read ? [version(UInt64(number))] : [],
            values: reading == .read ? [value(number)] : [], reading: reading)
    }

    /// Review finding Z157: a stream is one account's by identity. The session records only what verifies, and only
    /// the account a device's ID commits to can sign in its stream; the index holds to that too, so no order of
    /// arrival can make it file another account's segment in a stream.
    @Test("a stream holds one account's segments, and another account's is never recorded in it")
    func oneAccountPerStream() {
        let segments: [(UInt64, SharedStreamIndex.Segment)] = [
            (1, Self.segment(1, by: Self.victim)), (2, Self.segment(2, by: Self.victim)),
            (4, Self.segment(4, by: Self.victim)),
        ]
        var reference: SharedStreamIndex?
        for order in [[0, 1, 2], [2, 0, 1], [2, 1, 0], [1, 2, 0]] {
            var index = SharedStreamIndex()
            for position in order {
                index.record(device: Self.device, sequence: segments[position].0, segment: segments[position].1)
            }
            index.record(device: Self.device, sequence: 3, segment: Self.segment(3, by: Self.insider))
            #expect(index.account(ofStream: Self.device) == Self.victim)
            #expect(index.firstSequence(ofStream: Self.device) == 1)
            #expect(index.segment(device: Self.device, sequence: 3) == nil, "another account's segment was recorded")
            #expect(index.chain(device: Self.device, through: 2) != nil)
            #expect(index.chain(device: Self.device, through: 4) == nil, "the chain ran over a segment not recorded")
            #expect(index.firstCarrier[Self.device]?[Self.version(3)] == nil)
            #expect(index.valueCarriers[Self.value(3)] == nil)
            #expect(index.firstCarrier[Self.device]?[Self.version(4)] == 4)
            #expect(index.valueCarriers[Self.value(1)]?[Self.device] == 1)
            #expect(index.devices(signedBy: Self.victim) == [Self.device])
            #expect(index.devices(signedBy: Self.insider).isEmpty, "a cut for the insider would cover the stream")
            if let reference { #expect(index == reference) } else { reference = index }
        }
    }

    /// Round 6's L3: a stream recorded while one registry listed its device ID, which a second counted registry then
    /// lists too, is forgotten; the index is then the one a device that saw both registries first holds, which never
    /// recorded it, whichever order the streams arrived in.
    @Test("a stream forgotten leaves the index a device that never recorded it holds")
    func forgottenStream() {
        let other = UUID()
        var reference = SharedStreamIndex()
        reference.record(device: other, sequence: 1, segment: Self.segment(9, by: Self.insider))
        for streamFirst in [true, false] {
            var index = SharedStreamIndex()
            if !streamFirst { index.record(device: other, sequence: 1, segment: Self.segment(9, by: Self.insider)) }
            index.record(device: Self.device, sequence: 1, segment: Self.segment(1, by: Self.victim))
            index.record(device: Self.device, sequence: 2, segment: Self.segment(2, by: Self.victim))
            if streamFirst { index.record(device: other, sequence: 1, segment: Self.segment(9, by: Self.insider)) }
            index.forget(stream: Self.device)
            #expect(index.account(ofStream: Self.device) == nil)
            #expect(index.valueCarriers[Self.value(1)] == nil)
            #expect(index == reference, "something of the forgotten stream is still recorded")
        }
    }

    /// A vault's name is judged by the segment that first carried its bytes (S61). Kept through a forgetting, that note
    /// named a segment no longer here: a stream recorded again, once one registry alone lists the ID, whose later segment
    /// carries the same row had its name refused on this device and taken on every other, until the next launch, which
    /// builds the note again.
    @Test("a stream forgotten leaves no word of the vault's names it carried")
    func forgottenDescriptions() {
        let name = [UInt8](repeating: 0xDE, count: 32)
        var first = Self.segment(1, by: Self.victim)
        first.descriptions = [name]
        var later = Self.segment(3, by: Self.insider)
        later.descriptions = [name]

        var index = SharedStreamIndex()
        index.record(device: Self.device, sequence: 1, segment: first)
        #expect(index.descriptionCarriers[Self.device]?[name] == 1)
        index.forget(stream: Self.device)
        #expect(index == SharedStreamIndex())
        index.record(device: Self.device, sequence: 3, segment: later)
        #expect(index.descriptionCarriers[Self.device]?[name] == 3, "named a segment that is not here")
    }

    @Test("a segment that does not open is in the chain, and is completed when it opens")
    func unopenedSegments() {
        var index = SharedStreamIndex()
        index.record(device: Self.device, sequence: 1, segment: Self.segment(1, by: Self.victim, .keyNotHeld))
        index.record(device: Self.device, sequence: 2, segment: Self.segment(2, by: Self.victim))
        #expect(index.account(ofStream: Self.device) == Self.victim)
        #expect(index.contiguous(device: Self.device, upTo: 2) == 2)
        #expect(index.chain(device: Self.device, through: 2) != nil)
        #expect(index.segment(device: Self.device, sequence: 1)?.reading == .keyNotHeld)
        #expect(index.firstCarrier[Self.device]?[Self.version(1)] == nil)
        let chain = index.chain(device: Self.device, through: 2)

        // The key arrives and the log is replayed: the same object, opened.
        index.record(device: Self.device, sequence: 1, segment: Self.segment(1, by: Self.victim))
        #expect(index.segment(device: Self.device, sequence: 1)?.reading == .read)
        #expect(index.firstCarrier[Self.device]?[Self.version(1)] == 1)
        #expect(index.valueCarriers[Self.value(1)]?[Self.device] == 1)
        #expect(index.chain(device: Self.device, through: 2) == chain)
        // Another object under that name is not taken for it, opened or not.
        var other = Self.segment(9, by: Self.victim)
        other.entries = [Self.version(9)]
        index.record(device: Self.device, sequence: 1, segment: other)
        #expect(index.firstCarrier[Self.device]?[Self.version(9)] == nil)
    }

    /// §7.5: a segment that waits for a newer version of the app is known better than one whose key is not held and less
    /// than one read, whichever of them is recorded first; a cut's chain runs over it the same.
    @Test("a segment is completed by what is known better of it, and never the other way")
    func readings() {
        let orders: [([SharedStreamIndex.Reading], SharedStreamIndex.Reading)] = [
            ([.keyNotHeld, .laterVersion], .laterVersion), ([.laterVersion, .keyNotHeld], .laterVersion),
            ([.laterVersion, .read], .read), ([.read, .laterVersion], .read), ([.read, .keyNotHeld], .read),
        ]
        for (order, expected) in orders {
            var index = SharedStreamIndex()
            for reading in order {
                index.record(device: Self.device, sequence: 1, segment: Self.segment(1, by: Self.victim, reading))
            }
            #expect(index.segment(device: Self.device, sequence: 1)?.reading == expected, "\(order)")
            #expect((index.firstCarrier[Self.device]?[Self.version(1)] == 1) == (expected == .read), "\(order)")
            #expect(index.chain(device: Self.device, through: 1) != nil)
        }
    }

    /// §8.8: how far a write cut of a stream runs, by what the device had merged and what it knows of the rest.
    @Test("a cut goes on past what was merged only from a segment that waits for a newer version, and without a gap")
    func cutReach() {
        func reach(_ readings: [SharedStreamIndex.Reading?], merged: UInt64, rowWaits: Bool = false) -> UInt64 {
            var index = SharedStreamIndex()
            for (offset, reading) in readings.enumerated() {
                guard let reading else { continue }
                index.record(
                    device: Self.device, sequence: UInt64(offset) + 1,
                    segment: Self.segment(UInt8(offset) + 1, by: Self.victim, reading))
            }
            return index.cutReach(device: Self.device, merged: merged, readableNextWaits: rowWaits)
        }
        #expect(reach([.read, .laterVersion, .read, .laterVersion], merged: 1) == 4)
        #expect(reach([.laterVersion], merged: 0) == 1, "the stream's first segment waits")
        #expect(reach([.read, .laterVersion, nil, .read], merged: 1) == 2, "a gap ends it")
        #expect(reach([.read, .laterVersion, .keyNotHeld, .read], merged: 1) == 2)
        #expect(reach([.read, .read, .laterVersion], merged: 1) == 1, "the next one only waits to be merged")
        #expect(reach([.read, nil, .laterVersion], merged: 1) == 1)
        #expect(reach([.read, .read, .laterVersion, .read], merged: 1, rowWaits: true) == 4, "it waits for a row here")
        #expect(reach([.read, .read, nil, .read], merged: 1, rowWaits: true) == 2)
        #expect(reach([.read, .keyNotHeld, .read], merged: 1, rowWaits: true) == 1)
        #expect(reach([.read, .read], merged: 2) == 2)
        #expect(reach([nil, .laterVersion], merged: 1) == 0, "what was merged is not all here")
    }

    @Test("a saved index says the same after it is read back, unopened segments included")
    func savedAndParsed() throws {
        let keyset = Keyset.generate(accountID: UUID())
        let bundle = try keyset.publicKeyBundle()
        let vaultID = UUID()
        var index = SharedStreamIndex()
        index.record(device: Self.victim, sequence: 5, segment: Self.segment(5, by: Self.insider))
        index.record(device: Self.device, sequence: 2, segment: Self.segment(2, by: Self.victim, .keyNotHeld))
        index.record(device: Self.device, sequence: 3, segment: Self.segment(3, by: Self.victim))
        index.record(device: Self.device, sequence: 4, segment: Self.segment(4, by: Self.victim, .laterVersion))
        index.awaiting = [Self.device]
        index.relied = [Self.victim, Self.insider]
        index.collected = [Self.device: 4, Self.victim: 1]
        let saved = try index.signed(account: keyset.accountID, vaultID: vaultID, keyset: keyset)
        let parsed = try #require(SharedStreamIndex.parse(saved, account: bundle, vaultID: vaultID))
        #expect(parsed == index)
        #expect(parsed.account(ofStream: Self.device) == Self.victim)
        #expect(parsed.account(ofStream: Self.victim) == Self.insider)
        #expect(parsed.segment(device: Self.device, sequence: 2)?.reading == .keyNotHeld)
        #expect(parsed.segment(device: Self.device, sequence: 4)?.reading == .laterVersion)
        #expect(parsed.valueCarriers[Self.value(3)]?[Self.device] == 3)
        // An index of an earlier format (6, written while a stream's account was inferred, Z157), or one altered, is
        // refused whole and rebuilt from the log.
        var earlier = saved
        earlier[4] = 6
        #expect(SharedStreamIndex.parse(earlier, account: bundle, vaultID: vaultID) == nil)
    }

    /// Review finding Z151: a device of the owner's account whose first segments are not here is taken for one whose
    /// segments were collected before the vault was shared only where a snapshot merged here covers them, and only for
    /// what it can have written before what its segments here carried.
    @Test("an owner's stream is taken for collected only where a snapshot covers the missing segments")
    func collectedOwnerStream() throws {
        let keyset = Keyset.generate(accountID: UUID())
        var generator = SeededGenerator(seed: 151)
        let vaultID = UUID()
        let ledger = try MembershipLedger.create(
            vaultKey: VaultKey.generate(vaultID: vaultID, using: &generator), owner: keyset)
        var vault = SharedVault(ledger: ledger)
        vault.index.record(device: Self.device, sequence: 3, segment: Self.segment(3, by: keyset.accountID))
        let owner = [keyset.accountID]
        func believed(
            _ claimed: UInt64, of record: VersionKey = Self.version(3), accounts: [UUID] = owner,
            retired: Set<UUID> = []
        ) -> Bool {
            VaultSession.neverCarriesHere(
                Self.device, accounts: accounts, claimed: claimed, of: record, in: vault, retired: retired)
        }
        #expect(!believed(2), "segments 1 and 2 are merely missing here")
        vault.index.collected[Self.device] = 1
        #expect(!believed(2), "a snapshot covers segment 1 of the two missing")
        vault.index.collected[Self.device] = 2
        #expect(believed(3))
        #expect(!believed(4), "a claim beyond what the stream carried is about edits still to come")
        // Round 5's L-M3: what the stream carried of one record says nothing about another's.
        #expect(!believed(1, of: Self.version(1)), "a version of another record bounded the claim")
        #expect(!believed(3, accounts: owner + [Self.insider]), "another account lists the device")
        #expect(believed(.max, accounts: [Self.insider], retired: [Self.device]), "a revoked device publishes nothing")
    }

    /// Review finding S46: a claim to have seen a member's edits is believed without their stream only where the stream
    /// can never be read here. One whose first segment waits for a newer version of the app (§7.5) will be.
    @Test("a claim about a stream is believed for want of a key, and waits for an update")
    func claimsAboutAnUnreadStream() throws {
        let keyset = Keyset.generate(accountID: UUID())
        var generator = SeededGenerator(seed: 46)
        let ledger = try MembershipLedger.create(
            vaultKey: VaultKey.generate(vaultID: UUID(), using: &generator), owner: keyset)
        for (reading, believed) in [(SharedStreamIndex.Reading.keyNotHeld, true), (.laterVersion, false)] {
            var vault = SharedVault(ledger: ledger)
            vault.index.record(
                device: Self.device, sequence: 1, segment: Self.segment(1, by: keyset.accountID, reading))
            var (awaited, relied): (Set<UUID>, Set<UUID>) = ([], [])
            let counts = VaultSession.knowledgeCounts(
                VersionVector([Self.device: 2]), of: Self.version(2), author: nil, judgedBy: UUID(),
                ownUnreceived: { _ in false }, in: vault, vouched: false, retired: [],
                listing: { _ in [keyset.accountID] }, awaited: &awaited, relied: &relied)
            #expect(counts == believed)
            #expect(awaited == (believed ? [] : [Self.device]))
        }
    }

    /// What the take-out held aside is a row of its own, which survives the index being refused or rebuilt (review
    /// finding Z121), and says whether it is complete; the key provenance row is bound to the ledger's owner (Z59).
    @Test("the rows beside the index say the same after they are read back, and refuse another account, vault or owner")
    func rowsBesideTheIndex() throws {
        let keyset = Keyset.generate(accountID: UUID())
        let bundle = try keyset.publicKeyBundle()
        let vaultID = UUID()
        let versions: Set<VersionKey> = [Self.version(7), Self.version(2)]
        for complete in [true, false] {
            let saved = try OwnTakenOutRow.signed(
                versions, complete: complete, account: keyset.accountID, vaultID: vaultID, keyset: keyset)
            let parsed = try #require(OwnTakenOutRow.parse(saved, account: bundle, vaultID: vaultID))
            #expect(parsed.versions == versions && parsed.complete == complete)
            #expect(OwnTakenOutRow.parse(saved, account: bundle, vaultID: UUID()) == nil)
            var altered = saved
            altered[altered.count - 70] ^= 1
            #expect(OwnTakenOutRow.parse(altered, account: bundle, vaultID: vaultID) == nil)
        }
        let other = try Keyset.generate(accountID: UUID()).publicKeyBundle()
        let empty = try OwnTakenOutRow.signed(
            [], complete: true, account: keyset.accountID, vaultID: vaultID, keyset: keyset)
        #expect(OwnTakenOutRow.parse(empty, account: bundle, vaultID: vaultID)?.versions.isEmpty == true)
        #expect(OwnTakenOutRow.parse(empty, account: other, vaultID: vaultID) == nil)

        let owner = UUID()
        let keyIDs: Set<UUID> = [UUID(), UUID()]
        let provenance = try SharedKeyProvenance.signed(
            keyIDs, owner: owner, account: keyset.accountID, vaultID: vaultID, keyset: keyset)
        #expect(SharedKeyProvenance.parse(provenance, owner: owner, account: bundle, vaultID: vaultID) == keyIDs)
        #expect(SharedKeyProvenance.parse(provenance, owner: UUID(), account: bundle, vaultID: vaultID) == nil)
        #expect(SharedKeyProvenance.parse(provenance, owner: owner, account: other, vaultID: vaultID) == nil)
    }
}
