import Foundation
import Testing
import WatchwordCrypto
import WatchwordEnvelope
import WatchwordModel
import WatchwordSharing
import WatchwordStore
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordKit

/// Any member of a shared vault may rename it, and nobody else (ADR 0011, decision 4; docs/02-architecture.md §8.7,
/// §8.10): a vault's description is one value, judged as any value of an item is, by the bytes its author's stream
/// carried and by whether that author's work counts. In the suite "shared vaults through the session"; the
/// adversaries are those of §2.
extension AdversarialSharedVaultTests {
    static func name(of vaultID: UUID, on account: SharingAccount) async throws -> String? {
        try await account.session.vaults().first { $0.id == vaultID }?.name
    }

    /// How many versions of the vault's description the device holds aside.
    static func descriptionsHeldAside(_ vaultID: UUID, on account: SharingAccount) async throws -> Int {
        try await account.session.quarantinedVersions().filter {
            $0.recordID == vaultID && $0.kind == .vaultMetadata
        }.count
    }

    static func holdsDescriptionAside(_ vaultID: UUID, on account: SharingAccount) async throws -> Bool {
        try await descriptionsHeldAside(vaultID, on: account) > 0
    }

    /// Threat: a current member (A4), who may rename the vault in their own name, with a client that labels the name it
    /// chose, stamp and all, as the owner's revision. No stream of the owner's device carried those bytes, so the name
    /// counts on no device, and it is held aside for the person. The same member's honest rename counts everywhere.
    @Test("a rename labelled as another member's write counts on no device")
    func renameLabelledAsTheOwners() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, members) = try await household.household(roles: [.readWrite, .readWrite], seed: 2_000)
        let (hostile, bystander) = (members[0], members[1])
        try await owner.session.renameVault(id: vaultID, to: "Family")
        try await Self.syncAll([owner, hostile, bystander])

        let key = RecordKey(recordID: vaultID, kind: .vaultMetadata)
        let ownersRow = try #require(await owner.session.storedRowForTest(key))
        try await hostile.session.renameAsAModifiedClient(
            vaultID, to: "Personal", writtenBy: Revision(version: ownersRow.version, device: ownersRow.deviceID))
        try await hostile.session.sync()
        let report = try await owner.session.syncAll()
        #expect(report.vaults[vaultID]?.heldAside.contains(key) == true)
        try await Self.syncAll([bystander, owner])
        for account in [owner, bystander] {
            #expect(try await Self.name(of: vaultID, on: account) == "Family")
            #expect(try await Self.descriptionsHeldAside(vaultID, on: account) == 1)
        }

        try await hostile.session.renameVault(id: vaultID, to: "Ours")
        try await Self.syncAll([hostile, owner, bystander])
        for account in [owner, bystander] { #expect(try await Self.name(of: vaultID, on: account) == "Ours") }
    }

    /// Threat: an account the chain has never listed, to which a member (A4) gave the vault's key, and which can create
    /// objects in the store (A1). It signs, with its own keys and in its own device's stream, a segment that holds a
    /// new name for the vault and an item. Every member writes and renames now, so membership is the whole of the rule,
    /// and this account has none: nothing of the segment is stored or held aside on any device. Invited, the same
    /// segment counts, so it was refused for that and for no other reason.
    @Test("an account the chain never listed writes nothing and renames nothing, though it holds the vault's key")
    func accountNeverListed() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, members) = try await household.household(roles: [.readWrite], seed: 2_200)
        let member = members[0]
        try await Self.syncAll([owner, member])
        let outsider = try await household.account(seed: 2_234)
        try await outsider.session.sync()
        let device = try await Self.deviceID(of: outsider)

        let key = RecordKey(recordID: vaultID, kind: .vaultMetadata)
        let named = try #require(await member.session.storedRowForTest(key))
        let name = try await member.session.sealDescriptionAsAModifiedClient(
            vaultID, to: "Theirs", version: named.version + 1, device: device)
        var bank = Self.bank(in: vaultID)
        bank.version = 1
        var item = try await VaultSyncAdapter(session: member.session).sealItem(bank)
        item.deviceID = device
        let location = SyncObjectLocation.segment(vaultID: vaultID, author: device, sequence: 1)
        let payload = SyncPayload(
            kind: .segment, vaultID: vaultID, author: device, number: 1, vector: [:],
            entries: [SyncEntry(name), SyncEntry(item)])
        let envelope = try await VaultSyncAdapter(session: member.session).seal(payload.encoded(), at: location)
        let signature = try await outsider.session.signAsAModifiedClient(envelope, at: location)
        try await household.transport.create(
            location.name, contents: SignedObject(signature: signature, envelope: envelope).serialized())

        try await Self.syncAll([owner, member])
        for account in [owner, member] {
            #expect(try await Self.name(of: vaultID, on: account) == "Household")
            #expect(try await account.session.items(in: vaultID).items.isEmpty)
            #expect(try await account.session.quarantinedVersions().isEmpty)
        }
        await #expect(throws: (any Error).self) {
            try await outsider.session.renameVault(id: vaultID, to: "Ours")
        }

        try await owner.invite(outsider, to: vaultID, as: .readWrite, owner: owner)
        try await Self.syncAll([member, owner])
        for account in [owner, member] {
            #expect(try await Self.name(of: vaultID, on: account) == "Theirs", "the segment was refused for its making")
            #expect(try await account.session.items(in: vaultID).items.map(\.id) == [bank.id])
        }
    }

    /// Threat: a former member (A5) whose client has not been shown the record that removed them, with a store (A1)
    /// that hides it from them and from another member's device. The name they chose while a member is inside the cut
    /// the owner's device signed and stays the vault's name everywhere; the one they chose afterwards counts nowhere,
    /// including on the device that merged it before it knew, and on one invited since. Shown the record, their own
    /// device renames nothing more.
    @Test("a removed member's late rename is taken out again, and the name they chose as a member stays")
    func lateRenameOfARemovedMember() async throws {
        let household = SharedVaultHousehold()
        let owner = try await household.account(seed: 2_100)
        let (removed, removedView) = try await household.withheldAccount(seed: 2_117)
        let (member, memberView) = try await household.withheldAccount(seed: 2_134)
        let vaultID = try await owner.session.createVault(name: "Household").id
        try await owner.session.shareVault(vaultID)
        try await owner.invite(removed, to: vaultID, as: .readWrite, owner: owner)
        try await owner.invite(member, to: vaultID, as: .readWrite, owner: owner)
        try await Self.syncAll([owner, removed, member])
        try await removed.session.renameVault(id: vaultID, to: "Family")
        try await Self.syncAll([removed, owner, member])
        #expect(try await Self.name(of: vaultID, on: member) == "Family")

        await removedView.withholdNew(under: SharingObjectLocation.vaultPrefix(vaultID))
        await memberView.withholdNew(under: SharingObjectLocation.vaultPrefix(vaultID))
        #expect(try await owner.session.removeMember(removed.accountID, from: vaultID) == .complete)

        // Their client has not heard, and the store still takes their writes.
        try await removed.session.renameVault(id: vaultID, to: "Late name")
        try await removed.session.sync()
        try await member.session.sync()
        #expect(try await Self.name(of: vaultID, on: member) == "Late name")

        // The owner's device never counts the late name; shown the record, the member's takes it out.
        try await owner.session.sync()
        #expect(try await Self.name(of: vaultID, on: owner) == "Family")
        #expect(try await Self.holdsDescriptionAside(vaultID, on: owner))
        await memberView.reveal()
        try await Self.syncAll([member, owner, member])
        #expect(try await Self.name(of: vaultID, on: member) == "Family")
        #expect(try await Self.holdsDescriptionAside(vaultID, on: member))

        await removedView.reveal()
        try await Self.syncAll([removed, owner])
        await #expect(throws: SharedVaultError.writeRefused(.notAMember)) {
            try await removed.session.renameVault(id: vaultID, to: "Once more")
        }

        let newcomer = try await household.account(seed: 2_151)
        try await owner.invite(newcomer, to: vaultID, as: .readWrite, owner: owner)
        try await Self.syncAll([newcomer, owner, newcomer])
        #expect(try await Self.name(of: vaultID, on: newcomer) == "Family")
    }

    /// A vault whose name, "Family", a member chose before a rotation, and who has been removed since. The newcomer
    /// joined between the two: they cannot read the segment that first carried the name and hold it on the word of the
    /// owner's device. The former member's device and the bystander's have not been shown the removal.
    struct NameOnAnothersWord {
        let household = SharedVaultHousehold()
        let owner: SharingAccount
        let former: SharingAccount
        let bystander: SharingAccount
        let bystanderView: WithholdingTransport
        let newcomer: SharingAccount
        let vaultID: UUID
        /// The stamp of the former member's write that chose the name.
        let chosen: Revision

        init(seed: UInt64) async throws {
            owner = try await household.account(seed: seed)
            let (former, formerView) = try await household.withheldAccount(seed: seed + 17)
            let (bystander, bystanderView) = try await household.withheldAccount(seed: seed + 34)
            let leaving = try await household.account(seed: seed + 51)
            newcomer = try await household.account(seed: seed + 68)
            vaultID = try await owner.session.createVault(name: "Household").id
            try await owner.session.shareVault(vaultID)
            for member in [former, bystander, leaving] {
                try await owner.invite(member, to: vaultID, as: .readWrite, owner: owner)
            }
            try await AdversarialSharedVaultTests.syncAll([owner, former, bystander, leaving])
            try await former.session.renameVault(id: vaultID, to: "Family")
            let key = RecordKey(recordID: vaultID, kind: .vaultMetadata)
            let row = try #require(await former.session.storedRowForTest(key))
            chosen = Revision(version: row.version, device: row.deviceID)
            try await AdversarialSharedVaultTests.syncAll([former, owner, bystander, leaving])
            #expect(try await owner.session.removeMember(leaving.accountID, from: vaultID) == .complete)
            // The owner's device alone seals the records again, so the former member publishes none of them.
            try await AdversarialSharedVaultTests.syncAll([owner, bystander, owner, former])
            try await owner.invite(newcomer, to: vaultID, as: .readWrite, owner: owner)
            try await AdversarialSharedVaultTests.syncAll([newcomer, owner, newcomer])
            #expect(try await AdversarialSharedVaultTests.name(of: vaultID, on: newcomer) == "Family")
            let held = try #require(await newcomer.session.storedRowForTest(key))
            #expect(await newcomer.session.readsCarrierForTest(ofDescription: held) == false)

            for view in [formerView, bystanderView] {
                await view.withholdNew(under: SharingObjectLocation.vaultPrefix(vaultID))
            }
            #expect(try await owner.session.removeMember(former.accountID, from: vaultID) == .complete)
            try await AdversarialSharedVaultTests.syncAll([newcomer, owner, newcomer])
            #expect(try await AdversarialSharedVaultTests.name(of: vaultID, on: newcomer) == "Family")
            (self.former, self.bystander, self.bystanderView) = (former, bystander, bystanderView)
        }
    }

    /// Threat: review finding S56. A former member (A5) who chose the vault's name, with a store (A1) that hides their
    /// removal from them and still takes their writes, against a member who joined after a rotation and holds the name
    /// on the word of the owner's device, which sealed it again. The former member publishes the same description, byte
    /// for byte, once more: the only segment of theirs the newcomer can read that carries it is now a late one, outside
    /// the cut. If that undid the owner's word, they could take the vault's name away on every device that joined since,
    /// and on no other. The newcomer keeps the name every other device shows, through a replay too.
    @Test("a name its removed author publishes again late is not taken from a member who joined after a rotation")
    func ownNamePublishedAgainLate() async throws {
        let vault = try await NameOnAnothersWord(seed: 2_800)
        let (vaultID, owner, newcomer) = (vault.vaultID, vault.owner, vault.newcomer)
        try await vault.former.session.renameAsAModifiedClient(vaultID, to: "Family", writtenBy: vault.chosen)
        try await vault.former.session.sync()
        try await Self.syncAll([newcomer, owner, newcomer])
        let held = try #require(
            await newcomer.session.storedRowForTest(RecordKey(recordID: vaultID, kind: .vaultMetadata)))
        #expect(
            await newcomer.session.readsCarrierForTest(ofDescription: held) == true,
            "the late segment is one the newcomer reads")

        // A change of head replays the newcomer's log, which judges the owner's version again.
        let another = try await vault.household.account(seed: 2_885)
        try await owner.invite(another, to: vaultID, as: .readWrite, owner: owner)
        try await Self.syncAll([another, owner, newcomer, another, newcomer])
        for account in [owner, newcomer, another] {
            #expect(try await Self.name(of: vaultID, on: account) == "Family")
        }
    }

    /// Threat: the same former member (A5) and store (A1), using what keeps the name above to bring in one that was
    /// never vouched for. They rename the vault late; another member's device, not shown the removal, merges the name
    /// and stores it again as a row of its own (`VaultMetadataMerger`, where two rows meet at one version; a modified
    /// client does it here), and that member's row counts. It is sealed under the key from before the removal, so it
    /// vouches for nothing, and the late name counts on no device, the newcomer's included, through a replay too.
    @Test("a removed member's late name, stored again by a member not shown the removal, reaches no newcomer")
    func lateNameStoredAgainVouchesForNothing() async throws {
        let vault = try await NameOnAnothersWord(seed: 2_900)
        let (vaultID, owner, newcomer, bystander) = (vault.vaultID, vault.owner, vault.newcomer, vault.bystander)
        try await vault.former.session.renameVault(id: vaultID, to: "Late name")
        let key = RecordKey(recordID: vaultID, kind: .vaultMetadata)
        let late = try #require(await vault.former.session.storedRowForTest(key))
        let lateStamp = Revision(version: late.version, device: late.deviceID)
        try await vault.former.session.sync()
        try await bystander.session.sync()
        #expect(try await Self.name(of: vaultID, on: bystander) == "Late name")
        try await bystander.session.renameAsAModifiedClient(vaultID, to: "Late name", writtenBy: lateStamp)
        try await bystander.session.sync()

        try await Self.syncAll([newcomer, owner, newcomer])
        #expect(await newcomer.session.readsCarrierForTest(ofDescription: late) == true)
        let bystanderDevice = try await Self.deviceID(of: bystander)
        #expect(
            try await newcomer.session.quarantinedVersions().contains {
                $0.kind == .vaultMetadata && $0.device == bystanderDevice
            }, "the member's row was held aside")
        #expect(try await Self.name(of: vaultID, on: newcomer) == "Family")
        let another = try await vault.household.account(seed: 2_985)
        try await owner.invite(another, to: vaultID, as: .readWrite, owner: owner)
        await vault.bystanderView.reveal()
        try await Self.syncAll([another, owner, bystander, newcomer], rounds: 3)
        for account in [owner, bystander, newcomer, another] {
            #expect(try await Self.name(of: vaultID, on: account) == "Family")
        }
    }

    /// Threat: whose name a version can vouch for at all, asked of the rule itself. Nobody's whom no account's registry
    /// lists; not an account's that never was a member (a stranger), alone or beside a member; and not a member's whose
    /// removal a fork displaced (A1 chooses when the fork shows, as in `owedRemovalKeepsItsCut`): the key in use is then
    /// older than the record that says what of theirs counts, so a version sealed under it may carry a late name.
    @Test("a version vouches for a name of a member or a former one, and of nobody else")
    func whoseNameIsVouchedFor() async throws {
        var household = try await SharingHousehold.make()
        let second = try SharingParty(seed: 42)
        try await household.add(second, as: .administrator, by: household.owner)
        let (writer, stranger) = (household.writer.accountID, UUID())
        let vouches = { (accounts: [UUID], ledger: MembershipLedger) in
            VaultSession.mayBeVouchedFor(accounts, isDescription: true, in: ledger)
        }
        let fork = household.ledger
        #expect(vouches([writer], fork))
        #expect(!vouches([], fork))
        #expect(!vouches([stranger], fork))
        #expect(!vouches([writer, stranger], fork))

        var generator = SeededGenerator(seed: 46)
        let removal = try RotationPlanner.plan(
            .removal(writer), ledger: fork, memberKeys: .findingNothing(in: fork), writeCut: .nothing,
            signedBy: second.keyset, using: &generator)
        var device = fork
        device.ingest([removal.record.contents])
        #expect(vouches([writer], device), "removed: what was inside the cut still counts")
        let displacing = try AdversarialSharingTests.groundRotation(
            below: removal.recordHash, on: fork, by: household.administrator, seed: 47)
        device.ingest([displacing.record.contents])
        #expect(device.owedRemovals.map(\.accountID) == [writer])
        #expect(!vouches([writer], device))
        #expect(
            VaultSession.mayBeVouchedFor([writer], isDescription: false, in: device), "an item's value is as it was")
    }

    /// Threat: review finding S54. Any member can seal a version of the description (a re-seal carries the name on,
    /// and stays its writer's), so with the merge ordered by the *carrier's* version, sealing an old description again
    /// above the current one chose the vault's name while saying that someone else had: one member (A4) brings back
    /// the name the vault was created with, in the owner's name, and another the one they chose before, genuine to the
    /// byte, over the owner's later rename. The description's own stamp decides, so neither moves the name on any
    /// device; and the next rename still lands everywhere.
    @Test("an older name sealed again above the current one changes nothing")
    func olderNameSealedAgain() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, members) = try await household.household(
            roles: [.readWrite, .readWrite, .readWrite], seed: 2_600)
        let (author, member, bystander) = (members[0], members[1], members[2])
        let everyone = [owner, author, member, bystander]
        try await Self.syncAll(everyone)
        let key = RecordKey(recordID: vaultID, kind: .vaultMetadata)
        let created = try #require(await owner.session.storedRowForTest(key))
        try await author.session.renameVault(id: vaultID, to: "Family")
        let chosen = try #require(await author.session.storedRowForTest(key))
        try await Self.syncAll([author] + everyone)
        try await owner.session.renameVault(id: vaultID, to: "Home")
        try await Self.syncAll(everyone, rounds: 3)
        for account in everyone { #expect(try await Self.name(of: vaultID, on: account) == "Home") }

        // The member seals the first name again, as the owner's own write of it; its author the second.
        try await member.session.renameAsAModifiedClient(
            vaultID, to: "Household", writtenBy: Revision(version: created.version, device: created.deviceID))
        try await member.session.sync()
        try await Self.syncAll([owner, bystander])
        for account in [owner, bystander] { #expect(try await Self.name(of: vaultID, on: account) == "Home") }
        try await author.session.renameAsAModifiedClient(
            vaultID, to: "Family", writtenBy: Revision(version: chosen.version, device: chosen.deviceID))
        try await author.session.sync()
        try await Self.syncAll([owner, bystander, owner])
        // (The two devices whose clients overwrote their own copies show what they wrote; nobody else does.)
        for account in [owner, bystander] {
            #expect(try await Self.name(of: vaultID, on: account) == "Home")
            #expect(try await account.session.quarantinedVersions().isEmpty, "genuine descriptions, carried on")
        }

        try await owner.session.renameVault(id: vaultID, to: "Our house")
        try await Self.syncAll(everyone, rounds: 3)
        for account in everyone { #expect(try await Self.name(of: vaultID, on: account) == "Our house") }
        let newcomer = try await household.account(seed: 2_690)
        try await owner.invite(newcomer, to: vaultID, as: .readWrite, owner: owner)
        try await Self.syncAll([newcomer, owner, newcomer])
        #expect(try await Self.name(of: vaultID, on: newcomer) == "Our house")
    }

    /// Threat: a member (A4) who expects to be removed. Descriptions are ordered by the stamp of the write that chose
    /// them, which the writer picks: dated far above the row that carries it, a name would outrank every rename made
    /// afterwards, by anyone, for good, from inside the cut once they are gone, while the row itself stays under the
    /// version jump the engine allows (U5). A description dated above its own row is no version at all: it opens on no
    /// device, is held aside, and the owner's next rename stands.
    @Test("a description dated above the row that carries it is refused, so no name outranks later renames for good")
    func descriptionDatedAboveItsRow() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, members) = try await household.household(
            roles: [.readWrite, .readWrite], seed: 2_700)
        let (hostile, member) = (members[0], members[1])
        let everyone = [owner, hostile, member]
        try await Self.syncAll(everyone)
        let device = try #require(await hostile.session.deviceIDForTest())
        let key = RecordKey(recordID: vaultID, kind: .vaultMetadata)
        let current = try #require(await hostile.session.storedRowForTest(key))

        try await hostile.session.renameAsAModifiedClient(
            vaultID, to: "Mine for good", writtenBy: Revision(version: current.version + 1_000_000, device: device))
        try await hostile.session.sync()
        try await Self.syncAll([owner, member])
        for account in [owner, member] {
            #expect(try await Self.name(of: vaultID, on: account) == "Household")
            #expect(try await Self.holdsDescriptionAside(vaultID, on: account))
        }
        try await owner.session.renameVault(id: vaultID, to: "Home")
        try await Self.syncAll(everyone, rounds: 3)
        for account in [owner, member] { #expect(try await Self.name(of: vaultID, on: account) == "Home") }
    }

    /// Threat: none; the property the rule must not break, with the store (A1) only delivering. Every member's rename,
    /// whatever their role, reaches every device and one invited later, and holds nothing aside.
    @Test("any member's rename converges on every device, whatever their role")
    func renamesByMembersConverge() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, members) = try await household.household(
            roles: [.administrator, .readWrite], seed: 2_300)
        let everyone = [owner] + members
        try await Self.syncAll(everyone)
        for (index, account) in everyone.enumerated() {
            let name = "Name \(index)"
            try await account.session.renameVault(id: vaultID, to: name)
            try await Self.syncAll([account] + everyone)
            for device in everyone {
                #expect(try await Self.name(of: vaultID, on: device) == name)
                #expect(try await device.session.quarantinedVersions().isEmpty)
            }
        }
        let newcomer = try await household.account(seed: 2_371)
        try await owner.invite(newcomer, to: vaultID, as: .readWrite, owner: owner)
        try await Self.syncAll([newcomer, owner, newcomer])
        #expect(try await Self.name(of: vaultID, on: newcomer) == "Name 2")
    }

    /// Threat: the store (A1) chooses the order of arrival, with a former member (A5) whose client goes on renaming.
    /// `lateRenameOfARemovedMember` shows a device the stream first and the record afterwards; here a member's device
    /// is shown the record that removed them first and none of the stream it bounds, then all of it at once, the name
    /// chosen as a member and the late one in the same pass. The rule is a function of the chain and the logs, so the
    /// order must decide nothing: while the stream is withheld the device shows the last name it can check (a withheld
    /// stream delays, never widens), and once shown it the name inside the cut is the vault's and the one outside it is
    /// held aside, as on the owner's device.
    @Test("a device shown a removal before the stream it bounds ends on the name inside the cut, like every other")
    func removalHeardBeforeTheNamesItBounds() async throws {
        let household = SharedVaultHousehold()
        let owner = try await household.account(seed: 3_000)
        let (former, formerView) = try await household.withheldAccount(seed: 3_017)
        let (late, lateView) = try await household.withheldAccount(seed: 3_034)
        let vaultID = try await owner.session.createVault(name: "Household").id
        try await owner.session.shareVault(vaultID)
        try await owner.invite(former, to: vaultID, as: .readWrite, owner: owner)
        try await owner.invite(late, to: vaultID, as: .readWrite, owner: owner)
        try await Self.syncAll([owner, former, late])
        let formerDevice = try #require(await former.session.deviceIDForTest())
        await lateView.withholdNew(under: SyncObjectLocation.vaultPrefix(vaultID) + "log/\(formerDevice.uuidString)/")

        try await former.session.renameVault(id: vaultID, to: "Family")
        try await Self.syncAll([former, owner])
        // Their own device is not shown the record either, or it would take its late name out before publishing it.
        await formerView.withholdNew(under: SharingObjectLocation.vaultPrefix(vaultID))
        try await owner.session.removeMember(former.accountID, from: vaultID)
        try await former.session.renameVault(id: vaultID, to: "Late name")
        try await former.session.sync()
        try await owner.session.sync()
        #expect(try await Self.name(of: vaultID, on: owner) == "Family")
        #expect(try await Self.holdsDescriptionAside(vaultID, on: owner))

        // The record, and none of the stream: neither name can be checked yet, and neither is shown.
        try await Self.syncAll([late, owner, late])
        #expect(try await late.session.sharedVaultStatus(vaultID).membership.member(former.accountID) == nil)
        #expect(try await Self.name(of: vaultID, on: late) == "Household")

        await lateView.reveal()
        try await Self.syncAll([late, owner, late])
        #expect(try await Self.name(of: vaultID, on: late) == "Family")
        #expect(try await Self.holdsDescriptionAside(vaultID, on: late))
        #expect(try await Self.name(of: vaultID, on: owner) == "Family")
    }

    /// Threat: review finding S59. A former member (A5) with the store (A1), against an administrator who joined after
    /// a rotation and so takes older names on the word of whoever sealed them again. The store withholds the removal
    /// from that administrator's device while it merges the former member's late rename, and shows it the record only
    /// when the device turns to a rotation of its own: the plan ingests the record, the rotation follows it on the
    /// chain, and the records are sealed again under the new key before anything was judged against the new head. The
    /// late name, sealed by an administrator under a key introduced after the removal, is exactly what vouching
    /// believes (§8.10): the device would keep it, publish it, and every member who joined since a rotation would show
    /// it, while devices holding every key held it aside. A device seals again only what it has judged against the head
    /// it seals under, so the late name is taken out before the rotation's re-seal and reaches nobody.
    @Test("a late rename is not sealed again by an administrator's device that learns of the removal as it rotates")
    func lateRenameSealedAgainWhileRotating() async throws {
        let household = SharedVaultHousehold()
        let owner = try await household.account(seed: 3_200)
        let (former, formerView) = try await household.withheldAccount(seed: 3_217)
        let leaving = try await household.account(seed: 3_234)
        let vaultID = try await owner.session.createVault(name: "Household").id
        try await owner.session.shareVault(vaultID)
        try await owner.invite(former, to: vaultID, as: .readWrite, owner: owner)
        try await owner.invite(leaving, to: vaultID, as: .readWrite, owner: owner)
        try await Self.syncAll([owner, former, leaving])
        // A rotation, then an administrator who joins after it and passes over the first key.
        #expect(try await owner.session.removeMember(leaving.accountID, from: vaultID) == .complete)
        try await Self.syncAll([owner, former, owner])
        let (rotating, rotatingView) = try await household.withheldAccount(seed: 3_251)
        try await owner.invite(rotating, to: vaultID, as: .administrator, owner: owner)
        try await Self.syncAll([rotating, owner, former, rotating])
        #expect(try await Self.name(of: vaultID, on: rotating) == "Household")

        await formerView.withholdNew(under: SharingObjectLocation.vaultPrefix(vaultID))
        await rotatingView.withholdNew(under: SharingObjectLocation.vaultPrefix(vaultID))
        try await owner.session.removeMember(former.accountID, from: vaultID)
        try await former.session.renameVault(id: vaultID, to: "Late name")
        try await former.session.sync()
        try await rotating.session.sync()
        #expect(try await Self.name(of: vaultID, on: rotating) == "Late name")

        // The store shows the device the removal once its sync is over, as it turns to rotating the key.
        await rotatingView.reveal()
        try await rotating.session.planRotation(.routine, in: vaultID)
        _ = try await rotating.session.carryOutRotation(in: vaultID)
        #expect(try await rotating.session.sharedVaultStatus(vaultID).membership.member(former.accountID) == nil)
        try await Self.syncAll([rotating, owner, rotating, owner], rounds: 3)
        #expect(try await rotating.session.sharedVaultStatus(vaultID).pendingRotation.isEmpty)
        for account in [rotating, owner] { #expect(try await Self.name(of: vaultID, on: account) == "Household") }
        #expect(try await Self.holdsDescriptionAside(vaultID, on: rotating))

        // A member invited now holds the newest key alone, and takes every older name on the word of whoever sealed it
        // again.
        let newcomer = try await household.account(seed: 3_268)
        try await owner.invite(newcomer, to: vaultID, as: .readWrite, owner: owner)
        try await Self.syncAll([newcomer, owner, rotating, newcomer])
        #expect(try await Self.name(of: vaultID, on: newcomer) == "Household")
    }

    /// Threat: review finding S61. A current member (A4), with a client that does not keep the rules, against a member
    /// who joined after a rotation. The owner's device sealed the vault's description again when it rotated, as its own
    /// row at some version, and the newcomer indexed that segment. The member seals a description of their choosing as
    /// a row at exactly that version, labelled with the owner's device and written by nobody else, and delivers it in a
    /// snapshot of their own: a snapshot may carry rows of any device, and a version key binds no bytes, so a judge
    /// asking "did the owner's stream carry this version?" says yes. It must count on no device: the newcomer keeps the
    /// owner's name and holds the forged row aside, and so do the owner and a member holding every key.
    @Test("a description delivered in a member's snapshot as the owner's row counts on no device")
    func forgedDescriptionInAMembersSnapshot() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, members) = try await household.household(
            roles: [.readWrite, .readWrite, .readWrite], seed: 3_400)
        let (hostile, bystander, leaving) = (members[0], members[1], members[2])
        try await Self.syncAll([owner, hostile, bystander, leaving])
        #expect(try await owner.session.removeMember(leaving.accountID, from: vaultID) == .complete)
        try await Self.syncAll([owner, hostile, bystander, owner])
        let newcomer = try await household.account(seed: 3_480)
        try await owner.invite(newcomer, to: vaultID, as: .readWrite, owner: owner)
        try await Self.syncAll([newcomer, owner, newcomer])
        #expect(try await Self.name(of: vaultID, on: newcomer) == "Household")
        let key = RecordKey(recordID: vaultID, kind: .vaultMetadata)
        let ownersRow = try #require(await owner.session.storedRowForTest(key))
        #expect(ownersRow.deviceID == (try #require(await owner.session.deviceIDForTest())), "the rotation's re-seal")

        let forged = try await hostile.session.sealDescriptionAsAModifiedClient(
            vaultID, to: "Personal", version: ownersRow.version, device: ownersRow.deviceID)
        try await hostile.session.publishSnapshotAsAModifiedClient(vaultID, rows: [forged], lamport: 9_000)
        try await Self.syncAll([newcomer, owner, bystander, newcomer])
        for account in [newcomer, owner, bystander] {
            #expect(try await Self.name(of: vaultID, on: account) == "Household")
        }
        // A member's snapshot is not read in a shared vault at all (the security-audit branch's Z21), so the forged row
        // is refused outright rather than held aside: only the owner's name is ever stored.
        #expect(try await newcomer.session.storedRowForTest(key)?.envelope == ownersRow.envelope)
    }

    /// Threat: review finding S61's second route. A current member (A4) enrols a device of their own account under the
    /// device ID of the owner's device (device IDs are public, and each account's registry is its own), and from it
    /// publishes the next segment of that device's stream: signed as every object is, so it verifies under the member's
    /// registry, and carrying a description row just above the version of the owner's rotation re-seal, labelled with
    /// the owner's device. The newcomer who joined after the rotation finds a segment of the owner's device's stream
    /// carrying those bytes. It must count on no device: the segment's signer is the member, and the stream is the
    /// owner's account's (Z157). (At the re-seal's own version the row would be passed over as a stamp already merged;
    /// one version above it is the version that matters.)
    @Test("a description in a later segment of the owner's device's stream, signed by a member, counts on no device")
    func forgedDescriptionInALaterSegmentOfTheOwnersStream() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, members) = try await household.household(
            roles: [.readWrite, .readWrite, .readWrite], seed: 3_800)
        let (hostile, bystander, leaving) = (members[0], members[1], members[2])
        try await Self.syncAll([owner, hostile, bystander, leaving])
        #expect(try await owner.session.removeMember(leaving.accountID, from: vaultID) == .complete)
        try await Self.syncAll([owner, hostile, bystander, owner])
        let newcomer = try await household.account(seed: 3_880)
        try await owner.invite(newcomer, to: vaultID, as: .readWrite, owner: owner)
        try await Self.syncAll([newcomer, owner, newcomer])
        let key = RecordKey(recordID: vaultID, kind: .vaultMetadata)
        let ownersRow = try #require(await owner.session.storedRowForTest(key))
        let ownerDevice = try #require(await owner.session.deviceIDForTest())
        #expect(ownersRow.deviceID == ownerDevice, "the rotation's re-seal")

        let impostor = try await hostile.vault.enrolledDevice(deviceID: ownerDevice, over: household.transport)
        // An honest client whose ID does not commit to its account refuses to take part (Z162): this one does not keep
        // the rule.
        await impostor.session.playModifiedClient()
        await impostor.session.configureSharing(
            SharingSettings(
                state: InMemorySharingStateStore(), contacts: InMemoryVerifiedContactStore(),
                directory: household.directory, shareAccess: RecordingShareAccess()))
        try await impostor.session.unlock(password: TestVault.password)
        // For the vault's current key. Its engine reads the owner's stream as its own, and what it makes of that is not
        // what this test is about.
        _ = try? await impostor.session.syncAll()
        // A new device of a member holds the vault's keys from the account's directory and no ledger, so the vault is
        // shared and closed there (V31) until it is set up on that device, as on any device of a member.
        let invitation = try #require(try await impostor.session.sharedVaultInvitation(vaultID))
        try await impostor.session.acceptInvitation(invitation, ownerEvidence: .safetyNumber(owner.safetyNumber))
        let ownStream = SyncObjectLocation.vaultPrefix(vaultID) + "log/\(ownerDevice.uuidString)/"
        let next = UInt64(await household.transport.list(prefix: ownStream).count) + 1
        let forged = try await impostor.session.sealDescriptionAsAModifiedClient(
            vaultID, to: "Personal", version: ownersRow.version + 1, device: ownerDevice)
        // An ordinary write beside it, which the member may make (review finding S68): a device that applies it has
        // verified the segment and judged it, so the description was refused by the rule and for no other reason.
        let item = try await impostor.session.save(Self.bank(in: vaultID))
        let itemRow = try #require(await impostor.session.storedRowForTest(RecordKey(recordID: item.id, kind: .item)))
        try await impostor.session.publishSegmentAsAModifiedClient(vaultID, rows: [forged, itemRow], sequence: next)
        try await Self.syncAll([newcomer, owner, bystander, newcomer])
        for account in [newcomer, owner, bystander] {
            #expect(try await Self.name(of: vaultID, on: account) == "Household")
        }
        // Since device IDs commit to their account (the security-audit branch's Z157), an object of another account in
        // the owner's device's stream verifies nowhere: the segment is refused at download, so neither the description
        // nor the item beside it reaches any device. Before Z157 it verified, was judged, and the description alone was
        // held aside (S61).
        #expect(try await newcomer.session.storedRowForTest(key)?.envelope == ownersRow.envelope)
        for account in [newcomer, owner, bystander] {
            #expect(
                (try? await account.session.item(id: item.id)) == nil, "a segment that verifies nowhere was applied")
        }
    }

    /// Threat: review finding S62. A current member (A4), with a client that does not keep the rules, publishes a
    /// rename labelled as the owner's at the very top of what every device's engine accepts above what it holds (U5's
    /// ceiling). Every device holds it aside, as it must; but the judge opened it to judge it, and opening a version
    /// raised the device's write clock, so the next thing each device wrote went one above the forged version: above
    /// the ceiling of every device whose store had not moved. The next rename, and anyone's next edit, was then
    /// quarantined as implausible on every other device. A version held aside moves no clock: the next rename lands
    /// everywhere and nothing is quarantined as implausible.
    @Test("a forged rename at the version ceiling makes no later write implausible on any device")
    func forgedRenameAtTheCeiling() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, members) = try await household.household(
            roles: [.readWrite, .readWrite, .readWrite], seed: 3_500)
        let (namer, hostile, bystander) = (members[0], members[1], members[2])
        try await Self.syncAll([owner, namer, hostile, bystander])
        var highWaters: Set<UInt64> = []
        for account in [owner, namer, bystander] {
            highWaters.insert(try await account.session.storedHighWaterForTest(vaultID))
        }
        let highWater = try #require(highWaters.count == 1 ? highWaters.first : nil)
        let jump = try #require(await owner.session.maximumVersionJumpForTest())

        let ownersRow = try #require(
            await owner.session.storedRowForTest(RecordKey(recordID: vaultID, kind: .vaultMetadata)))
        try await hostile.session.renameAsAModifiedClient(
            vaultID, to: "Personal", writtenBy: Revision(version: ownersRow.version, device: ownersRow.deviceID),
            version: highWater + jump)
        try await hostile.session.sync()
        try await Self.syncAll([owner, namer, bystander])
        for account in [owner, namer, bystander] {
            #expect(try await Self.name(of: vaultID, on: account) == "Household")
            #expect(try await Self.holdsDescriptionAside(vaultID, on: account))
        }

        try await namer.session.renameVault(id: vaultID, to: "Family")
        let item = try await bystander.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([namer, bystander, owner, namer, bystander])
        for account in [owner, namer, bystander] {
            #expect(try await Self.name(of: vaultID, on: account) == "Family")
            #expect(try await account.session.item(id: item.id).title == item.title)
            let implausible = try await account.session.quarantine().filter { $0.reason == .implausibleVersion }
            #expect(implausible.isEmpty, "\(implausible)")
        }
    }

    /// Threat: review finding S65, a race any person can start (removing a member, or leaving, ingests membership
    /// outside `syncAll`'s guard) and the store (A1) can time. A replay judges the vault against the head it began
    /// with; if a record arrives while it is suspended, versions admitted before it were judged without it. The run
    /// used to settle `judgedHead` with the head as it *ended*, so the next sync believed everything judged against
    /// the new head and took nothing out: a version the new record no longer counts could stay, and a member who
    /// joined later could take it on this device's word. The marker is the head the run began with, so the next sync
    /// takes out and replays against the new one.
    @Test("a replay that saw the head move settles the head it began with, and the next sync judges again")
    func replaySettlesTheHeadItBeganWith() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, members) = try await household.household(roles: [.readWrite, .readWrite], seed: 3_600)
        let (member, other) = (members[0], members[1])
        try await Self.syncAll([owner, member, other])
        let began = try #require(await member.session.beginReplayForTest(vaultID))

        try await owner.session.removeMember(other.accountID, from: vaultID)
        try await member.session.ingestMembershipForTest(vaultID)
        let moved = try await member.session.sharedVaultStatus(vaultID).membership.hash.bytes
        #expect(moved != began)
        await member.session.endReplayForTest(vaultID, judgedAgainst: began)
        #expect(await member.session.judgedHeadForTest(vaultID) != moved)

        try await member.session.sync()
        #expect(await member.session.judgedHeadForTest(vaultID) == moved)
    }

    /// Threat: review finding S65 again, as a real race through `syncAll` rather than through hooks, on the branch the
    /// hooks never reached: the head moves after the take-out and before the vault's own run begins, so the run judges
    /// against a head nothing was taken out for (`takenOutAgainst` differs from it). A removed member (A5) whose client
    /// is not shown the record keeps writing; the store (A1) hides the record from another member's device, which
    /// merges the late write. That device then replays, and while its sync is suspended in another vault's listing, a
    /// call that ingests membership outside the guard (here `removeMember`, which ingests before it finds that nobody
    /// removes the owner) brings the record in. The replay rebuilds nothing it does not count, but takes nothing out
    /// either; marking the vault judged against the new head would keep the late write there for good. It must be taken
    /// out at the next sync.
    @Test("a head that moves between the take-out and the replay leaves the vault to be judged again, through syncAll")
    func headMovedBeforeTheReplayThroughSyncAll() async throws {
        let household = SharedVaultHousehold()
        let firstRacing = RacingTransport(base: household.transport)
        let first = try await SharingAccount.make(over: firstRacing, directory: household.directory, seed: 3_700)
        let (removed, removedView) = try await household.withheldAccount(seed: 3_717)
        let secondRacing = RacingTransport(base: household.transport)
        let second = try await SharingAccount.make(over: secondRacing, directory: household.directory, seed: 3_734)
        // The member needs a vault of its own that its sync reaches before the shared one. Vault IDs follow from the
        // seed, which WATCHWORD_TEST_SEED changes every night, so the order is made here: each of two accounts that
        // nothing has given a role yet makes a vault, the one whose vault sorts later is the owner and shares it, and
        // the other is the member, whose own vault is the earlier one. Each is behind a transport that only passes
        // objects through until told otherwise.
        let firstVault = try await first.session.createVault(name: "Household").id
        let secondVault = try await second.session.createVault(name: "Household").id
        let (owner, member, racing, vaultID, earlier) =
            secondVault.uuidString < firstVault.uuidString
            ? (first, second, secondRacing, firstVault, secondVault)
            : (second, first, firstRacing, secondVault, firstVault)
        try await owner.session.shareVault(vaultID)
        try await owner.invite(removed, to: vaultID, as: .readWrite, owner: owner)
        try await owner.invite(member, to: vaultID, as: .readWrite, owner: owner)
        // The construction above, restated.
        try #require(earlier.uuidString < vaultID.uuidString)
        let bank = try await owner.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([owner, removed, member])

        let sharingPrefix = SharingObjectLocation.vaultPrefix(vaultID)
        await removedView.withholdNew(under: sharingPrefix)
        await racing.withholdNew(under: sharingPrefix)
        try await owner.session.removeMember(removed.accountID, from: vaultID)
        try await removed.session.save(
            Self.setting(.password, to: "late-password", in: try await removed.session.item(id: bank.id)))
        try await removed.session.sync()
        try await member.session.sync()
        #expect(try await member.session.item(id: bank.id).field(.password)?.value == "late-password")

        await racing.pause(atListingOf: SyncObjectLocation.vaultPrefix(earlier))
        let replay = Task { try await member.session.syncAll(reconcile: true) }
        await racing.untilPaused()
        await racing.reveal()
        await #expect(throws: SharingError.notPermitted) {
            try await member.session.removeMember(owner.accountID, from: vaultID)
        }
        let moved = try await member.session.sharedVaultStatus(vaultID).membership.hash.bytes
        #expect(moved == (try await owner.session.sharedVaultStatus(vaultID).membership.hash.bytes))
        await racing.resume()
        _ = try await replay.value
        #expect(await member.session.judgedHeadForTest(vaultID) != moved, "nothing was taken out for this head")

        try await member.session.sync()
        #expect(await member.session.judgedHeadForTest(vaultID) == moved)
        #expect(try await member.session.item(id: bank.id).field(.password)?.value == "bank-password")
    }

    /// Threat: none beyond a store (A1) that delays one stream, as any slow provider does (S60). A member's device that
    /// has not had the owner's re-seal after a rotation seals every record it holds again, the vault's description
    /// included, and owes nothing; the name stays its author's, and the vault converges once the owner's re-seal
    /// arrives.
    @Test("a member's re-seal after a rotation includes the vault's description, and the vault converges")
    func memberResealsTheDescription() async throws {
        let household = SharedVaultHousehold()
        let owner = try await household.account(seed: 3_300)
        let (member, memberView) = try await household.withheldAccount(seed: 3_317)
        let leaving = try await household.account(seed: 3_334)
        let vaultID = try await owner.session.createVault(name: "Household").id
        try await owner.session.shareVault(vaultID)
        try await owner.invite(member, to: vaultID, as: .readWrite, owner: owner)
        try await owner.invite(leaving, to: vaultID, as: .readWrite, owner: owner)
        let item = try await owner.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([owner, member, leaving])
        let ownerDevice = try #require(await owner.session.deviceIDForTest())
        let key = RecordKey(recordID: vaultID, kind: .vaultMetadata)
        let chosen = try #require(await member.session.storedRowForTest(key))
        #expect(chosen.deviceID == ownerDevice)
        await memberView.withholdNew(under: SyncObjectLocation.vaultPrefix(vaultID) + "log/\(ownerDevice.uuidString)/")

        #expect(try await owner.session.removeMember(leaving.accountID, from: vaultID) == .complete)
        try await Self.syncAll([member])
        let status = try await member.session.sharedVaultStatus(vaultID)
        let description = try #require(await member.session.storedRowForTest(key))
        #expect(description.keyID == status.membership.vaultKeyID, "the member sealed the description again")
        #expect(description.deviceID == (await member.session.deviceIDForTest()), "the owner's re-seal arrived")
        #expect(
            try await member.session.syncOpenMetadata(description).writtenBy
                == Revision(version: chosen.version, device: ownerDevice), "the name became the sealer's (S37)")
        let resealedItem = try #require(
            await member.session.storedRowForTest(RecordKey(recordID: item.id, kind: .item)))
        #expect(resealedItem.keyID == status.membership.vaultKeyID, "the member sealed the item again")
        #expect(status.pendingRotation.isEmpty)

        await memberView.reveal()
        try await Self.syncAll([member, owner, member])
        let converged = try await member.session.sharedVaultStatus(vaultID)
        #expect(converged.pendingRotation.isEmpty)
        #expect(try await member.session.storedRowForTest(key)?.keyID == converged.membership.vaultKeyID)
        #expect(try await owner.session.sharedVaultStatus(vaultID).pendingRotation.isEmpty)
        for account in [owner, member] {
            #expect(try await Self.name(of: vaultID, on: account) == "Household")
            #expect(try await account.session.item(id: item.id).field(.password)?.value == "bank-password")
        }
    }

    /// Threat: a current member (A4), with a client that does not keep the rules, who deletes the description record
    /// and publishes that in its own stream like the deletion of an item, to leave the vault without a name. A
    /// description is never erased by sync (`VaultMetadataMerger.resolveErasure`), so the name stays on every other
    /// device, and the next rename lands as usual.
    @Test("a member's deletion of the vault's description takes the name from no other device")
    func descriptionDeletedByAMember() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, members) = try await household.household(roles: [.readWrite, .readWrite], seed: 3_100)
        let (hostile, bystander) = (members[0], members[1])
        try await Self.syncAll([owner, hostile, bystander])

        try await hostile.session.deleteDescriptionAsAModifiedClient(vaultID)
        #expect(try await Self.name(of: vaultID, on: hostile) == "")
        let report = try await hostile.session.syncAll()
        #expect((report.vaults[vaultID]?.pushedEntries ?? 0) >= 1, "the deletion was published")
        try await Self.syncAll([owner, bystander, owner])
        for account in [owner, bystander] { #expect(try await Self.name(of: vaultID, on: account) == "Household") }

        try await owner.session.renameVault(id: vaultID, to: "Family")
        try await Self.syncAll([owner, bystander, hostile, owner, bystander])
        for account in [owner, bystander] { #expect(try await Self.name(of: vaultID, on: account) == "Family") }
        let newcomer = try await household.account(seed: 3_151)
        try await owner.invite(newcomer, to: vaultID, as: .readWrite, owner: owner)
        try await Self.syncAll([newcomer, owner, newcomer])
        #expect(try await Self.name(of: vaultID, on: newcomer) == "Family")
    }
}

extension VaultSession {
    /// Seals a description over the stored one the way a client that does not keep the rule would: `renameVault`
    /// without its checks, optionally labelled as another write's (`VaultMetadata.writtenBy`).
    func renameAsAModifiedClient(
        _ vaultID: UUID, to name: String, writtenBy: Revision? = nil, version: UInt64? = nil
    ) async throws {
        guard let account = try await loadAccount(), let keys,
            let vaultKey = currentVaultKey(vaultID, keys: keys, account: account)
        else { throw VaultError.noAccount }
        let key = RecordKey(recordID: vaultID, kind: .vaultMetadata)
        let existing = try await store.record(key)
        let previous = existing.flatMap { try? openMetadata($0, keys: keys) }
        let revision = try nextRevision(in: vaultID, above: existing, account: account)
        let now = await clock.now()
        var metadata = VaultMetadata(
            vaultID: vaultID, name: name, createdAt: previous?.createdAt ?? now, modifiedAt: now,
            version: version ?? revision.version)
        metadata.writtenBy = writtenBy
        let row = try sealMetadata(metadata, vaultKey: vaultKey, account: account)
        try await store.commit(
            StoreChange(upserts: [row], expectations: [key: .asRead(existing)]), as: account.deviceID)
    }

    /// Whether a segment of its author's stream that this device could read carried the description `row` holds.
    func readsCarrierForTest(ofDescription row: StoredRecord) -> Bool? {
        guard let keys, let value = attributedValues(of: row, keys: keys)?.first?.value else { return nil }
        return sharing.vaults[row.vaultID]?.index.valueCarriers[value] != nil
    }

    func maximumVersionJumpForTest() -> UInt64? {
        syncSettings?.configuration.maximumVersionJump
    }

    /// The start of a replay of `vaultID`, as `syncAll` begins one: asked for, what no longer counts taken out, and
    /// the engine's options taken. Returns the head the run judges against.
    func beginReplayForTest(_ vaultID: UUID) async throws -> [UInt8]? {
        guard let account = try await loadAccount(), let syncSettings else { return nil }
        sharing.vaults[vaultID]?.needsReconcile = true
        try await takeOutWhatNoLongerCounts(vaultID)
        return sharedEngineOptions(
            vaultID, base: syncSettings.configuration, account: account, ownDevices: [], ownIDCommits: true
        ).head
    }

    func ingestMembershipForTest(_ vaultID: UUID) async throws {
        _ = try await ingestMembership(vaultID)
    }

    /// The end of that replay, finished and settled.
    func endReplayForTest(_ vaultID: UUID, judgedAgainst head: [UInt8]?) async {
        await sharedEngineDidRun(
            vaultID, reconciled: true, judgedAgainst: head, report: SyncReport(),
            requestsBefore: sharedReplayRequests(vaultID))
    }

    func judgedHeadForTest(_ vaultID: UUID) -> [UInt8]? {
        sharing.vaults[vaultID]?.index.judgedHead
    }

    /// The highest version this device's store holds in `vaultID`: what its engine's ceiling (U5) is measured from.
    func storedHighWaterForTest(_ vaultID: UUID) async throws -> UInt64 {
        var highest: UInt64 = 0
        for kind in [EnvelopeKind.item, .vaultMetadata, .scanStatus] {
            highest = max(highest, try await store.records(in: vaultID, kind: kind).map(\.version).max() ?? 0)
        }
        return highest
    }

    /// Seals a row of the vault's description the way a client that does not keep the rule would: at any version,
    /// labelled with any device, written by nobody else, and not stored.
    func sealDescriptionAsAModifiedClient(_ vaultID: UUID, to name: String, version: UInt64, device: UUID)
        async throws -> StoredRecord
    {
        guard let account = try await loadAccount(), let keys,
            let vaultKey = currentVaultKey(vaultID, keys: keys, account: account)
        else { throw VaultError.noAccount }
        let existing = try await store.record(RecordKey(recordID: vaultID, kind: .vaultMetadata))
        let createdAt =
            existing.flatMap { try? openMetadata($0, keys: keys) }?.createdAt ?? Date(timeIntervalSince1970: 0)
        let metadata = VaultMetadata(
            vaultID: vaultID, name: name, createdAt: createdAt, modifiedAt: createdAt, version: version)
        var row = try sealMetadata(metadata, vaultKey: vaultKey, account: account)
        row.deviceID = device
        return row
    }

    /// Signs an object of this device's own stream as every object is signed, in a vault this account is no member of.
    func signAsAModifiedClient(_ envelope: [UInt8], at location: SyncObjectLocation) async throws -> [UInt8] {
        let (keys, account) = try syncKeys()
        return try await dualSignature(
            Self.syncSignedMessage(envelope, at: location), domain: .logSegment, keys: keys, account: account)
    }

    /// Publishes `rows` in a snapshot of this device's own, signed as every object is, the way a client that does not
    /// keep the rules would: an honest device writes no snapshot of a shared vault (§8.10).
    func publishSnapshotAsAModifiedClient(_ vaultID: UUID, rows: [StoredRecord], lamport: UInt64) async throws {
        guard let account = try await loadAccount(), let transport = syncSettings?.transport else {
            throw VaultError.noAccount
        }
        let location = SyncObjectLocation.snapshot(vaultID: vaultID, author: account.deviceID, lamport: lamport)
        let payload = SyncPayload(
            kind: .snapshot, vaultID: vaultID, author: account.deviceID, number: lamport, vector: [:],
            entries: rows.map(SyncEntry.init)
        ).encoded()
        let envelope = try syncSeal(payload, at: location)
        let signature = try await syncSign(envelope, at: location)
        try await transport.create(
            location.name, contents: SignedObject(signature: signature, envelope: envelope).serialized())
    }

    /// Publishes `rows` as segment `sequence` of this device's own stream, signed as every object is, the way a
    /// client that does not keep the rules would: whatever the stream already holds, and with no acknowledgements.
    func publishSegmentAsAModifiedClient(_ vaultID: UUID, rows: [StoredRecord], sequence: UInt64) async throws {
        guard let account = try await loadAccount(), let transport = syncSettings?.transport else {
            throw VaultError.noAccount
        }
        let location = SyncObjectLocation.segment(vaultID: vaultID, author: account.deviceID, sequence: sequence)
        let payload = SyncPayload(
            kind: .segment, vaultID: vaultID, author: account.deviceID, number: sequence, vector: [:],
            entries: rows.map(SyncEntry.init)
        ).encoded()
        let envelope = try syncSeal(payload, at: location)
        let signature = try await syncSign(envelope, at: location)
        try await transport.create(
            location.name, contents: SignedObject(signature: signature, envelope: envelope).serialized())
    }

    /// Deletes the vault's description the way a client that does not keep the rule would: through the store that
    /// records a deletion to publish, as the permanent deletion of an item goes.
    func deleteDescriptionAsAModifiedClient(_ vaultID: UUID) async throws {
        guard let account = try await loadAccount() else { throw VaultError.noAccount }
        try await writer(for: account).commit(
            StoreChange(deletions: [RecordKey(recordID: vaultID, kind: .vaultMetadata)]))
    }
}

/// The household's transport as one device sees it, with the store (A1) in control of two things: it can stop
/// showing objects created under a prefix (as `WithholdingTransport` does), and it can hold one listing of a prefix
/// until released, so a test can act while that device's sync is suspended there. Test code only.
actor RacingTransport: SyncTransport {
    let base: InMemorySyncTransport
    private var frozen: [String: Set<String>] = [:]
    private var pausePrefix: String?
    private var paused = false
    private var reached: CheckedContinuation<Void, Never>?
    private var held: CheckedContinuation<Void, Never>?

    init(base: InMemorySyncTransport) {
        self.base = base
    }

    func withholdNew(under prefix: String) async {
        frozen[prefix] = Set(await base.list(prefix: prefix))
    }

    func reveal() {
        frozen = [:]
    }

    /// The next listing of exactly `prefix` waits for `resume()`.
    func pause(atListingOf prefix: String) {
        pausePrefix = prefix
    }

    /// Returns once a listing is waiting.
    func untilPaused() async {
        guard !paused else { return }
        await withCheckedContinuation { reached = $0 }
    }

    func resume() {
        held?.resume()
        held = nil
    }

    private func holdIfAsked(_ prefix: String) async {
        guard prefix == pausePrefix else { return }
        pausePrefix = nil
        paused = true
        reached?.resume()
        reached = nil
        await withCheckedContinuation { held = $0 }
    }

    private func isWithheld(_ name: String) -> Bool {
        frozen.contains { prefix, shown in name.hasPrefix(prefix) && !shown.contains(name) }
    }

    func list(prefix: String) async throws -> [String] {
        await holdIfAsked(prefix)
        return await base.list(prefix: prefix).filter { !isWithheld($0) }
    }

    func listWithCopies(prefix: String) async throws -> SyncListing {
        await holdIfAsked(prefix)
        var listing = try await base.listWithCopies(prefix: prefix)
        listing.names.removeAll { isWithheld($0) }
        listing.copied = listing.copied.filter { !isWithheld($0.key) }
        return listing
    }

    func fetch(_ name: String, maximumLength: Int) async throws -> [UInt8]? {
        guard !isWithheld(name) else { return nil }
        return try await base.fetch(name, maximumLength: maximumLength)
    }

    func fetchCopies(_ name: String, maximumLength: Int, maximumCopies: Int) async throws -> SyncObjectCopies {
        guard !isWithheld(name) else { return SyncObjectCopies() }
        return try await base.fetchCopies(name, maximumLength: maximumLength, maximumCopies: maximumCopies)
    }

    func create(_ name: String, contents: [UInt8]) async throws {
        try await base.create(name, contents: contents)
    }

    func delete(_ name: String) async throws {
        await base.delete(name)
    }
}
