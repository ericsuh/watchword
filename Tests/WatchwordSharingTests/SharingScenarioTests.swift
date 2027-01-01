import Foundation
import Testing
import WatchwordCrypto
import WatchwordTestSupport

@testable import WatchwordSharing

/// Two and three accounts with real keysets going through the whole life of a shared vault over a store that is not
/// trusted (docs/02-architecture.md §8; PRD F4.1 to F4.6; docs/04-test-plan.md scenarios S3 and S4 at the protocol
/// level). The store between them is `HostileSharingStore`: it keeps the transport's contract only when the test
/// lets it.
@Suite("Shared vault simulation")
struct SharingScenarioTests {
    @Test("two people: create, invite, verify both ways, accept, write and read both ways")
    func twoPeople() async throws {
        let world = SharingWorld()
        var (vault, owner, members) = try await world.household(roles: [.readWrite])
        var partner = members[0]

        #expect(
            try partner.ledger(vault).state.members.map(\.role).sorted { $0.rawValue < $1.rawValue }
                == [.owner, .readWrite])
        #expect(try partner.ledger(vault).state.hash == owner.ledger(vault).state.hash)
        #expect(try await partner.contacts.pinned(owner.accountID)?.method == .safetyNumber)
        #expect(try await owner.contacts.pinned(partner.accountID)?.method == .safetyNumber)

        let wifi = UUID()
        let bank = UUID()
        try await owner.write("wifi password", to: vault, recordID: wifi, version: 1)
        try await partner.write("bank password", to: vault, recordID: bank, version: 1)
        #expect(try await owner.readable(in: vault) == [wifi: "wifi password", bank: "bank password"])
        #expect(try await partner.readable(in: vault) == [wifi: "wifi password", bank: "bank password"])
    }

    @Test("nothing a person would recognise reaches the store: no item text, and membership only as IDs and keys")
    func ciphertextOnly() async throws {
        let world = SharingWorld()
        var (vault, owner, _) = try await world.household(roles: [.readWrite, .readWrite])
        try await owner.write("correct horse battery staple", to: vault, recordID: UUID(), version: 1)
        let key = try owner.currentKey(vault).key.material.unprotectedCopy()
        for (name, contents) in await world.store.allObjects {
            #expect(contents.firstRange(of: Array("correct horse".utf8)) == nil, "\(name)")
            #expect(contents.firstRange(of: key) == nil, "the vault key in the clear in \(name)")
        }
    }

    @Test("three people: every member writes, a removal with rotation, and what the removed member can and cannot read")
    func threePeopleRemoval() async throws {
        let world = SharingWorld()
        var (vault, owner, members) = try await world.household(roles: [.readWrite, .readWrite])
        var partner = members[0]
        var child = members[1]
        try await partner.sync(vault)
        let shared = UUID()
        try await owner.write("before", to: vault, recordID: shared, version: 1)

        // Every member writes, and a change of role takes nothing of their work away or adds to it.
        let childs = UUID()
        try await child.write("the child's", to: vault, recordID: childs, version: 1)
        #expect(try await partner.readable(in: vault)[childs] == "the child's")
        try await owner.changeRole(of: child.accountID, to: .administrator, in: vault)
        try await owner.changeRole(of: child.accountID, to: .readWrite, in: vault)
        try await child.sync(vault)
        try await partner.sync(vault)
        #expect(try await partner.readable(in: vault)[childs] == "the child's")

        // The owner removes the partner.
        let oldKeyID = try owner.ledger(vault).state.vaultKeyID
        #expect(try await owner.remove(partner.accountID, from: vault) == .complete)
        #expect(await world.store.isRevoked(partner.accountID), "off the transport share first (F4.3a)")
        try await child.sync(vault)
        let newKeyID = try owner.ledger(vault).state.vaultKeyID
        #expect(newKeyID != oldKeyID)
        #expect(child.keys[vault]?[newKeyID] != nil, "the remaining member received the new key")

        try await owner.write("after", to: vault, recordID: shared, version: 9)
        #expect(try await child.readable(in: vault)[shared] == "after")
        #expect(try await owner.inventory(of: vault).allSatisfy { $0.keyID == newKeyID }, "everything was re-sealed")

        // The removed member sees themselves gone, holds no new key, and reads only what they already had.
        try await partner.sync(vault)
        #expect(try partner.ledger(vault).state.member(partner.accountID) == nil)
        #expect(partner.keys[vault]?[newKeyID] == nil)
        let stillVisible = try await partner.items(in: vault)
        #expect(stillVisible.contains { $0.outcome == .read("before") })
        #expect(!stillVisible.contains { $0.outcome == .read("after") })
        #expect(
            stillVisible.filter { $0.keyID == newKeyID }.allSatisfy { $0.outcome == .undecryptable(keyID: newKeyID) })
    }

    @Test("a member leaves: the request waits for an administrator's device, which rotates the key")
    func leaving() async throws {
        let world = SharingWorld()
        var (vault, owner, members) = try await world.household(roles: [.administrator, .readWrite])
        var admin = members[0]
        let leaver = members[1]
        try await owner.write("shared", to: vault, recordID: UUID(), version: 1)
        let oldKeyID = try owner.ledger(vault).state.vaultKeyID

        try await leaver.requestToLeave(vault)
        let requests = await world.store.list(prefix: SharingObjectLocation.leavePrefix(vault), viewer: owner.accountID)
        #expect(requests.count == 1)
        let pending = try owner.ledger(vault).pendingRotation(
            plan: nil, leaveRequests: requests, inventory: [], heldKeyIDs: [oldKeyID])
        #expect(pending == [.departureRequested(leaver.accountID)], "visible as pending until someone rotates")

        // The administrator's device comes online and does it; the owner's just follows.
        try await admin.processLeaveRequests(in: vault)
        try await owner.sync(vault)
        #expect(try owner.ledger(vault).state.member(leaver.accountID) == nil)
        #expect(try owner.ledger(vault).state.vaultKeyID != oldKeyID)
        #expect(try owner.currentKey(vault).key.keyID == admin.currentKey(vault).key.keyID)
        if case .memberLeft(let account, _) = try owner.ledger(vault).chain.last!.record.operation {
            #expect(account == leaver.accountID)
        } else {
            Issue.record("the chain should say the member left")
        }
        #expect(
            try owner.ledger(vault).pendingRotation(
                plan: nil, leaveRequests: requests, inventory: try await owner.inventory(of: vault),
                heldKeyIDs: Set(owner.keys[vault]!.keys)
            ).isEmpty)

        // Processing again does nothing: the request died with the membership it was made for.
        let epoch = try admin.ledger(vault).state.epoch
        try await admin.processLeaveRequests(in: vault)
        #expect(try admin.ledger(vault).state.epoch == epoch)
    }

    @Test("a rotation interrupted at any step resumes from the saved plan and completes")
    func interruptedRotation() async throws {
        for interruptAfter in 0...6 {
            let world = SharingWorld()
            var (vault, owner, members) = try await world.household(roles: [.readWrite, .readWrite], seed: 300)
            var partner = members[0]
            let removed = members[1]
            try await owner.write("one", to: vault, recordID: UUID(), version: 1)
            try await partner.write("two", to: vault, recordID: UUID(), version: 1)

            let plan = try await owner.planRotation(.removal(removed.accountID), in: vault)
            #expect(plan.steps(in: try owner.ledger(vault)).count == 5)
            let status = try await owner.resumeRotation(in: vault, limit: interruptAfter)
            if interruptAfter < 4 {
                #expect(status == .awaitingPublication, "interrupted after \(interruptAfter) steps")
                #expect(try owner.ledger(vault).state.member(removed.accountID) != nil)
            }

            // The device restarts: all it has is the plan it saved and its ledger.
            #expect(try await owner.resumeRotation(in: vault) == .complete, "after \(interruptAfter) steps")
            #expect(owner.savedPlans[vault] == nil)
            try await partner.sync(vault)
            #expect(try partner.ledger(vault).state.member(removed.accountID) == nil)
            #expect(Set(try await partner.readable(in: vault).values) == ["one", "two"])
            let current = try owner.ledger(vault).state.vaultKeyID
            #expect(try await partner.inventory(of: vault).allSatisfy { $0.keyID == current })
        }
    }

    @Test("writes made under the old key while a rotation is in progress are swept up by the next re-sealing pass")
    func lateWritesUnderOldKey() async throws {
        let world = SharingWorld()
        var (vault, owner, members) = try await world.household(roles: [.readWrite, .readWrite])
        var partner = members[0]
        try await owner.planRotation(.removal(members[1].accountID), in: vault)
        #expect(try await owner.resumeRotation(in: vault) == .complete)

        // The partner has not synced yet and still writes under the key they know.
        let late = UUID()
        try await partner.write("late", to: vault, recordID: late, version: 1)
        let current = try owner.ledger(vault).state.vaultKeyID
        let stale = try owner.ledger(vault).recordsToReseal(in: await owner.inventory(of: vault))
        #expect(stale.map(\.recordID) == [late])
        #expect(
            try owner.ledger(vault).pendingRotation(
                plan: nil, leaveRequests: [], inventory: await owner.inventory(of: vault), heldKeyIDs: [current])
                == [.resealing(remaining: 1)])

        // Any writer who holds both keys re-seals; here the partner, once they have caught up.
        try await partner.sync(vault)
        try await partner.write("late", to: vault, recordID: late, version: 2)
        #expect(try owner.ledger(vault).recordsToReseal(in: await owner.inventory(of: vault)).isEmpty)
    }

    @Test(
        "two administrators remove two members at the same moment: one record wins everywhere, and the removal that lost is owed and carried out by whichever administrator syncs next"
    )
    func concurrentRemovals() async throws {
        let world = SharingWorld()
        var (vault, owner, members) = try await world.household(
            roles: [.administrator, .administrator, .readWrite, .readWrite])
        var first = members[0]
        var second = members[1]
        let writer = members[2]
        let reader = members[3]
        try await owner.write("kept", to: vault, recordID: UUID(), version: 1)
        try await first.sync(vault)
        try await second.sync(vault)

        // Neither sees the other's record before publishing: the store shows each only its own.
        let planOne = try await first.planRotation(.removal(writer.accountID), in: vault)
        let planTwo = try await second.planRotation(.removal(reader.accountID), in: vault)
        await world.store.hide([planOne.record.name], from: second.accountID)
        await world.store.hide([planTwo.record.name], from: first.accountID)
        #expect(try await first.resumeRotation(in: vault) == .complete, "it saw only its own record")
        #expect(try await second.resumeRotation(in: vault) == .complete, "it saw only its own record")
        await world.store.reveal(to: first.accountID)
        await world.store.reveal(to: second.accountID)
        try await first.sync(vault)
        try await second.sync(vault)
        try await owner.sync(vault)

        // One record is the vault's, the same on every device; the other removal is not forgotten.
        let winner = min(planOne.recordHash, planTwo.recordHash)
        let (lost, stillListed) =
            winner == planOne.recordHash ? (planTwo, reader.accountID) : (planOne, writer.accountID)
        for member in [owner, first, second] {
            let ledger = try member.ledger(vault)
            #expect(ledger.state.hash == winner, "\(member.name)")
            #expect(ledger.owedRemovals.map(\.accountID) == [stillListed], "\(member.name)")
            #expect(ledger.owedRemovals.map(\.record) == [lost.proposal])
            #expect(ledger.writePermission(for: stillListed) == .refused(.removalPending))
            #expect(
                ledger.pendingRotation(
                    plan: nil, leaveRequests: [], inventory: try await member.inventory(of: vault),
                    heldKeyIDs: [ledger.state.vaultKeyID]) == [.removalOwed(stillListed)],
                "nothing is re-sealed towards a key the member to be removed holds")
        }

        // The owner's device is the next to sync, and carries it out; it need not be the device that signed it.
        try await owner.maintain(vault)
        try await first.maintain(vault)
        try await second.maintain(vault)
        let state = try owner.ledger(vault).state
        #expect(state.member(writer.accountID) == nil && state.member(reader.accountID) == nil)
        #expect(try owner.ledger(vault).chain.last?.record.signer == owner.accountID)
        #expect(try first.ledger(vault).state == state)
        #expect(try second.ledger(vault).state == state)
        #expect(state.members.count == 3)
        for member in [owner, first, second] {
            #expect(try member.currentKey(vault).key.keyID == state.vaultKeyID, "\(member.name) holds the final key")
            #expect(try member.ledger(vault).owedRemovals.isEmpty)
            #expect(Set(try await member.readable(in: vault).values) == ["kept"])
            #expect(try await member.inventory(of: vault).allSatisfy { $0.keyID == state.vaultKeyID })
        }
    }

    @Test("an administrator who finds a record at the epoch they planned for plans again instead of publishing")
    func removalPlannedAgain() async throws {
        let world = SharingWorld()
        var (vault, owner, members) = try await world.household(roles: [.administrator, .readWrite, .readWrite])
        var admin = members[0]
        try await admin.sync(vault)
        let stale = try await admin.planRotation(.removal(members[2].accountID), in: vault)
        try await owner.remove(members[1].accountID, from: vault)

        // The administrator's device looks at the store before publishing its record, and sees the owner's.
        #expect(try await admin.resumeRotation(in: vault) == .complete)
        let ledger = try admin.ledger(vault)
        #expect(ledger.status(of: stale.proposal) == .superseded)
        #expect(!ledger.holds(stale.recordHash), "a record that could no longer be adopted was never published")
        #expect(await world.store.allObjects[stale.record.name] == nil)
        #expect(Set(ledger.state.members.map(\.accountID)) == [owner.accountID, admin.accountID])
        #expect(ledger.state.epoch == 5)
    }

    @Test("an administrator who removes a member without having fetched their work leaves it set aside, not lost")
    func removalSignedUnaware() async throws {
        let world = SharingWorld()
        var (vault, owner, members) = try await world.household(roles: [.administrator, .readWrite])
        var admin = members[0]
        var member = members[1]
        try await admin.sync(vault)
        try await member.sync(vault)
        let note = UUID()
        let before = Set(await world.store.allObjects.keys)
        try await member.write("note", to: vault, recordID: note, version: 1)
        try await owner.sync(vault)
        #expect(try await owner.readable(in: vault) == [note: "note"], "the owner's device had it")

        // The store shows the administrator's device nothing of the note when it signs the removal: the cut holds
        // nothing, and that is what every device goes by.
        await world.store.hide(await world.store.allObjects.keys.filter { !before.contains($0) }, from: admin.accountID)
        #expect(try await admin.remove(member.accountID, from: vault) == .complete)
        #expect(try admin.ledger(vault).chain.last?.record.writeCut == .nothing)
        await world.store.reveal(to: admin.accountID)
        try await admin.sync(vault)
        try await owner.sync(vault)
        for reader in [admin, owner] {
            #expect(try await reader.readable(in: vault).isEmpty, "\(reader.name): the same answer on every device")
        }
        #expect(try await owner.reseal(vault) == 0, "and nobody publishes it again on their own")

        // It is not destroyed: both devices hold it aside, and a person who may write can make it their own.
        let aside = try await owner.setAside(in: vault)
        #expect(
            aside == [
                SetAsideItem(recordID: note, version: 1, origin: member.accountID, text: "note", refusal: .notAMember)
            ])
        #expect(try await admin.setAside(in: vault) == aside)
        try await owner.write(aside[0].text, to: vault, recordID: note, version: 2)
        #expect(try await admin.readable(in: vault) == [note: "note"])
    }

    @Test("what a member wrote before being removed is still read by those who remain and by a member invited later")
    func removedMembersData() async throws {
        let world = SharingWorld()
        var (vault, owner, members) = try await world.household(roles: [.readWrite, .readWrite])
        var leaver = members[0]
        var stays = members[1]
        try await leaver.sync(vault)
        let login = UUID()
        try await leaver.write("login", to: vault, recordID: login, version: 1)

        // The removing device fetches the member's writes before it signs the record that ends them (§8.6), and
        // seals them again under the new key, saying whose work they are.
        #expect(try await owner.remove(leaver.accountID, from: vault) == .complete)
        #expect(try owner.ledger(vault).chain.last?.record.writeCut.bytes == leaver.streams[vault]?.last)
        #expect(try await owner.readable(in: vault) == [login: "login"])
        let current = try owner.ledger(vault).state.vaultKeyID
        #expect(
            try await owner.inventory(of: vault)
                == [SealedRecordReference(recordID: login, kind: .item, keyID: current, version: 2)])
        #expect(try await owner.view(of: vault)[login]?.origin == leaver.accountID)

        try await stays.sync(vault)
        #expect(try await stays.readable(in: vault) == [login: "login"])
        var newcomer = try await world.member("newcomer", seed: 901)
        let invitation = try await owner.invite(
            newcomer.accountID, to: vault, as: .readWrite, safetyNumber: newcomer.safetyNumber)
        try await newcomer.accept(invitation, ownerSafetyNumber: owner.safetyNumber)
        #expect(try await newcomer.readable(in: vault) == [login: "login"], "holds no old key: reads the re-seal")
        #expect(
            try await newcomer.items(in: vault).map(\.outcome) == [
                .undecryptable(keyID: leaver.currentKey(vault).key.keyID), .read("login"),
            ])

        // What the removed member writes afterwards, dated as they please, is nobody's.
        let oldKey = try #require(leaver.keys[vault]?.values.first)
        try await leaver.write("planted", to: vault, recordID: login, version: 50, under: oldKey)
        for reader in [owner, stays, newcomer] {
            #expect(try await reader.readable(in: vault) == [login: "login"], "\(reader.name)")
        }
    }

    @Test("a store that withholds, reorders and replays membership objects delays members but never misleads them")
    func hostileStoreBetweenThem() async throws {
        let world = SharingWorld()
        var (vault, owner, members) = try await world.household(roles: [.readWrite, .readWrite])
        var partner = members[0]
        let child = members[1]
        try await partner.sync(vault)
        let before = try partner.ledger(vault).state

        // The store hides the removal from the partner.
        try await owner.remove(child.accountID, from: vault)
        let removal = try owner.ledger(vault).chain.last!
        let name = SharingObjectLocation.membership(removal.record).name
        await world.store.hide([name], from: partner.accountID)
        var report = try await partner.sync(vault)
        #expect(!report.changedHead)
        #expect(try partner.ledger(vault).state == before, "withholding leaves the member where they were")

        // It serves an old record under the hidden record's name instead.
        await world.store.reveal(to: partner.accountID)
        let genuine = await world.store.allObjects[name]
        await world.store.tamper(name, contents: owner.ledgers[vault]!.chain[1].encoded)
        report = try await partner.sync(vault)
        #expect(try partner.ledger(vault).state == before, "a replayed record is one the member already has")

        // And junk beside the real thing: under names that are no sharing object's (never even fetched), and under
        // well-formed names (fetched once, refused, and not fetched again).
        await world.store.tamper(name, contents: genuine)
        await world.store.tamper(SharingObjectLocation.membershipPrefix(vault) + "zzz", contents: [1, 2, 3])
        await world.store.tamper(name + "x", contents: [1, 2, 3])
        var flipped = genuine!
        flipped[40] ^= 1
        let unconnected = SharingObject(try MembershipRecord.parse(flipped)).name
        await world.store.tamper(unconnected, contents: flipped)
        let stem = String(unconnected.dropLast(64))
        let junk = stem + SharingBytes.hex(SharingBytes.sha256([1, 2, 3]))
        await world.store.tamper(junk, contents: [1, 2, 3])
        // And contents that are not what their name commits to, which only the store itself can arrange.
        await world.store.tamper(stem + String(repeating: "0", count: 64), contents: [1, 2, 3])
        report = try await partner.sync(vault)
        #expect(try partner.ledger(vault).state == owner.ledger(vault).state)
        #expect(Set(report.rejected.map(\.reason)) == [.unconnected, .malformed(.truncated)])
        #expect(report.rejected.count == 2)
        #expect(partner.refusedNames == [junk], "what can never be a record is remembered; a gap is not")
        #expect(try partner.currentKey(vault).key.keyID == owner.currentKey(vault).key.keyID)
    }

    @Test("the vault's owner deletes it: every member sees it deleted and nobody's writes count any more")
    func deletion() async throws {
        let world = SharingWorld()
        let (vault, owner, members) = try await world.household(roles: [.administrator])
        var admin = members[0]
        let record = try owner.ledger(vault).proposeDeletion(signedBy: owner.keyset)
        try await world.store.create(SharingObject(record).name, contents: record.encoded(), by: owner.accountID)
        try await admin.sync(vault)
        #expect(try admin.ledger(vault).state.isDeleted)
        await #expect(throws: SharingError.notPermitted) {
            try await admin.write("too late", to: vault, recordID: UUID(), version: 1)
        }
        #expect(throws: SharingError.vaultDeleted) {
            _ = try RotationPlanner.plan(.routine, ledger: admin.ledger(vault), signedBy: admin.keyset)
        }
    }
}
