import Foundation
import Testing
import WatchwordKit
import WatchwordModel
import WatchwordSharing
import WatchwordSync
import WatchwordTestSupport

/// PRD scenarios S3 and S4 end to end: real `VaultSession`s of different accounts sharing a vault over one
/// `InMemorySyncTransport`, with invitations, fingerprint verification, the membership chain, key grants, the vault's
/// log, role changes and removal with rotation (docs/02-architecture.md §8.8; docs/04-test-plan.md).
@Suite("Shared vaults through VaultSession")
struct SharedVaultScenarioTests {
    static func bank(in vaultID: UUID) -> Item {
        var item = AutoFillFixtures.bank
        item.version = 0
        item.id = UUID()
        item.vaultID = vaultID
        return item
    }

    static func library(in vaultID: UUID) -> Item {
        var item = AutoFillFixtures.library
        item.version = 0
        item.id = UUID()
        item.vaultID = vaultID
        return item
    }

    static func syncAll(_ accounts: [SharingAccount], rounds: Int = 2) async throws {
        for _ in 0..<rounds {
            for account in accounts { try await account.session.sync() }
        }
    }

    @Test("S3: a shared bank item is read and updated by both members, and the owner revokes the share")
    func sharedBankAccount() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, members) = try await household.household(roles: [.readWrite])
        let member = members[0]

        // The owner saves the bank item; the member sees every field: password, TOTP, the three answers.
        let bank = try await owner.session.save(Self.bank(in: vaultID))
        try await Self.syncAll([owner, member])
        let seen = try await member.session.item(id: bank.id)
        #expect(seen.field(.password)?.value == "bank-password")
        #expect(seen.fields.filter { $0.kind == .securityQuestion }.map(\.value) == ["Rex", "Elm Street", "Ms Okafor"])
        #expect(seen.field(.totp) != nil)
        #expect(try await member.session.vaults().contains { $0.id == vaultID && $0.name == "Household" })

        // Either can update the password, and the other sees it.
        var edited = seen
        edited.fields = edited.fields.map { field in
            var field = field
            if field.kind == .password { field.value = "changed-by-member" }
            return field
        }
        try await member.session.save(edited)
        try await Self.syncAll([member, owner])
        #expect(try await owner.session.item(id: bank.id).field(.password)?.value == "changed-by-member")

        // The owner revokes the share: off the transport's share first, then a new key and the record.
        let status = try await owner.session.removeMember(member.accountID, from: vaultID)
        #expect(status == .complete)
        // Revoked before anything else, and again as the signed plan's first step (§8.6).
        #expect(Set(await owner.shareAccess.revoked.map(\.account)) == [member.accountID])
        #expect(await owner.shareAccess.revoked.first?.account == member.accountID)
        try await Self.syncAll([owner, member])
        let memberView = try await member.session.sharedVaultStatus(vaultID)
        #expect(memberView.role == nil)
        #expect(!memberView.writePermission.isAllowed)
        // Every record was sealed again under a key the member does not hold.
        let ownerStatus = try await owner.session.sharedVaultStatus(vaultID)
        #expect(ownerStatus.pendingRotation.isEmpty)
        #expect(ownerStatus.membership.members.map(\.accountID) == [owner.accountID])

        // What the owner writes afterwards does not reach the former member, and they can no longer write.
        var later = try await owner.session.item(id: bank.id)
        later.fields = later.fields.map { field in
            var field = field
            if field.kind == .password { field.value = "after-removal" }
            return field
        }
        try await owner.session.save(later)
        try await Self.syncAll([owner, member])
        #expect(try await member.session.item(id: bank.id).field(.password)?.value != "after-removal")
        await #expect(throws: SharedVaultError.writeRefused(.notAMember)) {
            var attempt = try await member.session.item(id: bank.id)
            attempt.title = "Former member's edit"
            try await member.session.save(attempt)
        }
        #expect(try await owner.session.item(id: bank.id).title == "First Bank")
    }

    @Test("S4: a library card shared with two members, each of whom reads it and edits it for everyone")
    func sharedLibraryCard() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, members) = try await household.household(roles: [.readWrite, .readWrite], seed: 400)
        let (writer, reader) = (members[0], members[1])
        let library = try await owner.session.save(Self.library(in: vaultID))
        try await Self.syncAll([owner, writer, reader])

        for account in [writer, reader] {
            let card = try await account.session.item(id: library.id)
            #expect(card.field(.pin)?.value == "4821")
            #expect(card.field(.accountNumber)?.value == "2 1234 56789 0")
            #expect(card.field(.password)?.value == "library-password")
        }
        // One member's edit reaches both others.
        var renamed = try await writer.session.item(id: library.id)
        renamed.title = "City library"
        try await writer.session.save(renamed)
        try await Self.syncAll([writer, owner, reader])
        #expect(try await owner.session.item(id: library.id).title == "City library")
        #expect(try await reader.session.item(id: library.id).title == "City library")

        // And so does the other's.
        var noted = try await reader.session.item(id: library.id)
        noted.notes = "Renew in March"
        try await reader.session.save(noted)
        try await Self.syncAll([reader, owner, writer])
        #expect(try await owner.session.item(id: library.id).notes == "Renew in March")
        #expect(try await writer.session.item(id: library.id).notes == "Renew in March")
    }

    /// The UI test that once covered this flow in one launch (rename, share, invite, join) was split so that each test
    /// keeps a margin under its allowance (docs/04-test-plan.md §5.2); the combination is checked here instead, on the
    /// member's device as well as the owner's.
    @Test("a vault renamed before it is shared keeps its name on the owner's device and the member's once they join")
    func renamedBeforeSharing() async throws {
        let household = SharedVaultHousehold()
        let owner = try await household.account(seed: 470)
        let vaultID = try await owner.session.createVault(name: "Household").id
        #expect(try await owner.session.renameVault(id: vaultID, to: "Family").name == "Family")
        try await owner.session.shareVault(vaultID)
        let member = try await household.account(seed: 487)
        try await owner.invite(member, to: vaultID, as: .readWrite, owner: owner)
        try await Self.syncAll([owner, member])
        for account in [owner, member] {
            #expect(try await account.session.vaults().first { $0.id == vaultID }?.name == "Family")
            #expect(try await account.session.quarantinedVersions().isEmpty)
        }
    }

    /// Any member names a shared vault (PRD F4.7), and the roles decide membership alone.
    @Test("a shared vault is renamed by any member, and by nobody once they are removed")
    func renamingASharedVault() async throws {
        let household = SharedVaultHousehold()
        let (vaultID, owner, members) = try await household.household(
            roles: [.administrator, .readWrite, .readWrite], seed: 450)
        let (administrator, writer, reader) = (members[0], members[1], members[2])
        let everyone = [owner, administrator, writer, reader]

        for (account, name) in [(writer, "Family"), (administrator, "Home"), (owner, "Household 2")] {
            #expect(try await account.session.renameVault(id: vaultID, to: name).name == name)
            try await Self.syncAll([account] + everyone)
            for account in everyone {
                #expect(try await account.session.vaults().first { $0.id == vaultID }?.name == name)
                #expect(try await account.session.quarantinedVersions().isEmpty)
            }
        }

        // Two members rename it at once: one name, the same on every device.
        try await writer.session.renameVault(id: vaultID, to: "From one")
        try await reader.session.renameVault(id: vaultID, to: "From the other")
        try await Self.syncAll([writer, reader] + everyone + everyone)
        var names: Set<String> = []
        for account in everyone {
            names.insert(try #require(try await account.session.vaults().first { $0.id == vaultID }).name)
            #expect(try await account.session.quarantinedVersions().isEmpty)
        }
        #expect(names.count == 1 && names.isSubset(of: ["From one", "From the other"]))
        let agreed = try #require(names.first)

        // A rename made before the device heard of its account's removal is never published: the next sync ingests
        // the record before any log, takes the name out and holds it aside here, and nobody else ever sees it.
        try await writer.session.renameVault(id: vaultID, to: "Not yet synced")
        try await owner.session.removeMember(writer.accountID, from: vaultID)
        try await Self.syncAll([writer] + everyone)
        for account in [owner, administrator, reader] {
            #expect(try await account.session.vaults().first { $0.id == vaultID }?.name == agreed)
        }
        #expect(try await writer.session.vaults().first { $0.id == vaultID }?.name != "Not yet synced")
        #expect(try await writer.session.quarantinedVersions().contains { $0.kind == .vaultMetadata })
        await #expect(throws: SharedVaultError.writeRefused(.notAMember)) {
            try await writer.session.renameVault(id: vaultID, to: "Once more")
        }
        for account in [owner, administrator, reader] {
            #expect(try await account.session.quarantinedVersions().isEmpty)
        }
    }
}
