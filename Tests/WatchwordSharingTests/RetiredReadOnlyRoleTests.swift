import Foundation
import Testing
import WatchwordCrypto
import WatchwordTestSupport

@testable import WatchwordSharing

/// The role byte 3, read-only, which no member has any more (docs/02-architecture.md §8.2, ADR 0011 decision 4): a
/// chain that holds it is read with the member as read-write, its hashes and signatures unchanged, and nothing signs
/// the byte again.
@Suite("Retired read-only role")
struct RetiredReadOnlyRoleTests {
    static let readOnly: UInt8 = 3

    /// A record of the household's next epoch that adds the outsider as a read-only member, as an older version did.
    static func addition(to household: SharingHousehold) throws -> [UInt8] {
        var forged = household.forgery(
            .addMember(household.outsider.accountID, role: .readWrite), signer: household.owner,
            adding: household.outsider.bundle)
        forged.operation[forged.operation.count - 1] = readOnly
        setRole(of: household.outsider.accountID, in: &forged)
        return try forged.signed(by: household.owner.keyset)
    }

    /// A record that changes `party`'s role from or to read-only. `writeCut` is what an older demotion carried.
    static func change(
        of party: SharingParty, toReadOnly: Bool, writeCut: [UInt8] = [], in household: SharingHousehold,
        by signer: SharingParty
    ) throws -> [UInt8] {
        var forged = household.forgery(.changeRole(party.accountID, to: .readWrite), signer: signer)
        if toReadOnly {
            forged.operation[forged.operation.count - 1] = readOnly
            setRole(of: party.accountID, in: &forged)
        }
        forged.writeCut = writeCut
        return try forged.signed(by: signer.keyset)
    }

    static func setRole(of account: UUID, in forged: inout ForgedRecord) {
        for index in forged.entries.indices where forged.entries[index].accountID == account {
            forged.entries[index].role = readOnly
        }
    }

    @Test("a record that holds the byte is read as read-write, and keeps its bytes, its hash and its signature")
    func storedByte() async throws {
        var household = try await SharingHousehold.make()
        let bytes = try Self.addition(to: household)
        let record = try MembershipRecord.parse(bytes)
        #expect(record.operation == .addMember(household.outsider.accountID, role: .readWrite))
        #expect(record.encoded() == bytes, "encoded as it was signed, not as this version would sign it")

        try household.adopt(bytes)
        #expect(household.state.member(household.outsider.accountID)?.role == .readWrite)
        #expect(household.ledger.writePermission(for: household.outsider.accountID) == .allowed)
        #expect(household.ledger.writeStanding(of: household.outsider.accountID) == .mayWrite)

        // Saved and loaded again, and joined from the store, it is the same chain.
        #expect(household.ledger.chain.last?.encoded == bytes)
        #expect(try KeyGrantAndRotationTests.restored(household).state == household.state)
    }

    @Test("no record this version signs holds the byte, whoever held the role before")
    func neverWritten() async throws {
        var household = try await SharingHousehold.make()
        try household.adopt(Self.addition(to: household))
        let promotion = try household.ledger.proposeRoleChange(
            of: household.outsider.accountID, to: .administrator, signedBy: household.owner.keyset)
        let rotation = try RotationPlanner.plan(.routine, ledger: household.ledger, signedBy: household.owner.keyset)
        // The tests' own encoder writes the role a member is read as; the module must write the same bytes.
        #expect(
            promotion.encoded().dropLast(64)
                == household.forgery(
                    .changeRole(household.outsider.accountID, to: .administrator), signer: household.owner
                ).content[...])
        #expect(
            rotation.proposal.encoded().dropLast(64)
                == household.forgery(.rotateKey, signer: household.owner, newKeyID: rotation.newKeyID).content[...])
        #expect(MemberRole(rawValue: Self.readOnly) == nil && !MemberRole.allCases.map(\.rawValue).contains(3))
        try household.adopt(promotion.encoded())
        #expect(household.state.member(household.outsider.accountID)?.role == .administrator)
    }

    @Test("an older chain's changes to and from read-only change nothing, and what was signed after them still counts")
    func storedChangesOfRole() async throws {
        var household = try await SharingHousehold.make()
        let writer = household.writer
        try household.adopt(
            Self.change(
                of: writer, toReadOnly: true, writeCut: [1, 2, 3], in: household, by: household.administrator))
        #expect(household.state.member(writer.accountID)?.role == .readWrite)
        #expect(household.ledger.writeStanding(of: writer.accountID) == .mayWrite, "the demotion's cut is not used")
        try household.adopt(
            Self.change(of: writer, toReadOnly: false, in: household, by: household.administrator))
        #expect(household.state.member(writer.accountID)?.role == .readWrite)

        try household.rotate(.removal(writer.accountID), by: household.owner)
        #expect(household.state.member(writer.accountID) == nil, "a removal signed after them is not cut off")
        #expect(household.ledger.writePermission(for: writer.accountID) == .refused(.notAMember))

        // A device does not sign such a change itself.
        #expect(throws: MembershipError.roleUnchanged) {
            _ = try household.ledger.proposeRoleChange(
                of: household.secondWriter.accountID, to: .readWrite, signedBy: household.owner.keyset)
        }
    }

    @Test("a member signs no change of role by way of the byte, and an administrator none that ends a role")
    func storedChangeByAnyoneElse() async throws {
        let household = try await SharingHousehold.make()
        let second = household.secondWriter
        var device = household
        #expect(throws: MembershipError.signerNotAdministrator(second.accountID)) {
            try device.adopt(Self.change(of: household.writer, toReadOnly: true, in: household, by: second))
        }
        #expect(throws: MembershipError.ownerOnly) {
            try device.adopt(
                Self.change(
                    of: household.administrator, toReadOnly: true, in: household, by: household.administrator))
        }
        #expect(throws: MembershipError.ownerIsFixed) {
            try device.adopt(Self.change(of: household.owner, toReadOnly: true, in: household, by: household.owner))
        }
        #expect(device.state == household.state)
    }

    @Test("a role byte no version has used is refused")
    func unknownByte() async throws {
        let household = try await SharingHousehold.make()
        var forged = household.forgery(.changeRole(household.writer.accountID, to: .readWrite), signer: household.owner)
        forged.operation[forged.operation.count - 1] = 4
        #expect(throws: SharingFormatError.unknownRole(4)) {
            _ = try MembershipRecord.parse(forged.signed(by: household.owner.keyset))
        }
    }
}
