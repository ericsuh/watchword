import Foundation
import WatchwordCrypto
import WatchwordStore

/// Signing and checking what this device keeps for the band engine in the record store (docs/02-architecture.md §6.1;
/// ADR 0011). With the account's key and not one of this device's, which a store restored onto other hardware has lost:
/// what it holds would be lost with it. So another device of the account can have signed a row found here, and each row
/// says what that may do.
extension VaultSession {
    /// The journal row of `deletion`, for the commit that makes it.
    ///
    /// Nothing in production calls it until the session changes to the band engine (ADR 0011, change 5): until then a
    /// deletion is recorded by `DeletionRecordingStore`.
    static func journalRow(of deletion: JournalledDeletion, signedBy keyset: Keyset) throws -> DeletionJournalRow {
        let message = try deletion.signedBytes()
        return DeletionJournalRow(
            key: deletion.key, bytes: message + (try keyset.sign(message, domain: .deletionJournal)))
    }

    /// What a journal row found in the store is, under the account's public `signingKey`. Like `journalRow`, without a
    /// caller until change 5.
    static func deletion(in row: DeletionJournalRow, signingKey: [UInt8]) -> SignedRow<JournalledDeletion> {
        JournalledDeletion.read(row) { message, signature in
            (try? Signatures.verify(
                signature, for: message, domain: .deletionJournal, signingKey: signingKey)) != nil
        }
    }

    /// The device IDs `account`'s installation had before the one it has, or `nil` where the store holds no record.
    static func givenUpDevices(of account: AccountRecord, signingKey: [UInt8]) -> SignedRow<GivenUpDevices>? {
        account.givenUp.map { bytes in
            GivenUpDevices.read(bytes, accountID: account.accountID, presentID: account.deviceID) {
                message, signature in
                (try? Signatures.verify(
                    signature, for: message, domain: .givenUpDevices, signingKey: signingKey)) != nil
            }
        }
    }

    /// The record for `account`'s installation once `presentID` replaces the ID it has: that one, after those it gave
    /// up before, so that a second new ID before anything was taken over loses none. Written whether or not syncing is
    /// configured: it can have been until the store was moved to this hardware, and no later moment knows the ID.
    ///
    /// A record that does not verify names nobody: a planted one could add another device of the account, whose work
    /// this installation would then rename. One of a later version is not replaced, and the registration waits for it
    /// (`VaultError.requiresNewerVersion`): replaced, the IDs it names would be forgotten for good.
    static func recordOfGivingUp(
        by account: AccountRecord, for presentID: UUID, signedBy keyset: Keyset
    ) throws -> [UInt8]? {
        let earlier: GivenUpDevices?
        switch givenUpDevices(of: account, signingKey: try keyset.publicKeyBundle().signingKey) {
        case .verified(let record): earlier = record
        case .held: throw VaultError.requiresNewerVersion
        case .notSigned, nil: earlier = nil
        }
        guard
            let record = GivenUpDevices(
                givingUp: account.deviceID, for: presentID, accountID: account.accountID, after: earlier)
        else { return nil }
        let message = record.signedBytes()
        return message + (try keyset.sign(message, domain: .givenUpDevices))
    }
}
