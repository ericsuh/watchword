import Foundation
import WatchwordCrypto
import WatchwordMatching

/// Why a `VaultSession` operation refused. Wrong passwords and wrong Secret Keys are not here: they surface as
/// `CryptoError.authenticationFailed`, which deliberately cannot tell the two apart (or either from tampering).
public enum VaultError: Error, Equatable, Sendable {
    case noAccount
    case accountAlreadyExists
    case locked
    case alreadyUnlocked
    /// `lock()` ran while an unlock was in flight; the lock wins and the derived keys were discarded.
    case lockedDuringUnlock
    case passwordTooShort(minimum: Int)
    /// `changePassword` was given one password as both the current and the new one: nothing would change, and whoever
    /// knows it would still open the account.
    case passwordUnchanged
    /// This device has the account's store but not its Secret Key (a restored backup, since Keychain items are
    /// device-only). Unlock with the Secret Key from the Emergency Kit (PRD F5.2).
    case secretKeyMissing
    /// The Secret Key entered belongs to another account (its setup code names a different account ID).
    case secretKeyForAnotherAccount
    case vaultKeyMissing(vaultID: UUID)
    /// The vault key's wrap is present but does not open, although the keyset (and so the password) did: the record
    /// was tampered with. Deliberately not `authenticationFailed`, which would tell the person their password is wrong.
    case vaultKeyUnreadable(vaultID: UUID)
    case quickUnlockRefused(QuickUnlockRefusal)
    case biometricAuthenticationFailed
    case itemNotFound(UUID)
    /// The item is no longer at the version the caller read: a sync merged another device's edit, or another write
    /// landed, in between. Nothing was written; reopen the item and apply the change again (docs/06 §H, Y29).
    case versionConflict(UUID)
    case unknownVault(UUID)
    /// `save` cannot change an item's vault: use `move(itemID:to:)` or `copy(itemID:to:)` (PRD F2.2).
    case vaultChangeNotSupported
    /// The vault was deleted, here or on another device. Nothing new is saved into it; what it still holds can be
    /// moved to another vault or deleted.
    case vaultDeleted(UUID)
    /// The person asked to stop waiting to carry over what a restore left in a vault that opens on this device: its
    /// current key is here and its owner undisputed, so a sync carries the work (review of round 14, L2). Only a vault
    /// that will not open here offers the choice (`AccountSyncReport.restoredWorkMayStopWaiting`).
    case restoredWorkCanBeCarried(UUID)
    /// A restore's move of its earlier device ID's sync state is still pending (`AccountRecord.migration`, Z181), and
    /// what was asked would write a vault's sync state or chain row under it: started over beneath the waiting move,
    /// the move read it as begun and never read the chain rows (review of round 19, Z234; `stopWaitingForRestoredWork`,
    /// which the hygiene branch's V60 refused the same way), or would upload for an ID that is not yet this device's
    /// (`reuploadAfterStoreReset`, V51). Nothing was written. The move is made again at each unlock and sync, and when
    /// sharing is configured (`moveAwaitsSharing`, Z229); ask again after it.
    case deviceMigrationIncomplete
    /// The Personal vault can be neither deleted nor shared (PRD F2.1).
    case cannotDeletePersonalVault
    /// A vault name must have between 1 and `VaultMetadataCodec.maximumNameLength` characters.
    case invalidVaultName
    /// `deleteVault` was confirmed for another number of items than the vault holds now: something arrived since the
    /// person was asked. Ask again.
    case vaultDeletionNotConfirmed(itemCount: Int)
    /// The item holds values sync kept for the person to choose between (PRD F7.6). Moving it would discard them;
    /// resolve the conflicts first.
    case itemHasUnresolvedValues(UUID)
    /// The list of recovery codes was changed on two devices at the same time and the person has not chosen (PRD F7.6):
    /// a mark is an edit, which would choose for them. Nothing was written.
    case recoveryCodesInConflict(itemID: UUID)
    /// The item is in the trash; restore it before moving it.
    case itemIsTrashed(UUID)
    /// A scope that spans unrelated owners (PRD F11.2).
    case scopeRejected(ScopeValidationError)
    /// The save would scope the item to hosts that resemble a saved site without being it, or that cannot be verified
    /// by eye, and the caller did not say the person confirmed them (PRD F11.7; review finding Z61). Nothing was
    /// written. The UI shows a confirmation naming each host and the item, and saves again with
    /// `save(_:confirmingHosts:)`.
    case hostsNeedConfirmation([HostConfirmation])
    /// A copy or move out of a shared vault would bring a member's scopes into another vault, where they would hide
    /// or stand beside the person's accounts, or name a look-alike host (review finding Z72). Nothing was written.
    /// The UI shows the concern and calls again with `confirming:` naming it.
    case transferNeedsConfirmation(TransferConcern)
    /// A decrypted record's own identity disagrees with where it was stored. Authentication already binds the
    /// location, so this means a writer holding the vault key lied in the plaintext.
    case recordMismatch(UUID)
    case itemNotTrashed(UUID)
    case versionOverflow
    /// The account was erased, but not everything beside the vault: so many Keychain items could not be deleted, or the
    /// sealed records of this device's password checks (`DeviceLocalStore`) could not.
    case accountCleanupIncomplete(keychainItems: Int, deviceRecords: Bool)
    /// `sync()` on a session built without `SyncSettings`.
    case syncNotConfigured
    /// A hygiene call on a session built without `HygieneSettings` (docs/02-architecture.md §13.8).
    case hygieneNotConfigured
    /// The vault is open and hygiene is configured, but the hygiene engine could not be started: a row it needs could
    /// not be read, say. It costs the report for now, never the vault, and the next hygiene call tries again (§13.8).
    /// Never `locked`, which says that the keys are gone.
    case hygieneUnavailable
    /// A conflict can only be resolved to a value the item holds for that group: the one shown or one kept in
    /// `Item.conflicts` (PRD F7.6).
    case conflictValueNotHeld
    /// The account password was changed on another device and this one has been told (a newer account header, signed
    /// by a registered device). The old password is refused; enter the new one (PRD F10.1).
    case passwordChangedOnAnotherDevice
    /// The account header in the local store is older than the credentials this device has already followed: the
    /// file was rolled back to before a password change (A8). Refused.
    case accountHeaderRolledBack
    /// The device registry cannot be evaluated on this device: entries are missing from the local store, or the
    /// Keychain holds no anchor for it. Nothing from the transport is trusted until a sync restores it.
    case deviceRegistryUnavailable
    /// The store holds a record this account signed in a later version of the app, and this version would have to
    /// replace it (docs/02-architecture.md §6.1, rule 1). Nothing was written.
    case requiresNewerVersion
    /// This device has been revoked from the account. It publishes nothing; erase it, or enrol it again.
    case deviceRevoked
    case unknownDevice(UUID)
    /// A device cannot revoke itself: revoke it from another device, or delete the account from this one.
    case cannotRevokeThisDevice
    /// Enrolling a device needs an empty store and a configured sync transport.
    case enrolmentUnavailable
    /// The device ID offered for a new device does not commit to the account under the key offered with it
    /// (`DeviceIdentifier`, review findings Z157 and Z162): it was made by an older build, or edited. Such a device
    /// would count in no shared vault, and what it wrote there would reach nobody, so it is not registered; the new
    /// device makes its identity again (`prepareDeviceIdentity`).
    case deviceIDDoesNotCommit
    /// The transport holds no account header for the account, no usable device registry, or no key for the
    /// personal vault: there is nothing to enrol from (yet).
    case accountNotOnTransport
    /// The password opened an account header, but the device registry shows the password has been changed since:
    /// the store presented an old header (A1), or the person typed an old password. Use the current one.
    case passwordSuperseded
    /// `reuploadAfterStoreReset` was confirmed for a plan that no longer describes what this device would upload:
    /// something arrived, or was saved, since the person was asked (docs/02-architecture.md §7.10). Ask again.
    case reuploadNotConfirmed
    /// This device is not registered with the account as it sees the registry (its registration has not been
    /// accepted, or was made with a password since changed), so nothing it uploaded would be read by any device.
    case deviceNotRegistered
    /// `reuploadAfterStoreReset` was asked while this device's own key could not be read from the Keychain
    /// (`OwnDeviceKey.unreadable`; the Keychain can be closed while the device itself is locked). The sync it runs
    /// would only download (`mayWrite`, review of round 22, Z253), and the store, started again, would be left empty:
    /// nothing was started or uploaded (merge of round 24, V70). A retry, never a reason to enrol again.
    case deviceKeyUnreadable
    /// The password opened a password change made on another device, and that change's own history removes this
    /// device from the account. It is not followed here: this device keeps the credentials it has, and the change
    /// stays pending (review finding Z1). If the person did remove this device, it is to be erased and enrolled
    /// again; if they did not, the device that made the change is the one to remove.
    case passwordChangeRevokesThisDevice
    /// `changePassword` would pass over password changes made by devices that do not count here, removed ones or ones
    /// this device does not know (docs/02-architecture.md §7.8). Any of them may be the person's own, made on a device
    /// they removed since, so they are asked: they enter that password instead, or make the change with all of these
    /// named (`passingOver`). Nothing was changed.
    case passwordChangesPassedOver(Set<ObjectDigest>)
    /// More devices have published a password change than one unlock tries (`maximumHeaderAttempts`; each costs a
    /// key derivation whose parameters its author chose), and none of those tried opened. The password may be right
    /// for one that was not tried: unlock with the password this device still has (`ignoringPasswordChange`) and
    /// name the device that made the change (`followPasswordChange(by:current:password:)`).
    case tooManyPasswordChangesPending
    /// `followPasswordChange` named a device that has published no password change this device could follow.
    case noPasswordChangeToFollow(UUID)
    /// The Personal vault the local account row names is not the one the account header seals under the Account
    /// Unlock Key, or that binding cannot be checked: the row was edited (A8), or its key is one that reached this
    /// account by another member's grant. Refused at every unlock, before a key is installed (review finding Z5).
    case personalVaultMismatch
    /// What was asked for needs the account password in the same call (the Emergency Kit once it has been confirmed,
    /// or after a quick unlock; review finding Z86).
    case accountPasswordRequired
    /// A call that changes what the app and the AutoFill extension share, made in the extension's session
    /// (`SessionRole`, docs/02-architecture.md §10). Nothing was changed; the person does it in Watchword.
    case notAvailableInAutoFill
}

/// A host a save would add to an item's scopes that the person has to confirm by name first (PRD F11.7).
public struct HostConfirmation: Hashable, Sendable {
    /// The host as the scope stores it: what `save(_:confirmingHosts:)` takes back.
    public let host: String
    /// The saved hosts it resembles, sorted. Empty when it resembles none and simply cannot be verified by eye (a
    /// label outside ASCII, punycode, mixed scripts).
    public let resembles: [String]

    public init(host: String, resembles: [String]) {
        self.host = host
        self.resembles = resembles
    }
}

/// What copying or moving an item out of a shared vault would do to AutoFill (review finding Z72): the questions an
/// import entry raises (`ImportConcern`), asked of an item a member wrote. In the shared vault its scopes were a
/// member's word, shadowing nothing outside the vault and vouching for no look-alike (Z60); in the destination they
/// become the person's.
public struct TransferConcern: Hashable, Sendable {
    /// Saved accounts the copy would outrank on a host they are offered on now.
    public var hidden: [AffectedAccount]
    /// Saved accounts it would be offered beside.
    public var beside: [AffectedAccount]
    /// The item's scopes cover more saved hosts than were examined.
    public var overlapIsTruncated: Bool
    /// Hosts of the item that resemble a saved site without being it, or cannot be verified by eye.
    public var lookAlikeHosts: [HostConfirmation]

    public init(
        hidden: [AffectedAccount] = [], beside: [AffectedAccount] = [], overlapIsTruncated: Bool = false,
        lookAlikeHosts: [HostConfirmation] = []
    ) {
        self.hidden = hidden
        self.beside = beside
        self.overlapIsTruncated = overlapIsTruncated
        self.lookAlikeHosts = lookAlikeHosts
    }

    public var isEmpty: Bool { hidden.isEmpty && beside.isEmpty && !overlapIsTruncated && lookAlikeHosts.isEmpty }
}
