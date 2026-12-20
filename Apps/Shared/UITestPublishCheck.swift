#if DEBUG
    import Foundation
    import WatchwordKit
    import WatchwordSync

    /// Whether a sync of the UI-test household's other device or other person published everything it should
    /// (`UITestPeer.checkPublished(syncing:)`, docs/04-test-plan.md §5), as pure functions of what the session returned.
    /// Compiled into the app (Debug only) and into the UI-test bundles, as `AccessibilityID.swift` is, so that
    /// `PublishCheckTests` runs the decision itself over real `AccountSyncReport` values, launching nothing: a
    /// regression that let a sync which published nothing pass would make every hook that synced report `succeeded`
    /// for a change nobody else can see, and no UI test would notice (review of PR #32, round 6).
    enum UITestPublishCheck {
        /// Why `report` shows a sync that did not publish everything it should, or `nil`: the transport was
        /// unreachable or stopped it; the device's standing is not active (revoked, not registered, or a registry
        /// that could not be evaluated); a password change it has not been given; a move of its sync records to a new
        /// device ID that is incomplete; its own device key unreadable or a registration under way
        /// (`ownDeviceKeyWait`); a stream's next number taken, not verified as its own or exhausted, or a stream
        /// stopped at a kind of record this version cannot read; a shared vault's pass stopped (its transport, an ID
        /// that does not commit, a key that could not be read, a later format, or a step that failed); a vault held
        /// for a restore's carry or an unfinished take-out; and any vault that only downloaded, unless it is one of
        /// `closedSharedVaults`, which the Personal vault never is.
        ///
        /// Every reason a sync is held to downloading as a whole (`mayWrite` false: locked, own key absent or
        /// unreadable, a registration under way, standing not active, a new password awaited, a move incomplete)
        /// sends every vault down the download-only branch, the Personal vault included, so a Personal vault that
        /// only downloaded, or is missing from the report, fails whatever else the report says.
        static func unpublished(
            _ report: AccountSyncReport, personalVaultID: UUID?, closedSharedVaults: Set<UUID>
        ) -> String? {
            let total = report.combined
            if total.transportUnavailable || total.transportFailure != nil {
                return "the transport: " + (total.transportFailure.map { "\($0)" } ?? "unavailable")
            }
            switch report.deviceStanding {
            case .active: break
            case .revoked: return "the device has been revoked"
            case .unknown: return "the device is not registered"
            case nil: return "its standing in the device registry could not be evaluated"
            }
            if report.registryUnavailable { return "the device registry is unavailable" }
            if report.awaitingNewPassword { return "a password change it has not been given" }
            if report.deviceMigrationIncomplete { return "a move of its sync records to a new device ID is incomplete" }
            if let wait = report.ownDeviceKeyWait { return "waiting for its own device key (\(wait))" }
            if let taken = total.ownStreamConflict { return "its stream's number \(taken) is taken" }
            if let unverified = total.ownStreamUnverified {
                return "its stream's number \(unverified) is not yet verified as its own"
            }
            if total.ownStreamExhausted { return "its stream is exhausted" }
            if total.requiresNewerVersion { return "a stream stopped at a kind of record this version cannot read" }
            for (vaultID, shared) in report.sharing.sorted(by: { $0.key.uuidString < $1.key.uuidString }) {
                let why =
                    shared.transportFailure.map { "the transport: \($0)" }
                    ?? (shared.deviceIDDoesNotCommit ? "its device ID does not commit to its account" : nil)
                    ?? (shared.deviceKeyUnreadable ? "its device key could not be read" : nil)
                    ?? (shared.requiresNewerVersion ? "its chain continues in a later format" : nil)
                    ?? shared.failure
                if let why { return "shared vault \(vaultID): \(why)" }
            }
            if let held = report.publishingHeldForCarry.first { return "vault \(held) is held for a restore's carry" }
            if let owed = report.takeOutUnfinishedSentNothing.first {
                return "vault \(owed) sent nothing for an unfinished take-out"
            }
            guard let personalVaultID, let personal = report.vaults[personalVaultID] else {
                return "the report has no Personal vault"
            }
            if personal.deferredUntilUnlock { return "it only downloaded, in every vault (the Personal vault too)" }
            let unexcused = report.vaults.keys.filter {
                report.vaults[$0]?.deferredUntilUnlock == true && !closedSharedVaults.contains($0)
            }
            if let vaultID = unexcused.min(by: { $0.uuidString < $1.uuidString }) {
                return "vault \(vaultID) only downloaded, and is not a shared vault with no ledger on this device"
            }
            return nil
        }

        /// The vaults a sync may leave download-only without failing the check: those `vaults` (the session's own
        /// list, asked after the sync) names as shared with no verified ledger on this device
        /// (`VaultInfo.isSharedUnavailable`), whose owner its account's devices do not dispute, and never the Personal
        /// vault. Such a vault has no current key here by design (`sharedCurrentKey`), so its engine only downloads
        /// while every other vault publishes. Generic over `UITestListedVault` so that the session's `VaultInfo`
        /// values go in as they are, and the test, which cannot make one, passes stand-ins.
        static func closedSharedVaults<Vault: UITestListedVault>(among vaults: [Vault]) -> Set<UUID> {
            Set(vaults.filter { $0.isSharedUnavailable && !$0.isOwnerDisputed && !$0.isPersonal }.map(\.id))
        }
    }

    /// What `UITestPublishCheck.closedSharedVaults(among:)` reads of a listed vault: `VaultInfo`'s own properties.
    protocol UITestListedVault {
        var id: UUID { get }
        var isPersonal: Bool { get }
        var isSharedUnavailable: Bool { get }
        var isOwnerDisputed: Bool { get }
    }

    extension VaultInfo: UITestListedVault {}
#endif
