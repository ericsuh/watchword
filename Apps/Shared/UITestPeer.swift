#if DEBUG
    import Foundation
    import WatchwordCrypto
    import WatchwordHygiene
    import WatchwordKit
    import WatchwordModel
    import WatchwordSharing
    import WatchwordStore
    import WatchwordSync

    /// The rest of the UI-test household, in the same process: another device of the app's account, and another
    /// person's account that a vault can be shared with (docs/04-test-plan.md §5). At a vault sharing code session
    /// (ADR 0010) the other person is driven step by step from the sharing screens' Debug-only buttons, standing in
    /// for a person reading digits off a screen, typing them, or holding up their phone to be scanned. Each is a `VaultSession` with its
    /// own in-memory store, Keychain and sync state, syncing over the transport the app syncs over, so an XCUITest can
    /// make a change "elsewhere" (a rename, a password change, an implausible version, accepting an invitation) and see
    /// it arrive through the real UI, the real keyring and the real sharing protocol. Debug builds launched with
    /// `--uitest` only; the Settings section that drives it exists only there.
    ///
    /// The other device joins the account as any new device does (`VaultSession.enrol`): from the transport, the
    /// password the test passes in `WATCHWORD_UITEST_PASSWORD` and the Emergency Kit's setup code, so it registers
    /// itself in the device registry and the app's device accepts what it signs. The app must have synced once first,
    /// so the account's objects are on the transport.
    actor UITestPeer {
        static let passwordVariable = "WATCHWORD_UITEST_PASSWORD"
        /// The app's `SyncConfiguration.maximumVersionJump` in a UI-test launch; `makeImplausibleEdit` jumps further.
        static let maximumVersionJump: UInt64 = 16
        static let appDeviceName = "UI-test device"
        static let peerDeviceName = "Other UI-test device"
        /// The password the other person's account is created with. Never typed into the app.
        static let householdPassword = "household member password"

        /// The password `changePassword` sets on the other device.
        static let changedPassword = "changed on the other device"

        let transport: InMemorySyncTransport
        /// The key directory both accounts publish their bundles in (the account record on a real transport).
        let directory: InMemoryKeyBundleDirectory
        /// Where both accounts' vault sharing code sessions meet.
        let board: InMemorySharingBoard
        private var session: VaultSession?
        private var member: VaultSession?

        init(transport: InMemorySyncTransport, directory: InMemoryKeyBundleDirectory, board: InMemorySharingBoard) {
            self.transport = transport
            self.directory = directory
            self.board = board
        }

        /// The app session's sharing settings: its own state and pins, over the household's directory and board.
        static func appSharing(directory: InMemoryKeyBundleDirectory, board: InMemorySharingBoard) -> SharingSettings {
            SharingSettings(
                state: InMemorySharingStateStore(), contacts: InMemoryVerifiedContactStore(), directory: directory,
                board: board)
        }

        /// Why a step of the household could not be taken: each fails the UI-test hook that asked for it
        /// (`AppModel.runHook`), never returns as if it had been done.
        enum Failure: Error {
            /// The other device has no live item to edit.
            case noItemToEdit
            /// The other person is at no vault sharing code session.
            case noSession
            /// Their screen shows no six digits yet.
            case noCodeShown
            /// No invitation has reached them through the session.
            case noInvitation
            /// They have started no session for a vault of their own.
            case noVaultOfTheirOwn
            /// The session they started shows no number or no QR code.
            case noSessionNumber
            /// Their screen stopped looking for the app's answer (`memberStartsSession`'s polling): the error it met, a
            /// session that stopped, or two minutes with no answer. Every later step of theirs fails with it.
            case memberStoppedLooking(String)
            /// Their device refused the six digits they typed: its step still asks for them, with this many tries left.
            case codeRefused(attemptsLeft: Int)
            /// Their session stopped (`.failed`), with its error.
            case memberSessionFailed(String)
            /// Their session is at another step than the one their action takes it to: the step, and what was expected.
            case unexpectedStep(String, expected: String)
            /// A sync of theirs, or of the other device, published nothing, and says why (`checkPublished`).
            case syncDidNotPublish(String)
        }

        private var password: String {
            ProcessInfo.processInfo.environment[Self.passwordVariable] ?? ""
        }

        // MARK: The other device

        /// Joins the account and syncs, so the app's Devices screen lists it after its own next sync.
        func join(kit: EmergencyKit) async throws {
            try await Self.checkPublished(syncing: try await enrolled(kit: kit))
        }

        /// Syncs, appends `suffix` to the title of every item not in the trash, and syncs again. No such item fails,
        /// as `makeImplausibleEdit` does, rather than reporting a rename that changed nothing.
        func renameItems(appending suffix: String, kit: EmergencyKit) async throws {
            let peer = try await enrolled(kit: kit)
            try await Self.checkPublished(syncing: peer)
            var renamed = 0
            for item in try await peer.items().items where !item.isTrashed {
                var edited = item
                edited.title += suffix
                try await peer.save(edited)
                renamed += 1
            }
            guard renamed > 0 else { throw Failure.noItemToEdit }
            try await Self.checkPublished(syncing: peer)
        }

        /// Changes the account password on the other device to `changedPassword` and publishes the change, so the
        /// app's next sync sees a password it has not been given (`passwordChangedOnAnotherDevice`).
        func changePassword(kit: EmergencyKit) async throws {
            let peer = try await enrolled(kit: kit)
            try await Self.checkPublished(syncing: peer)
            try await peer.changePassword(current: password, new: Self.changedPassword)
            try await Self.checkPublished(syncing: peer)
        }

        /// Edits the first live item `40` times without syncing in between, then publishes it: one version further
        /// above the vault's newest than `maximumVersionJump` allows, which the app holds aside (review finding U5).
        func makeImplausibleEdit(kit: EmergencyKit) async throws {
            let peer = try await enrolled(kit: kit)
            try await Self.checkPublished(syncing: peer)
            guard var item = try await peer.items().items.first(where: { !$0.isTrashed }) else {
                throw Failure.noItemToEdit
            }
            for round in 0..<40 {
                item.notes = "Edited elsewhere, \(round + 1) times"
                item = try await peer.save(item)
            }
            try await Self.checkPublished(syncing: peer)
        }

        /// Syncs `session` (`syncAll`) and fails unless the sync could publish everywhere it should: a sync of theirs
        /// that returned instead of throwing, but published nothing, or stopped a stream, says so in its report, and
        /// that fails the hook that synced (`unpublished` names the reason) rather than its `succeeded` claiming a
        /// change nobody else can see (docs/04-test-plan.md §5).
        ///
        /// One kind of vault may only download, and only on a fact the session states after the sync: a shared vault
        /// it holds with no verified ledger (`VaultInfo.isSharedUnavailable`), which by design has no current key here
        /// (`sharedCurrentKey`), so its engine only downloads while every other vault publishes. The other device of
        /// the app's account has no sharing configured, so after the tour's sharing section it holds the vault the
        /// app shared and the one it joined that way, and its password change downloads there while the change
        /// itself, and every other vault, is published (each hook's path run on Linux in a scratch package, reviews
        /// of PR #32, rounds 4 and 5). The vaults are asked for only when some vault only downloaded, and a list that
        /// cannot be had (a locked session's) excuses nothing.
        private static func checkPublished(syncing session: VaultSession) async throws {
            let report = try await session.syncAll()
            let downloadOnly = report.vaults.filter(\.value.deferredUntilUnlock).keys
            var closedSharedVaults: Set<UUID> = []
            if !downloadOnly.isEmpty, let listed = try? await session.vaults(includingDeleted: true) {
                closedSharedVaults = Set(
                    listed.filter { $0.isSharedUnavailable && !$0.isOwnerDisputed && !$0.isPersonal }.map(\.id))
            }
            let reason = unpublished(
                report, personalVaultID: await session.personalVaultID, closedSharedVaults: closedSharedVaults)
            if let reason { throw Failure.syncDidNotPublish(reason) }
        }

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

        private func enrolled(kit: EmergencyKit) async throws -> VaultSession {
            if let session { return session }
            let peer = VaultSession(
                store: InMemoryRecordStore(), keychain: InMemoryKeychainStore(), biometrics: UnavailableBiometricGate(),
                configuration: VaultConfiguration(
                    appVersion: "uitest-peer", kdf: .fixed(.baseline), deviceName: Self.peerDeviceName),
                sync: SyncSettings(state: InMemorySyncStateStore(), transport: transport))
            try await peer.enrol(password: password, secretKey: kit.setupCode)
            session = peer
            return peer
        }

        // MARK: The other person

        /// The other person's account ID, for the invite screen, after creating their account and publishing both
        /// accounts' key bundles in the directory.
        func householdAccountID(publishing appBundle: PublicKeyBundle) async throws -> UUID {
            await directory.publish(appBundle)
            let member = try await householdMember()
            return try await member.publicKeyBundle().accountID
        }

        /// The other person accepts `invitation` (sent as text), having typed the owner's full vault sharing code,
        /// as they would read it off the app's screen.
        func acceptInvitation(_ invitation: Invitation, appBundle: PublicKeyBundle) async throws {
            let member = try await householdMember()
            try await member.acceptInvitation(
                invitation, ownerEvidence: .safetyNumber(appBundle.fingerprint.safetyNumber))
            try await Self.checkPublished(syncing: member)
        }

        // MARK: The other person at a vault sharing code session

        /// They type the vault sharing code the app shows. Their device then waits for the app's reveal (or, if it
        /// has looked already, shows its code); a session that stopped, or any other step, fails.
        func memberJoins(number: String, appBundle: PublicKeyBundle) async throws {
            await directory.publish(appBundle)
            let status = try await householdMember().joinSharingCodeSession(number: number)
            try Self.expect(status, at: [.waiting, .showCodeAndTypeTheirs])
        }

        /// What their screen shows for the app to scan: their fingerprint code as a joiner, the session's code as a
        /// starter.
        func memberScanPayload(appBundle: PublicKeyBundle) async throws -> String? {
            await directory.publish(appBundle)
            let member = try await householdMember()
            if let status = await member.sharingCodeStatus() {
                // A stopped session's code is not one their screen still shows.
                if case .failed(let error) = status.step { throw Failure.memberSessionFailed("\(error)") }
                return status.scanPayload
            }
            return FingerprintCode(bundle: try await member.publicKeyBundle()).payload
        }

        /// The six digits their screen shows now, after looking for the app's next message.
        func memberCode() async throws -> String {
            let member = try await householdMember()
            guard await member.sharingCodeStatus() != nil else { throw Failure.noSession }
            let status = try await member.refreshSharingCodeSession()
            if case .failed(let error) = status.step { throw Failure.memberSessionFailed("\(error)") }
            guard let code = status.ownCode else { throw Failure.noCodeShown }
            return code
        }

        /// They type the six digits the app's screen shows, and their device must take them (`.verified`). A wrong
        /// code does not throw: their device says so in the status it returns (tries left, or a session ended on the
        /// last), and that fails the hook here, with the reason, rather than a later step of theirs that finds nothing.
        func memberTypes(code: String) async throws {
            let member = try await householdMember()
            let looked = try await member.refreshSharingCodeSession()
            if case .failed(let error) = looked.step { throw Failure.memberSessionFailed("\(error)") }
            let status = try await member.enterSharingCode(code)
            switch status.step {
            case .typeTheirCode, .showCodeAndTypeTheirs: throw Failure.codeRefused(attemptsLeft: status.attemptsLeft)
            default: try Self.expect(status, at: [.verified])
            }
        }

        /// They accept the invitation the app sent inside the session, and sync.
        func memberAcceptsSessionInvitation() async throws {
            let member = try await householdMember()
            guard let invitation = try await member.sharingCodeInvitation() else { throw Failure.noInvitation }
            try await member.acceptInvitation(invitation)
            try await Self.checkPublished(syncing: member)
        }

        /// They share a vault of their own and start a session for the app to join: the number and their screen's
        /// QR code. Their screen then looks for the app's answer; if it stops without one, `whenStopped` is told why
        /// (on the main actor, for the hooks' status line), and every later step of theirs fails with it.
        func memberStartsSession(
            appBundle: PublicKeyBundle, whenStopped: @escaping @MainActor @Sendable (String) -> Void
        ) async throws -> (number: String, payload: String) {
            await directory.publish(appBundle)
            let member = try await householdMember()
            if memberVaultID == nil {
                let vaultID = try await member.createVault(name: Self.memberVaultName).id
                try await member.shareVault(vaultID)
                memberVaultID = vaultID
            }
            // A screen still looking at an earlier session of theirs stops first: what it meets is not this one's.
            memberPolling?.cancel()
            let status = try await member.startSharingCodeSession()
            try Self.expect(status, at: [.showNumber])
            guard let number = status.number, let payload = status.scanPayload else { throw Failure.noSessionNumber }
            // Their screen looks for the app's answer on a timer, as the app's own does, and reveals once it is there.
            // Any end but the answer is kept for the next hook and reported to the status line through `whenStopped`,
            // unless a later session replaced this one (cancelled).
            memberPolling = Task {
                var stopped: String? = "no answer from the app within two minutes"
                do {
                    for _ in 0..<240 {
                        try await Task.sleep(for: .milliseconds(500))
                        let step = try await member.refreshSharingCodeSession().step
                        if case .failed(let error) = step {
                            stopped = "their session stopped: \(error)"
                            break
                        }
                        if step != .showNumber {
                            stopped = nil
                            break
                        }
                    }
                } catch {
                    stopped = "\(error)"
                }
                if let stopped, !Task.isCancelled {
                    self.memberStopped(stopped)
                    await whenStopped(stopped)
                }
            }
            return (number, payload)
        }

        private var memberPolling: Task<Void, Never>?
        /// Why their screen stopped looking for the app's answer, if it did; `householdMember()` throws it.
        private var memberPollingFailure: Failure?

        private func memberStopped(_ reason: String) {
            memberPollingFailure = .memberStoppedLooking(reason)
        }

        /// They invite the app's account to their vault inside the session, and sync.
        func memberInvites() async throws {
            guard let memberVaultID else { throw Failure.noVaultOfTheirOwn }
            let member = try await householdMember()
            guard let checked = await member.sharingCodeStatus() else { throw Failure.noSession }
            _ = try await member.inviteThroughSharingCode(to: memberVaultID, as: .readWrite, checked: checked)
            try await Self.checkPublished(syncing: member)
        }

        /// `status`, whose step must be one of `expected`: a session that stopped (`.failed`) or any other step fails,
        /// naming it. For a step that returns its status rather than throwing when their device refused it.
        private static func expect(_ status: SharingCodeStatus, at expected: [SharingCodeStatus.Step]) throws {
            if expected.contains(status.step) { return }
            if case .failed(let error) = status.step { throw Failure.memberSessionFailed("\(error)") }
            throw Failure.unexpectedStep("\(status.step)", expected: expected.map { "\($0)" }.joined(separator: " or "))
        }

        /// The vault the other person shares with the app's account.
        static let memberVaultName = "Shared by the household member"
        private var memberVaultID: UUID?

        /// The other person, created on first use. Every step of theirs comes through here, so one their polling
        /// screen could not take fails it (`memberStoppedLooking`) instead of going unseen.
        private func householdMember() async throws -> VaultSession {
            if let memberPollingFailure { throw memberPollingFailure }
            if let member { return member }
            let created = VaultSession(
                store: InMemoryRecordStore(), keychain: InMemoryKeychainStore(), biometrics: UnavailableBiometricGate(),
                configuration: VaultConfiguration(
                    appVersion: "uitest-member", kdf: .fixed(.baseline), deviceName: "Household member's device"),
                sync: SyncSettings(state: InMemorySyncStateStore(), transport: transport))
            // The kit is for a person to keep; the test does not need it.
            _ = try await created.createAccount(password: Self.householdPassword)
            try await created.confirmEmergencyKitSaved()
            await created.configureSharing(
                SharingSettings(
                    state: InMemorySharingStateStore(), contacts: InMemoryVerifiedContactStore(), directory: directory,
                    board: board))
            await directory.publish(try await created.publicKeyBundle())
            // Publishes the account's registry, which the owner checks this account's signatures against.
            try await Self.checkPublished(syncing: created)
            member = created
            return created
        }
    }

    /// Pwned Passwords for a UI-test launch, without the network: the range holding SHA-1("password") reports it seen
    /// 3,861,493 times (the suffix is from `hashlib.sha1(b"password")`), and every other range holds padding only.
    /// The scan, the schedule and the report run as they would against the service.
    struct UITestPwnedPasswords: HTTPClient {
        static let breachedPrefix = "5BAA6"
        static let breachedSuffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"

        func send(_ request: HTTPRequest) async throws -> HTTPResponse {
            let marker = "/range/"
            guard request.url.host == .pwnedPasswords, request.url.path.hasPrefix(marker) else {
                return HTTPResponse(status: 400)
            }
            let prefix = String(request.url.path.dropFirst(marker.count))
            var lines = (0..<20).map { index in
                let digits = String(index, radix: 16, uppercase: true)
                return String(repeating: "0", count: 35 - digits.count) + digits + ":0"
            }
            if prefix == Self.breachedPrefix { lines.append(Self.breachedSuffix + ":3861493") }
            return HTTPResponse(
                status: 200, headers: ["Content-Type": "text/plain"], body: Array(lines.joined(separator: "\r\n").utf8))
        }
    }
#endif
