import Foundation

/// The accessibility identifiers of the screens for vaults, sharing, devices, the quarantine, the security report,
/// import and export. Compiled into the apps and into both UI-test bundles (`Apps/project.yml`), so the two agree by
/// construction; the identifiers are stable, and a UI test or the screenshot tour that finds an element by one keeps
/// working across layout changes. Rename one only with every test that names it. Foundation only: the UI-test bundles
/// compile this file without the app's modules.
///
/// Earlier screens' identifiers (`items.*`, `detail.*`, `edit.*`, `settings.*`, `unlock.*`, `kit.*`, `conflict.*`)
/// are literals in their views and tests.
enum AccessibilityID {
    /// The Done button on every screen opened from Settings' account section; it closes that screen's sheet.
    static let screenDone = "screen.done"

    /// `identifier` for the first of several that would share it, and one of its own for each after it.
    static func numbered(_ identifier: String, _ place: Int) -> String {
        place == 0 ? identifier : "\(identifier).\(place)"
    }

    enum Settings {
        static let vaults = "settings.vaults"
        static let devices = "settings.devices"
        static let quarantine = "settings.quarantine"
        static let hygiene = "settings.hygiene"
        static let changePassword = "settings.changePassword"
        static let trash = "settings.trash"
        static let importItems = "settings.import"
        static let export = "settings.export"
        static let restore = "settings.restore"
        static let syncNotice = "settings.syncNotice"
        /// A sync notice's action for one vault (`SyncNoticeAction.vaultID`): one per vault, so that a test finds the
        /// one it means when two vaults offer it (review of round 15, Z215).
        static func syncNoticeAction(_ vaultID: UUID) -> String { "settings.syncNoticeAction.\(vaultID.uuidString)" }
    }

    enum Vaults {
        static let list = "vaults.list"
        static let add = "vaults.add"
        static let accept = "vaults.accept"
        static let newName = "vaults.newName"
        static let create = "vaults.create"
        static func row(_ name: String) -> String { "vaults.row.\(name)" }
    }

    enum Vault {
        static let name = "vault.name"
        static let rename = "vault.rename"
        static let renameField = "vault.renameField"
        static let renameSave = "vault.renameSave"
        static let renameRefused = "vault.renameRefused"
        static let readOnly = "vault.readOnly"
        static let share = "vault.share"
        static let awaitingOwnerCheck = "vault.awaitingOwnerCheck"
        static let setUpAgain = "vault.setUpAgain"
        static let invite = "vault.invite"
        static let leave = "vault.leave"
        static let leaveConfirm = "vault.leaveConfirm"
        static let rotate = "vault.rotate"
        static let notice = "vault.notice"
        static let heldAside = "vault.heldAside"
        static let fingerprint = "vault.fingerprint"
        static let ownSafetyNumber = "vault.ownSafetyNumber"
        static func member(_ name: String) -> String { "vault.member.\(name)" }
        /// Outside `member(_:)`'s prefix, so a query for member rows never finds the button.
        static func memberCheck(_ name: String) -> String { "vault.memberCheck.\(name)" }
        static func memberRole(_ name: String) -> String { "vault.member.\(name).role" }
        static func pending(_ index: Int) -> String { "vault.pending.\(index)" }
    }

    enum Invite {
        static let ownAccount = "invite.ownAccount"
        static let startSession = "invite.startSession"
        static let number = "invite.number"
        static let qr = "invite.qr"
        static let checkAgain = "invite.checkAgain"
        static let typedCode = "invite.typedCode"
        static let confirmCode = "invite.confirmCode"
        static let scan = "invite.scan"
        static let ownCode = "invite.ownCode"
        static let useNewKeys = "invite.useNewKeys"
        static let failed = "invite.failed"
        static let startOver = "invite.startOver"
        static let fullCode = "invite.fullCode"
        static let account = "invite.account"
        static let lookUp = "invite.lookUp"
        static let ownSafetyNumber = "invite.ownSafetyNumber"
        static let typedNumber = "invite.typedNumber"
        static let confirm = "invite.confirm"
        static let role = "invite.role"
        static let invitee = "invite.invitee"
        static let send = "invite.send"
        static let sent = "invite.sent"
        static let code = "invite.code"
        static let copy = "invite.copy"
        static let done = "invite.done"
        static let uiTestFill = "debug.inviteFill"
    }

    enum Accept {
        static let ownAccount = "accept.ownAccount"
        static let number = "accept.number"
        static let joinWithNumber = "accept.joinWithNumber"
        static let scan = "accept.scan"
        static let waiting = "accept.waiting"
        static let ownCode = "accept.ownCode"
        static let typedCode = "accept.typedCode"
        static let confirmCode = "accept.confirmCode"
        static let awaitingInvitation = "accept.awaitingInvitation"
        static let scannedAccount = "accept.scannedAccount"
        static let confirmScan = "accept.confirmScan"
        static let ownerNotVerified = "accept.ownerNotVerified"
        static let checkOwner = "accept.checkOwner"
        static let useNewKeys = "accept.useNewKeys"
        static let failed = "accept.failed"
        static let startOver = "accept.startOver"
        static let fullCode = "accept.fullCode"
        static let code = "accept.code"
        static let read = "accept.read"
        static let ownSafetyNumber = "accept.ownSafetyNumber"
        static let typedNumber = "accept.typedNumber"
        static let join = "accept.join"
        static let confirmText = "accept.confirmText"
        static let joined = "accept.joined"
        static let done = "accept.done"
    }

    /// Checking a member of a shared vault with a vault sharing code session (`MemberVerificationView`).
    enum MemberCheck {
        static let ownAccount = "memberCheck.ownAccount"
        static let notListed = "memberCheck.notListed"
        static let start = "memberCheck.start"
        static let number = "memberCheck.number"
        static let typedCode = "memberCheck.typedCode"
        static let confirm = "memberCheck.confirm"
        static let scan = "memberCheck.scan"
        static let ownCode = "memberCheck.ownCode"
        static let verified = "memberCheck.verified"
        static let useNewKeys = "memberCheck.useNewKeys"
        static let failed = "memberCheck.failed"
    }

    /// The camera scanner (`CodeScannerView`, iPhone and iPad).
    enum Scanner {
        static let view = "scanner.view"
        static let unavailable = "scanner.unavailable"
        static let cancel = "scanner.cancel"
    }

    enum Devices {
        static let list = "devices.list"
        static let syncNow = "devices.syncNow"
        static let syncStatus = "devices.syncStatus"
        static let uploadAgain = "devices.uploadAgain"
        static let thisDevice = "devices.thisDevice"
        static let notice = "devices.notice"
        static func row(_ name: String) -> String { "devices.row.\(name)" }
        static func revoke(_ name: String) -> String { "devices.revoke.\(name)" }
        static let changePassword = "revoke.changePassword"
        static let current = "revoke.current"
        static let new = "revoke.new"
        static let confirmation = "revoke.confirmation"
        static let wasLocked = "revoke.wasLocked"
        static let passwordUnknown = "revoke.passwordUnknown"
        static let confirm = "revoke.confirm"
        static let cancel = "revoke.cancel"
        static let removeNow = "revoke.removeNow"
        static let keepForNow = "revoke.keepForNow"
    }

    /// Changing the account password from Settings (`ChangePasswordView`).
    enum ChangePassword {
        static let current = "changePassword.current"
        static let new = "changePassword.new"
        static let confirmation = "changePassword.confirmation"
        static let strength = "changePassword.strength"
        static let problem = "changePassword.problem"
        static let error = "changePassword.error"
        static let confirm = "changePassword.confirm"
        static let cancel = "changePassword.cancel"
        /// Whether to go on past a password change made on a device that does not count here, and the button that does.
        static let question = "changePassword.question"
        static let changeAnyway = "changePassword.changeAnyway"
        /// What the person is told once it is changed, and the button that says they have read it.
        static let outcome = "changePassword.outcome"
        static let done = "changePassword.done"
    }

    enum Quarantine {
        static let list = "quarantine.list"
        static let empty = "quarantine.empty"
        static func row(_ index: Int) -> String { "quarantine.row.\(index)" }
        static func discard(_ index: Int) -> String { "quarantine.discard.\(index)" }
        static let discardConfirm = "quarantine.discardConfirm"
    }

    enum Trash {
        static let list = "trash.list"
        static let empty = "trash.empty"
        static let unreadable = "trash.unreadable"
        /// Each by the item's title, as the vault list names its rows.
        static func row(_ title: String) -> String { "trash.row.\(title)" }
        static func fate(_ title: String) -> String { "trash.fate.\(title)" }
        static func restore(_ title: String) -> String { "trash.restore.\(title)" }
        static func delete(_ title: String) -> String { "trash.delete.\(title)" }
        static let deleteConfirm = "trash.deleteConfirm"
    }

    enum Hygiene {
        static let list = "hygiene.list"
        static let checkNow = "hygiene.checkNow"
        static let status = "hygiene.status"
        static let unavailable = "hygiene.unavailable"
        static func section(_ kind: String) -> String { "hygiene.section.\(kind)" }
        static func row(_ kind: String, _ title: String) -> String { "hygiene.\(kind).\(title)" }
    }

    enum Detail {
        /// One of the item's websites: the host as it resolves and how far the scope reaches, read as one element.
        static func scope(_ host: String) -> String { "detail.scope.\(host)" }
        /// Archives the item, or brings it back into use.
        static let archive = "detail.archive"
        static let archived = "detail.archived"
        static let tags = "detail.tags"
        /// A one-time code: the code shown now, and its controls. The code's Copy is the field's, `detail.copy.…`.
        /// Those of a second code, and of a second list of recovery codes, are `numbered`.
        static let oneTimeCode = "detail.oneTimeCode"
        static let showOneTimeCode = "detail.oneTimeCode.show"
        static let showSetupKey = "detail.setupKey.show"
        static let copySetupKey = "detail.setupKey.copy"
        /// Recovery codes, by their place in the list from 0.
        static let unusedCodes = "detail.codes.unused"
        static let showCodes = "detail.codes.show"
        static func copyCode(_ index: Int) -> String { "detail.codes.copy.\(index)" }
        static func markCode(_ index: Int) -> String { "detail.codes.mark.\(index)" }
        /// Opens the item's earlier versions.
        static let history = "detail.history"
    }

    /// An item's earlier versions, by their place from 0, the newest; and the fields of one, by their place in it.
    enum History {
        static let more = "history.more"
        static func row(_ index: Int) -> String { "history.row.\(index)" }
        static func copy(_ index: Int) -> String { "history.copy.\(index)" }
        static func show(_ index: Int) -> String { copy(index) + ".show" }
        /// How the field stands to the item now.
        static func standing(_ index: Int) -> String { "history.standing.\(index)" }
        static func putBack(_ index: Int) -> String { "history.putBack.\(index)" }
        /// Any other control of a field, by its name on the item's screen.
        static func control(_ name: String, _ index: Int) -> String { "history.\(index).\(name)" }
    }

    /// The item editor. A row is named by its kind and its place among those of that kind, from 0: `totp.0`. The first
    /// user name (or, with none, the first email) and the first password are `edit.username` and `edit.password`.
    enum Edit {
        /// Why the last save wrote nothing, in the line that is always in view.
        static let notice = "edit.notice"
        static let cancel = "edit.cancel"
        static let addField = "edit.addField"
        static func add(_ kind: String) -> String { "edit.add.\(kind)" }
        static func value(_ row: String) -> String { "edit.value.\(row)" }
        static func label(_ row: String) -> String { "edit.label.\(row)" }
        static func question(_ row: String) -> String { "edit.question.\(row)" }
        static func show(_ row: String) -> String { "edit.show.\(row)" }
        static func copy(_ row: String) -> String { "edit.copy.\(row)" }
        static func generate(_ row: String) -> String { "edit.generate.\(row)" }
        static func more(_ row: String) -> String { "edit.more.\(row)" }
        static func rename(_ row: String) -> String { "edit.rename.\(row)" }
        static func moveUp(_ row: String) -> String { "edit.moveUp.\(row)" }
        static func moveDown(_ row: String) -> String { "edit.moveDown.\(row)" }
        static func remove(_ row: String) -> String { "edit.remove.\(row)" }
        static let confirmRemoval = "edit.remove.confirm"
        static func refusal(_ row: String) -> String { "edit.refusal.\(row)" }
        static func conflict(_ part: String) -> String { "edit.conflict.\(part)" }
        static let newTag = "edit.tag.new"
        static let addTag = "edit.tag.add"
        static func removeTag(_ tag: String) -> String { "edit.tag.remove.\(tag)" }
        static let notes = "edit.notes"

        /// Once the item changed elsewhere, and the editor shows it as it is now.
        static let reopened = "edit.reopened"
        /// A change of the person's that is not in it: `part` is what is shown of it, or done with it
        /// (`UnappliedDisplay.Action`), counted from the top.
        static func unapplied(_ part: String, _ index: Int) -> String { "edit.unapplied.\(part).\(index)" }

        /// Once the item went: nothing in the editor can be saved any more.
        static let outdated = "edit.outdated"
        /// What was typed, the first secret first.
        static func showTyped(_ index: Int) -> String { numbered("edit.outdated.show", index) }
        static func copyTyped(_ index: Int) -> String { numbered("edit.outdated.copy", index) }
    }

    enum Import {
        static let vault = "import.vault"
        static let format = "import.format"
        static let chooseFile = "import.chooseFile"
        static let uiTestSample = "debug.importSample"
        static let entries = "import.entries"
        static let report = "import.report"
        static let commit = "import.commit"
        static let cancel = "import.cancel"
        static let summary = "import.summary"
        static let done = "import.done"
        static let archiveDate = "import.archiveDate"
        static let passphrase = "restore.passphrase"
        static let secretKey = "restore.secretKey"
        static let uiTestArchive = "debug.restoreArchive"
        static let addsApex = "import.addsApex"
        static let includesTrash = "import.includesTrash"
        static let concerns = "import.concerns"
        static func concern(_ title: String) -> String { "import.concern.\(title)" }
        static func duplicate(_ title: String) -> String { "import.duplicate.\(title)" }
        static func choice(_ title: String) -> String { "import.choice.\(title)" }
        static func host(_ host: String) -> String { "merge.host.\(host)" }
        static func hostWarning(_ host: String) -> String { "merge.hostWarning.\(host)" }
        static let hostConfirm = "merge.hostConfirm"
        static func field(_ label: String) -> String { "merge.field.\(label)" }
        static func reveal(_ label: String) -> String { "merge.reveal.\(label)" }
    }

    enum Export {
        static let warning = "export.warning"
        static let kind = "export.kind"
        static let password = "export.password"
        static let passphrase = "export.passphrase"
        static let passphraseConfirmation = "export.passphraseConfirmation"
        static let run = "export.run"
        static let report = "export.report"
        static let count = "export.count"
        static let save = "export.save"
        static func vault(_ name: String) -> String { "export.vault.\(name)" }
    }

    enum Unlock {
        static let passwordChanged = "unlock.passwordChanged"
        /// Which password opens the vault, after a lock came while it was being changed on this device.
        static let passwordChangedHere = "unlock.passwordChangedHere"
        static let ignoreChange = "unlock.ignoreChange"
        /// The Secret Key from the Emergency Kit, on a device that has none, and why it is asked for.
        static let secretKey = "unlock.secretKey"
        static let showSecretKey = "unlock.showSecretKey"
        /// The typed key as text, under its field, while Show has it on screen.
        static let shownSecretKey = "unlock.shownSecretKey"
        static let secretKeyReason = "unlock.secretKeyReason"
    }

    /// The AutoFill extension's screen (`AutoFillRequestView`), and the buttons of the Debug-only view that asks for it.
    enum AutoFill {
        static let close = "autofill.close"
        static let password = "autofill.password"
        static let unlock = "autofill.unlock"
        static let biometrics = "autofill.biometrics"
        static let unlockMessage = "autofill.unlockMessage"
        static let host = "autofill.host"
        static let listMessage = "autofill.listMessage"
        static let search = "autofill.search"
        static let lookAlikeHost = "autofill.lookAlikeHost"
        static let lookAlikeSaved = "autofill.lookAlikeSaved"
        static let message = "autofill.message"
        static func row(_ title: String) -> String { "autofill.row.\(title)" }

        static let askSaved = "debug.autofill.saved"
        static let askLookAlike = "debug.autofill.lookAlike"
        static let askInsecure = "debug.autofill.insecure"
        static let askUnnamed = "debug.autofill.unnamed"
        static let askSuggestion = "debug.autofill.suggestion"
        static let askStale = "debug.autofill.stale"
        static let answer = "debug.autofill.answer"
    }

    enum Debug {
        static let autoFill = "debug.autofill"
        static let peerRename = "debug.peerRename"
        static let peerJoin = "debug.peerJoin"
        static let peerPassword = "debug.peerPassword"
        static let peerImplausible = "debug.peerImplausible"
        static let householdAccept = "debug.householdAccept"
        /// Empties the launch's in-memory Keychain, as a restore onto other hardware leaves the real one.
        static let forgetKeychain = "debug.forgetKeychain"
        /// Has every item change before the next decision or save (`AppModel.uiTestChangeItemsBehindNextAnswer`).
        static let changeBehind = "debug.changeBehind"
        /// Stand-ins for the other person at a vault sharing code session (`UITestPeer`): they type what this screen
        /// shows, read out what theirs shows, scan this screen, or are scanned. Each is a hook (`HookReport`).
        static let memberJoins = "debug.memberJoins"
        static let fillMemberCode = "debug.fillMemberCode"
        static let scanMember = "debug.scanMember"
        static let memberTypes = "debug.memberTypes"
        static let memberAcceptsSession = "debug.memberAcceptsSession"
        static let memberStarts = "debug.memberStarts"
        static let memberInvites = "debug.memberInvites"
        static let lockNow = "debug.lockNow"
        /// The line that says what the last UI-test hook did. Its accessibility value is that run's `HookReport`.
        static let peerStatus = "debug.peerStatus"

        #if DEBUG
            /// Where a run of a UI-test hook (one of the Debug-only buttons that drive `UITestPeer`) has got to, as the
            /// status line's accessibility value: `"<run> <hook> <phase>"`, such as `"4 debug.peerPassword started"`.
            /// Runs are numbered from 1 in each launch, and every hook button's own value is the number of runs started
            /// so far, so a test that reads the button before its tap knows which run the tap began
            /// (`isRun(of:after:)`), and can tell a tap that started nothing, a hook still working, and a hook that
            /// failed apart (docs/04-test-plan.md §5). Debug builds only, as the hooks are; the UI-test bundles build
            /// in Debug and compile this file too.
            struct HookReport: Equatable, Sendable {
                enum Phase: String, Sendable {
                    case started, succeeded, failed
                }

                let run: Int
                let hook: String
                let phase: Phase

                init(run: Int, hook: String, phase: Phase) {
                    self.run = run
                    self.hook = hook
                    self.phase = phase
                }

                /// Parses a status line's value; `nil` for anything that is not exactly one report as `value` writes
                /// it (a run number written otherwise, "+4" or "04", which `Int` would read, included).
                init?(value: String) {
                    let parts = value.split(separator: " ", omittingEmptySubsequences: false)
                    guard parts.count == 3, let run = Int(parts[0]), run > 0, String(run) == parts[0],
                        !parts[1].isEmpty, let phase = Phase(rawValue: String(parts[2]))
                    else { return nil }
                    self.init(run: run, hook: String(parts[1]), phase: phase)
                }

                var value: String { "\(run) \(hook) \(phase.rawValue)" }

                /// Whether this is a run of `hook` begun after `runs` runs had started: the run a tap made then began.
                func isRun(of hook: String, after runs: Int) -> Bool {
                    self.hook == hook && run > runs
                }
            }

            /// The status line as the Done buttons carry it (Settings' `settings.done` and an account screen's
            /// `screenDone`), as their accessibility value: the run's report (`HookReport.value`, or nothing), a line
            /// break, then the line's words, "UI test:" first; an empty value until a hook has run in this launch. A
            /// toolbar button is in the hierarchy wherever the form is scrolled, so a failing step reads the line there
            /// without moving or closing the screen before its failure is recorded (docs/04-test-plan.md §5).
            struct DoneStatus: Equatable, Sendable {
                let report: String
                let line: String

                init(report: String, line: String) {
                    self.report = report
                    self.line = line
                }

                /// Parses a Done button's value; `nil` for one with no line break (no hook has run, or not this form).
                init?(value: String) {
                    guard let cut = value.firstIndex(of: "\n") else { return nil }
                    self.init(report: String(value[..<cut]), line: String(value[value.index(after: cut)...]))
                }

                var value: String { "\(report)\n\(line)" }
            }
        #endif
    }
}
