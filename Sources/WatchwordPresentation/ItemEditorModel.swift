import Foundation
import Observation
import WatchwordKit
import WatchwordMatching
import WatchwordModel
import WatchwordStore

/// What the editor asks before it adds one host that resembles a saved site, or that cannot be verified by eye
/// (PRD F11.7; docs/05-anti-phishing.md §3): the site as it resolves, what it resembles, and the item it would be
/// added to. Adding a host is the one way a refusal in the AutoFill extension ever becomes a fill, so the question
/// names both.
public struct HostConfirmationPrompt: Hashable, Sendable, Identifiable {
    public let host: MergeHost
    /// "Add amaz0n.com to “Amazon”?"
    public let title: String
    public let message: String
    public var id: String { host.host }

    public init(_ confirmation: HostConfirmation, scope: ServiceScope, itemTitle: String) {
        host = MergeHost(scope, resembling: confirmation.resembles)
        let name = itemTitle.isEmpty ? "this item" : "“\(itemTitle)”"
        title = "Add \(host.ascii) to \(name)?"
        var parts: [String] = []
        if confirmation.resembles.isEmpty {
            parts.append("\(host.ascii) cannot be told apart by eye from other addresses.")
        } else {
            parts.append(
                "\(host.ascii) looks like \(confirmation.resembles.joined(separator: ", ")) but is a different address."
            )
        }
        parts.append(
            "If you add it, AutoFill will offer \(name) and its password on \(host.ascii) (\(host.reach)). "
                + "Add it only if you are sure the address is \(name)'s own.")
        message = parts.joined(separator: " ")
    }
}

/// The item editor: the form the person fills in and its save (PRD F1.2, F11.2, F11.7; review finding Z61).
///
/// The session refuses a save that adds a look-alike host the person has not confirmed
/// (`VaultError.hostsNeedConfirmation`); this model turns that refusal into the questions the editor shows, one per
/// host, and saves again naming exactly the hosts that were asked about. It decides nothing: a view that skipped it
/// and called `save` would be refused all the same.
///
/// The form holds decrypted values and what is being typed, so it goes with the keys (`LockSensitive`), and every
/// change of it is activity: a person filling in a long item is not idle (PRD F5.5).
@MainActor
@Observable
public final class ItemEditorModel: LockSensitive {
    /// Why nothing made here can be saved any more. What was typed stays, to be copied from (`ItemEditorForm.typed`).
    public enum Ending: Hashable, Sendable {
        /// The item is not the one this editor was opened on (Y29, Z285), and could not be read again to go on from.
        case outdated
        /// The item is not stored any more: deleted, or moved to another vault, which deletes it here. Saved, it would
        /// come back.
        case gone
        /// The item is in the trash. Nothing is saved into it: an edit there would go with the item.
        case trashed

        public var message: String {
            switch self {
            case .outdated: return ItemEditorModel.outdatedMessage
            case .gone: return ItemEditorModel.goneMessage
            case .trashed: return ItemEditorModel.trashedMessage
            }
        }

        /// The same in a line, for where it is always in view.
        var line: String {
            switch self {
            case .outdated:
                return "Not saved: this item was changed somewhere else. The top of this screen says what to do."
            case .gone:
                return "Not saved: this item was deleted or moved. The top of this screen says what to do."
            case .trashed:
                return "Not saved: this item is in the trash. The top of this screen says what to do."
            }
        }
    }

    /// What the editor shows; `nil` once the vault locked. Every change of it is reported as activity, and none is taken
    /// while `mayEdit` says no: every control writes here, and a control can be slow to hear that it is disabled. One
    /// that writes after a lock writes `nil` back, which is no change.
    public var form: ItemEditorForm? {
        get { held }
        set {
            guard mayEdit, newValue != nil else { return }
            held = newValue
            context.recordActivity()
        }
    }
    private var held: ItemEditorForm?

    /// Changes a part of form number `opening`, and of no other. A control of the form before can still have text to
    /// hand over once the editor was opened again: in the new form it would replace what another device wrote.
    public func change<Value>(
        _ part: WritableKeyPath<ItemEditorForm, Value>, to value: Value, inForm opening: Int?
    ) {
        guard form?.opening == opening else { return }
        form?[keyPath: part] = value
    }
    /// The questions waiting for the person, with the draft they are about. Empty when nothing is waiting.
    public private(set) var prompts: [HostConfirmationPrompt] = []
    public private(set) var isWorking = false
    /// What is here was saved, and the screen is closing.
    public private(set) var isSaved = false
    public var errorMessage: String?
    public private(set) var ending: Ending?
    /// Whether the rows say why they cannot be saved: from the first save they stopped, not while a key is being typed.
    public var showsRefusals: Bool { form.map { $0.opening == refusedOpening } ?? false }
    /// Which form was stopped: another one starts without.
    private var refusedOpening: Int?

    public var isOutdated: Bool { ending == .outdated }

    /// What the editor says then. The item changed, or the vault's members did; either way there is no saving from here.
    public nonisolated static let outdatedMessage =
        "Your changes were not saved. This item was changed somewhere else after you opened it here, so this editor "
        + "cannot save them any more. Copy what you need from it, close it with Cancel, and edit the item again."
    public nonisolated static let goneMessage =
        "Your changes were not saved. This item was deleted, or moved to another vault, after you opened it here, so "
        + "this editor cannot save them any more. Copy what you need from it, and close it with Cancel."
    public nonisolated static let trashedMessage =
        "Your changes were not saved. This item was moved to the trash after you opened it here. Copy what you need "
        + "from this editor and close it with Cancel. To change the item, restore it from the trash first."
    /// Said below the form once it was opened again on the item as it is now (`ItemEditorForm.reopened`).
    nonisolated static let reopenedLine =
        "Not saved yet: this item was changed somewhere else. The top of this screen says what to do."

    /// A field the person asked to take out: which, and what the question says. Never its value.
    public struct FieldRemoval: Hashable, Sendable {
        let row: EditorRow.ID
        public let title: String
        public let message: String
    }
    /// The field last asked about. It stays while the question closes, so that its title does; `isAskingToRemove` says
    /// whether it is asked.
    public private(set) var removal: FieldRemoval?
    public private(set) var isAskingToRemove = false
    /// Whether the person is asked to give up what they changed.
    public private(set) var isAskingToDiscard = false
    /// Whether the person is asked to save without the changes the item could not take.
    public private(set) var isAskingToLeaveOut = false
    /// The person's yes to that, until the save it is for.
    private var acceptedLeavingOut = false

    private let context: ScreenContext
    private let noSignal = LockSignal()
    private var awaiting: Item?
    /// The person's yes: the draft the questions were about, and the hosts they named (`acceptHosts`).
    private var accepted: (draft: Item, hosts: Set<String>)?

    /// - Parameter item: The item to edit, as the person was shown it, or a new one with version 0.
    public init(context: ScreenContext, item: Item? = nil) {
        self.context = context
        held = item.map { ItemEditorForm($0) }
        context.locks?.register(self)
    }

    /// The draft goes with the keys, and with it what was said of it.
    public func dropOnLock() {
        held = nil
        settle()
        ending = nil
        isSaved = false
        refusedOpening = nil
        removal = nil
        isAskingToRemove = false
        isAskingToDiscard = false
        isAskingToLeaveOut = false
        acceptedLeavingOut = false
    }

    /// Why the last save wrote nothing, in one line for where it is always in view: the form is longer than a screen,
    /// and what it says beside a row or at its top can be out of sight. It names the first row that has to be put
    /// right, and goes once none has.
    public var notice: String? {
        if let ending { return ending.line }
        if showsRefusals, let part = form?.refusedPart { return "Nothing was saved yet. Look at \(part) again." }
        return errorMessage
    }

    // MARK: Closing

    /// Whether something typed here would be lost with the screen.
    var holdsChanges: Bool { form?.hasChanges == true }

    /// Whether the form takes changes: not from Save on, until the save was refused. The save has its draft already,
    /// and the screen closes on it: what was typed meanwhile would be gone without a word.
    public var mayEdit: Bool { !isWorking && !isSaved }

    /// Whether Cancel is offered: no more than a change is. It would say that nothing was saved, and what it closed
    /// would be saved all the same.
    public var mayCancel: Bool { mayEdit }

    /// Whether a swipe may close the editor: only while nothing would be lost with it.
    public var maySwipeAway: Bool { mayCancel && !holdsChanges }

    /// The person pressed Cancel. `true` when the editor can close: nothing was changed, or it can save nothing any
    /// more and has said so. Otherwise they are asked first (`isAskingToDiscard`).
    public func mayClose() -> Bool {
        guard mayCancel else { return false }
        guard ending == nil, holdsChanges else { return true }
        isAskingToDiscard = true
        return false
    }

    public func keepEditing() {
        isAskingToDiscard = false
        isAskingToLeaveOut = false
    }

    // MARK: Taking a field out

    /// The person asked to take a field out: they are asked first, by its name. A row added and left empty just goes.
    public func remove(_ id: EditorRow.ID) {
        guard mayEdit, let row = form?[id], !row.isInConflict else { return }
        guard !row.isUntouched else {
            form?.remove(id)
            return
        }
        removal = FieldRemoval(
            row: id, title: "Remove \(FieldWording.quoted(form?.rowNames[id] ?? row.name))?",
            message: row.isNew ? "What you typed in it was never saved." : "It is removed when you save.")
        isAskingToRemove = true
    }

    public func confirmRemoval() {
        if let removal { form?.remove(removal.row) }
        isAskingToRemove = false
    }

    public func cancelRemoval() { isAskingToRemove = false }

    // MARK: What the item could not take

    /// Does it, and says that it was done, for someone who does not see the entry go: the form is further down. `nil`
    /// where it was not offered any more.
    @discardableResult
    public func apply(_ action: UnappliedDisplay.Action, to id: UnappliedDisplay.ID) -> String? {
        guard mayEdit, let entry = form?.unappliedDisplays.first(where: { $0.id == id }),
            entry.actions.contains(action)
        else { return nil }
        form?.apply(action, to: id)
        switch action {
        case .use: return "Your change to \(entry.name) is in the form now."
        case .addBelow: return "Your lines are below the notes in the form now."
        case .remove: return "\(entry.name) is out of the form now."
        }
    }

    /// The question before a save that leaves changes out, by how many there are.
    public var leaveOutTitle: String {
        let count = form?.unapplied.count ?? 0
        return count == 1 ? "Save without one of your changes?" : "Save without \(count) of your changes?"
    }
    public var leaveOutButton: String { form?.unapplied.count == 1 ? "Save Without It" : "Save Without Them" }
    public nonisolated static let leaveOutMessage =
        "What is listed at the top of this screen is gone once this is saved."

    /// The person answered yes, in the button itself. It stands however soon the question closes.
    public func acceptLeavingOut() { acceptedLeavingOut = true }

    /// Whether they did and the question is no longer asked, which is when to save: the save can have a question of its
    /// own, about a website, and the two are never asked at once.
    public var mayLeaveOut: Bool { acceptedLeavingOut && !isAskingToLeaveOut }

    // MARK: Saving

    public var isAwaitingConfirmation: Bool { !prompts.isEmpty }

    /// Whether Save is offered.
    public var maySave: Bool { form?.needsTitle == false && ending == nil && mayEdit }

    /// Saves what the form says. Returns the stored item, or `nil` when nothing was written: a row says why, or
    /// `errorMessage`, `ending` or `prompts` does. With nothing changed there is nothing to write, and the item is
    /// returned as it was opened.
    ///
    /// Changes the item could not take are asked about first (`isAskingToLeaveOut`), unless `leavingOut` says that the
    /// person answered: they go with the editor.
    @discardableResult
    public func save(leavingOut: Bool = false) async -> Item? {
        acceptedLeavingOut = false
        guard let form, ending == nil, mayEdit else { return nil }
        context.recordActivity()
        guard let edits = form.edits else {
            refusedOpening = form.opening
            errorMessage = nil
            return nil
        }
        isAskingToLeaveOut = !leavingOut && !form.unapplied.isEmpty
        if isAskingToLeaveOut { return nil }
        guard form.isNewItem || !edits.isEmpty else {
            // The screen closes on it like on any other, once the vault was read again.
            isSaved = true
            return form.opened
        }
        return await write(edits.applied(to: form.opened), confirming: [])
    }

    /// The scopes the Websites text stands for. A host the item already has keeps the scopes it has for it, reach and
    /// exclusions included, as many as the text names it: an item can hold a host twice, with different reach, and the
    /// text then names it twice. One of the two taken out is one scope fewer; the text does not tell them apart, so the
    /// one that matches most goes (`narrowest`). A new host is a new scope with the default reach, which the
    /// confirmation and the detail view both state, however often it is named. Order follows the text.
    public nonisolated static func scopes(from text: String, keeping existing: [ServiceScope]) -> [ServiceScope] {
        let held = Dictionary(grouping: existing, by: \.host)
        let hosts = text.split(separator: ",").map { EnteredText.trimmedOfSpaces(String($0)) }.filter { !$0.isEmpty }
        let named = Dictionary(grouping: hosts, by: ServiceScope.canonicalHost)
        var seen = Set<String>()
        var scopes: [ServiceScope] = []
        for host in hosts {
            let canonical = ServiceScope.canonicalHost(host)
            guard seen.insert(canonical).inserted else { continue }
            scopes +=
                held[canonical].map { narrowest(named[canonical]?.count ?? 1, of: $0) }
                ?? [ScopePolicy.newScope(forHost: host)]
        }
        return scopes
    }

    /// `count` of one host's scopes, in their order, without those that match most: a website taken out never leaves the
    /// wider reach behind. A scope without subdomains matches least, then the one that excludes more.
    private nonisolated static func narrowest(_ count: Int, of scopes: [ServiceScope]) -> [ServiceScope] {
        let kept = scopes.indices.sorted {
            let (a, b) = (scopes[$0], scopes[$1])
            if a.includeSubdomains != b.includeSubdomains { return !a.includeSubdomains }
            return (b.excludedHosts.count, $0) < (a.excludedHosts.count, $1)
        }
        .prefix(count)
        return kept.sorted().map { scopes[$0] }
    }

    /// Saves `draft`. Returns the stored item, or `nil` when the save was refused: with `errorMessage` set, or,
    /// for look-alike hosts, with `prompts` set and nothing written.
    @discardableResult
    public func save(_ draft: Item) async -> Item? {
        await write(draft, confirming: [])
    }

    /// The person answered yes to every prompt. Called in the button itself, before anything is awaited: the dialog
    /// closes after its button's action and says so by `cancelConfirmation()`, which could otherwise take the draft
    /// away before the save that the button started has begun.
    public func acceptHosts() {
        guard let awaiting else { return }
        accepted = (awaiting, Set(prompts.map(\.host.host)))
    }

    /// Saves the draft the person said yes to (`acceptHosts`), naming exactly the hosts that were asked about. A host
    /// that needs confirmation and was not asked about (the vault changed meanwhile) is asked about now.
    @discardableResult
    public func confirmAndSave() async -> Item? {
        guard let accepted else { return nil }
        self.accepted = nil
        return await write(accepted.draft, confirming: accepted.hosts)
    }

    /// The questions are closed. A yes already given stands.
    public func cancelConfirmation() {
        prompts = []
        awaiting = nil
    }

    private func write(_ draft: Item, confirming hosts: Set<String>) async -> Item? {
        guard ending == nil, mayEdit else { return nil }
        isWorking = true
        defer { isWorking = false }
        context.recordActivity()
        let locks = context.locks ?? noSignal
        let mark = await locks.mark(context.session)
        var draft = draft
        var mayRepeat = true
        while true {
            do {
                let stored = try await context.session.save(draft, confirmingHosts: hosts)
                settle()
                // A lock meanwhile took the draft, and closes the screen itself.
                isSaved = form != nil
                return stored
            } catch {
                var error = error
                var current: Item?
                if Self.isVersionConflict(error), form != nil {
                    do {
                        current = try await context.session.item(id: draft.id)
                    } catch let unread {
                        // Anything but "not there" leaves what is known: the item changed.
                        switch unread {
                        case VaultError.itemNotFound, VaultError.locked: error = unread
                        default: break
                        }
                    }
                }
                if case VaultError.locked = error { await context.foundLocked() }
                // What follows names the item and holds the draft: nothing of it is kept if a lock came between,
                // though the vault be open again (Z188).
                guard await locks.unchanged(since: mark, in: context.session) else { return nil }
                settle()
                guard let current else {
                    refuse(draft, error)
                    return nil
                }
                guard let again = goOn(from: current, mayRepeat: mayRepeat) else { return nil }
                (draft, mayRepeat) = (again, false)
            }
        }
    }

    private static func isVersionConflict(_ error: any Error) -> Bool {
        switch error {
        case VaultError.versionConflict, RecordStoreError.versionConflict: return true
        default: return false
        }
    }

    /// The item is another version by now: the form goes on from it as it is (`ItemEditorForm.reopened`). Returns the
    /// draft to save at once where a person could see no difference between the two, as after a merge or a vault sealed
    /// again: there is nothing to ask. Once for each Save, so that no other device can keep this one busy.
    private func goOn(from item: Item, mayRepeat: Bool) -> Item? {
        guard !item.isTrashed else {
            end(.trashed)
            return nil
        }
        // What the form says, and no more: what is listed beside it the person said to leave out. The form stays as it
        // is: opened on either version, it reads the same.
        if mayRepeat, let form, form.reads(as: item), let draft = form.edits?.applied(to: item) { return draft }
        guard let form, let next = form.reopened(on: item, opening: form.opening + 1) else {
            end(.outdated)
            return nil
        }
        held = next
        errorMessage = Self.reopenedLine
        return nil
    }

    private func refuse(_ draft: Item, _ error: any Error) {
        switch error {
        case VaultError.hostsNeedConfirmation(let needed):
            let scopes = Dictionary(draft.scopes.map { ($0.host, $0) }, uniquingKeysWith: { first, _ in first })
            prompts = needed.map {
                HostConfirmationPrompt(
                    $0, scope: scopes[$0.host] ?? ScopePolicy.newScope(forHost: $0.host), itemTitle: draft.title)
            }
            awaiting = draft
        case VaultError.itemNotFound:
            end(.gone)
        default:
            if Self.isVersionConflict(error) { end(.outdated) } else { errorMessage = ErrorWording.message(for: error) }
        }
    }

    private func end(_ ending: Ending) {
        self.ending = ending
        errorMessage = ending.message
    }

    private func settle() {
        prompts = []
        awaiting = nil
        accepted = nil
        errorMessage = nil
    }
}
