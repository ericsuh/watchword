import Foundation
import Observation
import WatchwordKit
import WatchwordModel
import WatchwordSync

/// What a person decides on an item's own screen: the Trash, the Archive, and which of several conflicting values to
/// keep. Each answer is about the item as that screen showed it (docs/02-architecture.md §7.6), one at a time, and the
/// next only once the item was read again. What needs saying of one, that it was refused or that the item could not be
/// read again after it, is said beside the item, and in the list for a person who left the item before it came.
@MainActor
@Observable
public final class ItemDecisionModel: LockSensitive {
    private struct Notice {
        let itemID: UUID
        let title: String
        let message: String
    }

    private var notice: Notice?
    /// The version the last decision was carried out on: while it is still the one shown, the item was not read again.
    private var decided: ShownItemVersion?
    private var isDeciding = false
    private let context: ScreenContext
    private let noSignal = LockSignal()
    private let read: @MainActor () async throws -> Void

    /// `read` reads again what the app shows, after every decision, done or not.
    public init(context: ScreenContext, thenReading read: @escaping @MainActor () async throws -> Void) {
        self.context = context
        self.read = read
        context.locks?.register(self)
    }

    /// The notice names the item; it goes with the keys.
    public func dropOnLock() {
        forget()
        decided = nil
    }

    /// Whether a decision about `item`, as shown, can be made now: not while another is under way, and not on what is
    /// left on screen of an item already decided on.
    public func mayDecide(on item: Item) -> Bool {
        !isDeciding && decided != ShownItemVersion(item)
    }

    /// What needs saying of the last decision, on the screen of the item it was about.
    public func notice(about itemID: UUID) -> String? {
        notice?.itemID == itemID ? notice?.message : nil
    }

    /// The same, for the list, where the person is who left the item before the answer came. It names the item, and
    /// stays until they open it, decide something else, or the vault locks.
    public func notice(awayFrom selection: UUID?) -> String? {
        guard let notice, notice.itemID != selection else { return nil }
        return "About “\(notice.title.isEmpty ? "Untitled" : notice.title)”: \(notice.message)"
    }

    /// The person left the item, or saved it since, and with that goes what was said of it, and of no other. What comes
    /// after they left is said in the list.
    public func left(_ itemID: UUID?) {
        if notice?.itemID == itemID { forget() }
    }

    private func forget() {
        notice = nil
    }

    /// Of the version shown: the purge deletes everything the item held when it was moved there (PRD F1.5, F7.7).
    public func trash(_ item: Item) async throws {
        try await decide(on: item) { try await $0.trash(id: item.id, expecting: ShownItemVersion(item)) }
    }

    /// PRD F1.5. Of the item as it is: archiving discards nothing, then or later.
    public func setArchived(_ archived: Bool, _ item: Item) async throws {
        try await decide(on: item) { try await $0.setArchived(archived, id: item.id) }
    }

    /// The person's choice between the conflicting values of `item` (PRD F7.6); those not chosen are discarded. If the
    /// item changed since it was shown, nothing is, and the choices are shown again as they are now (F7.7).
    public func resolveConflict(_ item: Item, group: ItemGroup, choosing value: ItemGroupValue) async throws {
        try await decide(on: item) {
            try await $0.resolveConflict(
                itemID: item.id, group: group, choosing: value, expecting: ShownItemVersion(item))
        }
    }

    /// Throws `VaultError.locked` and nothing else: there is no item on screen then to say it beside. For the same
    /// reason nothing is kept of a decision a lock came after, though the vault be open again (Z188).
    private func decide(on item: Item, _ action: (VaultSession) async throws -> Void) async throws {
        guard mayDecide(on: item) else { return }
        isDeciding = true
        defer { isDeciding = false }
        notice = nil
        let locks = context.locks ?? noSignal
        let mark = await locks.mark(context.session)
        var isDone = false
        do {
            try await doing {
                try await action(context.session)
                isDone = true
            } thenReading: {
                try await read()
            }
        } catch VaultError.locked {
            throw VaultError.locked
        } catch {
            guard await locks.unchanged(since: mark, in: context.session) else { return }
            notice = Notice(itemID: item.id, title: item.title, message: ErrorWording.message(for: error))
            if isDone { decided = ShownItemVersion(item) }
        }
    }
}
