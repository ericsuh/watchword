import Foundation
import Observation
import WatchwordKit
import WatchwordModel
import WatchwordStore

/// One item in the trash, as the Trash screen lists it (PRD F1.5): its title, its vault, when it got there and what
/// becomes of it. Never a field's value: the screen has nothing to reveal.
public struct TrashRow: Hashable, Sendable, Identifiable {
    /// What becomes of the item if nobody touches it.
    public enum Fate: Hashable, Sendable {
        /// `VaultSession.purgeExpiredTrash` takes it, at the first unlock with the account password from this date on,
        /// on this device or on any other that may change the vault.
        case purged(from: Date)
        /// That date has passed: the next such unlock takes it.
        case purgedAtNextUnlock
        /// A permanent deletion, made here or on another device, had not seen something in it, so it was kept
        /// (PRD F7.6).
        case keptAfterDeletion
        /// In the trash without its trash having seen everything in it (`Item.isTrashedByPerson`): an edit or a restore
        /// written elsewhere at the same time.
        case changedElsewhere
        /// Left in a vault that was deleted: kept, and in no vault to restore it to.
        case vaultDeleted
        /// Nothing may be changed in the vault from here (`VaultSession.writeRefusal(inVault:)`), so this device
        /// neither purges, restores nor deletes there.
        case readOnly(reason: String)
    }

    public let id: UUID
    public let title: String
    /// The vault's name with its badge, as wherever a vault is named beside an item.
    public let vaultLabel: String
    public let trashedAt: Date
    public let fate: Fate
    /// The version the person is shown, which is the one they may restore or delete.
    let shown: ShownItemVersion

    init(_ item: Item, trashedAt: Date, vault: VaultRow?, isVaultDeleted: Bool, now: Date) {
        id = item.id
        title = item.title.isEmpty ? "Untitled" : item.title
        vaultLabel = vault.map { isVaultDeleted ? "\($0.name) (deleted vault)" : $0.label } ?? "Another vault"
        self.trashedAt = trashedAt
        shown = ShownItemVersion(item)
        if let reason = vault?.readOnlyReason {
            fate = .readOnly(reason: reason)
        } else if isVaultDeleted {
            fate = .vaultDeleted
        } else if item.keptAfterDeletion {
            fate = .keptAfterDeletion
        } else if !item.isTrashedByPerson {
            fate = .changedElsewhere
        } else {
            let date = trashedAt.addingTimeInterval(VaultConfiguration.trashRetention)
            fate = date > now ? .purged(from: date) : .purgedAtNextUnlock
        }
    }

    /// Whether Restore is offered. The session decides again, whatever is offered.
    public var mayRestore: Bool {
        switch fate {
        case .vaultDeleted, .readOnly: return false
        case .purged, .purgedAtNextUnlock, .keptAfterDeletion, .changedElsewhere: return true
        }
    }

    /// Whether Delete Permanently is offered.
    public var mayDelete: Bool {
        if case .readOnly = fate { return false }
        return true
    }

    /// What becomes of the item, in a sentence. Only an item the purge will take is given a date.
    public var explanation: String {
        switch fate {
        case .purged(let date):
            return "Kept until \(Self.day(date)). After that it \(Self.purge)"
        case .purgedAtNextUnlock:
            return "Its 30 days are over. It \(Self.purge)"
        case .keptAfterDeletion:
            return "This item was permanently deleted, but a change made on another device had not been seen, so it "
                + "was kept. It stays here until you restore it or delete it."
        case .changedElsewhere:
            return "A change made on one device had not reached the device that moved it to the Trash, so it is not "
                + "deleted automatically. It stays here until you restore it or delete it."
        case .vaultDeleted:
            return "Its vault was deleted, so it cannot be restored there. It stays here until you delete it."
        case .readOnly(let reason):
            return "\(reason) It cannot be restored or deleted from here."
        }
    }

    /// Which device's unlock is not said, because it need not be this one or, in a shared vault, this person's. Only
    /// one that may change the vault purges it (`VaultSession.purgeExpiredTrash`): a read-only member's does not.
    static let purge =
        "is deleted permanently at the next unlock with an account password, on any device that may change its vault."

    static func day(_ date: Date) -> String {
        date.formatted(date: .abbreviated, time: .omitted)
    }
}

/// What an item's own screen says where the Trash is one of its conflicting values. Choosing it starts the 30 days, at
/// that moment (`VaultSession.resolveConflict`; review finding Z288), so the person is told the day.
public enum TrashChoice {
    public static func describe(_ trashedAt: Date?) -> String {
        guard let trashedAt else { return "Not in the Trash" }
        return "In the Trash since \(TrashRow.day(trashedAt))"
    }

    public static func explanation(at now: Date) -> String {
        "If you keep it in the Trash, its 30 days start now: it stays there until "
            + "\(TrashRow.day(now.addingTimeInterval(VaultConfiguration.trashRetention))). After that it \(TrashRow.purge)"
    }
}

/// The Trash screen (PRD F1.5): every trashed item this device can read, Restore, and Delete Permanently.
///
/// An item leaves the trash by the person's choice here, or by the purge, and by nothing else. Both choices are about
/// the version the person was shown, which the session is given (`ShownItemVersion`): an item that changed since is
/// listed again as it is now instead (PRD F7.7). Whether the vault may be changed from here at all is the session's to
/// say too; this model words its answer.
@MainActor
@Observable
public final class TrashModel: LockSensitive {
    public private(set) var rows: [TrashRow] = []
    /// Whether the trash was read since the last lock: until then an empty list says nothing.
    public private(set) var hasLoaded = false
    /// Items this device holds and could not open: one of them may be in the trash, and nothing here can tell.
    public private(set) var unreadable = 0
    public private(set) var isWorking = false
    public var errorMessage: String?

    public static let explanation =
        "Items you move to the Trash are kept for 30 days. AutoFill does not offer them."
    public static let deletionWarning =
        "This cannot be undone. The item, everything in it and its history are deleted here and on every device that "
        + "syncs its vault."
    static let changedMessage = "That item changed since this list was shown, so nothing was done. Review it again."

    /// Whether the trash is known to hold nothing.
    public var isEmpty: Bool { hasLoaded && rows.isEmpty && unreadable == 0 && errorMessage == nil }

    /// What the list cannot say, if anything.
    public var unreadableNotice: String? {
        guard unreadable > 0 else { return nil }
        return (unreadable == 1 ? "1 item could" : "\(unreadable) items could")
            + " not be read on this device. If one is in the Trash, it is not listed here."
    }

    private let context: ScreenContext
    private let now: @Sendable () async -> Date
    private let noSignal = LockSignal()

    public init(context: ScreenContext, now: @escaping @Sendable () async -> Date = { Date() }) {
        self.context = context
        self.now = now
        context.locks?.register(self)
    }

    /// The rows name items; they go with the keys.
    public func dropOnLock() {
        rows = []
        hasLoaded = false
        unreadable = 0
    }

    public func load() async {
        await perform(changing: false) {}
    }

    public func restore(_ row: TrashRow) async {
        await perform { try await context.session.restore(id: row.id, expecting: row.shown) }
    }

    /// After the person confirmed (`deletionWarning`).
    public func deletePermanently(_ row: TrashRow) async {
        await perform { try await context.session.deletePermanently(id: row.id, expecting: row.shown) }
    }

    /// Runs `action`, then lists the trash again whether or not it was done, so that what is on screen is what is
    /// there. One at a time.
    private func perform(changing: Bool = true, _ action: () async throws -> Void) async {
        guard !isWorking else { return }
        isWorking = true
        defer { isWorking = false }
        let operation = ScreenOperation(context: context)
        var changed = false
        let failure = await operation.run {
            do {
                try await action()
            } catch VaultError.itemNotFound, VaultError.itemNotTrashed, VaultError.versionConflict,
                RecordStoreError.versionConflict
            {
                changed = true
            }
        }
        // Where the action was refused or failed, that is what is said below, and not this.
        let unread = await operation.run {
            if changing { try await readingAgain { try await reload() } } else { try await reload() }
        }
        errorMessage = changed ? Self.changedMessage : failure ?? unread
    }

    private func reload() async throws {
        let session = context.session
        let locks = context.locks ?? noSignal
        let mark = await locks.mark(session)
        let listing = try await session.items()
        let trashed = listing.items.filter(\.isTrashed)
        let vaults = Dictionary(
            try await VaultRow.load(from: session).map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var deleted: [UUID: VaultRow] = [:]
        for info in try await session.vaults(includingDeleted: true) where info.isDeleted {
            deleted[info.id] = VaultRow(
                info, sharing: nil, writeRefusal: try await session.writeRefusal(inVault: info.id))
        }
        let now = await self.now()
        // The rows name items: stored only if no lock came between (Z188).
        guard await locks.unchanged(since: mark, in: session) else { return }
        rows = trashed.compactMap { item in
            item.trashedAt.map { trashedAt in
                TrashRow(
                    item, trashedAt: trashedAt, vault: vaults[item.vaultID] ?? deleted[item.vaultID],
                    isVaultDeleted: deleted[item.vaultID] != nil, now: now)
            }
        }
        .sorted { ($1.trashedAt, $0.title, $0.id.uuidString) < ($0.trashedAt, $1.title, $1.id.uuidString) }
        unreadable = listing.unreadable.count
        hasLoaded = true
    }
}
