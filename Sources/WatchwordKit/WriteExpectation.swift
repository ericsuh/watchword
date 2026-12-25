import Foundation
import WatchwordModel
import WatchwordStore

/// What a write requires of the item it replaces, checked against the item it opened and committed conditionally on
/// the row that item came from (`VaultSession.commitItem`), so the check and the write are one compare-and-swap.
enum WriteExpectation: Sendable, Hashable {
    /// No item under the ID yet.
    case absent
    /// The item exists and is as the person was shown it.
    case shown(ShownItemVersion)
    /// If the item exists, it is as the draft's editor was given it: what `save` asks (Y29, Z285). A draft of an item
    /// that is no longer stored replaces nothing, and is saved as it always was.
    case shownIfPresent(ShownItemVersion)

    func check(_ stored: Item?, id: UUID) throws {
        switch (self, stored) {
        case (.absent, nil), (.shownIfPresent, nil): return
        case (.absent, .some), (.shown, nil): throw VaultError.versionConflict(id)
        case (.shown(let expected), .some(let item)), (.shownIfPresent(let expected), .some(let item)):
            try expected.check(item)
        }
    }
}

/// The version of an item a screen showed the person, whose answer is about that version and no other (PRD F7.7;
/// docs/02-architecture.md §7.6): what `deletePermanently(id:expecting:)`, `trash(id:expecting:)`,
/// `restore(id:expecting:)` and `resolveConflict(itemID:group:choosing:expecting:)` ask for, and what `save` and `saveCredentialItem` make of the
/// item their draft was made from.
///
/// The version number alone does not say it. Two devices can write the same number, and in a shared vault a change of
/// the membership can take one row out and put the other in its place without a higher one (§8.10). So this holds the
/// edits the shown item contains too (`Item.clock`), which are what a permanent deletion says its author had seen:
/// two items with one ID, one version and one clock would be deleted by the same tombstone on every device. Nothing in
/// it is an item's value. A commit names the row itself (`RecordExpectation.row`).
public struct ShownItemVersion: Sendable, Hashable {
    private let itemID: UUID
    private let version: UInt64
    private let edits: VersionVector

    public init(_ item: Item) {
        itemID = item.id
        version = item.version
        edits = item.clock
    }

    func check(_ item: Item) throws {
        guard ShownItemVersion(item) == self else { throw VaultError.versionConflict(item.id) }
    }
}
