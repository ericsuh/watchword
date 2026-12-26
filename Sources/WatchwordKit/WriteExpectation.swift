import Foundation
import WatchwordModel
import WatchwordStore

/// What a write requires of the row it replaces, checked against the row it read and committed conditionally on that
/// row (`StoreChange.expectations`), so the check and the write are one compare-and-swap.
enum WriteExpectation: Sendable, Hashable {
    /// No item under the ID yet.
    case absent
    /// The item exists at exactly this version.
    case version(UInt64)
    /// If the item exists, it is at this version: what `save` asks of a draft (Y29). A draft of an item that is no
    /// longer stored replaces nothing, and is saved as it always was.
    case versionIfPresent(UInt64)
    /// The item exists and is the one the person was shown: `check(_:id:)` compares its version, `check(_:)` what it
    /// holds, once it is open.
    case shown(ShownItemVersion)

    func check(_ row: StoredRecord?, id: UUID) throws {
        switch (self, row) {
        case (.absent, nil), (.versionIfPresent, nil): return
        case (.absent, .some): throw VaultError.versionConflict(id)
        case (.version, nil), (.shown, nil): throw VaultError.versionConflict(id)
        case (.version(let expected), .some(let row)), (.versionIfPresent(let expected), .some(let row)):
            guard row.version == expected else { throw VaultError.versionConflict(id) }
        case (.shown(let expected), .some(let row)):
            guard row.version == expected.version else { throw VaultError.versionConflict(id) }
        }
    }

    /// The half of `.shown` that needs the item opened. Nothing to ask of the others.
    func check(_ item: Item?) throws {
        guard case .shown(let expected) = self, let item else { return }
        try expected.check(item)
    }
}

/// The version of an item a screen showed the person, whose answer is about that version and no other: what
/// `deletePermanently(id:expecting:)` and `restore(id:expecting:)` ask for (PRD F7.7; docs/02-architecture.md §7.5).
///
/// The version number alone does not say it. Two devices can write the same number, and in a shared vault a change of
/// the membership can take one row out and put the other in its place without a higher one (§8.10). So this holds the
/// edits the shown item contains too (`Item.clock`), which are what a permanent deletion says its author had seen.
/// Nothing in it is an item's value.
public struct ShownItemVersion: Sendable, Hashable {
    let version: UInt64
    private let edits: VersionVector

    public init(_ item: Item) {
        version = item.version
        edits = item.clock
    }

    func check(_ item: Item) throws {
        guard ShownItemVersion(item) == self else { throw VaultError.versionConflict(item.id) }
    }
}
