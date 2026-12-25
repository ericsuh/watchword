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

/// The item editor's Websites field and its save (PRD F11.2, F11.7; review finding Z61).
///
/// The session refuses a save that adds a look-alike host the person has not confirmed
/// (`VaultError.hostsNeedConfirmation`); this model turns that refusal into the questions the editor shows, one per
/// host, and saves again naming exactly the hosts that were asked about. It decides nothing: a view that skipped it
/// and called `save` would be refused all the same.
@MainActor
@Observable
public final class ItemEditorModel {
    /// The questions waiting for the person, with the draft they are about. Empty when nothing is waiting.
    public private(set) var prompts: [HostConfirmationPrompt] = []
    public private(set) var isWorking = false
    public var errorMessage: String?
    /// The item is no longer the one this editor was opened on, so nothing made here can be saved over it (Y29, Z285):
    /// a draft says it knew what the item was then. What was typed stays, to be copied from.
    public private(set) var isOutdated = false

    /// What the editor says then. The item changed, or the vault's members did; either way there is no saving from here.
    public static let outdatedMessage =
        "Your changes were not saved. This item was changed somewhere else after you opened it here, so this editor "
        + "cannot save them any more. Copy what you need from it, close it with Cancel, and edit the item again."

    private let context: ScreenContext
    private var awaiting: Item?

    public init(context: ScreenContext) {
        self.context = context
    }

    public var isAwaitingConfirmation: Bool { !prompts.isEmpty }

    /// The scopes the Websites text stands for. A host the item already has keeps the scopes it has for it, reach and
    /// exclusions included, as many as the text names it: an item can hold a host twice, with different reach, and the
    /// text then names it twice. One of the two taken out is one scope fewer; the text does not tell them apart, so the
    /// one that matches most goes (`narrowest`). A new host is a new scope with the default reach, which the
    /// confirmation and the detail view both state, however often it is named. Order follows the text.
    public nonisolated static func scopes(from text: String, keeping existing: [ServiceScope]) -> [ServiceScope] {
        let held = Dictionary(grouping: existing, by: \.host)
        let hosts = text.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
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

    /// The person answered yes to every prompt: saves the same draft, naming exactly the hosts that were asked about.
    /// A host that needs confirmation and was not asked about (the vault changed meanwhile) is asked about now.
    @discardableResult
    public func confirmAndSave() async -> Item? {
        guard let draft = awaiting else { return nil }
        let confirmed = Set(prompts.map(\.host.host))
        return await write(draft, confirming: confirmed)
    }

    public func cancelConfirmation() {
        prompts = []
        awaiting = nil
    }

    private func write(_ draft: Item, confirming hosts: Set<String>) async -> Item? {
        guard !isOutdated else { return nil }
        isWorking = true
        defer { isWorking = false }
        context.recordActivity()
        do {
            let stored = try await context.session.save(draft, confirmingHosts: hosts)
            prompts = []
            awaiting = nil
            errorMessage = nil
            return stored
        } catch VaultError.hostsNeedConfirmation(let needed) {
            let scopes = Dictionary(draft.scopes.map { ($0.host, $0) }, uniquingKeysWith: { first, _ in first })
            prompts = needed.map {
                HostConfirmationPrompt(
                    $0, scope: scopes[$0.host] ?? ScopePolicy.newScope(forHost: $0.host), itemTitle: draft.title)
            }
            awaiting = draft
            errorMessage = nil
            return nil
        } catch {
            if case VaultError.locked = error { await context.foundLocked() }
            prompts = []
            awaiting = nil
            switch error {
            case VaultError.versionConflict, RecordStoreError.versionConflict:
                isOutdated = true
                errorMessage = Self.outdatedMessage
            default:
                errorMessage = ErrorWording.message(for: error)
            }
            return nil
        }
    }
}
