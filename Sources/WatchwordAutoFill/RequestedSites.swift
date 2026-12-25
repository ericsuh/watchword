import Foundation
import WatchwordMatching
import WatchwordModel

/// The sites one request is for, read from the identifiers the system named with it (docs/02-architecture.md §9.2,
/// "The names of a request").
///
/// **The page speaks for its site.** A name given beside it never brings back what the gate refuses for the page: the
/// retail login on the AWS console because `amazon.com` was named too, or a login the person kept off this host. The
/// system puts the more specific identifiers first, as in `[m.example.com, example.com]`
/// (developer.apple.com/documentation/authenticationservices/ascredentialproviderviewcontroller/preparecredentiallist(for:)).
///
/// Every request that carries identifiers is read here and nowhere else, so a list, a release and a warning are always
/// about the same sites.
struct RequestedSites {
    struct Name: Hashable {
        let host: NormalizedHost
        /// As the system gave it, for the gate to read again.
        let identifier: ServiceIdentifier
    }

    /// The most names a request may come to, repeats and a page's domains aside. Each is judged against every item (the
    /// figures are in the architecture's section). More are refused, not cut, since the name cut off could be the one
    /// that keeps an item out.
    static let maximumNames = 64

    /// In the system's order, each host once: the one page, or the domains of an app.
    let names: [Name]
    var hosts: [NormalizedHost] { names.map(\.host) }

    /// The host of a request that names one page or site (a save, a password to generate).
    static func page(_ identifier: ServiceIdentifier) -> Result<NormalizedHost, FillRefusal> {
        AutoFillGate.page(identifier)
    }

    static func read(_ identifiers: [ServiceIdentifier]) -> Result<RequestedSites, ProviderRefusal> {
        guard !identifiers.isEmpty else { return .failure(.noServiceIdentifier) }

        // A page loaded over plain `http` refuses the request, whatever else it names (PRD F6.9).
        if let insecure = identifiers.first(where: HostNormalizer.isPlainHTTPPage),
            case .failure(let refusal) = page(insecure)
        {
            return .failure(.gate(refusal))
        }
        // A URL is the page itself, wherever it stands, and no domain beside it adds anything.
        if let url = identifiers.first(where: { $0.kind == .url }) {
            return page(url).map { RequestedSites(names: [Name(host: $0, identifier: url)]) }.mapError { .gate($0) }
        }

        var names: [Name] = []
        var unreadable: FillRefusal?
        for identifier in identifiers {
            switch page(identifier) {
            case .failure(let refusal):
                unreadable = unreadable ?? refusal
            case .success(let host):
                // This one could be the parent of the name that could not be read.
                if let unreadable { return .failure(.gate(unreadable)) }
                guard !names.contains(where: { isSameOrBelow($0.host.value, host.value) }) else { continue }
                guard names.count < maximumNames else { return .failure(.invalidRequest("serviceIdentifiers")) }
                names.append(Name(host: host, identifier: identifier))
            }
        }
        if names.isEmpty, let unreadable { return .failure(.gate(unreadable)) }
        return .success(RequestedSites(names: names))
    }
}

/// Whether `host` is `parent`, or a name below it.
private func isSameOrBelow(_ host: String, _ parent: String) -> Bool {
    host == parent || host.hasSuffix("." + parent)
}

/// Whether one of two hosts is the other, or below it with no public suffix between: a tenant is not its operator.
private func isSameSite(_ host: String, _ other: String) -> Bool {
    PublicSuffix.namesAbove(host).contains(other) || PublicSuffix.namesAbove(other).contains(host)
}

/// What the gate offers for a whole request.
struct SiteOffer {
    /// Each item once, in the order of the names, with the first name that offers it. Archived and excluded items are
    /// among them: they rank, and whoever lists or releases asks `isInUse`.
    var matches: [(name: RequestedSites.Name, match: RankedMatch)] = []
    /// The item to suggest first: every name that offers anything offers this one item alone. Never set where an item
    /// of a shared vault stands beside one of the person's own: that is a choice (review finding Z60).
    var onlyFill: UUID?
}

extension VaultSnapshot {
    /// What the gate offers on the sites of a request, or the look-alike among them that refuses it.
    ///
    /// Several names are the domains of one app, which is on all of these sites at once, so an item has to be right on
    /// every one that knows it:
    /// - An item is offered if one name offers it, and no other name matches it and refuses it: less specific there
    ///   than another item (F6.6), or kept off that host by an exclusion. A name nothing of the item matches says nothing.
    /// - A name that resembles a saved site refuses the request, as it would alone (F11.3), whatever else is named.
    ///   Except one that only carries the site's name out of position, in an app that is on that site too: a firm's
    ///   second domain looks like that (`amazon-corp.com`), and never like `amaz0n.com`.
    func offer(on requested: RequestedSites) -> Result<SiteOffer, LookAlikeWarning> {
        let answers = requested.names.map { (name: $0, answer: candidates(on: $0.host)) }
        let recognised = answers.flatMap { name, answer in
            (try? answer.get()).map { [name.host.value] + otherSites(of: $0) } ?? []
        }
        for (name, answer) in answers {
            guard case .failure(let refusal) = answer, let (signals, resembled) = refusal.suspicion else { continue }
            let isAnswered =
                signals.allSatisfy(\.isNameOutOfPosition)
                && resembled.allSatisfy { saved in
                    recognised.contains { isSameSite($0, saved) }
                }
            if !isAnswered {
                return .failure(LookAlikeWarning(host: name.host.value, signals: signals, impersonating: resembled))
            }
        }

        var offer = SiteOffer()
        var fills = Set<UUID>()
        var isUndecided = false
        for (name, answer) in answers {
            guard case .success(let ranking) = answer else { continue }
            if ranking.isAmbiguous || !isInUse(ranking.primary[0].item) {
                isUndecided = true
            } else {
                fills.insert(ranking.primary[0].item.id)
            }
            for match in ranking.primary where !offer.matches.contains(where: { $0.match.item.id == match.item.id }) {
                let isRefused = answers.contains { other, answer in
                    ScopeMatcher.isExcluded(other.host, from: match.item.scopes)
                        || ((try? answer.get())?.shadowed.contains { $0.item.id == match.item.id } ?? false)
                }
                if isRefused { isUndecided = true } else { offer.matches.append((name, match)) }
            }
        }
        if !isUndecided, fills.count == 1 { offer.onlyFill = fills.first }
        return .success(offer)
    }

    /// The sites of the logins a name offers: one for `amazon.com` and `amazon.co.uk` says they are one firm's. The
    /// person's own logins alone: a member of a shared vault could say so of any two sites (review finding Z60).
    private func otherSites(of ranking: ItemRanking) -> [String] {
        ranking.primary.map(\.item).filter { isInUse($0) && !isShared($0) }.flatMap { $0.scopes.map(\.host) }
    }
}

/// What refuses a request that names a look-alike.
extension LookAlikeWarning: Error {}

extension FillRefusal {
    /// What makes the host suspicious, and the saved sites it resembles (none when it only cannot be verified by eye).
    fileprivate var suspicion: (signals: Set<PhishingSignal>, sites: [String])? {
        switch self {
        case .noMatchingItem(.suspicious(let signals, let sites)),
            .itemNotScopedToHost(.suspicious(let signals, let sites)),
            .resemblesSavedSite(.suspicious(let signals, let sites)):
            return (signals, sites)
        default: return nil
        }
    }
}

extension PhishingSignal {
    fileprivate var isNameOutOfPosition: Bool {
        if case .savedNameOutOfPosition = self { return true }
        return false
    }
}
