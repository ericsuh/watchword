import Foundation
import WatchwordModel

/// Why a host looks like an impersonation of something the person has saved.
public enum PhishingSignal: Hashable, Sendable {
    /// The host, or a name in it, collapses to the same visual skeleton as a saved scope or its name and is spelled
    /// otherwise (`arnazon.com`, `www.amaz0n.net`, `аmazon.com` with a Cyrillic first letter).
    case confusableWithSavedScope(String)
    /// The host mixes characters from more than one script, which no legitimate registrable
    /// domain needs to do and which is the substrate for homograph attacks.
    case mixedScript
    /// The host is punycode-encoded, so what renders is not what resolves.
    case punycode(String)
    /// A saved scope is within a small edit distance of this host (`amazom.com`).
    case nearMiss(savedScope: String, distance: Int)
    /// A saved scope's distinctive label appears in the host, but not in the registrable
    /// position: `amazon.com.evil.example`, `secure-amazon.example`, `amazon-login.example`.
    case savedNameOutOfPosition(savedScope: String, label: String)
}

public enum PhishingAssessment: Hashable, Sendable {
    /// The host matches a saved scope. Normal AutoFill applies.
    case recognized
    /// Nothing saved resembles this host. Offer nothing, say nothing alarming.
    case unrecognized
    /// The host resembles something saved but is not it. The UI must warn before revealing,
    /// copying, or filling any secret (PRD F11.3).
    case suspicious(signals: Set<PhishingSignal>, impersonating: [String])

    public var isSuspicious: Bool {
        if case .suspicious = self { return true }
        return false
    }

    /// `true` when the host resembles a specific saved site, so the warning can name it. A
    /// suspicious host without a named target (punycode, mixed script) warrants a weaker
    /// "cannot verify this address" message instead.
    public var impersonatesSavedSite: Bool {
        if case .suspicious(_, let impersonating) = self { return !impersonating.isEmpty }
        return false
    }
}

/// Detects look-alike hosts so the app can warn instead of staying silent.
///
/// Scope matching already guarantees the app never *fills* a credential on a host an item is not
/// scoped to. The residual risk is the person: on `аmazon.com` the app finds no match, shows
/// nothing, and the person reaches for the clipboard or types the password by hand. This type
/// turns that silence into an explicit "this looks like Amazon but is not the Amazon you saved".
///
/// Pure, offline, and deterministic: no network, no telemetry, no list to fetch.
public enum PhishingDetector {
    /// Single-character visual confusables, mapped to an ASCII representative.
    ///
    /// Foundation's URL parsing already folds the IDNA compatibility cases (fullwidth Latin, the
    /// Kelvin sign) to ASCII, so this table covers what IDNA deliberately keeps distinct:
    /// Cyrillic and Greek look-alikes, plus the leetspeak digit substitutions phishing kits use.
    static let confusables: [Character: Character] = [
        // Cyrillic.
        "а": "a", "в": "b", "с": "c", "е": "e", "н": "h", "к": "k", "м": "m", "о": "o",
        "р": "p", "ѕ": "s", "т": "t", "у": "y", "х": "x", "і": "i", "ј": "j", "ԁ": "d",
        "ɡ": "g", "ß": "b", "ԛ": "q", "ա": "w", "ո": "n",
        // Greek.
        "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p",
        "σ": "o", "τ": "t", "υ": "u", "χ": "x", "γ": "y", "η": "n",
        // Digits used as letters.
        "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "6": "b", "7": "t", "8": "b", "9": "g",
    ]

    /// Multi-character confusables, applied after the single-character pass. Deliberately only
    /// the two highest-value pairs: each extra entry widens the chance that two unrelated hosts
    /// collapse to the same skeleton, which spends the warning's credibility.
    static let digraphs: [(String, String)] = [("rn", "m"), ("vv", "w")]

    /// Collapses a host to a comparable visual skeleton.
    static func skeleton(_ host: String) -> String {
        let folded =
            host
            .lowercased()
            .folding(options: [.diacriticInsensitive, .widthInsensitive, .caseInsensitive], locale: nil)
        var mapped = String(folded.map { confusables[$0] ?? $0 })
        for (from, to) in digraphs {
            mapped = mapped.replacingOccurrences(of: from, with: to)
        }
        return mapped
    }

    /// Words that say what a host does and not whose it is, by skeleton. A site with such a name is looked for in other
    /// hosts by its registrable domain: `mail.ru.evil.example` holds `mail.ru`, `mail.school.example` does not. Anything
    /// that is chiefly some site's name stays out (`live`, `office`). An unlisted word warns on the hosts that hold it.
    static let commonWords = Set(
        """
        account accounts admin apps assets auth bank beta billing blog blogs calendar card cards careers chat checkout
        client clients cloud club community connect console contact content customer customers dashboard data demo
        developer developers digital direct docs download downloads email event events file files forum forums gateway
        global group health help home host hosting identity image images info internal intranet jobs learn link links
        login logon mail manage market media member members mobile money news online order orders page pages partner
        partners pass payment payments payroll play portal profile register remote sales school search secure security
        server service services shop signin signon signup site sites staging static status store stores student support
        system systems team teams test ticket tickets track tracking travel update updates user users verify video
        videos webmail website wiki work
        """.split(whereSeparator: \.isWhitespace).map { skeleton(String($0)) })

    /// Words that registries register names under, as written. Many countries' are not in `PublicSuffix`, whose short
    /// list takes the word for the site's name (`co` in `shop.co.id`): one saved `c0.example` would speak against the
    /// country. These are the second levels ten or more countries have in the Public Suffix List, and other words for a
    /// government or a network.
    static let registryWords: Set<String> = [
        "ac", "asso", "biz", "co", "com", "edu", "go", "gob", "gouv", "gov", "govt", "gub", "gv", "info", "int", "me",
        "mil", "name", "ne", "net", "nom", "or", "org", "pro", "sch", "tm", "tv", "web",
    ]

    /// The most parts, between dots and hyphens, of a name looked for in other hosts.
    static let maximumParts = 8

    /// How many labels at the end of a host are its public suffix, leaving at least one before it.
    private static func suffixLength(of labels: [String]) -> Int {
        stride(from: min(3, labels.count - 1), to: 0, by: -1)
            .first { PublicSuffix.isPublicSuffix(labels.suffix($0).joined(separator: ".")) } ?? 0
    }

    /// The label a person would recognise as the name of the site: the label immediately to the
    /// left of the public suffix (`amazon` in `amazon.co.uk`).
    static func distinctiveLabel(of host: String) -> String? {
        let labels = host.split(separator: ".").map(String.init)
        return labels.dropLast(suffixLength(of: labels)).last
    }

    /// A saved name as it is looked for anywhere in another host.
    struct SoughtName: Sendable {
        let text: String
        let skeleton: String
        /// For a common name, whose `text` is its domain: that with hyphens for dots, and its skeleton (`login-gov`).
        let hyphenated: (text: String, skeleton: String)?
        let parts: Int

        /// `nil` for a name that is no one's in particular: under four characters, as written or folded (`corn` folds
        /// to `com`), or over `maximumParts`.
        init?(of host: String) {
            let labels = host.split(separator: ".").map(String.init)
            let suffix = PhishingDetector.suffixLength(of: labels)
            guard let name = labels.dropLast(suffix).last else { return nil }
            let folded = PhishingDetector.skeleton(name)
            guard min(name.count, folded.count) >= 4 else { return nil }
            let isCommon = PhishingDetector.commonWords.contains(folded)
            text = isCommon ? labels.suffix(suffix + 1).joined(separator: ".") : name
            skeleton = isCommon ? PhishingDetector.skeleton(text) : folded
            hyphenated =
                isCommon
                ? (text.replacingOccurrences(of: ".", with: "-"), skeleton.replacingOccurrences(of: ".", with: "-"))
                : nil
            parts = text.split(omittingEmptySubsequences: false) { $0 == "." || $0 == "-" }.count
            guard parts <= PhishingDetector.maximumParts else { return nil }
        }
    }

    /// What stands in a host between two boundaries (its ends, dots and hyphens).
    struct Spelling: Hashable, Sendable {
        let text: String
        /// It begins in the public suffix: whom the host is with (`github` in `someone.github.io`), not whose it is.
        let isOperators: Bool
        /// It runs to the end of the host, as only the domain of a common name can.
        let isLast: Bool
        /// Digits alone are nobody's spelling of a word (`5347` is a number, not `seat`), nor is a registry's word.
        var isNoName: Bool { !text.contains(where: \.isLetter) || PhishingDetector.registryWords.contains(text) }
    }

    /// Every run of up to `length` neighbouring parts of a host, by skeleton. Not one that begins in the top-level
    /// domain, which would be a name of every host under it (`info`, `shop`).
    static func spellings(in host: NormalizedHost, upTo length: Int) -> [String: Set<Spelling>] {
        let labels = host.labels
        let suffixStart = labels.count - suffixLength(of: labels)
        let parts = labels.enumerated().flatMap { index, label in
            label.split(separator: "-", omittingEmptySubsequences: false).enumerated().map { position, part in
                (text: String(part), skeleton: skeleton(String(part)), label: index, opensLabel: position == 0)
            }
        }
        var found: [String: Set<Spelling>] = [:]
        for start in parts.indices where !parts[start].text.isEmpty && parts[start].label < labels.count - 1 {
            var text = ""
            var folded = ""
            for (index, part) in zip(parts.indices[start...], parts[start...]).prefix(length) {
                if !text.isEmpty {
                    let separator = part.opensLabel ? "." : "-"
                    text += separator
                    folded += separator
                }
                text += part.text
                folded += part.skeleton
                guard !part.text.isEmpty else { continue }
                found[folded, default: []].insert(
                    Spelling(
                        text: text, isOperators: parts[start].label >= suffixStart, isLast: index == parts.count - 1))
            }
        }
        return found
    }

    public static func assess(host: NormalizedHost, against scopes: [ServiceScope]) -> PhishingAssessment {
        ScopeIndex(scopes).assess(host)
    }

    /// Saved scopes prepared for comparison: each one's visual skeleton and recognisable name worked out once, so
    /// that judging many hosts against one vault (an import's preview) costs a few string comparisons per pair, and
    /// an edit distance only where two names are close in length. `assess` is the one implementation of the
    /// look-alike rules; `PhishingDetector.assess(host:against:)` builds an index and asks it.
    public struct ScopeIndex: Sendable {
        struct Entry: Sendable {
            let scope: ServiceScope
            let skeleton: String
            /// The recognisable name of the host as stored.
            let plainName: String?
            /// That name's skeleton, and its length in characters.
            let name: String?
            let nameLength: Int
            let sought: SoughtName?
            /// The scope is a member's word: it is in a vault other accounts write.
            let isShared: Bool

            /// Where this site's name stands in a host out of position, spelled as saved or otherwise.
            ///
            /// A member's scope counts for less, or one would speak against a whole class of hosts: every tenant of an
            /// operator, and, for a common name, every site whose name ends in it (`t-online.de` beside `online.de`).
            /// The hyphenated domain (`login-gov.com` beside `login.gov`) is the person's own alone for the same
            /// reason: `contact.us` would speak against every `contact-us.` host.
            func spellings(in host: [String: Set<Spelling>]) -> (asSaved: Bool, otherwise: Bool) {
                guard let sought else { return (false, false) }
                var found = (asSaved: false, otherwise: false)
                func look(for text: String, _ skeleton: String) {
                    for spelling in host[skeleton] ?? []
                    where !(isShared && (spelling.isOperators || spelling.isLast)) {
                        if spelling.text == text {
                            found.asSaved = true
                        } else if !spelling.isNoName {
                            found.otherwise = true
                        }
                    }
                }
                look(for: sought.text, sought.skeleton)
                if !isShared, let hyphenated = sought.hyphenated {
                    look(for: hyphenated.text, hyphenated.skeleton)
                }
                return found
            }
        }

        let entries: [Entry]
        /// The parts of the longest name any entry looks for: no longer run of a host's parts is worth building.
        private let longestSought: Int

        init(entries: [Entry]) {
            self.entries = entries
            longestSought = entries.reduce(0) { max($0, $1.sought?.parts ?? 0) }
        }

        public init(_ scopes: [ServiceScope]) {
            self.init(scopes, inSharedVault: false)
        }

        init(_ scopes: [ServiceScope], inSharedVault: Bool) {
            PhishingDetector.PreparationMeter.note(scopes.count)
            let entries = scopes.compactMap { scope -> Entry? in
                guard !scope.host.isEmpty else { return nil }
                let plain = PhishingDetector.distinctiveLabel(of: scope.host)
                // The name is found before it is folded: folding first can change where the public suffix begins.
                let name = plain.map(PhishingDetector.skeleton)
                return Entry(
                    scope: scope, skeleton: PhishingDetector.skeleton(scope.host), plainName: plain, name: name,
                    nameLength: name?.count ?? 0, sought: SoughtName(of: scope.host), isShared: inSharedVault)
            }
            self.init(entries: entries)
        }

        /// How many saved scopes a host is compared with: the unit of an import preview's work budget.
        public var count: Int { entries.count }

        /// Whether any saved scope matches `host`.
        public func matches(_ host: NormalizedHost) -> Bool {
            entries.contains { ScopeMatcher.match($0.scope, host: host) != nil }
        }

        public func assess(_ host: NormalizedHost) -> PhishingAssessment {
            // A real match is never phishing, whatever it looks like.
            if matches(host) { return .recognized }

            var signals = Set<PhishingSignal>()
            var impersonating = Set<String>()

            let hostValue = host.value
            let hostSkeleton = PhishingDetector.skeleton(hostValue)
            let hostSpellings = PhishingDetector.spellings(in: host, upTo: longestSought)
            let hostPlainName = PhishingDetector.distinctiveLabel(of: hostValue)
            let hostName = hostPlainName.map(PhishingDetector.skeleton)
            let hostNameLength = hostName?.count ?? 0
            let isRegistryWord = hostPlainName.map(PhishingDetector.registryWords.contains) ?? false

            if !host.isASCII && PhishingDetector.isMixedScript(hostValue) {
                signals.insert(.mixedScript)
            }
            if let punycodeLabel = host.labels.first(where: { $0.hasPrefix("xn--") }) {
                signals.insert(.punycode(punycodeLabel))
            }

            let ownSite = PublicSuffix.namesAbove(hostValue)

            for entry in entries {
                let scopeHost = entry.scope.host
                // A page of the saved site itself, which the scope does not reach (an exact host, an exclusion):
                // nothing is offered there, but it is no imitation. A tenant of a hosting suffix is not such a page.
                if ownSite.contains(scopeHost) { continue }

                if hostSkeleton == entry.skeleton {
                    signals.insert(.confusableWithSavedScope(scopeHost))
                    impersonating.insert(scopeHost)
                    continue
                }

                // The saved name spelled otherwise, wherever it stands: `www.amaz0n.com`, `amaz0n.net`,
                // `amaz0n-login.example`, `amaz0n.com.evil.example`.
                let spellings = entry.spellings(in: hostSpellings)
                let isHostName = !isRegistryWord && hostName == entry.name && hostPlainName != entry.plainName
                if isHostName || spellings.otherwise {
                    signals.insert(.confusableWithSavedScope(scopeHost))
                    impersonating.insert(scopeHost)
                    continue
                }

                // The same name under a different public suffix (`amazon.de` against a saved
                // `amazon.com`) is a plausible regional site, not an impersonation. Nothing below
                // applies in that case. Not for a host below the saved host itself: a tenant of a hosting
                // suffix named after its operator (`bandcamp.bandcamp.com` beside a saved `bandcamp.com`)
                // is someone else's page under the operator's name (review finding Z79).
                if let hostName, let scopeName = entry.name, hostName == scopeName,
                    !hostValue.hasSuffix("." + scopeHost)
                {
                    continue
                }

                // A near-miss on the recognisable name: `amazom.com`, `firstbamk.co.uk`.
                if let hostName, let scopeName = entry.name, entry.nameLength >= 5, hostNameLength >= 5,
                    abs(entry.nameLength - hostNameLength) <= 2
                {
                    let distance = PhishingDetector.editDistance(hostName, scopeName, limit: 2)
                    if distance > 0 && distance <= 2 {
                        signals.insert(.nearMiss(savedScope: scopeHost, distance: distance))
                        impersonating.insert(scopeHost)
                    }
                }

                // The saved site's name appears in a label where it carries no authority:
                // `amazon.com.evil.example`, `secure-amazon.example`.
                if let sought = entry.sought, spellings.asSaved {
                    signals.insert(.savedNameOutOfPosition(savedScope: scopeHost, label: sought.text))
                    impersonating.insert(scopeHost)
                }
            }

            // Any signal is worth surfacing. A punycode or mixed-script host with no resemblance to
            // anything saved still cannot be visually verified by the person, so it is reported —
            // with an empty `impersonating` list, which lets the UI phrase a weaker warning.
            guard signals.isEmpty else {
                return .suspicious(signals: signals, impersonating: impersonating.sorted())
            }
            return .unrecognized
        }
    }

    /// The assessment against saved items that come from more than one trust domain (review findings Z60, Z65).
    /// See `SiteIndex`, which this builds and asks.
    public static func assess(
        host: NormalizedHost, againstItemsIn items: [Item], sharedVaults: Set<UUID> = []
    ) -> PhishingAssessment {
        SiteIndex(items: items, sharedVaults: sharedVaults).assess(host)
    }

    /// Saved items' scopes by trust domain, prepared for comparison.
    ///
    /// A scope says "this host is this account's site" on the word of whoever wrote it. `sharedVaults` names the
    /// vaults accounts other than this one may write; every other item is the person's own. A match among the
    /// person's own items is `recognized`, as ever. A match only in a shared vault recognises the host for that
    /// vault and no further: the host is still compared with the scopes of every vault that does not match it, and
    /// if it resembles one of those the answer is `suspicious`, naming it. So a member who scopes an item to
    /// `amaz0n.com` cannot silence the warning about the `amazon.com` the person saved themselves. The signals that
    /// name no saved site (a label that mixes scripts, punycode that did not decode) stand too: such a host cannot
    /// be verified by eye, and only the person's own scope for it says they have looked.
    public struct SiteIndex: Sendable {
        let own: ScopeIndex
        /// Each shared vault's scopes, in a fixed order, with the vault's ID.
        let shared: [ScopeIndex]
        let sharedIDs: [UUID]
        let everything: ScopeIndex

        public init(items: [Item], sharedVaults: Set<UUID>) {
            var ownScopes: [ServiceScope] = []
            var sharedScopes: [UUID: [ServiceScope]] = [:]
            for item in items {
                if sharedVaults.contains(item.vaultID) {
                    sharedScopes[item.vaultID, default: []].append(contentsOf: item.scopes)
                } else {
                    ownScopes.append(contentsOf: item.scopes)
                }
            }
            let own = ScopeIndex(ownScopes)
            let order = sharedScopes.keys.sorted { $0.uuidString < $1.uuidString }
            let shared = order.map { ScopeIndex(sharedScopes[$0] ?? [], inSharedVault: true) }
            self.own = own
            self.shared = shared
            sharedIDs = order
            everything = ScopeIndex(entries: own.entries + shared.flatMap(\.entries))
        }

        /// How many saved scopes one assessment may compare a host with.
        public var count: Int { everything.count }

        /// The gate's assessment of a page's host. A match in a shared vault recognises it for that vault's items,
        /// and the host is compared with everything outside the vaults that recognise it: within one shared vault a
        /// member who can add a look-alike could as well edit the item it resembles, so only a host that cannot be
        /// read is still refused there.
        public func assess(_ host: NormalizedHost) -> PhishingAssessment {
            if own.matches(host) { return .recognized }
            let recognising = shared.map { $0.matches(host) }
            guard recognising.contains(true) else { return everything.assess(host) }
            // Compared with everything outside the vaults that recognise it.
            var others = own.entries
            for (index, vault) in shared.enumerated() where !recognising[index] {
                others.append(contentsOf: vault.entries)
            }
            let assessment = ScopeIndex(entries: others).assess(host)
            return assessment.isSuspicious ? assessment : .recognized
        }

        /// The assessment of `host` about to be added to an item of `vault`, by the person (review finding Z76). Only
        /// the person's own vaults, and `vault` itself if it is shared, may recognise it: a match in another shared
        /// vault is a member's word about that vault's items, not about this one's (`nil`: no shared vault vouches).
        /// And where only shared vaults match, the host is compared with every saved scope that does not itself
        /// match it, in whichever vault: the person adding a member's `аmazon.com` to the household's own Amazon item
        /// is asked, as they would be anywhere else. This is the person's own write, so the gate's allowance for one
        /// shared vault does not apply.
        public func assess(_ host: NormalizedHost, forItemIn vault: UUID?) -> PhishingAssessment {
            if own.matches(host) { return .recognized }
            let recognising = shared.map { $0.matches(host) }
            guard recognising.contains(true) else { return everything.assess(host) }
            let others = everything.entries.filter { ScopeMatcher.match($0.scope, host: host) == nil }
            let assessment = ScopeIndex(entries: others).assess(host)
            if assessment.isSuspicious { return assessment }
            let vouched = zip(sharedIDs, recognising).contains { $0 == vault && $1 }
            return vouched ? .recognized : assessment
        }
    }

    /// Counts the saved scopes prepared for comparison while a test counts: what shows that a request with many names
    /// prepares them once, counted rather than timed. Nothing in a release build.
    enum PreparationMeter {
        @TaskLocal static var current: AsyncStream<Int>.Continuation?

        static func note(_ scopes: Int) {
            #if DEBUG
                current?.yield(scopes)
            #endif
        }

        static func counting(_ body: () async throws -> Void) async rethrows -> Int {
            let (counts, continuation) = AsyncStream<Int>.makeStream(bufferingPolicy: .unbounded)
            try await $current.withValue(continuation) { try await body() }
            continuation.finish()
            return await counts.reduce(0, +)
        }
    }

    /// `true` when any single label draws letters from more than one writing system.
    ///
    /// The test is per-label, as in UTS #39. Checking the whole host would flag every real
    /// internationalised domain, because the top-level label is Latin even when the name is not
    /// (`\u{0430}\u{043C}\u{0430}\u{0437}\u{043E}\u{043D}.com`). A label that mixes Cyrillic and
    /// Latin, however, is the homograph attack itself.
    static func isMixedScript(_ host: String) -> Bool {
        for label in host.split(separator: ".") {
            var scripts = Set<Script>()
            for scalar in label.unicodeScalars {
                if let script = Script(scalar), script != .common {
                    scripts.insert(script)
                }
            }
            if scripts.count > 1 { return true }
        }
        return false
    }

    enum Script: Hashable {
        case common
        case latin
        case greek
        case cyrillic
        case armenian
        case hebrew
        case arabic
        case han
        case kana
        case hangul
        case other

        init?(_ scalar: Unicode.Scalar) {
            let value = scalar.value
            switch value {
            case 0x30...0x39, 0x2D, 0x2E, 0x5F:
                self = .common
            case 0x41...0x5A, 0x61...0x7A, 0x00C0...0x024F, 0x1E00...0x1EFF:
                self = .latin
            case 0x0370...0x03FF, 0x1F00...0x1FFF:
                self = .greek
            case 0x0400...0x052F, 0x2DE0...0x2DFF, 0xA640...0xA69F:
                self = .cyrillic
            case 0x0530...0x058F:
                self = .armenian
            case 0x0590...0x05FF:
                self = .hebrew
            case 0x0600...0x06FF, 0x0750...0x077F:
                self = .arabic
            case 0x3400...0x4DBF, 0x4E00...0x9FFF, 0xF900...0xFAFF:
                self = .han
            case 0x3040...0x30FF, 0x31F0...0x31FF:
                self = .kana
            case 0x1100...0x11FF, 0xAC00...0xD7AF:
                self = .hangul
            default:
                self = .other
            }
        }
    }

    /// Levenshtein distance, abandoned once it exceeds `limit` (returns `limit + 1`).
    static func editDistance(_ lhs: String, _ rhs: String, limit: Int) -> Int {
        let a = Array(lhs)
        let b = Array(rhs)
        if abs(a.count - b.count) > limit { return limit + 1 }
        if a.isEmpty { return b.count }
        if b.isEmpty { return a.count }

        var previous = Array(0...b.count)
        var current = [Int](repeating: 0, count: b.count + 1)
        for i in 1...a.count {
            current[0] = i
            var rowMinimum = current[0]
            for j in 1...b.count {
                let substitution = previous[j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1)
                current[j] = min(previous[j] + 1, current[j - 1] + 1, substitution)
                rowMinimum = min(rowMinimum, current[j])
            }
            if rowMinimum > limit { return limit + 1 }
            swap(&previous, &current)
        }
        return previous[b.count]
    }
}
