import Foundation
import WatchwordModel

/// The result of matching one scope against a requested host.
public struct ScopeMatch: Sendable, Hashable {
    public let scope: ServiceScope
    /// Higher is more specific. Exact host: `2 × labels + 1`; subdomain match: `2 × labels`.
    public let specificity: Int
    public let isExact: Bool
}

public enum ScopeMatcher {
    /// Returns a match if `host` falls inside `scope`, honouring exclusions.
    ///
    /// Takes a `NormalizedHost` so that an un-normalised, attacker-influenced string cannot reach
    /// the comparison (PRD SEC6).
    public static func match(_ scope: ServiceScope, host: NormalizedHost) -> ScopeMatch? {
        let host = host.value
        guard !host.isEmpty, !scope.host.isEmpty else { return nil }

        if isExcluded(host, by: scope) { return nil }

        if host == scope.host {
            return ScopeMatch(scope: scope, specificity: 2 * scope.labelCount + 1, isExact: true)
        }
        // An IP address has no subdomains: an IPv6 literal may end in a dotted quad, which is not a name below a
        // scope (review finding Z64).
        if scope.includeSubdomains, !host.contains(":"), host.hasSuffix("." + scope.host) {
            return ScopeMatch(scope: scope, specificity: 2 * scope.labelCount, isExact: false)
        }
        return nil
    }

    /// Whether an item with `scopes` is kept off `host` by an exclusion: a scope covers the host, all but the
    /// exclusion, and no other matches it. An item with no scope for the host is not excluded from it.
    public static func isExcluded(_ host: NormalizedHost, from scopes: [ServiceScope]) -> Bool {
        var isCovered = false
        for scope in scopes {
            if match(scope, host: host) != nil { return false }
            guard isExcluded(host.value, by: scope) else { continue }
            var unlimited = scope
            unlimited.excludedHosts = []
            if match(unlimited, host: host) != nil { isCovered = true }
        }
        return isCovered
    }

    /// Whether `scope` covers the host it is on, as every scope does but one that excludes that host, or a parent of
    /// it: such a scope matches nothing. Asked of the scope alone, so that no identifier from outside is compared here,
    /// and without normalising the host a second time, which a few punycode hosts do not survive.
    public static func coversItsOwnHost(_ scope: ServiceScope) -> Bool {
        !scope.host.isEmpty && !isExcluded(scope.host, by: scope)
    }

    static func isExcluded(_ host: String, by scope: ServiceScope) -> Bool {
        for excluded in scope.excludedHosts where !excluded.isEmpty {
            if host == excluded || host.hasSuffix("." + excluded) {
                return true
            }
        }
        return false
    }
}
