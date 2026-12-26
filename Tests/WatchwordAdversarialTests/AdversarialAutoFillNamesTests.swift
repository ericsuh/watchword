import Foundation
import Testing
import WatchwordModel
import WatchwordTestSupport

@testable import WatchwordAutoFill
@testable import WatchwordMatching

// Requests that name several sites (docs/02-architecture.md §9.2, "The names of a request"): what a name given beside
// the page may add, which is nothing the page itself is refused. Every case is asked through the list, the choice of a
// password, a one-time code and text, which must agree.
extension AdversarialAutoFillRequestTests {
    /// A login with a password, a code and text to ask for.
    static func login(_ title: String, _ scopes: ServiceScope..., archived: Bool = false) -> Item {
        login(title, scopes: scopes, archived: archived)
    }

    static func login(_ title: String, scopes: [ServiceScope], archived: Bool = false) -> Item {
        var item = Item(
            vaultID: Fixtures.vaultID, title: title, scopes: scopes,
            fields: [
                Field(kind: .username, label: "Username", value: title),
                Field(kind: .password, label: "Password", value: "password of \(title)"),
                Fixtures.totp("totp-secret-of-\(title)"),
            ], version: 1)
        item.archived = archived
        return item
    }

    /// The titles offered to `identifiers`. Every item is chosen, listed or not, through every request that takes a
    /// choice, and what they release has to be what the three lists show.
    static func offered(_ items: [Item], to identifiers: [ServiceIdentifier]) async -> Set<String> {
        let model = AutoFillHarness(items: items).model
        let names = identifiers.map(\.identifier)
        var released = Set<String>()
        for item in items {
            let password = await model.password(
                for: PasswordChoice(itemID: item.id, userName: item.title), identifiers: identifiers)
            let code = await model.oneTimeCode(
                for: FieldChoice(itemID: item.id, fieldID: item.fields[2].id), identifiers: identifiers)
            let text = await model.textToInsert(
                for: TextChoice(itemID: item.id, fieldID: item.fields[1].id), identifiers: identifiers)
            let answers = [password.refusal == nil, code.refusal == nil, text.refusal == nil]
            #expect(Set(answers).count == 1, "\(item.title) on \(names): \(answers)")
            if answers.contains(true) { released.insert(item.title) }
        }
        var lists = [Set<String>(), [], []]
        if case .list(let list) = await model.credentialList(for: identifiers) {
            lists[0] = Set(list.passwords.map(\.title))
        }
        if case .list(let list) = await model.oneTimeCodeList(for: identifiers) {
            lists[1] = Set(list.map(\.title))
        }
        if case .list(let list) = await model.textInsertionList(for: identifiers) {
            lists[2] = Set(list.items.map(\.title))
        }
        #expect(lists == [released, released, released], "\(names)")
        return released
    }

    static let retail = login("Retail", ServiceScope(host: "amazon.com"))
    static let console = login("Console", ServiceScope(host: "signin.aws.amazon.com"))
    static let exact = login("Exact", ServiceScope(host: "example.com", includeSubdomains: false))
    static let allButMobile = login(
        "All but mobile", ServiceScope(host: "example.com", excludedHosts: ["m.example.com"]))
    static let card = login("Card", ServiceScope(host: "library.example.org"))

    /// Threat: a page (A5) on a host the person kept a login off, or on the console where the retail login is shadowed,
    /// is named together with a broader domain the login is for. Whatever the page alone is refused stays refused.
    @Test("a broader name beside the page brings nothing back, wherever it stands")
    func broaderNameBesideThePage() async {
        let console = Fixtures.url("https://signin.aws.amazon.com/")
        let mobile = Fixtures.url("https://m.example.com/")
        let cases: [([Item], ServiceIdentifier, String, Set<String>)] = [
            ([Self.retail, Self.console], console, "amazon.com", ["Console"]),
            ([Self.exact], mobile, "example.com", []),
            ([Self.allButMobile], mobile, "example.com", []),
            // Another site than the page's, or a name below it, is not the page either.
            ([Self.retail, Self.card], Fixtures.url("https://amazon.com/"), "library.example.org", ["Retail"]),
            ([Self.retail, Self.console], Fixtures.url("https://amazon.com/"), "signin.aws.amazon.com", ["Retail"]),
            ([Self.card], Fixtures.url("https://evil.example/"), "library.example.org", []),
        ]
        for (items, page, domain, expected) in cases {
            for names in [[page, Fixtures.domain(domain)], [Fixtures.domain(domain), page], [page]] {
                #expect(await Self.offered(items, to: names) == expected, "\(names.map(\.identifier))")
            }
        }
    }

    /// Threat: the same from an app (A6), which is named by its domains alone. The more specific come first, so a
    /// parent after its subdomain adds nothing; a parent before it is a site of its own.
    @Test("among an app's domains a parent after its subdomain adds nothing, and none brings back what another refuses")
    func domainsOfAnApp() async {
        func domains(_ hosts: String...) -> [ServiceIdentifier] { hosts.map(Fixtures.domain) }
        let sites = [Self.retail, Self.console]
        #expect(await Self.offered(sites, to: domains("signin.aws.amazon.com", "amazon.com")) == ["Console"])
        #expect(await Self.offered(sites, to: domains("amazon.com", "signin.aws.amazon.com")) == ["Console"])
        #expect(await Self.offered([Self.exact], to: domains("m.example.com", "example.com")) == [])
        #expect(await Self.offered([Self.exact], to: domains("example.com", "m.example.com")) == ["Exact"])
        #expect(await Self.offered([Self.exact], to: domains("www.example.com", "example.com")) == [])
        #expect(await Self.offered([Self.allButMobile], to: domains("m.example.com", "example.com")) == [])
        #expect(await Self.offered([Self.allButMobile], to: domains("example.com", "m.example.com")) == [])
        #expect(await Self.offered([Self.allButMobile], to: domains("example.com", "www.example.com")) != [])
        // Two sites of one app: each offers its own, and an exclusion or another login on one counts on both.
        #expect(
            await Self.offered([Self.retail, Self.card], to: domains("amazon.com", "library.example.org")).count == 2)
        let both = Self.login(
            "Both", ServiceScope(host: "amazon.com"),
            ServiceScope(host: "example.com", excludedHosts: ["m.example.com"]))
        #expect(await Self.offered([both], to: domains("amazon.com", "m.example.com")) == [])
        #expect(await Self.offered([both], to: domains("m.example.com", "amazon.com")) == [])
        #expect(await Self.offered([both], to: domains("amazon.com", "example.com")) == ["Both"])
        // An archived login still shadows, on every name.
        let archived = Self.login("Console", ServiceScope(host: "signin.aws.amazon.com"), archived: true)
        #expect(await Self.offered([Self.retail, archived], to: domains("amazon.com", "signin.aws.amazon.com")) == [])
    }

    /// Threat: a page read and changed on the network (A5) is `http`, and a domain given beside it carries no scheme to
    /// refuse (PRD F6.9).
    @Test("one name loaded over http refuses the whole request")
    func insecureBesideADomain() async {
        for insecure in ["http://amazon.com/", "http://other.example/", "HTTP://amazon.com:8080/x"] {
            for rest in [Fixtures.domain("amazon.com"), Fixtures.url("https://amazon.com/")] {
                for names in [[Fixtures.url(insecure), rest], [rest, Fixtures.url(insecure)]] {
                    #expect(await Self.offered([Self.retail], to: names) == [])
                    let model = AutoFillHarness(items: [Self.retail]).model
                    let outcome = await model.credentialList(for: names)
                    guard case .refused(.gate(.insecurePage)) = outcome else {
                        Issue.record("\(names.map(\.identifier)): \(outcome)")
                        continue
                    }
                }
            }
        }
    }

    /// Threat: a look-alike (A5) named beside a site the person has a login for would hide its own warning, and show a
    /// list in its place.
    @Test("a look-alike among the names warns, whatever is saved for another")
    func lookAlikeBesideASavedSite() async {
        let saved = Fixtures.domain("library.example.org")
        let items = [Self.retail, Self.card]
        for lookAlike in [Fixtures.url("https://amaz0n.com/"), Fixtures.domain("amaz0n.com")] {
            for names in [[lookAlike, saved], [saved, lookAlike]] {
                #expect(await Self.offered(items, to: names) == [])
                let outcome = await AutoFillHarness(items: items).model.credentialList(for: names)
                guard case .warning(let warning) = outcome else {
                    Issue.record("\(names.map(\.identifier)): \(outcome)")
                    continue
                }
                #expect(warning.host == "amaz0n.com")
            }
        }
        // The page beside the site it imitates is no less an imitation; the app of that very site is none.
        let real = Fixtures.domain("amazon.com")
        #expect(await Self.offered(items, to: [real, Fixtures.url("https://amaz0n.com/")]) == [])
        #expect(await Self.offered(items, to: [real, Fixtures.domain("amazon-corp.com")]) == ["Retail"])
        #expect(
            await Self.offered([Self.exact], to: ["example.com", "www.example.com"].map(Fixtures.domain)) == ["Exact"])
        // A name that resembles nothing saved, but cannot be read by eye, has no such answer.
        let unreadable = Fixtures.domain("\u{441}lu\u{44C}.test")
        #expect(await Self.offered(items, to: [unreadable]) == [])
        #expect(await Self.offered(items, to: [real, unreadable]) == [])
    }

    /// The warning in place of the credential list, `nil` where there is none.
    static func warning(
        _ items: [Item], on names: [ServiceIdentifier], sharedVaults: [UUID: String] = [:]
    ) async -> LookAlikeWarning? {
        let outcome = await AutoFillHarness(items: items, sharedVaults: sharedVaults).model.credentialList(for: names)
        if case .warning(let warning) = outcome { return warning }
        return nil
    }

    /// Threat: an app (A6) names the site it imitates beside its own domain, and is answered for by it. Only a name out
    /// of position may be: that is how a firm's second domain looks. No firm's second domain is a misspelling of its
    /// first, or cannot be read.
    @Test(
        "a misspelt, confusable or unreadable name warns, whatever is named beside it",
        arguments: [
            "amaz0n.com", "arnazon.com", "\u{430}mazon.com", "xn--mazon-3ve.com", "amazom.com", "amazonn.net",
            "www.amaz0n.com", "amaz0n.net", "amaz0n-corp.com",
            // The saved name out of position as well.
            "amazon.amazom.com", "amazon.xn--mazon-3ve.com", "amazon.\u{430}mazon.test", "amazon-corp.\u{441}lub.test",
            "amazon-corp.xn--mazon-1nf.com",
        ])
    func noNameAnswersForAnImitation(_ imitation: String) async {
        let real = [["amazon.com"], ["x.amazon.com"], ["amazon.com", "signin.aws.amazon.com"]]
        for site in real.map({ $0.map(Fixtures.domain) }) {
            for names in [[Fixtures.domain(imitation)] + site, site + [Fixtures.domain(imitation)]] {
                #expect(await Self.offered([Self.retail, Self.console], to: names) == [])
                let warning = await Self.warning([Self.retail, Self.console], on: names)
                #expect(warning != nil, "\(names.map(\.identifier))")
                #expect(warning?.host == (try? HostNormalizer.normalize(Fixtures.domain(imitation)).value))
            }
        }
    }

    /// Threat: the exception for a name out of position (A6), stretched to a site the app does not name. A name answers
    /// for its own site, above and below it, and for the other sites of the person's logins that it offers.
    @Test("a saved name out of position is answered for by each site it resembles, and by nothing less")
    func answeredNames() async {
        func domains(_ hosts: String...) -> [ServiceIdentifier] { hosts.map(Fixtures.domain) }
        // Two sites resembled, one of them named.
        let bank = Self.login("Bank", ServiceScope(host: "firstbank.com"))
        let two = [Self.retail, bank]
        #expect(await Self.offered(two, to: domains("amazon.com", "amazon-firstbank.net")) == [])
        #expect(await Self.offered(two, to: domains("firstbank.com", "amazon-firstbank.net")) == [])
        #expect(
            await Self.offered(two, to: domains("amazon.com", "amazon-firstbank.net", "firstbank.com"))
                == ["Retail", "Bank"])
        // `amazon-corp.com` resembles the console too, which is below the name that answers, or above it.
        #expect(
            await Self.offered([Self.retail, Self.console], to: domains("amazon.com", "amazon-corp.com")) == ["Retail"])
        #expect(await Self.offered([Self.retail], to: domains("www.amazon.com", "amazon-corp.com")) == ["Retail"])
        // A name nothing is saved for answers for nothing, a page below an exact login's site included.
        for (item, names, lookAlike) in [
            (Self.console, domains("amazon.com", "amazon-corp.com"), "amazon-corp.com"),
            (Self.exact, domains("www.example.com", "example-login.net"), "example-login.net"),
        ] {
            #expect(await Self.offered([item], to: names) == [])
            #expect(await Self.warning([item], on: names)?.host == lookAlike)
        }
        // A tenant of a hosting site is not its operator, nor the operator its tenant.
        let host = Self.login("Host", ServiceScope(host: "zendesk.com", includeSubdomains: false))
        let tenant = Self.login("Tenant", ServiceScope(host: "garden.zendesk.com", includeSubdomains: false))
        for names in [
            domains("garden.zendesk.com", "zendesk-login.net"), domains("zendesk.com", "garden.zendesk.com.test"),
        ] {
            #expect(await Self.offered([host, tenant], to: names) == [])
            #expect(await Self.warning([host, tenant], on: names)?.host == names[1].identifier)
        }
        #expect(
            await Self.offered([host, tenant], to: domains("zendesk.com", "zendesk-login.net")) == ["Host"])

        // One login for two sites of a firm: naming one is naming the firm.
        let scopes = [ServiceScope(host: "amazon.com"), ServiceScope(host: "amazon.co.uk")]
        let both = Self.login("Both", scopes: scopes)
        #expect(await Self.offered([both], to: domains("amazon.com", "amazon-corp.com")) == ["Both"])
        #expect(await Self.offered([both], to: domains("amazon-corp.com", "amazon.co.uk")) == ["Both"])
        #expect(await Self.offered([both], to: domains("amazon.com", "amaz0n.com")) == [])
        // Not a login that is not offered itself.
        let archived = Self.login("Archived", scopes: scopes, archived: true)
        #expect(await Self.offered([archived, Self.retail], to: domains("amazon.com", "amazon-corp.com")) == [])
    }

    /// Threat: a member of a shared vault (A4) scopes an item to their app's domain and to the person's bank, so that
    /// the app may name a look-alike of the bank without a warning (review finding Z60).
    @Test("a shared vault's item answers for no other site")
    func sharedItemAnswersForNoOtherSite() async {
        var planted = Self.login(
            "Planted", ServiceScope(host: "library.example.org"), ServiceScope(host: "firstbank.com"))
        planted.vaultID = Fixtures.sharedVaultID
        let bank = Self.login("Bank", ServiceScope(host: "firstbank.com"))
        let shared = [Fixtures.sharedVaultID: Fixtures.sharedVaultName]
        let names = ["library.example.org", "firstbank-login.net"].map(Fixtures.domain)
        #expect(await Self.warning([planted, bank], on: names, sharedVaults: shared)?.host == "firstbank-login.net")
        #expect(await Self.warning([planted, bank], on: [names[0]], sharedVaults: shared) == nil)
        // Its own site is another matter: a page of the bank is one, whoever saved the bank.
        planted.scopes = [ServiceScope(host: "firstbank.com")]
        let bankApp = ["www.firstbank.com", "firstbank-login.net"].map(Fixtures.domain)
        #expect(await Self.warning([planted], on: bankApp, sharedVaults: shared) == nil)
    }

    /// Threat: with several names to choose from, the warning is about one that did no harm, and the person takes the
    /// look-alike (A5, A6) for the site.
    @Test("the warning names the look-alike that refused the request")
    func warningNamesWhatRefused() async {
        let names = ["amazon.com", "amazon-corp.com", "amaz0n.com"].map(Fixtures.domain)
        #expect(await Self.warning([Self.retail], on: names)?.host == "amaz0n.com")
        // One that names no saved site is no less the reason, with another beside it that does.
        let unreadable = "\u{441}lu\u{44C}.test"
        for others in [["amazon.com", "amazon-corp.com"], ["amazon-corp.com"]] {
            let names = ([unreadable] + others).map(Fixtures.domain)
            let warning = await Self.warning([Self.retail], on: names)
            #expect(warning?.host == (try? HostNormalizer.normalize(names[0]).value))
            #expect(warning?.impersonating == [])
        }
    }

    /// Threat: a page read and changed on the network (A5) also wants a passkey, and gets the list the passwords were
    /// refused (PRD F6.9).
    @Test("a page over http is offered no passkey either")
    func insecurePageAndAPasskey() async {
        var item = Self.retail
        item.fields.append(Fixtures.passkey(relyingParty: "amazon.com", seed: 7))
        let model = AutoFillHarness(items: [item]).model
        let request = PasskeyAssertionRequest(relyingPartyID: "amazon.com", clientDataHash: Fixtures.clientDataHash())
        for scheme in ["https", "http"] {
            let page = Fixtures.url("\(scheme)://amazon.com/")
            let outcome = await model.credentialList(for: [page, Fixtures.domain("amazon.com")], passkey: request)
            switch (scheme, outcome) {
            case ("https", .list(let list)): #expect(list.passkeys.count == 1)
            case ("http", .refused(.gate(.insecurePage))): break
            default: Issue.record("\(scheme): \(outcome)")
            }
        }
    }

    /// Threat: an app (A6) that names many domains holds the extension up, each name preparing every saved site again.
    /// Counted, not timed.
    @Test("the saved sites are prepared once for a request, however many names it has")
    func preparedOnce() async {
        var shared = Self.card
        shared.vaultID = Fixtures.sharedVaultID
        let items = [Self.retail, Self.console, Self.exact, shared]
        let model = AutoFillHarness(items: items, sharedVaults: [Fixtures.sharedVaultID: "Family"]).model
        let many = (1..<16).map { Fixtures.domain("host\($0).test") }
        for names in [[Fixtures.domain("amazon.com")], many, [Fixtures.domain("amazon.com")] + many] {
            for request in ["list", "choice"] {
                let count = await PhishingDetector.PreparationMeter.counting {
                    if request == "list" {
                        _ = await model.credentialList(for: names)
                    } else {
                        _ = await model.password(
                            for: PasswordChoice(itemID: Self.retail.id, userName: "Retail"), identifiers: names)
                    }
                }
                #expect(count == items.count, "\(request) of \(names.count) names")
            }
        }
    }

    /// Threat: a page whose address hides its host (A5) is dropped as unreadable, and the domain beside it counts in its
    /// place.
    @Test("a name that cannot be read refuses the broader one after it")
    func unreadableNames() async {
        let domain = Fixtures.domain("amazon.com")
        for text in ["https://amazon.com@evil.example/", "https://x.amazon%2Ecom/", "javascript:alert(1)", ""] {
            #expect(await Self.offered([Self.retail], to: [Fixtures.url(text), domain]) == [])
            #expect(await Self.offered([Self.retail], to: [domain, Fixtures.url(text)]) == [])
            #expect(await Self.offered([Self.retail], to: [Fixtures.domain("x/" + text), domain]) == [])
        }
        // Behind everything that was read there is nothing it could have been more specific than.
        #expect(await Self.offered([Self.retail], to: [domain, Fixtures.domain("")]) == ["Retail"])
        #expect(await Self.offered([Self.retail], to: [domain, Fixtures.domain(""), domain]) == [])
    }

    /// Threat: a request with more names than are read (A6) hides the one that refuses behind the bound.
    @Test("a request with too many names is refused, not cut short")
    func tooManyNames() async {
        let names = [Fixtures.domain("amazon.com")] + (1..<64).map { Fixtures.domain("host\($0).example.net") }
        let one = [Fixtures.domain("one.example.net")]
        #expect(await Self.offered([Self.retail], to: names) == ["Retail"])
        #expect(await Self.offered([Self.retail], to: names + one) == [])
        // What is not compared does not count: a repeat, a parent of a name before it, the domains beside a page.
        #expect(await Self.offered([Self.retail], to: names + names + [Fixtures.domain("example.net")]) == ["Retail"])
        #expect(
            await Self.offered([Self.retail], to: names + one + [Fixtures.url("https://amazon.com/")]) == ["Retail"])
    }

    /// Threat: any of the above, in a combination nobody thought of. What a request is offered follows from what each
    /// name alone is offered: with a URL, exactly the first URL's; with domains, no item that one of the names knows and
    /// refuses.
    @Test("no list of names is offered more than its page, or against any of its domains")
    func randomNames() async throws {
        var random = SeededGenerator(seed: TestEnvironment.seed(fallback: 0xA170))
        let hosts = [
            "amazon.com", "www.amazon.com", "aws.amazon.com", "signin.aws.amazon.com", "example.org",
            "library.example.org", "m.library.example.org",
        ]
        var several = 0
        for _ in 0..<TestEnvironment.iterations(standard: 250, long: 5000) {
            let items = (0..<Int.random(in: 1...4, using: &random)).map { number in
                let scopes = (0..<Int.random(in: 1...2, using: &random)).map { _ in
                    ServiceScope(
                        host: hosts.randomElement(using: &random)!,
                        includeSubdomains: Int.random(in: 0..<4, using: &random) > 0,
                        excludedHosts: Int.random(in: 0..<3, using: &random) == 0
                            ? [hosts.randomElement(using: &random)!] : [])
                }
                return Self.login(
                    "Login \(number)", scopes: scopes, archived: Int.random(in: 0..<6, using: &random) == 0)
            }
            let names = (0..<Int.random(in: 1...4, using: &random)).map { _ in
                let host =
                    Int.random(in: 0..<12, using: &random) == 0 ? "amaz0n.com" : hosts.randomElement(using: &random)!
                switch Int.random(in: 0..<24, using: &random) {
                case 0: return Fixtures.url("http://\(host)/")
                case 1...3: return Fixtures.url("https://\(host)/login")
                case 4: return Fixtures.domain("\(host)/")
                default: return Fixtures.domain(host)
                }
            }
            let offered = await Self.offered(items, to: names)
            let context = "\(names.map(\.identifier)) \(items.map(\.scopes))"

            if names.contains(where: { $0.identifier.hasPrefix("http:") }) {
                #expect(offered == [], "\(context)")
                continue
            }
            if let page = names.first(where: { $0.kind == .url }) {
                #expect(await offered == Self.offered(items, to: [page]), "\(context)")
                continue
            }
            let readable = names.filter { !$0.identifier.hasSuffix("/") }
            if names.first?.identifier.hasSuffix("/") == true {
                #expect(offered == [], "\(context)")
                continue
            }
            // The names that count: no later parent of an earlier one.
            var kept: [String] = []
            for host in readable.map(\.identifier)
            where !kept.contains(where: { $0 == host || $0.hasSuffix("." + host) }) {
                kept.append(host)
            }
            if kept.count > 1 { several += 1 }
            var allowed = Set<String>()
            var refused = Set<String>()
            for host in kept {
                let alone = await Self.offered(items, to: [Fixtures.domain(host)])
                allowed.formUnion(alone)
                for item in items where !alone.contains(item.title) {
                    let isKnown = item.scopes.contains {
                        host == $0.host || ($0.includeSubdomains && host.hasSuffix("." + $0.host))
                    }
                    if isKnown { refused.insert(item.title) }
                }
            }
            #expect(offered.isSubset(of: allowed.subtracting(refused)), "\(context)")
            if !kept.contains("amaz0n.com"), readable.count == names.count, offered != allowed.subtracting(refused) {
                // Nothing else holds an item back, but a name that resembles a site saved for some other host.
                let model = AutoFillHarness(items: items).model
                guard case .warning = await model.credentialList(for: names) else {
                    Issue.record("\(offered), not \(allowed.subtracting(refused)): \(context)")
                    continue
                }
            }
        }
        #expect(several > 20)
    }
}
