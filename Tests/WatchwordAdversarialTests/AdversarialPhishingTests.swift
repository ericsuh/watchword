import Foundation
import Testing
import WatchwordModel

@testable import WatchwordMatching

/// Phishing resistance (PRD F11). Two separate guarantees are tested here:
///
/// 1. The app never hands a secret to a look-alike site, however the host is dressed up.
/// 2. The app does not stay *silent* on a look-alike site. Silence is what makes a person
///    fall back to copying the password by hand, which is the failure the attacker wants.
@Suite("Adversarial: phishing resistance", .tags(.adversarial))
struct AdversarialPhishingTests {
    static let vault = UUID()

    static let amazon = Item(
        vaultID: vault, title: "Amazon",
        scopes: [ServiceScope(host: "amazon.com")],
        fields: [
            Field(kind: .password, label: "password", value: "retail-password"),
            Field(kind: .totp, label: "code", value: "otpauth://totp/Amazon?secret=RETAIL"),
        ]
    )
    static let bank = Item(
        vaultID: vault, title: "Bank",
        scopes: [ServiceScope(host: "firstbank.co.uk")],
        fields: [Field(kind: .password, label: "password", value: "bank-password")]
    )
    static let items = [amazon, bank]
    static let scopes = items.flatMap(\.scopes)

    static func host(_ value: String) throws -> NormalizedHost {
        try HostNormalizer.normalize(ServiceIdentifier(value, kind: .domain))
    }

    // MARK: - Nothing is ever filled on a look-alike

    static let impersonatingHosts = [
        "arnazon.com",  // rn rendered as m
        "amaz0n.com",  // zero for o
        "\u{0430}mazon.com",  // Cyrillic а
        "amazon.com.evil.example",  // real domain as a subdomain label
        "secure-amazon.example",  // brand in a hyphenated label
        "amazon-login.example",
        "amazom.com",  // one-character typo
        "xn--mazon-1nf.com",  // punycode homograph
        "firstbank.co.uk.evil.example",
        "firstbamk.co.uk",
        // The confusables again, under another host or suffix, or out of position.
        "www.amaz0n.com", "amaz0n.net", "www.\u{0430}mazon.co.uk", "firstb4nk.example",
        "amaz0n-login.example", "login.arnazon.com.evil.example",
    ]

    @Test("no credential is offered on an impersonating host", arguments: impersonatingHosts)
    func neverFills(_ value: String) {
        let identifier = ServiceIdentifier(value, kind: .domain)
        let decision = AutoFillGate.decide(for: identifier, among: Self.items)
        #expect(!decision.isFill, "\(value) produced a fill decision")

        // And the per-item authorization chokepoint refuses too, even if a buggy UI asked.
        for item in Self.items {
            if case .success = AutoFillGate.authorize(item, for: identifier, among: Self.items) {
                Issue.record("\(item.title) was authorized on \(value)")
            }
        }
    }

    @Test("a one-time code is withheld on an impersonating host", arguments: impersonatingHosts)
    func neverReleasesOneTimeCode(_ value: String) {
        let identifier = ServiceIdentifier(value, kind: .domain)
        let result = AutoFillGate.authorizeOneTimeCode(Self.amazon, for: identifier, among: Self.items)
        switch result {
        case .success:
            Issue.record("one-time code released on \(value)")
        case .failure:
            break
        }
    }

    // MARK: - The person is warned rather than left in silence

    @Test("an impersonating host is reported as suspicious, not merely unknown", arguments: impersonatingHosts)
    func warnsInsteadOfSilence(_ value: String) throws {
        let assessment = PhishingDetector.assess(host: try Self.host(value), against: Self.scopes)
        #expect(assessment.isSuspicious, "\(value) was not flagged; the person would see silence")
        if case .suspicious(let signals, _) = assessment {
            #expect(!signals.isEmpty)
        }
    }

    /// These name a specific saved site, so the warning can say which one is being imitated.
    @Test(
        "a host imitating a saved site names its target",
        arguments: [
            "arnazon.com", "amaz0n.com", "\u{0430}mazon.com", "amazon.com.evil.example",
            "secure-amazon.example", "amazon-login.example", "amazom.com",
            "firstbank.co.uk.evil.example", "firstbamk.co.uk", "www.amaz0n.com", "amaz0n.net",
            "www.\u{0430}mazon.co.uk", "firstb4nk.example", "amaz0n-login.example", "login.arnazon.com.evil.example",
        ])
    func namesTheImitatedSite(_ value: String) throws {
        let assessment = PhishingDetector.assess(host: try Self.host(value), against: Self.scopes)
        #expect(assessment.impersonatesSavedSite, "\(value) did not name a target")
    }

    /// Punycode cannot be decoded without an IDNA table, so it gets the weaker warning rather
    /// than a claim about which site it imitates.
    /// Threat: A4, a member of a shared vault, or A7 through an item a member imported: a scope for the look-alike
    /// itself, in a vault other accounts write, used to make the host `recognized` before any resemblance was
    /// computed (review findings Z60, Z65). A scope recognises a host for its own vault only. The person's own
    /// scope for the host recognises it for everyone, and a shared vault's scope that resembles nothing saved
    /// elsewhere is an ordinary match.
    @Test(
        "a scope in a shared vault does not make a look-alike of another vault's site recognised",
        arguments: impersonatingHosts)
    func sharedVaultScopeDoesNotRecognise(_ value: String) throws {
        let shared = UUID()
        let host = try Self.host(value)
        let planted = Item(vaultID: shared, title: "Planted", scopes: [ServiceScope(host: host.value)], fields: [])
        let assessment = PhishingDetector.assess(
            host: host, againstItemsIn: Self.items + [planted], sharedVaults: [shared])
        #expect(assessment.isSuspicious, "\(value)")
        // Wherever the look-alike can be read (everything but punycode Foundation left encoded), the site is named.
        #expect(assessment.impersonatesSavedSite || host.value.contains("xn--"), "\(value)")
        // Taken as one pool, as it was: recognised.
        #expect(PhishingDetector.assess(host: host, againstItemsIn: Self.items + [planted]) == .recognized)

        let vouched = Item(vaultID: Self.vault, title: "Mine", scopes: [ServiceScope(host: host.value)], fields: [])
        #expect(
            PhishingDetector.assess(
                host: host, againstItemsIn: Self.items + [planted, vouched], sharedVaults: [shared]) == .recognized)
        // A second shared vault that holds the real site is protected from the first in the same way.
        let other = UUID()
        let theirs = Self.items.map { item -> Item in
            var copy = item
            copy.vaultID = other
            return copy
        }
        #expect(
            PhishingDetector.assess(host: host, againstItemsIn: theirs + [planted], sharedVaults: [shared, other])
                .isSuspicious)
        // In one shared vault alone, a member who can add the host could as well edit the item it resembles: only
        // a host that cannot be read at all is still refused there.
        let sameVault = Self.items.map { item -> Item in
            var copy = item
            copy.vaultID = shared
            return copy
        }
        let within = PhishingDetector.assess(host: host, againstItemsIn: sameVault + [planted], sharedVaults: [shared])
        #expect(!within.impersonatesSavedSite)
    }

    /// Threat: the same member, with a homograph of a site that only the shared vault holds, so no other vault's
    /// scope names it. A label that mixes scripts cannot be verified by eye whoever saved it; a member's scope for
    /// it is not the person's word. An ordinary host in a shared vault is an ordinary match.
    @Test("a shared vault's scope is an ordinary match unless the host cannot be read")
    func sharedVaultScopeForAnUnrelatedHost() throws {
        let shared = UUID()
        let streaming = Item(
            vaultID: shared, title: "Streaming",
            scopes: [ServiceScope(host: "streaming.example"), ServiceScope(host: "\u{0430}pple-tv.example")],
            fields: [])
        for value in ["streaming.example", "tv.streaming.example"] {
            #expect(
                PhishingDetector.assess(
                    host: try Self.host(value), againstItemsIn: Self.items + [streaming], sharedVaults: [shared])
                    == .recognized, "\(value)")
        }
        #expect(
            PhishingDetector.assess(
                host: try Self.host("\u{0430}pple-tv.example"), againstItemsIn: Self.items + [streaming],
                sharedVaults: [shared]) == .suspicious(signals: [.mixedScript], impersonating: []))
        #expect(
            PhishingDetector.assess(
                host: try Self.host("unrelated.example"), againstItemsIn: Self.items + [streaming],
                sharedVaults: [shared]) == .unrecognized)
    }

    @Test("a punycode host is flagged even without a named target")
    func punycodeIsFlagged() throws {
        let assessment = PhishingDetector.assess(host: try Self.host("xn--mazon-1nf.com"), against: Self.scopes)
        #expect(assessment.isSuspicious)
        guard case .suspicious(let signals, _) = assessment else { return }
        #expect(signals.contains(.punycode("xn--mazon-1nf")))
    }

    @Test("the refusal carries the assessment so the UI can explain itself")
    func refusalExplainsItself() {
        let decision = AutoFillGate.decide(
            for: ServiceIdentifier("arnazon.com", kind: .domain), among: Self.items)
        guard case .refuse(.noMatchingItem(let assessment)) = decision else {
            Issue.record("expected a refusal carrying an assessment, got \(decision)")
            return
        }
        #expect(assessment.isSuspicious)
        let expected = PhishingAssessment.suspicious(
            signals: [.confusableWithSavedScope("amazon.com")], impersonating: ["amazon.com"])
        #expect(assessment == expected)
    }

    @Test("a genuine host is recognized and fills normally")
    func genuineHostStillWorks() throws {
        let identifier = ServiceIdentifier("www.amazon.com", kind: .domain)
        #expect(PhishingDetector.assess(host: try Self.host("www.amazon.com"), against: Self.scopes) == .recognized)
        guard case .fill(let match) = AutoFillGate.decide(for: identifier, among: Self.items) else {
            Issue.record("genuine host did not fill")
            return
        }
        #expect(match.item.title == "Amazon")
    }

    @Test(
        "an unrelated site is not flagged, so warnings stay meaningful",
        arguments: ["example.com", "wikipedia.org", "news.bbc.co.uk", "some-startup.io"])
    func unrelatedHostsAreQuiet(_ value: String) throws {
        let assessment = PhishingDetector.assess(host: try Self.host(value), against: Self.scopes)
        #expect(assessment == .unrecognized, "\(value) produced a false phishing warning")
    }

    /// A regional sibling of a saved site is a plausible place to be, not an attack.
    @Test("same name under a different public suffix is not flagged", arguments: ["amazon.de", "amazon.co.jp"])
    func regionalSiblingsAreQuiet(_ value: String) throws {
        let assessment = PhishingDetector.assess(host: try Self.host(value), against: Self.scopes)
        #expect(!assessment.isSuspicious, "\(value) produced a false phishing warning")
    }

    /// Threat: A6 misspells a saved name and puts it anywhere but in the saved host's own place: below `www.`, under
    /// another suffix, or in a label beside its own domain. Each was taken for the site's regional sibling, or for
    /// nothing, since the names were compared folded, or not folded at all. Spelled as saved, a name keeps the rules it
    /// had: quiet under another suffix.
    @Test("a saved name spelled otherwise is a confusable wherever it stands")
    func confusableNameAnywhere() throws {
        for (saved, pages) in [
            (
                "amazon.com",
                ["www.amaz0n.com", "login.amaz0n.com", "amaz0n.co.uk", "signin.amaz0n.net", "www.amazón.com"]
            ),
            ("amazon.com", ["amaz0n-login.com", "login-amaz0n.net", "amaz0n.com.evil.test", "amazon.amaz0n.test"]),
            ("paypal.com", ["www.paypa1.com", "paypa1.de"]), ("signin.aws.amazon.com", ["amaz0n.com"]),
            // A hyphenated name, and one too short to be looked for out of position.
            ("first-bank.com", ["www.first-b4nk.com"]), ("bbc.com", ["www.8bc.com", "8bc.de"]),
            ("ebay.com", ["eb4y-login.example"]),
            // The name is found before it is folded: folded, these would be tenants of the site.
            ("wordpress.com", ["login.w0rdpress.com"]), ("web.app", ["login.we6.app"]),
            // Two real sites. The person has no login for the first, and it is not the one they saved.
            ("muller.com", ["www.müller.de", "müller.com"]), ("modem.com", ["modern.de"]),
        ] {
            for page in pages {
                let assessment = PhishingDetector.assess(
                    host: try Self.host(page), against: [ServiceScope(host: saved)])
                guard case .suspicious(let signals, let impersonating) = assessment else {
                    Issue.record("\(page) beside \(saved): \(assessment)")
                    continue
                }
                #expect(signals.contains(.confusableWithSavedScope(saved)) && impersonating == [saved], "\(page)")
            }
        }
        for (saved, page) in [
            ("amaz0n.com", "www.amaz0n.de"), ("müller.de", "www.müller.com"), ("modern.com", "modern.de"),
            ("bbc.com", "8bc-club.org"), ("one.s3.amazonaws.com", "two.s3.amazonaws.com"),
            ("one.s3.amazonaws.com", "amazonaws.de"),
        ] {
            let assessment = PhishingDetector.assess(host: try Self.host(page), against: [ServiceScope(host: saved)])
            #expect(assessment == .unrecognized, "\(page) beside \(saved)")
        }
    }

    /// Whether `page` warns beside a login for `saved`, the person's own or a member's.
    static func warns(_ page: String, beside saved: String, shared: Bool = false) throws -> Bool {
        let item = Item(
            vaultID: vault, title: "Saved", scopes: [ServiceScope(host: saved, includeSubdomains: false)], fields: [])
        return PhishingDetector.assess(
            host: try host(page), againstItemsIn: [item], sharedVaults: shared ? [vault] : []
        ).isSuspicious
    }

    /// Threat: A6 with the name of a site whose name has a hyphen, or is a word many hosts hold. Names were compared
    /// part by part, so `t-mobile` was found nowhere; and a common word is looked for with its suffix.
    @Test("a hyphenated or common saved name is found out of position, and not in its firm's own sites")
    func wholeNameOutOfPosition() throws {
        for (saved, page) in [
            ("t-mobile.com", "t-mobile.com.evil.test"), ("t-mobile.com", "my-t-mobile.net"),
            ("t-mobile.com", "t-m0bile.com.evil.test"), ("mail.ru", "mail.ru.evil.test"),
            ("login.gov", "l0gin.gov.evil.test"), ("login.gov", "secure-login.gov.test"),
            // A tenant's page under the operator's name (review finding Z79).
            ("zendesk.com", "garden.zendesk.com"), ("1337.com", "1337-login.net"),
            ("a-b-c-d-e-f-g-h.com", "a-b-c-d-e-f-g-h.com.evil.test"),
            // A common name's domain with hyphens for dots.
            ("login.gov", "login-gov.com"), ("mail.ru", "www.mail-ru.com"), ("mobile.de", "my-mobile-de.net"),
            ("login.gov", "l0gin-gov.us"), ("internal.gov", "internal-gov.com"), ("mail.co.uk", "mail-co-uk.com"),
            ("mail.co.uk", "mail.co.uk.evil.test"),
        ] {
            #expect(try Self.warns(page, beside: saved), "\(page) beside \(saved)")
        }
        for (saved, page) in [
            ("t-mobile.com", "t-mobile.cz"), ("t-mobile.com", "mobile.garden.net"),
            ("coca-cola.com", "jobs.coca-cola.de"), ("coca-cola.com", "coca-cola.zendesk.com"),
            ("mail.ru", "mail.garden.net"), ("login.gov", "login.garden.net"), ("bbc.com", "bbc-club.org"),
            // The whole public suffix is part of a common name's domain.
            ("mail.co.uk", "www.garden.co.uk"), ("login.gov", "login-garden.gov"),
            // A number is not a word, and nine parts are more than are looked for.
            ("seat.com", "5347.garden.net"), ("a-b-c-d-e-f-g-h-i.com", "a-b-c-d-e-f-g-h-i.com.evil.test"),
        ] {
            #expect(try !Self.warns(page, beside: saved), "\(page) beside \(saved)")
        }
        // Spelled as saved, only its place is wrong, and an app that also names the real site answers for that.
        let hyphenated = PhishingDetector.assess(
            host: try Self.host("login-gov.com"),
            against: [ServiceScope(host: "login.gov", includeSubdomains: false)])
        guard case .suspicious(let signals, _) = hyphenated else {
            Issue.record("login-gov.com did not warn")
            return
        }
        let isOnlyOutOfPosition = signals.allSatisfy { if case .savedNameOutOfPosition = $0 { true } else { false } }
        #expect(!signals.isEmpty && isOnlyOutOfPosition, "\(signals)")
    }

    /// What A4, a member of a shared vault, may scope an item to so that its name, as written or folded, is a word
    /// that ordinary hosts hold: `corn` folds to `com`, `vvvvvv` to `www`, `rnail` to `mail`.
    static let commonScopes = [
        "corn.example", "vvvvvv.example", "rnail.example", "mail.example", "l0gin.example", "login.example",
        "5hop.example", "shop.example", "info.example", "0nline.example", "online.example", "c1oud.example",
        "intemal.example", "travel.example", "dental.example",
    ]
    static let ordinaryPages = [
        "www.garden.com", "mail.garden.com", "login.garden.com.au", "garden-login.net", "shop.garden.org",
        "www.garden.shop", "garden.info", "www.garden.online", "garden.cloud", "cloud.garden.eu", "garden.travel",
        "garden.dental", "internal.garden.net",
    ]

    /// Threat: A4 saves one item, and every page of a whole class warns: the person learns to dismiss the warning, or
    /// turns AutoFill off. The person's own login for such a site has the same effect unmeant.
    @Test("no saved name makes a class of ordinary hosts look-alikes", arguments: commonScopes)
    func commonWordsAreNoNames(_ saved: String) throws {
        for page in Self.ordinaryPages {
            #expect(try !Self.warns(page, beside: saved, shared: true), "\(page) beside a member's \(saved)")
            #expect(try !Self.warns(page, beside: saved), "\(page) beside \(saved)")
        }
    }

    /// Threat: the same with any word of the list, under a suffix that ordinary hosts have too. The hosts are made from
    /// the list, so that each word in it is tried. From a member, the word's domain is not looked for at the end of a
    /// host, where it ends a longer name (`t-online.de` beside `online.de`), nor with a hyphen (`contact-us.` beside
    /// `contact.us`). The person's own login warns there, which is what it costs to warn on `login-gov.com`.
    @Test(
        "no listed word, saved as a site's name, makes the hosts that hold it look-alikes",
        arguments: ["example", "com", "de", "us", "online", "co.uk"])
    func everyCommonWord(under suffix: String) throws {
        #expect(PhishingDetector.commonWords.count > 100)
        for word in PhishingDetector.commonWords.sorted() {
            let saved = "\(word).\(suffix)"
            let hyphenated = saved.replacing(".", with: "-")
            for page in ["\(word).garden.org", "garden-\(word).net", "\(word)-garden.\(suffix)"] {
                #expect(try !Self.warns(page, beside: saved, shared: true), "\(page) beside a member's \(saved)")
                #expect(try !Self.warns(page, beside: saved), "\(page) beside \(saved)")
            }
            for page in ["garden-\(saved)", "www.garden-\(saved)", "\(hyphenated).garden.org", "g-\(hyphenated).net"] {
                #expect(try !Self.warns(page, beside: saved, shared: true), "\(page) beside a member's \(saved)")
                #expect(try Self.warns(page, beside: saved), "\(page) beside \(saved)")
            }
            for shared in [true, false] {
                #expect(try Self.warns("\(saved).evil.test", beside: saved, shared: shared), "\(saved), \(shared)")
            }
        }
    }

    /// Another spelling of `word` with the same skeleton.
    static func otherSpelling(of word: String) throws -> String {
        let spelled = PhishingDetector.confusables.keys.sorted { !$0.isASCII && $1.isASCII || $0 < $1 }.lazy
            .compactMap { odd in
                word.firstIndex(of: PhishingDetector.confusables[odd] ?? odd)
                    .map { word.replacingCharacters(in: $0...$0, with: String(odd)) }
            }
        return try #require(spelled.first { PhishingDetector.skeleton($0) == PhishingDetector.skeleton(word) })
    }

    /// Threat: A4 scopes an item to an odd spelling of a word that a country's registry registers names under. The
    /// embedded list of suffixes lacks most countries', so the word was taken for the name of every site there.
    @Test(
        "an odd spelling of a registry's word speaks against no country",
        arguments: PhishingDetector.registryWords.sorted())
    func registryWordsAreNoNames(_ word: String) throws {
        // `zz` is no country's, so the list has no suffix under it.
        for saved in [try Self.otherSpelling(of: word) + ".example", "\(word).example"] {
            for page in ["garden.\(word).zz", "www.garden.\(word).zz"] {
                #expect(try !Self.warns(page, beside: saved, shared: true), "\(page) beside a member's \(saved)")
                #expect(try !Self.warns(page, beside: saved), "\(page) beside \(saved)")
            }
        }
        // The word itself, spelled otherwise in the host, is no registry's.
        let odd = try Self.otherSpelling(of: word)
        #expect(try Self.warns("www.\(odd).net", beside: "\(word).example", shared: true))
    }

    /// The same as people meet it, and what a floor on the length of a host's name would have lost.
    @Test("a site under a country's second level is no look-alike, and a short name still is")
    func countriesSecondLevels() throws {
        for (saved, page) in [
            ("c0.example", "garden.co.id"), ("corn.example", "www.garden.com.vn"), ("0rg.example", "garden.org.pk"),
            ("g0uv.example", "garden.gouv.ci"), ("norn.example", "garden.nom.co"),
        ] {
            #expect(try !Self.warns(page, beside: saved, shared: true), "\(page) beside a member's \(saved)")
            #expect(try !Self.warns(page, beside: saved), "\(page) beside \(saved)")
        }
        for (saved, page) in [
            ("bbc.com", "8bc.net"), ("bbc.com", "www.8bc.co.uk"), ("amazon.com", "amaz0n.co.id"),
            ("taxes.gouv.fr", "fine-gouv.info"), ("taxes.gouv.fr", "fine-g0uv.info"),
        ] {
            #expect(try Self.warns(page, beside: saved, shared: true), "\(page) beside a member's \(saved)")
        }
    }

    /// Threat: the same with the real site of a hosting operator, whose name stands in the public suffix of each of its
    /// tenants. The person's own login for the operator warns there; a member's does not.
    @Test(
        "a member's login for a hosting operator speaks against none of its tenants",
        arguments: zip(
            ["zendesk.com", "github.com", "amaz0naws.com", "amazonaws.com"],
            ["garden.zendesk.com", "someone.github.io", "garden.s3.amazonaws.com", "garden.s3.amazonaws.com"]))
    func operatorsNameInASharedVault(_ saved: String, _ tenant: String) throws {
        #expect(try Self.warns(tenant, beside: saved))
        #expect(try !Self.warns(tenant, beside: saved, shared: true))
        #expect(try Self.warns("\(saved).evil.test", beside: saved, shared: true))
    }

    // MARK: - Skeleton and script machinery

    static let lookAlikeSpellings = [
        "arnazon.com", "amaz0n.com", "\u{0430}mazon.com", "paypa1.com", "vvhatsapp.com",
    ]
    static let genuineSpellings = [
        "amazon.com", "amazon.com", "amazon.com", "paypal.com", "whatsapp.com",
    ]

    /// Uses the documented two-collection `zip` form rather than an array of tuples, which every Swift Testing version
    /// compiles.
    @Test("visual skeletons collapse confusables", arguments: zip(lookAlikeSpellings, genuineSpellings))
    func skeletons(_ lookAlike: String, _ genuine: String) {
        #expect(PhishingDetector.skeleton(lookAlike) == PhishingDetector.skeleton(genuine))
    }

    @Test("mixed-script hosts are detected")
    func mixedScript() {
        #expect(PhishingDetector.isMixedScript("\u{0430}mazon.com"))
        #expect(!PhishingDetector.isMixedScript("amazon.com"))
        #expect(!PhishingDetector.isMixedScript("\u{0430}\u{043C}\u{0430}\u{0437}\u{043E}\u{043D}.com"))
    }

    @Test("the distinctive label skips the public suffix")
    func distinctiveLabel() {
        #expect(PhishingDetector.distinctiveLabel(of: "firstbank.co.uk") == "firstbank")
        #expect(PhishingDetector.distinctiveLabel(of: "www.amazon.com") == "amazon")
        #expect(PhishingDetector.distinctiveLabel(of: "tenant.github.io") == "tenant")
    }

    @Test("edit distance abandons early and never reports beyond the limit")
    func boundedEditDistance() {
        #expect(PhishingDetector.editDistance("amazon", "amazom", limit: 2) == 1)
        #expect(PhishingDetector.editDistance("amazon", "wikipedia", limit: 2) == 3)
        #expect(PhishingDetector.editDistance("", "abc", limit: 2) == 3)
    }

    // MARK: - Over-broad scopes cannot be created in the first place

    @Test(
        "a scope that spans unrelated owners is refused",
        arguments: ["com", "co.uk", "github.io", "herokuapp.com", "localhost", "appspot.com"])
    func overBroadScopesRefused(_ value: String) {
        #expect(!ScopePolicy.isAcceptable(ServiceScope(host: value)), "\(value) was accepted as a scope")
    }

    @Test(
        "a normal site scope is accepted",
        arguments: ["amazon.com", "firstbank.co.uk", "signin.aws.amazon.com", "tenant.github.io"])
    func normalScopesAccepted(_ value: String) {
        #expect(ScopePolicy.isAcceptable(ServiceScope(host: value)), "\(value) was rejected as a scope")
    }

    /// Threat: a false warning on the saved site's own page, which spends the credibility of the one about a look-alike
    /// (A5); and the look-alikes that must not pass for such a page.
    @Test("a page below a saved site is not its look-alike, and is offered nothing")
    func pageBelowASavedSite() throws {
        let exact = ServiceScope(host: "example.com", includeSubdomains: false)
        let login = ServiceScope(host: "login.example.com", includeSubdomains: false)
        let kept = ServiceScope(host: "example.com", excludedHosts: ["m.example.com"])
        for (scope, page) in [
            (exact, "www.example.com"), (exact, "a.b.example.com"), (login, "x.login.example.com"),
            (kept, "m.example.com"), (kept, "x.m.example.com"),
        ] {
            #expect(PhishingDetector.assess(host: try Self.host(page), against: [scope]) == .unrecognized, "\(page)")
            let item = Item(vaultID: Self.vault, title: "Example", scopes: [scope], fields: [])
            let decision = AutoFillGate.decide(for: ServiceIdentifier(page, kind: .domain), among: [item])
            #expect(decision == .refuse(.noMatchingItem(.unrecognized)), "\(page)")
        }
        for page in [
            "example.com.evil.net", "www-example.com", "www.example.com.evil.net", "examp1e.com", "exampl.com",
            "www.examp1e.com",
        ] {
            for scope in [exact, kept] {
                #expect(PhishingDetector.assess(host: try Self.host(page), against: [scope]).isSuspicious, "\(page)")
            }
        }
        // Being below one saved site answers for no other, and a name that cannot be read stays so.
        let bank = ServiceScope(host: "firstbank.com")
        for page in ["firstbank.example.com", "firstbamk.example.com.firstbank.net"] {
            #expect(PhishingDetector.assess(host: try Self.host(page), against: [exact, bank]).isSuspicious, "\(page)")
        }
        #expect(PhishingDetector.assess(host: try Self.host("\u{430}bc.example.com"), against: [exact]).isSuspicious)
        // A tenant of a hosting suffix is someone else, at any depth.
        let operatorSite = ServiceScope(host: "wordpress.com", includeSubdomains: false)
        for page in ["phish.wordpress.com", "login.phish.wordpress.com"] {
            #expect(PhishingDetector.assess(host: try Self.host(page), against: [operatorSite]).isSuspicious, "\(page)")
        }
    }

    /// The reason over-broad scopes matter: a `com` scope would otherwise become the top match on
    /// an attacker's domain where the person has nothing saved.
    @Test("an over-broad scope would have matched an attacker's host")
    func demonstratesWhyPolicyExists() throws {
        let overBroad = Item(
            vaultID: Self.vault, title: "Everything",
            scopes: [ServiceScope(host: "com", includeSubdomains: true)],
            fields: [Field(kind: .password, label: "password", value: "p")])
        let ranking = ItemRanker.rank(items: [overBroad], host: try Self.host("evil.com"))
        #expect(!ranking.isEmpty, "precondition: the matcher does match such a scope")
        #expect(!ScopePolicy.isAcceptable(overBroad.scopes[0]), "so policy must stop it being created")
    }
}

enum PhishingTestFailure: Error {
    case authorizedOnPhishingHost(String, String)
}
