import Foundation
import Testing
import WatchwordKit
import WatchwordModel
import WatchwordTestSupport

/// The app's one search (PRD F2.3; docs/02-architecture.md §7.7), over items in memory.
@Suite("Item search")
struct ItemSearchTests {
    static let vaultID = UUID()

    static func item(
        _ title: String, host: String = "example.com", username: String = "", tags: Set<String> = [],
        notes: String = ""
    ) -> Item {
        var item = Item(
            vaultID: vaultID, title: title, scopes: [ServiceScope(host: host)],
            fields: [
                Field(kind: .username, label: "Username", value: username),
                Field(kind: .password, label: "Password", value: "espresso-secret"),
            ])
        item.tags = tags
        item.notes = notes
        return item
    }

    static func titles(_ items: [Item], _ query: String) -> [String] {
        ItemSearch.filter(items, matching: query).map(\.title)
    }

    @Test("each word typed is looked for in the title, the sites, the sign-in names, the tags and the notes")
    func fields() {
        let items = [
            Self.item("Elsewhere"),
            Self.item(
                "Café Müller", host: "rail.example", username: "pat@household.example", tags: ["Food"],
                notes: "Loyalty card\nin the blue wallet"),
        ]
        for query in ["cafe", "RAIL", "household", "food", "wallet", "ＭＵＬＬＥＲ blue", " wallet\tfood  rail "] {
            #expect(Self.titles(items, query) == ["Café Müller"], "\(query)")
        }
        #expect(Self.titles(items, "cafe nowhere").isEmpty, "every word must be found")
        #expect(Self.titles(items, "espresso").isEmpty, "never a secret")
    }

    @Test("a list keeps its order, whatever matches best, and is whole while no word is typed")
    func order() {
        var noted = Self.item("Garage")
        noted.notes = "next to the bank"
        let items = [noted, Self.item("Bank"), Self.item("Attic"), Self.item("Bank of Pat")]
        #expect(Self.titles(items, "bank") == ["Garage", "Bank", "Bank of Pat"])
        for blank in ["", "   ", "\t\n", "\u{3000}"] {
            #expect(Self.titles(items, blank) == items.map(\.title))
        }
    }

    @Test("the dotless i is found by either capital, and finds the dotted one")
    func dotlessI() {
        #expect(Self.titles([Self.item("ısparta")], "ISPARTA") == ["ısparta"])
        #expect(Self.titles([Self.item("Isparta")], "ısparta") == ["Isparta"])
        #expect(Self.titles([Self.item("İzmir")], "izmir") == ["İzmir"])
        #expect(Self.titles([Self.item("izmir")], "IZMIR") == ["izmir"])
    }

    /// A list searched before by `localizedCaseInsensitiveContains`, in the person's language and with their query as
    /// one piece. What a person typed then still finds what it found.
    static func containsIgnoringCase(_ text: String, _ query: String, _ locale: Locale) -> Bool {
        text.range(of: query, options: .caseInsensitive, range: nil, locale: locale) != nil
    }

    static let alphabets: [(name: String, letters: String)] = [
        ("Latin", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.@"),
        ("Western European", "àâäæçéèêëîïôœùûüÿñßÅØÆÉÀÖÜẞa e i o"),
        ("Turkish and Azerbaijani", "abcçdeəfgğhıijkmnoöprsştuüvyzABCÇDEƏFGĞHIİJKMNOÖPRSŞTUÜVYZ"),
        ("Vietnamese", "ăâđêôơưàảãáạằẳẵắặầẩẫấậĂÂĐÊÔƠƯẰẤ a i u"),
        ("Greek", "αβγδεζηθικλμνξοπρσςτυφχψωάέήίόύώϊϋΐΰΑΒΓΔΣΩΆΈ"),
        ("Cyrillic", "абвгдеёжзийклмнопрстуфхцчшщъыьэюяіїєґАБВГДЕЁЙІЇЄҐ"),
        ("Hebrew", "אבגדהוזחטיכךלמםנןסעפףצץקרשת"),
        ("Arabic", "ابتثجحخدذرزسشصضطظعغفقكلمنهويىةأإآؤئء"),
        ("Devanagari", "अआइईउऊएऐओऔकखगघचछजझटठडढतथदधनपफबभमयरलवशषसहकाकिकीकुकेको"),
        ("Thai", "กขคฆงจฉชซญฎฏฐฑฒณดตถทธนบปผฝพฟภมยรลวศษสหอฮกำกิกีกึ"),
        ("Korean", "가나다라마바사아자차카타파하각한글국"),
        ("Japanese and Chinese", "あいうえおがぎぐげごぱぴぷアイウエオガギグパピﾊﾟｶﾞ中文字日本語銀行ＡＢＣａｂｃ"),
    ]

    @Test(
        "whole characters that a search by case alone finds, this one finds, in twelve alphabets",
        arguments: alphabets.indices, ["en", "tr"])
    func losesNothing(alphabet: Int, language: String) {
        let (name, letters) = Self.alphabets[alphabet]
        let characters = Array(letters)
        let locale = Locale(identifier: language)
        var random = SeededGenerator(seed: TestEnvironment.seed(fallback: 0) &+ UInt64(alphabet))
        var found = 0
        for _ in 0..<1500 {
            let text = (0..<Int.random(in: 1...10, using: &random)).map { _ in
                characters[Int.random(in: 0..<characters.count, using: &random)]
            }
            let start = Int.random(in: 0..<text.count, using: &random)
            let end = Int.random(in: start..<text.count, using: &random)
            var query = String(text[start...end])
            switch Int.random(in: 0..<3, using: &random) {
            case 0: query = query.uppercased(with: locale)
            case 1: query = query.lowercased(with: locale)
            default: break
            }
            query = query.trimmingCharacters(in: .whitespaces)
            guard !query.isEmpty, Self.containsIgnoringCase(String(text), query, locale) else { continue }
            found += 1
            let item = Self.item(String(text))
            #expect(
                ItemSearch.filter([item], matching: query).count == 1, "\(name): “\(query)” in “\(String(text))”")
        }
        #expect(found > 300, "\(name): too little was found to compare")
    }

    /// What a search by case alone found and this one does not: an accent typed by itself, or a search that begins
    /// inside a character. It cannot be told from an accent that is ignored. Which of nothing and everything it lists
    /// is the platform's folding's to say.
    @Test("an accent typed alone picks no item out by its accents")
    func markAlone() {
        let items = [Self.item("Cafe\u{301}"), Self.item("Bank")]
        #expect(Self.titles(items, "\u{301}").count != 1)
    }
}
