import Foundation
import Testing
import WatchwordAutoFill
import WatchwordModel
import WatchwordTestSupport

@testable import WatchwordPresentation

/// What every screen shows and copies of a field, by its kind (docs/04-test-plan.md, F1.2, F5.6, F6.3).
@Suite("Screen models: what is shown of a field") @MainActor
struct FieldDisplayTests {
    static func passkey(user: String = "pat") throws -> Field {
        try Field.passkey(
            PasskeyCredential(
                credentialID: Data(repeating: 7, count: 16), relyingPartyID: "example.com", userHandle: Data([1]),
                userName: user, privateKeyPKCS8: Data("private key".utf8),
                createdAt: Date(timeIntervalSince1970: 1_700_000_000)))
    }

    /// The key of RFC 6238's test vectors.
    static let key = Field(
        kind: .totp, label: "Code", value: "otpauth://totp/Library:pat?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8"
    )

    @Test("a value is shown and copied, a secret hidden first, and what is neither has no Copy")
    func kinds() throws {
        for kind in FieldKind.allCases {
            let display = FieldDisplay(Field(kind: kind, label: "", value: "value"))
            #expect(display.name == FieldWording.name(kind) && display.isSecret == (kind.isSecret && kind != .passkey))
            let isCopied = ![FieldKind.passkey, .totp, .recoveryCodes].contains(kind)
            #expect(display.copied == (isCopied ? "value" : nil), "\(kind)")
            #expect(FieldDisplay(Field(kind: kind, label: "", value: "")).copied == nil)
        }
        let question = Field(kind: .securityQuestion, label: "Pet", value: "Rex", meta: ["question": "First pet?"])
        #expect(FieldDisplay(question).question == "First pet?")
        #expect(FieldDisplay(Field(kind: .pin, label: "", value: "", meta: ["question": "x"])).question == nil)

        var codes = Field(kind: .recoveryCodes, label: "", value: "a\n\nb")
        codes.markRecoveryCode(at: 1, used: true)
        guard case .recoveryCodes(let rows) = FieldDisplay(codes).content else {
            Issue.record("not a list of codes")
            return
        }
        #expect(rows.map(\.code) == ["a", "b"] && rows.map(\.isUsed) == [false, true] && rows.map(\.id) == [0, 1])
    }

    @Test("each of several alike is told apart by its place among them")
    func places() {
        #expect(FieldDisplay.places([.totp, .pin, .totp, .totp, .pin] as [FieldKind]) == [0, 0, 1, 2, 1])
        #expect(FieldDisplay.places([String]()).isEmpty)
    }

    @Test("a passkey is its site, its user name and the day it was made")
    func passkeys() throws {
        let field = try Self.passkey()
        guard case .passkey(let passkey) = FieldDisplay(field).content else {
            Issue.record("not a passkey")
            return
        }
        #expect(passkey.lines.map(\.name) == ["Site", "User name", "Created"])
        #expect(passkey.lines.map(\.value).prefix(2) == ["example.com", "pat"])
        guard case .passkey(let broken) = FieldDisplay(Field(kind: .passkey, label: "", value: "{}")).content else {
            Issue.record("not a passkey")
            return
        }
        #expect(broken.lines.isEmpty && broken.text == PasskeyDisplay.unreadable)
    }

    @Test("a one-time code is the one valid at the date asked about, with the time it has left (RFC 6238)")
    func oneTimeCode() throws {
        guard case .oneTimeCode(let display) = FieldDisplay(Self.key).content else {
            Issue.record("not a code")
            return
        }
        #expect(display.problem == nil && display.account == "Library · pat" && display.setupKey == Self.key.value)
        let code = try #require(display.code(at: Date(timeIntervalSince1970: 59)))
        #expect(code.code == "94287082" && OneTimeCodeDisplay.grouped(code) == "9428 7082")
        #expect(OneTimeCodeDisplay.remaining(code) == "Changes in 1 s")
        #expect(display.code(at: Date(timeIntervalSince1970: 1_111_111_109))?.code == "07081804")
        #expect(display.code(at: Date(timeIntervalSince1970: -1)) == nil)

        for (value, problem) in [("", OneTimeCodeDisplay.missing), ("hunter2", OneTimeCodeDisplay.unusable)] {
            let broken = OneTimeCodeDisplay(Field(kind: .totp, label: "", value: value))
            #expect(broken.problem == problem && broken.code(at: Date(timeIntervalSince1970: 59)) == nil)
        }
    }

    static func conflict(_ field: Field, _ change: (inout Field) -> Void) -> [ConflictDisplay.Choice] {
        var other = field
        change(&other)
        return ConflictDisplay(group: .field(field.id), values: [.field(field), .field(other)]).choices
    }

    @Test("a clock that asks once a second counts from a whole one")
    func wholeSecond() {
        for seconds in [59.0, 59.25, 59.999, -0.5] {
            let start = OneTimeCodeDisplay.wholeSecond(of: Date(timeIntervalSinceReferenceDate: seconds))
            #expect(start.timeIntervalSinceReferenceDate == seconds.rounded(.down))
        }
    }

    @Test("two choices that differ in a label, a question, a mark or a key say what differs")
    func conflictingFields() throws {
        let password = Field(kind: .password, label: "Password", value: "secret")
        #expect(Self.conflict(password) { $0.label = "Old" }.map(\.details) == [["Label: Password"], ["Label: Old"]])
        let answer = Field(kind: .securityQuestion, label: "Q", value: "Rex", meta: ["question": "First pet?"])
        #expect(
            Self.conflict(answer) { $0.meta = [:] }.map(\.details) == [["Question: First pet?"], ["No question"]])
        let codes = Field(kind: .recoveryCodes, label: "Codes", value: "a\nb")
        #expect(
            Self.conflict(codes) { $0.markRecoveryCode(at: 1, used: true) }.map(\.details)
                == [["None marked used"], ["Marked used: 2"]])
        // Something no screen shows still says that it differs, and so do two spellings of one value.
        let accented = Field(kind: .password, label: "Password", value: "caf\u{E9}")
        for change in [{ $0.meta["section"] = "x" }, { $0.value = "cafe\u{301}" }] as [(inout Field) -> Void] {
            let choices = Self.conflict(accented, change)
            #expect(choices.map(\.details) == [[ConflictDisplay.unsaid], [ConflictDisplay.unsaid]])
        }
        // What the values already say needs no more.
        #expect(Self.conflict(password) { $0.value = "other" }.allSatisfy { $0.details.isEmpty })
        let other = Self.conflict(Self.key) { $0.value = $0.value.replacingOccurrences(of: "GEZD", with: "JBSW") }
        #expect(other.allSatisfy { $0.details.isEmpty } && other[0].text(revealed: true) == "Library · pat")
        #expect(other[0].oneTimeCode?.problem == nil)
    }

    /// The white space of every script, and what is drawn as empty though no standard calls it white space: at the end
    /// of a password it is as good as unseen, and inside one it is taken for the space bar's.
    @Test("two choices that differ in a kind of space, or in a mark that is not drawn, say that they differ")
    func differentSpaces() {
        let alike = [[ConflictDisplay.unsaid], [ConflictDisplay.unsaid]]
        func details(_ one: String, _ two: String) -> [[String]] {
            Self.conflict(Field(kind: .password, label: "Password", value: one)) { $0.value = two }.map(\.details)
        }
        let blanks = [
            0x9, 0x20, 0xA0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009,
            0x200A, 0x202F, 0x205F, 0x3000, 0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800, 0x13441, 0x13442, 0x1D159,
        ].compactMap(Unicode.Scalar.init)
        for blank in blanks {
            let code = String(blank.value, radix: 16)
            #expect(details("secret", "secret\(blank)") == alike, "\(code) at the end")
            #expect(details("secret", "\(blank)secret") == alike, "\(code) at the start")
            #expect(details("a\nb", "a\(blank)\nb") == alike, "\(code) at the end of a line")
            if blank != " " { #expect(details("ab cd", "ab\(blank)cd") == alike, "\(code) for a space") }
            #expect(details("abcd", "ab\(blank)cd") == [[], []], "\(code) is seen between two letters")
        }
        for mark in [0x0, 0x1B, 0x7F, 0x200B, 0x2060, 0xAD, 0xFFF9, 0xFFFB, 0x16FE4].compactMap(Unicode.Scalar.init) {
            #expect(details("abcd", "ab\(mark)cd") == alike, "\(String(mark.value, radix: 16))")
        }
    }

    @Test("nothing a field, a choice or a code is shown with says what it holds in a log or a debugger")
    func logsSayNothing() throws {
        let secret = "correct horse"
        let password = Field(kind: .password, label: "Password", value: secret)
        let codes = FieldDisplay(Field(kind: .recoveryCodes, label: "Codes", value: secret))
        guard case .recoveryCodes(let list) = codes.content else {
            Issue.record("not a list of codes")
            return
        }
        let choice = try #require(Self.conflict(password) { $0.value = "other" }.first)
        let key = OneTimeCodeDisplay(Self.key)
        let source = try #require(key.source)
        let values: [(Any, String)] = [
            (FieldDisplay(password), "FieldDisplay"), (FieldDisplay(password).content, "Content"),
            (codes.content, "Content"), (list[0], "RecoveryCode"), (key, "OneTimeCodeDisplay"), (source, "Source"),
            (choice, "Choice"), (choice.reading, "Reading"),
        ]
        for (value, name) in values {
            var dumped = ""
            dump(value, to: &dumped)
            #expect("\(value)" == "\(name)(redacted)" && String(reflecting: value) == "\(name)(redacted)")
            #expect(dumped.hasSuffix("\(name)(redacted)\n") && Mirror(reflecting: value).children.isEmpty)
        }
    }

    @Test("a secret choice is hidden until asked for, and a passkey's key and a code's key are in none")
    func hiddenChoices() throws {
        let password = Field(kind: .password, label: "Password", value: "secret")
        let choices = Self.conflict(password) { $0.value = "" }
        #expect(choices.map { $0.text(revealed: false) } == [ConflictDisplay.hidden, "Empty"])
        #expect(choices.map { $0.isHidden(revealed: false) } == [true, false])
        #expect(choices.map { $0.isHidden(revealed: true) } == [false, false])
        #expect(choices[0].text(revealed: true) == "secret")
        let display = ConflictDisplay(group: .field(password.id), values: [.field(password), .field(nil)])
        #expect(display.hasSecret && display.name == "Password")
        #expect(display.choices[1].text(revealed: false) == "Removed")

        let passkey = try Self.passkey()
        let two = ConflictDisplay(
            group: .field(passkey.id), values: [.field(passkey), .field(try Self.passkey(user: "sam"))])
        #expect(!two.hasSecret && two.choices[0].text(revealed: false).contains("User name: pat"))
        let code = ConflictDisplay(group: .field(Self.key.id), values: [.field(Self.key), .field(nil)])
        #expect(code.hasSecret && code.choices[0].text(revealed: true) == "Library · pat")
    }

    /// A question, a label and a value can come from another member of a shared vault: marks that show nothing, or turn
    /// the text round, reach no choice's words, and two choices told apart by nothing else say that they differ.
    @Test("two choices that only marks nobody can see tell apart are not shown as the same")
    func unseenDifferences() throws {
        let marks = ["\u{200E}", "\u{202E}", "\u{200B}", "\n"]
        let answer = Field(kind: .securityQuestion, label: "Q", value: "Rex", meta: ["question": "First pet?"])
        for mark in marks {
            let changes: [(inout Field) -> Void] = [
                { $0.meta["question"] = "\(mark)First pet?" }, { $0.label = "\(mark)Q" }, { $0.value = "\(mark)Rex" },
            ]
            for change in changes {
                let choices = Self.conflict(answer, change)
                #expect(choices.allSatisfy { $0.details.last == ConflictDisplay.unsaid }, "\(mark.debugDescription)")
                let details = choices.flatMap(\.details).joined().unicodeScalars
                #expect(!details.contains { $0.properties.isBidiControl || CharacterSet.newlines.contains($0) })
            }
        }
        // A key's name for its account makes no code differ.
        let renamed = Self.conflict(Self.key) {
            $0.value = $0.value.replacingOccurrences(of: ":pat", with: ":%E2%80%8Epat")
        }
        #expect(renamed.map(\.details) == [[ConflictDisplay.unsaid], [ConflictDisplay.unsaid]])
        for digits in ["digits=8&period=60", "digits=6", "digits=8&algorithm=SHA256"] {
            let other = Self.conflict(Self.key) {
                $0.value = $0.value.replacingOccurrences(of: "digits=8", with: digits)
            }
            #expect(other.allSatisfy { $0.details.isEmpty }, "\(digits): the codes differ")
        }
        // A title and a tag are on one line too.
        for (group, value) in [
            (ItemGroup.title, ItemGroupValue.title("a\u{202E}\nb")), (.tags, .tags(["a\u{202E}\nb"])),
        ] {
            #expect(ConflictDisplay(group: group, values: [value]).choices[0].text(revealed: true) == "a b")
        }
    }

    @Test("websites that differ only in how far they reach say so, wherever they stand")
    func conflictingWebsites() {
        let wide = [ServiceScope(host: "example.com")]
        let exact = [ServiceScope(host: "example.com", includeSubdomains: false)]
        let display = ConflictDisplay(group: .scopes, values: [.scopes(wide), .scopes(exact)])
        #expect(
            display.choices.map(\.details)
                == [["example.com and its subdomains"], ["example.com this address only"]])
        let second = ServiceScope(host: "example.org")
        for (one, two) in [
            (wide + [second], [second] + exact), (wide, exact + [second]),
            (wide, [ServiceScope(host: "example.com", excludedHosts: ["login.example.com"]), second]),
        ] {
            let display = ConflictDisplay(group: .scopes, values: [.scopes(one), .scopes(two)])
            #expect(display.choices.map(\.details.count) == [one.count, two.count])
        }
        let other = ConflictDisplay(group: .scopes, values: [.scopes(wide), .scopes([])])
        #expect(other.choices.allSatisfy { $0.details.isEmpty })
        #expect(
            ConflictDisplay(group: .title, values: [.title(""), .title("a")]).choices[0].text(revealed: false)
                == "Untitled")
    }
}
