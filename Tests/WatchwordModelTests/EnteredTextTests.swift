import Foundation
import Testing
import WatchwordModel

@Suite("Text as entered")
struct EnteredTextTests {
    private static func isTrimmed(_ scalar: Unicode.Scalar, by trim: (String) -> String) -> Bool {
        trim("\(scalar)a\(scalar)").unicodeScalars.elementsEqual("a".unicodeScalars)
    }

    private static var scalars: some Sequence<Unicode.Scalar> {
        (UInt32(0)...0x10FFFF).lazy.compactMap { Unicode.Scalar($0) }
    }

    @Test("ASCII white space is trimmed from any text, and nothing else is")
    func narrow() {
        let trimmed = Self.scalars.filter { Self.isTrimmed($0, by: EnteredText.trimmed) }
        #expect(trimmed == ["\t", "\n", "\r", " "])
        #expect(EnteredText.trimmed(" \r\n a b\t") == "a b" && EnteredText.trimmed(" \t") == "")
        #expect(EnteredText.trimmed("example.com\u{200B}").unicodeScalars.count == 12)
    }

    @Test("a space of any width is trimmed from a website, and nothing that shows as nothing is")
    func spaces() {
        let trimmed = Self.scalars.filter { Self.isTrimmed($0, by: EnteredText.trimmedOfSpaces) }
        let spaces = Self.scalars.filter { $0.properties.generalCategory == .spaceSeparator }
        #expect(trimmed == ["\t", "\n", "\r"] + spaces)
        #expect(EnteredText.trimmedOfSpaces("\u{3000}example.com\u{A0}\n") == "example.com")
        #expect(EnteredText.trimmedOfSpaces("example.com\u{200B}\u{3000}").unicodeScalars.count == 12)
    }

    /// The list is Foundation's set, written down. Each platform has its own copy of that: a run on Linux compares one,
    /// a run on a Mac the other. Where one changes, the list stays and this says so.
    @Test("white space of any kind is what Foundation's set of white space and new lines holds")
    func wide() {
        let foundations = CharacterSet.whitespacesAndNewlines
        let different = Self.scalars.filter {
            Self.isTrimmed($0, by: EnteredText.trimmedOfAnySpace) != foundations.contains($0)
        }
        #expect(different.map { String($0.value, radix: 16) } == [])
        #expect(EnteredText.trimmedOfAnySpace("\u{200B}\u{3000}a b\u{2028}\u{85}") == "a b")
        #expect(EnteredText.trimmedOfAnySpace("\u{A0}") == "")
    }

    /// A space that carries a mark is a character of its own to `Character`, and still a space here.
    @Test("a mark after a space does not stay without it")
    func combining() {
        #expect(EnteredText.trimmed(" \u{301}a").unicodeScalars.map(\.value) == [0x301, 0x61])
        #expect(EnteredText.trimmedOfSpaces("\u{3000}\u{301}a").unicodeScalars.map(\.value) == [0x301, 0x61])
        #expect(EnteredText.trimmedOfAnySpace("\u{A0}\u{301}a").unicodeScalars.map(\.value) == [0x301, 0x61])
    }
}
