import Foundation

/// What Watchword makes of text a person typed or a file held, before it is part of an item: one reading, for the
/// editor and the import both (PRD F1.2, F8.1).
public enum EnteredText {
    /// `text` without leading and trailing ASCII white space (space, tab, line feed, carriage return).
    ///
    /// Not Foundation's `whitespacesAndNewlines`: that set is each platform's own and includes U+200B, so trimming with
    /// it turns `example.com\u{200B}` into `example.com`. Scalars, not characters: a space followed by a combining mark
    /// is not white space.
    public static func trimmed(_ text: String) -> String {
        trimmed(text) { $0 == " " || $0 == "\t" || $0 == "\n" || $0 == "\r" }
    }

    /// `text` without leading and trailing ASCII white space and spaces of any width (Unicode's `Zs`): for a website a
    /// person types, whose keyboard may have no other space than U+3000. What shows as nothing, U+200B among it, stays,
    /// and the website is refused for it in words (`ErrorWording`): no host is made of what the person cannot see.
    public static func trimmedOfSpaces(_ text: String) -> String {
        trimmed(text) { scalar in
            switch scalar.value {
            case 0x09, 0x0A, 0x0D, 0x20, 0xA0, 0x1680, 0x2000...0x200A, 0x202F, 0x205F, 0x3000: true
            default: false
            }
        }
    }

    /// `text` without leading and trailing white space of any kind, U+200B included: the scalars Foundation's
    /// `whitespacesAndNewlines` holds, listed here so that no platform's Foundation decides it.
    ///
    /// For a name, a key or a code a person typed or pasted, which is read exactly or compared exactly afterwards, and
    /// for text that is only shown or warned about. Never for a host that a scope is made of (`trimmedOfSpaces`).
    public static func trimmedOfAnySpace(_ text: String) -> String {
        trimmed(text) { scalar in
            switch scalar.value {
            case 0x09...0x0D, 0x20, 0x85, 0xA0, 0x1680, 0x2000...0x200B, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000: true
            default: false
            }
        }
    }

    private static func trimmed(_ text: String, of isSpace: (Unicode.Scalar) -> Bool) -> String {
        let scalars = text.unicodeScalars
        guard let first = scalars.firstIndex(where: { !isSpace($0) }),
            let last = scalars.lastIndex(where: { !isSpace($0) })
        else { return "" }
        return String(scalars[first...last])
    }

    /// The tag `text` stands for: trimmed, and `nil` when nothing is left.
    public static func tag(_ text: String) -> String? {
        let tag = trimmed(text)
        return tag.isEmpty ? nil : tag
    }
}

extension OTPParameters {
    /// The canonical `otpauth://totp/` URI for a one-time-code setup, typed by a person or read from a file: either a
    /// URI, validated by `init(uri:)`, or a bare Base32 key with the default parameters. Throws `OTPAuthError` for
    /// anything a code could not be computed from. The error's payload can be part of the key: a screen words the case
    /// and shows nothing of it.
    public static func canonicalURI(from text: String) throws -> String {
        let trimmed = EnteredText.trimmed(text)
        let parameters: OTPParameters
        let isURI = trimmed.lowercased().hasPrefix("otpauth:")
        if isURI {
            parameters = try OTPParameters(uri: trimmed)
        } else {
            guard trimmed.utf8.count <= OTPParameters.maximumURILength else { throw OTPAuthError.tooLong }
            let compact = trimmed.filter { $0 != " " && $0 != "-" }
            guard !compact.isEmpty else { throw OTPAuthError.missingSecret }
            guard let secret = Base32.decode(compact) else { throw OTPAuthError.malformedSecret }
            parameters = try OTPParameters(secret: secret)
        }
        // Stored in canonical form when that reads back as the same parameters; otherwise as it was written, which
        // has just been shown to parse.
        let canonical = parameters.uri
        if (try? OTPParameters(uri: canonical)) == parameters { return canonical }
        guard isURI else { throw OTPAuthError.malformedSecret }
        return trimmed
    }
}
