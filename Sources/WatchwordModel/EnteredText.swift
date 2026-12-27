import Foundation

/// What Watchword makes of text a person typed or a file held, before it is part of an item: one reading, for the
/// editor and the import both (PRD F1.2, F8.1).
public enum EnteredText {
    /// `text` without leading and trailing ASCII white space (space, tab, line feed, carriage return).
    ///
    /// Not Foundation's `whitespacesAndNewlines`: that set differs between platforms and, on Apple's, includes
    /// U+200B, so trimming with it would turn `example.com\u{200B}` into `example.com` on one platform and not on
    /// another. Scalars, not characters: a space followed by a combining mark is not white space.
    public static func trimmed(_ text: String) -> String {
        func isSpace(_ scalar: Unicode.Scalar) -> Bool {
            scalar == " " || scalar == "\t" || scalar == "\n" || scalar == "\r"
        }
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
