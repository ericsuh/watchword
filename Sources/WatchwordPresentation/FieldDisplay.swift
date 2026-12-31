import Foundation
import WatchwordAutoFill
import WatchwordModel

/// A value that holds what a person typed or a vault keeps, and says nothing of it in a log or a debugger.
public protocol RedactedInLogs: CustomStringConvertible, CustomReflectable {}

extension RedactedInLogs {
    public var description: String { "\(Self.self)(redacted)" }
    public var customMirror: Mirror { Mirror(self, children: [], displayStyle: .struct) }
}

/// The words for each kind of field.
public enum FieldWording {
    /// What a field of `kind` is called: the label a new one starts with, and the name of one that has none.
    public static func name(_ kind: FieldKind) -> String {
        switch kind {
        case .username: return "Username"
        case .email: return "Email"
        case .phoneNumber: return "Phone number"
        case .password: return "Password"
        case .totp: return "One-time code"
        case .passkey: return "Passkey"
        case .securityQuestion: return "Security question"
        case .apiKey: return "API key"
        case .pin: return "PIN"
        case .recoveryCodes: return "Recovery codes"
        case .accountNumber: return "Account number"
        case .url: return "Web address"
        case .date: return "Date"
        case .text: return "Text"
        case .custom: return "Hidden text"
        }
    }

    /// `text` as a name inside a sentence or above a value: on one line, and without the marks that turn the direction
    /// of what follows, so a label from a file or another member of a shared vault cannot rearrange the words around
    /// it. For showing only; what is stored stays as it was written.
    public static func line(_ text: String) -> String {
        var line = String.UnicodeScalarView()
        for scalar in text.unicodeScalars {
            switch scalar.value {
            case 0x061C, 0x200E, 0x200F, 0x202A...0x202E, 0x2066...0x2069: continue
            case 0x0A...0x0D, 0x85, 0x2028, 0x2029: line.append(" ")
            default: line.append(scalar)
            }
        }
        return String(line)
    }

    /// `text` as a person reads it: two that give the same cannot be told apart on a screen, whatever their bytes.
    /// Without marks that show nothing, with one space for whatever looks like one, and with none at the start or the
    /// end of a line. For comparing only.
    static func asRead(_ text: String) -> String {
        let lines = text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).map { line in
            var read = String.UnicodeScalarView()
            for scalar in line.unicodeScalars {
                if isBlank(scalar) { read.append(" ") } else if !isUnseen(scalar) { read.append(scalar) }
            }
            return EnteredText.trimmed(String(read))
        }
        return EnteredText.trimmed(lines.joined(separator: "\n"))
    }

    /// `name` without what shows nothing at its end, so that what follows it is read right behind it.
    static func withoutBlankEnd(_ name: String) -> String {
        let scalars = name.unicodeScalars
        let end = scalars.lastIndex { !isBlank($0) && !isUnseen($0) }.map(scalars.index(after:))
        return String(scalars[..<(end ?? scalars.startIndex)])
    }

    /// `text` as a screen shows it, with an ordinary space for white space of any kind, and whether it holds more: a
    /// character that shows as nothing, or an empty place that is no white space (a Hangul filler).
    static func asSeen(_ text: String) -> (text: String, hidesSomething: Bool) {
        var seen = String.UnicodeScalarView()
        var hidesSomething = false
        for scalar in text.unicodeScalars {
            if scalar.properties.isWhitespace {
                seen.append(" ")
            } else if isBlank(scalar) || isUnseen(scalar) {
                hidesSomething = true
            } else {
                seen.append(scalar)
            }
        }
        return (String(seen), hidesSomething)
    }

    /// Whether `scalar` is drawn as an empty place. Beside white space: the Hangul fillers (which Unicode also calls
    /// ignorable), the Braille pattern without dots, two blank hieroglyphs and the musical notehead that is none.
    private static func isBlank(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar.value {
        case 0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800, 0x13441, 0x13442, 0x1D159: return true
        default: return scalar.properties.isWhitespace
        }
    }

    /// Whether `scalar` is drawn as nothing: what Unicode calls ignorable, the control characters, the marks around an
    /// interlinear annotation and the Khitan filler.
    private static func isUnseen(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar.value {
        case 0xFFF9...0xFFFB, 0x16FE4: return true
        default:
            return scalar.properties.isDefaultIgnorableCodePoint || scalar.properties.generalCategory == .control
        }
    }

    /// The name a field goes by on a screen: its label, or its kind's name where that says nothing.
    public static func name(of field: Field) -> String {
        let label = EnteredText.trimmed(line(field.label))
        return label.isEmpty ? name(field.kind) : label
    }

    /// `name` in quotation marks, cut to a length that leaves the sentence around it on the screen.
    static func quoted(_ name: String) -> String {
        let scalars = name.unicodeScalars
        return scalars.count > 60 ? "“\(String(scalars.prefix(60)))…”" : "“\(name)”"
    }
}

/// Names for fields listed together, no two of which read the same (`FieldWording.asRead`): the first of a name has it
/// plain, and each other a number after it.
struct FieldNames: Sendable, RedactedInLogs {
    private var given: Set<String> = []
    private var counts: [String: Int] = [:]

    /// The names for `names`, which come after all those given before. A number that would make one of them read as
    /// another is passed over: a field can be called "PIN 2".
    mutating func add(_ names: [String]) -> [String] {
        ListMeter.note(names.count)
        let read = names.map(FieldWording.asRead)
        let own = Set(read)
        return zip(names, read).map { name, read in
            if given.insert(read).inserted { return name }
            while true {
                counts[read, default: 1] += 1
                let number = counts[read, default: 1]
                let numbered = read.isEmpty ? "\(number)" : "\(read) \(number)"
                if !own.contains(numbered), given.insert(numbered).inserted {
                    return "\(FieldWording.withoutBlankEnd(name)) \(number)"
                }
            }
        }
    }
}

/// What a screen shows of a field, by its kind, and what its Copy button gives (PRD F1.2, F5.6, F5.7). The item's
/// screen, its earlier versions, the choice between conflicting values and the editor all ask this, so that none of them
/// shows or copies what another would not.
///
/// A passkey's stored value is its private key: it is never shown or copied, here or anywhere (`PasskeyDisplay`). A
/// one-time code's stored value is the key every code is made from: the code is what is shown and copied, and the key
/// only by a control of its own (`OneTimeCodeDisplay.setupKey`).
public struct FieldDisplay: Sendable, Identifiable, RedactedInLogs {
    public enum Content: Sendable, RedactedInLogs {
        /// Shown as it is, and selectable.
        case text(String)
        /// Hidden until the person asks.
        case secret(String)
        /// Hidden until the person asks; copied one at a time.
        case recoveryCodes([RecoveryCode])
        case oneTimeCode(OneTimeCodeDisplay)
        case passkey(PasskeyDisplay)
    }

    public struct RecoveryCode: Sendable, Identifiable, RedactedInLogs {
        /// Its place in the list, which is how a mark names it.
        public let id: Int
        public let code: String
        public let isUsed: Bool
    }

    /// The place of each key among those equal to it, from 0. An item can have two fields of one kind or of one name,
    /// and a screen has to name each apart.
    public static func places<Key: Hashable>(_ keys: [Key]) -> [Int] {
        ListMeter.note(keys.count)
        var counts: [Key: Int] = [:]
        return keys.map { key in
            defer { counts[key, default: 0] += 1 }
            return counts[key, default: 0]
        }
    }

    public let id: UUID
    public let kind: FieldKind
    public let name: String
    /// The question a security answer is to, as text on one line: it is not a secret.
    public let question: String?
    public let content: Content

    /// - Parameter isEarlier: The field is one of an earlier version (`EarlierField`).
    public init(_ field: Field, isEarlier: Bool = false) {
        id = field.id
        kind = field.kind
        name = FieldWording.name(of: field)
        question = field.question.map(FieldWording.line).flatMap { $0.isEmpty ? nil : $0 }
        switch field.kind {
        case .passkey:
            content = .passkey(PasskeyDisplay(field))
        case .totp:
            content = .oneTimeCode(OneTimeCodeDisplay(field, isEarlier: isEarlier))
        case .recoveryCodes:
            let used = field.usedRecoveryCodeIndices
            content = .recoveryCodes(
                field.recoveryCodes.enumerated().map {
                    RecoveryCode(id: $0.offset, code: $0.element, isUsed: used.contains($0.offset))
                })
        case .password, .securityQuestion, .apiKey, .pin, .custom:
            content = .secret(field.value)
        case .username, .email, .phoneNumber, .accountNumber, .url, .date, .text:
            content = .text(field.value)
        }
    }

    /// What a Copy button beside the field gives. `nil` where there is none: a passkey; a one-time code, whose code is
    /// made when Copy is pressed (`OneTimeCodeDisplay.code(at:)`); recovery codes, copied one by one; and nothing.
    public var copied: String? {
        switch content {
        case .text(let value), .secret(let value): return value.isEmpty ? nil : value
        case .recoveryCodes, .oneTimeCode, .passkey: return nil
        }
    }

    /// Whether anything of it is hidden until the person asks.
    public var isSecret: Bool {
        switch content {
        case .text, .passkey: return false
        case .secret, .recoveryCodes, .oneTimeCode: return true
        }
    }
}

/// What is shown of a passkey: the site it signs in to, the user name there and the day it was made.
public struct PasskeyDisplay: Sendable, Equatable {
    public struct Line: Sendable, Equatable {
        public let name: String
        public let value: String
    }

    /// Empty when the stored passkey cannot be read.
    public let lines: [Line]

    public static let unreadable = "This passkey cannot be read."

    init(_ field: Field) {
        guard let passkey = try? field.passkeyCredential() else {
            lines = []
            return
        }
        lines = [
            Line(name: "Site", value: HostText.ascii(passkey.relyingPartyID)),
            Line(name: "User name", value: FieldWording.line(passkey.userName)),
            Line(name: "Created", value: TrashRow.day(passkey.createdAt)),
        ]
    }

    public var text: String {
        lines.isEmpty ? Self.unreadable : lines.map { "\($0.name): \($0.value)" }.joined(separator: "\n")
    }
}

/// A one-time code as a screen shows it (PRD F6.3): a function of the stored key and of a date the caller passes, with
/// `TOTP` computing it. It keeps no time and no code.
public struct OneTimeCodeDisplay: Sendable, RedactedInLogs {
    /// Who the key says it is for, from its setup link; not a secret.
    public let account: String?
    /// Why no code can be made of what is stored; `nil` when one can.
    public let problem: String?
    /// The key as it is stored: for the control that shows it, or copies it to another app, and for nothing else.
    public let setupKey: String
    private let parameters: OTPParameters?

    static let missing = "No key is saved here."
    static let unusable = "No code can be made from what is saved here. Edit the item to enter the key again."
    /// The same of an earlier version, where there is nothing to edit.
    static let unusableEarlier = "No code can be made from what was saved here."
    /// Shown in place of a code when the clock reads a time no code can be made for.
    public static let clockProblem = "Check this device's date and time: no code can be made for them."

    init(_ field: Field, isEarlier: Bool = false) {
        setupKey = field.value
        parameters = try? field.otpParameters()
        let names = [parameters?.issuer, parameters?.account].compactMap { $0 }.map(FieldWording.line)
        account = names.isEmpty ? nil : names.joined(separator: " · ")
        let unusable = isEarlier ? Self.unusableEarlier : Self.unusable
        problem = parameters != nil ? nil : field.value.isEmpty ? Self.missing : unusable
    }

    /// The code valid at `date`, or `nil` where none can be made.
    public func code(at date: Date) -> OneTimeCode? {
        parameters.flatMap { try? TOTP.code(for: $0, at: date) }
    }

    /// The start of the second `date` is in: what a clock that asks for the code once a second counts from. Counted
    /// from any other moment it would show a code for up to a second after it changed.
    public static func wholeSecond(of date: Date) -> Date {
        Date(timeIntervalSinceReferenceDate: date.timeIntervalSinceReferenceDate.rounded(.down))
    }

    /// `code` in two groups, as people read it out: "123 456".
    public static func grouped(_ code: OneTimeCode) -> String {
        let half = code.code.index(code.code.startIndex, offsetBy: (code.code.count + 1) / 2)
        return "\(code.code[..<half]) \(code.code[half...])"
    }

    public static func remaining(_ code: OneTimeCode) -> String {
        "Changes in \(code.secondsRemaining) s"
    }

    /// What the codes are made from, without whom the key says it is for: two that differ in it show different codes.
    struct Source: Hashable, RedactedInLogs {
        let secret: Data
        let algorithm: OTPParameters.Algorithm
        let digits: Int
        let period: Int
    }

    var source: Source? {
        parameters.map {
            Source(secret: $0.secret, algorithm: $0.algorithm, digits: $0.digits, period: $0.period)
        }
    }
}
