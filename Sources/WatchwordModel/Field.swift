import Foundation

/// The kinds of values an account item can hold (PRD F1.2).
public enum FieldKind: String, Codable, Sendable, CaseIterable {
    case username
    case email
    case phoneNumber
    case password
    case totp
    case passkey
    case securityQuestion
    case apiKey
    case pin
    case recoveryCodes
    case accountNumber
    case url
    case date
    case text
    case custom

    /// Whether values of this kind are secrets that must be concealed by default and never indexed.
    public var isSecret: Bool {
        switch self {
        case .password, .totp, .passkey, .securityQuestion, .apiKey, .pin, .recoveryCodes, .custom:
            return true
        case .username, .email, .phoneNumber, .accountNumber, .url, .date, .text:
            return false
        }
    }
}

/// One typed field inside an item. `value` is a plaintext string in memory only; on disk the whole
/// item is a single ciphertext (see `docs/02-architecture.md` §5).
public struct Field: Hashable, Codable, Sendable, Identifiable {
    public var id: UUID
    public var kind: FieldKind
    public var label: String
    public var value: String
    /// What the field records beside its value: a `securityQuestion`'s question (`question`), which `recoveryCodes` are
    /// used (`usedRecoveryCodeIndices`), what an import noted of the source, and what AutoFill noted of a site's
    /// report.
    public var meta: [String: String]

    public init(id: UUID = UUID(), kind: FieldKind, label: String, value: String, meta: [String: String] = [:]) {
        self.id = id
        self.kind = kind
        self.label = label
        self.value = value
        self.meta = meta
    }
}

/// A security question (PRD F1.2, scenario S3): `value` is the answer, and `meta["question"]` the question as the site
/// asks it.
extension Field {
    public static let questionKey = "question"

    /// The question; `nil` for any other kind, and where none is recorded.
    public var question: String? {
        kind == .securityQuestion ? meta[Field.questionKey] : nil
    }
}

/// 2FA recovery codes (PRD F1.2, scenario S2): `value` holds one code per line and `meta["used"]` the zero-based
/// indices of spent codes, comma-separated.
extension Field {
    public static let usedCodesKey = "used"

    public var recoveryCodes: [String] {
        guard kind == .recoveryCodes else { return [] }
        ListMeter.note(value.utf8.count)
        return value.split(whereSeparator: \.isNewline).map(String.init)
    }

    /// The list is read once, whatever `meta` holds: another member of a shared vault can write as many marks as codes,
    /// and reading it for each mark held the session, or the screen, for minutes (review finding Z295).
    public var usedRecoveryCodeIndices: Set<Int> {
        guard kind == .recoveryCodes, let used = meta[Field.usedCodesKey] else { return [] }
        ListMeter.note(used.utf8.count)
        let codes = recoveryCodes.indices
        return Set(used.split(separator: ",").compactMap { Int($0) }.filter { codes.contains($0) })
    }

    /// Marks the code at `index` as spent (or unspent). Out-of-range indices are ignored.
    public mutating func markRecoveryCode(at index: Int, used: Bool) {
        guard kind == .recoveryCodes, recoveryCodes.indices.contains(index) else { return }
        var indices = usedRecoveryCodeIndices
        if used { indices.insert(index) } else { indices.remove(index) }
        setUsedRecoveryCodes(indices)
    }

    /// Replaces the list of codes, each mark going with its code: a code of the new list is used where the same code
    /// (the same bytes) was used in the old one, equal codes taken in order, and one the old list did not hold is
    /// unused. So a mark never lands on another code, wherever a code was put in, taken out or moved.
    public mutating func replaceRecoveryCodes(with list: String) {
        guard kind == .recoveryCodes else { return }
        let used = usedRecoveryCodeIndices
        var marks: [[UInt8]: [Bool]] = [:]
        for (index, code) in recoveryCodes.enumerated() {
            marks[Array(code.utf8), default: []].append(used.contains(index))
        }
        value = list
        var seen: [[UInt8]: Int] = [:]
        var kept = Set<Int>()
        for (index, code) in recoveryCodes.enumerated() {
            let code = Array(code.utf8)
            let place = seen[code, default: 0]
            seen[code] = place + 1
            if let old = marks[code], place < old.count, old[place] { kept.insert(index) }
        }
        if meta[Field.usedCodesKey] != nil { setUsedRecoveryCodes(kept) }
    }

    /// Marks exactly the codes at `indices`, which name codes of the list as it is now.
    package mutating func setUsedRecoveryCodes(_ indices: Set<Int>) {
        meta[Field.usedCodesKey] = indices.sorted().map(String.init).joined(separator: ",")
    }
}
