import Foundation
import SecureMemory
import Testing
import WatchwordKit
import WatchwordModel

@Suite("Item payload codec")
struct ItemCodecTests {
    static let item = Item(
        vaultID: UUID(),
        title: "Bank — “Première” 🏦",
        scopes: [ServiceScope(host: "firstbank.co.uk", excludedHosts: ["mortgages.firstbank.co.uk"])],
        fields: [
            Field(kind: .password, label: "Password", value: "p@ss\u{0}word\n"),
            Field(kind: .securityQuestion, label: "Q1", value: "Rex", meta: ["question": "First pet?"]),
        ],
        tags: ["finance"],
        notes: "e\u{301}",
        createdAt: Date(timeIntervalSince1970: 1_800_000_000.25),
        modifiedAt: Date(timeIntervalSince1970: 1_800_000_001),
        version: 9,
        archived: true,
        trashedAt: Date(timeIntervalSince1970: 1_800_000_002),
        history: [ItemHistoryEntry(replacedAt: Date(timeIntervalSince1970: 1), version: 8, fields: [])],
        excludedFromSuggestions: true
    )

    @Test("every property survives encode and decode")
    func roundTrip() throws {
        #expect(try ItemCodec.decode(ItemCodec.encode(Self.item)) == Self.item)
    }

    @Test("oversized payloads are refused before decoding")
    func sizeCap() {
        let huge = [UInt8](repeating: 0x20, count: ItemCodec.maximumPayloadLength + 1)
        #expect(throws: ItemCodecError.payloadTooLarge(huge.count)) { try ItemCodec.decode(huge) }
        var big = Self.item
        big.notes = String(repeating: "x", count: ItemCodec.maximumPayloadLength)
        #expect(throws: ItemCodecError.self) { try ItemCodec.encode(big) }
    }

    @Test("malformed payloads surface as one error", arguments: ["", "{}", "[]", "{\"id\":1}", "\u{FEFF}{"])
    func malformed(_ text: String) {
        #expect(throws: ItemCodecError.malformedPayload) { try ItemCodec.decode(Array(text.utf8)) }
    }

    /// Merge-gate finding M1 on PR #24: a band engine reads a band it refused for a version that did not open again
    /// only once the merger's admission epoch moves, so the epoch must move whenever a later build may open what this
    /// one refused. Each value the codec enforces moves it alone, and the field kinds are length-prefixed.
    @Test("the admission epoch moves with each value the codec enforces, alone")
    func admissionEpochMovesWithEachInput() {
        let current = ItemCodec.admission
        var variants = [current]
        var variant = current
        variant.schemaVersions = 1...(current.schemaVersions.upperBound + 1)
        variants.append(variant)
        // A build that no longer reads the lowest version.
        variant.schemaVersions = 2...(current.schemaVersions.upperBound + 1)
        variants.append(variant)
        variant = current
        variant.maximumPayloadLength += 1
        variants.append(variant)
        variant = current
        variant.maximumEnvelopeLength += 1
        variants.append(variant)
        variant = current
        variant.fieldKinds.append("laterKind")
        variants.append(variant)
        variant = current
        variant.groupValueCases.append("laterCase")
        variants.append(variant)
        variant = current
        variant.decodingRevision += 1
        variants.append(variant)
        #expect(Set(variants.map(\.epoch)).count == variants.count)
        func admission(_ kinds: [String], _ cases: [String] = []) -> ItemCodec.Admission {
            ItemCodec.Admission(
                schemaVersions: 1...1, maximumPayloadLength: 1, maximumEnvelopeLength: 1, fieldKinds: kinds,
                groupValueCases: cases, decodingRevision: 1)
        }
        #expect(admission(["ab", "c"]).epoch != admission(["a", "bc"]).epoch)
        #expect(admission(["b", "a"]).epoch == admission(["a", "b"]).epoch, "kinds are a set")
        #expect(admission(["a", "a"]).epoch == admission(["a"]).epoch, "kinds are a set")
        #expect(admission([], ["ab", "c"]).epoch != admission([], ["a", "bc"]).epoch)
        #expect(admission([], ["b", "a", "a"]).epoch == admission([], ["a", "b"]).epoch, "cases are a set")
        #expect(admission(["a"], ["b"]).epoch != admission(["a", "b"]).epoch, "each list is counted")
        #expect(admission(["a"], ["b"]).epoch != admission([], ["a", "b"]).epoch, "each list is counted")
    }

    /// One value of each case of `ItemGroupValue`. The switch over `ItemGroupValue.Kind` is exhaustive, and
    /// `ItemGroupValue.kind` is too, so a case added to the enum does not compile until it has a `Kind`, and that
    /// `Kind` does not compile here until it has a value.
    static func groupValue(_ kind: ItemGroupValue.Kind) -> ItemGroupValue {
        let field = Field(
            id: UUID(uuidString: "F0000000-0000-4000-8000-0000000000AA")!, kind: .text, label: "L", value: "v",
            meta: ["m": "n"])
        switch kind {
        case .title: return .title("Other")
        case .scopes: return .scopes([ServiceScope(host: "example.org", excludedHosts: ["a.example.org"])])
        case .tags: return .tags(["tag"])
        case .archived: return .archived(true)
        case .trashedAt: return .trashedAt(Date(timeIntervalSince1970: 1_800_000_003))
        case .keptAfterDeletion: return .keptAfterDeletion(true)
        case .excludedFromSuggestions: return .excludedFromSuggestions(true)
        case .fieldOrder: return .fieldOrder([field.id])
        case .field: return .field(field)
        }
    }

    /// Merge-gate review of PR #24, round 2: a conflicting or retained value of a case this build does not have refuses
    /// the whole item, so the cases are part of the admission, as the field kinds are (M1). A later build that adds a
    /// case must move the epoch, or a band refused here for such an item stays unread after the upgrade. Every case
    /// decodes inside an item's conflicts, is named in the admission by the key its coding writes, and an unknown case
    /// is refused.
    @Test("the admission names every case of a conflicting value the codec decodes")
    func admissionNamesEveryConflictValueCase() throws {
        let admission = ItemCodec.admission
        #expect(admission.groupValueCases == ItemGroupValue.Kind.allCases.map(\.rawValue).sorted())
        let stamp = GroupStamp(revision: Revision(version: 9, device: UUID()), seen: VersionVector())
        for kind in ItemGroupValue.Kind.allCases {
            let value = Self.groupValue(kind)
            #expect(value.kind == kind)
            let encoded = try JSONDecoder().decode(JSONValue.self, from: JSONEncoder().encode(value))
            guard case .object(let object) = encoded else {
                Issue.record("\(kind) does not encode as an object")
                continue
            }
            #expect(Array(object.keys) == [kind.rawValue], "the case's key is not its Kind's raw value")
            #expect(admission.groupValueCases.contains(kind.rawValue), "\(kind) decodes but is not in the admission")
            var item = Self.item
            item.conflicts = [.title: [ConflictingValue(stamp: stamp, value: value)]]
            item.retainedValues = [ConflictingValue(stamp: stamp, value: value)]
            #expect(try ItemCodec.decode(ItemCodec.encode(item)) == item)
        }
        var item = Self.item
        item.conflicts = [.title: [ConflictingValue(stamp: stamp, value: .title("Other"))]]
        let text = String(decoding: try ItemCodec.encode(item).unprotectedCopy(), as: UTF8.self)
        #expect(text.contains("\"value\":{\"title\":"))
        let later = text.replacingOccurrences(of: "\"value\":{\"title\":", with: "\"value\":{\"laterCase\":")
        #expect(throws: ItemCodecError.malformedPayload) { try ItemCodec.decode(Array(later.utf8)) }
    }

    /// Merge-gate finding M1: the admission is what the codec enforces, not a description beside it. Every field kind
    /// it names decodes, a kind outside them refuses the whole item, and its payload limit is the decoder's.
    @Test("the admission names the limits and field kinds the codec enforces")
    func admissionIsWhatTheCodecEnforces() throws {
        let admission = ItemCodec.admission
        #expect(admission.schemaVersions == ItemCodec.schemaVersions)
        #expect(admission.maximumEnvelopeLength == ItemCodec.maximumEnvelopeLength)
        #expect(admission.maximumEnvelopeLength > admission.maximumPayloadLength)
        #expect(admission.decodingRevision == ItemCodec.decodingRevision)
        var item = Self.item
        item.fields = try admission.fieldKinds.map {
            Field(kind: try #require(FieldKind(rawValue: $0)), label: $0, value: "v")
        }
        #expect(try ItemCodec.decode(ItemCodec.encode(item)) == item)
        // And every kind the codec decodes is admitted: a kind it reads that the admission left out would leave a band
        // refused under an earlier build unread once this one reads it.
        for kind in FieldKind.allCases {
            item.fields = [Field(kind: kind, label: kind.rawValue, value: "v")]
            #expect(try ItemCodec.decode(ItemCodec.encode(item)) == item)
            #expect(admission.fieldKinds.contains(kind.rawValue), "\(kind) decodes but is not in the admission")
        }
        let text = String(decoding: try ItemCodec.encode(Self.item).unprotectedCopy(), as: UTF8.self)
        #expect(text.contains("\"kind\":\"password\""))
        let later = text.replacingOccurrences(of: "\"kind\":\"password\"", with: "\"kind\":\"laterKind\"")
        #expect(throws: ItemCodecError.malformedPayload) { try ItemCodec.decode(Array(later.utf8)) }
        let over = [UInt8](repeating: 0x20, count: admission.maximumPayloadLength + 1)
        #expect(throws: ItemCodecError.payloadTooLarge(over.count)) { try ItemCodec.decode(over) }
        let at = [UInt8](repeating: 0x20, count: admission.maximumPayloadLength)
        #expect(throws: ItemCodecError.malformedPayload) { try ItemCodec.decode(at) }
    }

    /// An item with every part the codec stores filled in, so that every key it can write is in its encoding.
    static var fullItem: Item {
        let device = UUID(uuidString: "D0000000-0000-4000-8000-000000000001")!
        let revision = Revision(version: 9, device: device)
        let seen = VersionVector([device: 9])
        let stamp = GroupStamp(revision: revision, seen: seen)
        var item = Self.item
        for index in item.fields.indices {
            item.fields[index].id = UUID(uuidString: "F0000000-0000-4000-8000-00000000000\(index)")!
        }
        let field = item.fields[0]
        item.revisions = [.title: stamp, .field(field.id): stamp]
        // A conflict of every case, each under its own group, since the walk reads the first element of each array.
        item.conflicts = Dictionary(
            uniqueKeysWithValues: ItemGroupValue.Kind.allCases.map { kind in
                let group = kind == .field ? ItemGroup.field(field.id) : ItemGroup(rawValue: kind.rawValue)
                return (group, [ConflictingValue(stamp: stamp, value: Self.groupValue(kind))])
            })
        item.retainedValues = [ConflictingValue(stamp: stamp, value: .field(field))]
        item.clock = seen
        let line = NoteLine.ID(revision: revision, index: 0, nonce: 7)
        item.noteLines = [NoteLine(id: line, after: nil, text: "e\u{301}", removed: true, removedBy: [revision])]
        item.fieldOrder = item.fields.map(\.id)
        item.discards = [.title: [ItemDiscard(revision: revision, seen: seen)]]
        item.history[0].writtenBy = [revision]
        item.history[0].fields = [field]
        return item
    }

    /// Merge-gate finding M1: the decoding rules no value of `ItemCodec.Admission` names are pinned to
    /// `ItemCodec.decodingRevision`. Each key of a full item's encoding (the first element of each array) is removed in
    /// turn; those whose absence refuses the item are the required keys. Making one optional, or loosening what an
    /// absent key used to refuse, lets this build open what an earlier one refused: raise `ItemCodec.decodingRevision`
    /// (so that bands refused under the earlier rules are read again) and record the new list here. A new key that is
    /// required makes nothing open that did not, but is recorded the same way.
    @Test("the keys an item must hold are pinned to the codec's decoding revision")
    func requiredKeysArePinnedToTheDecodingRevision() throws {
        let item = Self.fullItem
        #expect(try ItemCodec.decode(ItemCodec.encode(item)) == item)
        let json = try JSONDecoder().decode(JSONValue.self, from: Data(try ItemCodec.encode(item).unprotectedCopy()))
        var required: [String] = []
        for path in json.keyPaths() {
            let reduced = try JSONEncoder().encode(json.removing(path))
            if (try? ItemCodec.decode(Array(reduced))) == nil { required.append(path.joined(separator: ".")) }
        }
        let expected: [UInt64: [String]] = [
            1: [
                "archived", "conflicts.archived.[].stamp", "conflicts.archived.[].stamp.revision",
                "conflicts.archived.[].stamp.revision.device", "conflicts.archived.[].stamp.revision.version",
                "conflicts.archived.[].stamp.seen", "conflicts.archived.[].value",
                "conflicts.archived.[].value.archived", "conflicts.archived.[].value.archived._0",
                "conflicts.excludedFromSuggestions.[].stamp", "conflicts.excludedFromSuggestions.[].stamp.revision",
                "conflicts.excludedFromSuggestions.[].stamp.revision.device",
                "conflicts.excludedFromSuggestions.[].stamp.revision.version",
                "conflicts.excludedFromSuggestions.[].stamp.seen", "conflicts.excludedFromSuggestions.[].value",
                "conflicts.excludedFromSuggestions.[].value.excludedFromSuggestions",
                "conflicts.excludedFromSuggestions.[].value.excludedFromSuggestions._0",
                "conflicts.field.F0000000-0000-4000-8000-000000000000.[].stamp",
                "conflicts.field.F0000000-0000-4000-8000-000000000000.[].stamp.revision",
                "conflicts.field.F0000000-0000-4000-8000-000000000000.[].stamp.revision.device",
                "conflicts.field.F0000000-0000-4000-8000-000000000000.[].stamp.revision.version",
                "conflicts.field.F0000000-0000-4000-8000-000000000000.[].stamp.seen",
                "conflicts.field.F0000000-0000-4000-8000-000000000000.[].value",
                "conflicts.field.F0000000-0000-4000-8000-000000000000.[].value.field",
                "conflicts.field.F0000000-0000-4000-8000-000000000000.[].value.field._0.id",
                "conflicts.field.F0000000-0000-4000-8000-000000000000.[].value.field._0.kind",
                "conflicts.field.F0000000-0000-4000-8000-000000000000.[].value.field._0.label",
                "conflicts.field.F0000000-0000-4000-8000-000000000000.[].value.field._0.meta",
                "conflicts.field.F0000000-0000-4000-8000-000000000000.[].value.field._0.value",
                "conflicts.fieldOrder.[].stamp", "conflicts.fieldOrder.[].stamp.revision",
                "conflicts.fieldOrder.[].stamp.revision.device", "conflicts.fieldOrder.[].stamp.revision.version",
                "conflicts.fieldOrder.[].stamp.seen", "conflicts.fieldOrder.[].value",
                "conflicts.fieldOrder.[].value.fieldOrder", "conflicts.fieldOrder.[].value.fieldOrder._0",
                "conflicts.keptAfterDeletion.[].stamp", "conflicts.keptAfterDeletion.[].stamp.revision",
                "conflicts.keptAfterDeletion.[].stamp.revision.device",
                "conflicts.keptAfterDeletion.[].stamp.revision.version", "conflicts.keptAfterDeletion.[].stamp.seen",
                "conflicts.keptAfterDeletion.[].value", "conflicts.keptAfterDeletion.[].value.keptAfterDeletion",
                "conflicts.keptAfterDeletion.[].value.keptAfterDeletion._0", "conflicts.scopes.[].stamp",
                "conflicts.scopes.[].stamp.revision", "conflicts.scopes.[].stamp.revision.device",
                "conflicts.scopes.[].stamp.revision.version", "conflicts.scopes.[].stamp.seen",
                "conflicts.scopes.[].value", "conflicts.scopes.[].value.scopes", "conflicts.scopes.[].value.scopes._0",
                "conflicts.scopes.[].value.scopes._0.[].excludedHosts", "conflicts.scopes.[].value.scopes._0.[].host",
                "conflicts.scopes.[].value.scopes._0.[].includeSubdomains", "conflicts.tags.[].stamp",
                "conflicts.tags.[].stamp.revision", "conflicts.tags.[].stamp.revision.device",
                "conflicts.tags.[].stamp.revision.version", "conflicts.tags.[].stamp.seen", "conflicts.tags.[].value",
                "conflicts.tags.[].value.tags", "conflicts.tags.[].value.tags._0", "conflicts.title.[].stamp",
                "conflicts.title.[].stamp.revision", "conflicts.title.[].stamp.revision.device",
                "conflicts.title.[].stamp.revision.version", "conflicts.title.[].stamp.seen",
                "conflicts.title.[].value", "conflicts.title.[].value.title", "conflicts.title.[].value.title._0",
                "conflicts.trashedAt.[].stamp", "conflicts.trashedAt.[].stamp.revision",
                "conflicts.trashedAt.[].stamp.revision.device", "conflicts.trashedAt.[].stamp.revision.version",
                "conflicts.trashedAt.[].stamp.seen", "conflicts.trashedAt.[].value",
                "conflicts.trashedAt.[].value.trashedAt", "createdAt", "discards.title.[].revision.device",
                "discards.title.[].revision.version", "discards.title.[].seen", "excludedFromSuggestions", "fields",
                "fields.[].id", "fields.[].kind", "fields.[].label", "fields.[].meta", "fields.[].value", "history",
                "history.[].fields", "history.[].fields.[].id", "history.[].fields.[].kind",
                "history.[].fields.[].label", "history.[].fields.[].meta", "history.[].fields.[].value",
                "history.[].replacedAt", "history.[].version", "history.[].writtenBy.[].device",
                "history.[].writtenBy.[].version", "id", "modifiedAt", "noteLines.[].id", "noteLines.[].id.index",
                "noteLines.[].id.revision", "noteLines.[].id.revision.device", "noteLines.[].id.revision.version",
                "noteLines.[].removed", "noteLines.[].removedBy.[].device", "noteLines.[].removedBy.[].version",
                "noteLines.[].text", "notes", "retainedValues.[].stamp", "retainedValues.[].stamp.revision",
                "retainedValues.[].stamp.revision.device", "retainedValues.[].stamp.revision.version",
                "retainedValues.[].stamp.seen", "retainedValues.[].value", "retainedValues.[].value.field",
                "retainedValues.[].value.field._0.id", "retainedValues.[].value.field._0.kind",
                "retainedValues.[].value.field._0.label", "retainedValues.[].value.field._0.meta",
                "retainedValues.[].value.field._0.value",
                "revisions.field.F0000000-0000-4000-8000-000000000000.revision",
                "revisions.field.F0000000-0000-4000-8000-000000000000.revision.device",
                "revisions.field.F0000000-0000-4000-8000-000000000000.revision.version",
                "revisions.field.F0000000-0000-4000-8000-000000000000.seen", "revisions.title.revision",
                "revisions.title.revision.device", "revisions.title.revision.version", "revisions.title.seen", "scopes",
                "scopes.[].excludedHosts", "scopes.[].host", "scopes.[].includeSubdomains", "tags", "title", "vaultID",
                "version",
            ]
        ]
        #expect(
            expected[ItemCodec.decodingRevision] == required.sorted(),
            "the decoding rules changed: raise ItemCodec.decodingRevision and record the required keys")
    }
}

/// A JSON value as it was read, numbers kept as integers where they are, so that a payload re-encoded without one key
/// is the payload less that key.
private indirect enum JSONValue: Codable, Equatable {
    case object([String: JSONValue])
    case array([JSONValue])
    case string(String)
    case unsigned(UInt64)
    case signed(Int64)
    case double(Double)
    case bool(Bool)
    case null

    init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let value = try? container.decode(Bool.self) {
            self = .bool(value)
        } else if let value = try? container.decode(String.self) {
            self = .string(value)
        } else if let value = try? container.decode(UInt64.self) {
            self = .unsigned(value)
        } else if let value = try? container.decode(Int64.self) {
            self = .signed(value)
        } else if let value = try? container.decode(Double.self) {
            self = .double(value)
        } else if let value = try? container.decode([JSONValue].self) {
            self = .array(value)
        } else {
            self = .object(try container.decode([String: JSONValue].self))
        }
    }

    func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .object(let value): try container.encode(value)
        case .array(let value): try container.encode(value)
        case .string(let value): try container.encode(value)
        case .unsigned(let value): try container.encode(value)
        case .signed(let value): try container.encode(value)
        case .double(let value): try container.encode(value)
        case .bool(let value): try container.encode(value)
        case .null: try container.encodeNil()
        }
    }

    /// The path of every key of every object, descending into the first element of each array (written `[]`).
    func keyPaths(under prefix: [String] = []) -> [[String]] {
        switch self {
        case .object(let members):
            return members.keys.sorted().flatMap { key in
                [prefix + [key]] + members[key]!.keyPaths(under: prefix + [key])
            }
        case .array(let elements):
            return elements.first?.keyPaths(under: prefix + ["[]"]) ?? []
        default:
            return []
        }
    }

    /// The value with the key at `path` removed (in the first element of each array on the way).
    func removing(_ path: [String]) -> JSONValue {
        guard let head = path.first else { return self }
        switch self {
        case .object(var members):
            if path.count == 1 {
                members[head] = nil
            } else if let member = members[head] {
                members[head] = member.removing(Array(path.dropFirst()))
            }
            return .object(members)
        case .array(var elements) where head == "[]" && !elements.isEmpty:
            elements[0] = elements[0].removing(Array(path.dropFirst()))
            return .array(elements)
        default:
            return self
        }
    }
}

@Suite("Emergency Kit")
struct EmergencyKitTests {
    @Test("the setup code round-trips and is not a URL")
    func setupCode() {
        let kit = EmergencyKit(
            accountID: UUID(), secretKey: "WW-ABCDEF-GHJKM-NPQRS-TUVWX-YZ234-56", createdAt: Date())
        #expect(kit.setupCode.hasPrefix("WWKIT1:"))
        #expect(URL(string: kit.setupCode)?.host == nil)
        let parsed = EmergencyKit.parseSetupCode(kit.setupCode)
        #expect(parsed?.accountID == kit.accountID)
        #expect(parsed?.secretKey == kit.secretKey)
    }

    @Test(
        "anything else is not a setup code",
        arguments: ["", "WWKIT1", "WWKIT2:\(UUID().uuidString):x", "WWKIT1:not-a-uuid:x", "WWKIT1:\(UUID()):x:y"])
    func rejects(_ text: String) {
        #expect(EmergencyKit.parseSetupCode(text) == nil)
    }
}

@Suite("Recovery codes")
struct RecoveryCodeTests {
    @Test("codes can be marked used and unused; out-of-range indices are ignored")
    func marking() {
        var field = Field(kind: .recoveryCodes, label: "Backup codes", value: "1111 2222\n3333 4444\n5555 6666")
        #expect(field.recoveryCodes == ["1111 2222", "3333 4444", "5555 6666"])
        field.markRecoveryCode(at: 1, used: true)
        field.markRecoveryCode(at: 2, used: true)
        field.markRecoveryCode(at: 7, used: true)
        #expect(field.usedRecoveryCodeIndices == [1, 2])
        field.markRecoveryCode(at: 2, used: false)
        #expect(field.usedRecoveryCodeIndices == [1])
        var password = Field(kind: .password, label: "Password", value: "x")
        password.markRecoveryCode(at: 0, used: true)
        #expect(password.meta.isEmpty)
    }
}
