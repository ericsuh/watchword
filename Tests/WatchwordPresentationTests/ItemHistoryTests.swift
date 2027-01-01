import Foundation
import Testing
import WatchwordAutoFill
import WatchwordKit
import WatchwordModel
import WatchwordSync
import WatchwordTestSupport

@testable import WatchwordPresentation

/// An item's earlier versions, and one field of them put back (PRD F1.4; docs/02-architecture.md §15).
@Suite("Screen models: an item's history") @MainActor
struct ItemHistoryTests {
    /// A real session with one item in it, and the decisions made on its screen.
    @MainActor private final class Setting {
        let vault = TestVault()
        let locks = LockSignal()
        private(set) var item: Item!
        private(set) var model: ItemDecisionModel!

        init(_ fields: [Field]) async throws {
            try await vault.createAccount()
            let personal = try #require(await vault.session.personalVaultID)
            var draft = Item(
                vaultID: personal, title: "Library", scopes: [ServiceScope(host: "citylibrary.org")], fields: fields)
            draft.notes = "a note"
            item = try await vault.session.save(draft)
            let session = vault.session
            let id = item.id
            model = ItemDecisionModel(context: ScreenContext(session: session, locks: locks)) { [weak self] in
                self?.item = try await session.item(id: id)
            }
        }

        /// The person edits the item, one second after the last time.
        func edit(_ change: (inout Item) -> Void) async throws {
            await vault.clock.advance(by: 1)
            var draft = try await vault.session.item(id: item.id)
            change(&draft)
            item = try await vault.session.save(draft)
        }

        func version(_ index: Int) throws -> EarlierVersion {
            let row = ItemHistoryList(item, limit: .max).rows[index]
            return try #require(EarlierVersion(row.id, of: item))
        }

        func putBack(_ field: Int = 0, of version: Int) async throws {
            await vault.clock.advance(by: 1)
            try await model.putBack(try self.version(version).fields[field], in: item)
        }
    }

    private static func password(_ value: String, label: String = "Password") -> Field {
        Field(kind: .password, label: label, value: value)
    }

    private static func item(_ fields: [Field], history: [ItemHistoryEntry]) -> Item {
        Item(vaultID: UUID(), title: "x", scopes: [], fields: fields, version: 9, history: history)
    }

    private static func entry(_ fields: [Field], at seconds: TimeInterval = 1_700_000_000, version: UInt64 = 1)
        -> ItemHistoryEntry
    {
        ItemHistoryEntry(replacedAt: Date(timeIntervalSince1970: seconds), version: version, fields: fields)
    }

    /// The first field of the only earlier version.
    private static func earlier(_ old: Field, now: [Field], change: (inout Item) -> Void = { _ in }) throws
        -> (field: EarlierField, item: Item)
    {
        var item = item(now, history: [entry([old])])
        change(&item)
        let row = try #require(ItemHistoryList(item).rows.first)
        return (try #require(EarlierVersion(row.id, of: item)?.fields.first), item)
    }

    // MARK: What is shown

    @Test("every earlier version is listed, newest first, with the names of what changed and no value")
    func listed() async throws {
        let s = try await Setting([Field(kind: .username, label: "User", value: "pat"), Self.password("first")])
        #expect(ItemHistoryList.button(for: s.item) == nil && ItemHistoryList(s.item).rows.isEmpty)
        try await s.edit { $0.fields[1].value = "second" }
        #expect(ItemHistoryList.button(for: s.item) == "1 Earlier Version")
        try await s.edit {
            $0.fields[0].value = "sam"
            $0.fields.append(Field(kind: .pin, label: "", value: "1234"))
        }
        // A title is in no history, which the screen says.
        try await s.edit { $0.title = "City library" }
        try await s.edit { $0.fields.remove(at: 1) }

        #expect(ItemHistoryList.button(for: s.item) == "3 Earlier Versions")
        let list = ItemHistoryList(s.item)
        #expect(list.total == 3 && !list.hasMore)
        #expect(
            list.rows.map(\.changes) == ["Changed: “Password”", "Changed: “User”, “PIN”", "Changed: “Password”"])
        #expect(list.rows.allSatisfy { $0.title.hasPrefix("Replaced ") && $0.title != "Replaced at an unknown time" })
        #expect(try s.version(2).fields.map(\.display.copied) == ["pat", "first"])
        #expect(try s.version(1).fields.map(\.display.copied) == ["pat", "second"])
        #expect(try s.version(0).fields.map(\.display.copied) == ["sam", "second", "1234"])
        #expect(try s.version(0).title == list.rows[0].title)
    }

    @Test("a version is found by the same name once there are more, and one that is gone is not another")
    func named() async throws {
        let s = try await Setting([Self.password("first")])
        try await s.edit { $0.fields[0].value = "second" }
        let id = try s.version(0).id
        try await s.edit { $0.fields[0].value = "third" }
        #expect(try #require(EarlierVersion(id, of: s.item)).fields[0].display.copied == "first")

        // Undated ones of a file are told apart by their place.
        let undated = ["a", "b"].map { Self.entry([Self.password($0)], at: 0, version: 0) }
        let item = Self.item([Self.password("now")], history: undated)
        let rows = ItemHistoryList(item).rows
        #expect(Set(rows.map(\.id)).count == 2)
        #expect(rows.compactMap { EarlierVersion($0.id, of: item)?.fields[0].display.copied } == ["a", "b"])
        #expect(EarlierVersion(id, of: item) == nil)
    }

    @Test("a long history is listed fifty at a time")
    func paged() {
        let history = (0..<120).map { Self.entry([Self.password("\($0)")], version: UInt64(200 - $0)) }
        let item = Self.item([Self.password("now")], history: history)
        let first = ItemHistoryList(item)
        #expect(first.rows.count == ItemHistoryList.step && first.total == 120 && first.hasMore)
        let all = ItemHistoryList(item, limit: 150)
        #expect(all.rows.count == 120 && !all.hasMore)
        #expect(Array(all.rows.map(\.id).prefix(50)) == first.rows.map(\.id))
        #expect(ItemHistoryList(item, limit: -1).rows.isEmpty)
        // One more since the person was shown the first fifty: the last of them is still listed, and not without end.
        #expect(
            ItemHistoryList(item, listedAt: 119).rows.count == 51
                && ItemHistoryList(item, listedAt: 120).rows.count == 50)
        #expect(
            ItemHistoryList(item, listedAt: 1).rows.count == 100
                && ItemHistoryList(item, listedAt: 200).rows.count == 50)
        #expect(ItemHistoryList(item, limit: .max, listedAt: 100).rows.count == 120)
    }

    @Test("a change of a code's mark or of a question is named, and the same marks written another way are not")
    func marksAndQuestions() {
        func changes(_ old: Field, _ change: (inout Field) -> Void) -> String {
            var now = old
            change(&now)
            return ItemHistoryList(Self.item([now], history: [Self.entry([old])])).rows[0].changes
        }
        let codes = Field(kind: .recoveryCodes, label: "Codes", value: "a\nb", meta: [Field.usedCodesKey: "0"])
        #expect(changes(codes) { $0.markRecoveryCode(at: 1, used: true) } == "Changed: “Codes”")
        #expect(changes(codes) { $0.meta[Field.usedCodesKey] = "0,0,9" } == ItemHistoryList.nothingVisible)
        let question = Field(
            kind: .securityQuestion, label: "School", value: "Hill", meta: [Field.questionKey: "First school?"])
        #expect(changes(question) { $0.meta[Field.questionKey] = "Last school?" } == "Changed: “School”")
    }

    @Test("the list says that an earlier title, website, tag or note is not kept")
    func gapIsSaid() {
        #expect(ItemHistoryList.explanation.contains("An earlier title, website, tag or note is not kept."))
    }

    @Test("a change is named by at most three fields, and one nobody could see is said to be none")
    func changes() {
        let fields = (0..<5).map { Field(kind: .text, label: "T\($0)", value: "a") }
        let changed = fields.map { Field(id: $0.id, kind: .text, label: $0.label, value: "b") }
        #expect(
            ItemHistoryList(Self.item(changed, history: [Self.entry(fields)])).rows[0].changes
                == "Changed: “T0”, “T1”, “T2” and 2 more")
        var reported = fields[0]
        reported.meta["autofill.lastReport"] = "1700000000"
        let unseen = Self.item([reported, fields[1]], history: [Self.entry([fields[1], fields[0]])])
        #expect(ItemHistoryList(unseen).rows[0].changes == ItemHistoryList.nothingVisible)
        // Two spellings of one letter are two passwords.
        let spelled = Self.password("caf\u{E9}")
        var other = spelled
        other.value = "cafe\u{301}"
        #expect(
            ItemHistoryList(Self.item([spelled], history: [Self.entry([other])])).rows[0].changes
                == "Changed: “Password”")
    }

    @Test(
        "a time that was not given, or that no calendar shows, is not shown",
        arguments: zip(
            [0, -1e300, 1e300, 253_402_300_800, 1_700_000_000], [true, true, true, true, false]))
    func dates(seconds: TimeInterval, isUnknown: Bool) {
        let title = ItemHistoryList.replaced(Date(timeIntervalSince1970: seconds))
        #expect((title == "Replaced at an unknown time") == isUnknown)
    }

    @Test("a one-time code nobody can make is not said to be there to edit")
    func unusableCode() throws {
        let (field, _) = try Self.earlier(Field(kind: .totp, label: "", value: "?"), now: [])
        guard case .oneTimeCode(let code) = field.display.content else { throw Failure() }
        #expect(code.problem == OneTimeCodeDisplay.unusableEarlier)
    }

    private struct Failure: Error {}

    // MARK: Put back

    @Test("an old password is put back alone: a new version, with everything else and the whole history kept")
    func putBack() async throws {
        let s = try await Setting([Field(kind: .username, label: "User", value: "pat"), Self.password("first")])
        try await s.edit { $0.fields[1].value = "second" }
        try await s.edit {
            $0.fields[0].value = "sam"
            $0.title = "City library"
            $0.scopes = [ServiceScope(host: "library.example")]
            $0.tags = ["books"]
        }
        let before = s.item!
        #expect(try s.version(1).fields.map(\.standing) == [.different, .different])
        #expect(try s.version(1).explanation(mayWrite: true) == EarlierVersion.putBackExplanation)
        try await s.putBack(1, of: 1)

        let after = s.item!
        #expect(s.model.notice(about: after.id) == nil)
        #expect(after.version == before.version + 1)
        #expect(after.fields.map(\.value) == ["sam", "first"], "only the password")
        #expect(after.fields.map(\.id) == before.fields.map(\.id))
        #expect(
            after.title == before.title && after.scopes == before.scopes && after.tags == before.tags
                && after.notes == before.notes && after.createdAt == before.createdAt)
        #expect(after.history.count == before.history.count + 1)
        #expect(Array(after.history.dropFirst()) == before.history && after.history[0].fields == before.fields)
        #expect(after.revisions[.field(after.fields[0].id)] == before.revisions[.field(after.fields[0].id)])
        // What was replaced can be put back in turn, and what is the same now is not offered.
        #expect(try s.version(2).fields[1].standing == .same)
        try await s.putBack(1, of: 0)
        #expect(s.item.fields[1].value == "second")
    }

    @Test("nothing is written over an item that changed since, and the screen says so and reads it again")
    func changedSince() async throws {
        let s = try await Setting([Self.password("first")])
        try await s.edit { $0.fields[0].value = "second" }
        let (field, shown) = (try s.version(0).fields[0], s.item!)
        try await s.edit { $0.fields[0].value = "third" }
        try await s.model.putBack(field, in: shown)
        #expect(
            s.model.notice(about: shown.id) == ErrorWording.message(for: VaultError.versionConflict(shown.id)))
        #expect(s.item.fields[0].value == "third" && s.item.history.count == 2)
        try await s.model.putBack(try s.version(1).fields[0], in: s.item)
        #expect(s.item.fields[0].value == "first" && s.model.notice(about: shown.id) == nil)
    }

    @Test("a locked vault puts nothing back")
    func locked() async throws {
        let s = try await Setting([Self.password("first")])
        try await s.edit { $0.fields[0].value = "second" }
        let field = try s.version(0).fields[0]
        await s.vault.session.lock()
        await #expect(throws: VaultError.locked) { try await s.model.putBack(field, in: s.item) }
        try await s.vault.session.unlock(password: TestVault.password)
        #expect(try await s.vault.session.item(id: s.item.id).fields[0].value == "second")
    }

    /// PRD F4.5: a former member still sees the earlier versions of the copies here, and the session refuses the rest.
    @Test("in a shared vault a removed member sees an earlier version and puts nothing back")
    func removedMember() async throws {
        let household = SharedVaultHousehold()
        let home = try await household.household(roles: [.readWrite], seed: 884)
        let reader = try #require(home.members.first)
        var draft = try await home.owner.session.save(
            Item(vaultID: home.vaultID, title: "Router", scopes: [], fields: [Self.password("first")]))
        draft.fields[0].value = "second"
        try await home.owner.session.save(draft)
        try await home.owner.session.syncAll()
        try await reader.session.syncAll()
        try await home.owner.session.removeMember(reader.accountID, from: home.vaultID)
        try await reader.session.syncAll()

        let shown = try await reader.session.item(id: draft.id)
        let row = try #require(ItemHistoryList(shown).rows.first)
        let field = try #require(EarlierVersion(row.id, of: shown)?.fields.first)
        #expect(field.display.copied == "first" && field.standing == .different)
        let model = ItemDecisionModel(context: ScreenContext(session: reader.session)) {}
        try await model.putBack(field, in: shown)
        #expect(model.notice(about: shown.id) == ErrorWording.readOnly(.notAMember))
        #expect(try await reader.session.item(id: shown.id) == shown)
    }

    @Test("a field that was taken out comes back whole, under its own ID, where it stood", arguments: [0, 1, 2])
    func removed(place: Int) async throws {
        let answer = Field(
            kind: .securityQuestion, label: "Pet", value: "Rex", meta: ["question": "Which pet?", "source": "a file"])
        var fields = [Self.password("p"), Field(kind: .username, label: "User", value: "pat")]
        fields.insert(answer, at: place)
        let s = try await Setting(fields)
        try await s.edit { $0.fields.remove(at: place) }
        #expect(try s.version(0).fields[place].standing == .removed)
        let order = s.item.revisions[.fieldOrder]
        try await s.putBack(place, of: 0)
        #expect(s.item.fields == fields)
        #expect(s.item.revisions[.fieldOrder] == order, "the fields were not given a new order")
        #expect(try s.version(0).fields.map(\.standing) == [.same, .same])
    }

    @Test("a field's name and question go back with its value, and what is recorded beside it stays as it is")
    func beside() throws {
        let id = UUID()
        let old = Field(
            id: id, kind: .securityQuestion, label: "Pet", value: "Rex", meta: ["question": "Which pet?", "x": "old"])
        let now = Field(
            id: id, kind: .securityQuestion, label: "Street", value: "Elm", meta: ["question": "Where?", "x": "new"])
        let (field, item) = try Self.earlier(old, now: [now])
        let result = try #require(field.putBack(into: item)?.fields[0])
        #expect(result.label == "Pet" && result.value == "Rex")
        #expect(result.meta == ["question": "Which pet?", "x": "new"])

        var unasked = old
        unasked.meta = [:]
        let (plain, other) = try Self.earlier(unasked, now: [now])
        #expect(try #require(plain.putBack(into: other)?.fields[0]).question == nil)
    }

    @Test("a site's report of the password there now goes with it, and when the site last reported stays")
    func reports() async throws {
        let id = UUID()
        var now = Field(id: id, kind: .password, label: "Password", value: "new")
        now.meta = ["autofill.reportedUnused": "1700000000", "autofill.lastReport": "1700000000"]
        var old = Field(id: id, kind: .password, label: "Password", value: "old")
        old.meta = ["autofill.reportedUnknown": "1600000000", "autofill.lastReport": "1600000000"]
        let (field, item) = try Self.earlier(old, now: [now])
        let result = try #require(field.putBack(into: item)?.fields[0])
        #expect(result.value == "old" && result.meta == ["autofill.lastReport": "1700000000"])

        // Only the name differs: what the site said is still of this password.
        var renamed = now
        renamed.label = "Old name"
        let (name, same) = try Self.earlier(renamed, now: [now])
        #expect(try #require(name.putBack(into: same)?.fields[0]).meta == now.meta)
    }

    @Test("a recovery code spent since is shown as used in the earlier list, and is used once that is put back")
    func recoveryCodes() async throws {
        let s = try await Setting([Field(kind: .recoveryCodes, label: "Codes", value: "a\nb\nc\nd")])
        let id = s.item.fields[0].id
        func marks(_ version: Int) throws -> [Bool] { try Self.marks(of: s.version(version)) }
        try await s.model.markRecoveryCode(2, of: id, in: s.item, used: true)
        #expect(try marks(0) == [false, false, true, false], "only the item as it is now says so")
        try await s.model.markRecoveryCode(2, of: id, in: s.item, used: false)
        #expect(try marks(0) == [false, false, false, false] && marks(1) == marks(0), "taken back in place")
        for index in [0, 1] { try await s.model.markRecoveryCode(index, of: id, in: s.item, used: true) }
        try await s.model.markRecoveryCode(1, of: id, in: s.item, used: false)
        #expect(try marks(0) == [true, false, false, false])
        #expect(try s.version(0).explanation(mayWrite: false) == EarlierVersion.marksExplanation)
        // Every code is replaced, and then the list taken out: nothing in the item takes a mark back any more, so those
        // that once were count again.
        try await s.edit { $0.fields[0].replaceRecoveryCodes(with: "x\ny") }
        let first = s.item.history.count - 1
        #expect(try marks(first) == [true, true, true, false], "the first version, from before any was used")
        try await s.edit { $0.fields = [] }
        #expect(try marks(first + 1) == [true, true, true, false])
        try await s.putBack(of: first + 1)
        #expect(s.item.fields[0].recoveryCodes == ["a", "b", "c", "d"])
        #expect(s.item.fields[0].usedRecoveryCodeIndices == [0, 1, 2])
        // The same over a list that is there, and holds none of them.
        try await s.edit { $0.fields[0].replaceRecoveryCodes(with: "x\ny") }
        try await s.putBack(of: s.item.history.count - 1)
        #expect(s.item.fields[0].recoveryCodes == ["a", "b", "c", "d"])
        #expect(s.item.fields[0].usedRecoveryCodeIndices == [0, 1, 2])
    }

    private static func marks(of version: EarlierVersion, field: Int = 0) throws -> [Bool] {
        guard case .recoveryCodes(let codes) = version.fields[field].display.content else { throw Failure() }
        return codes.map(\.isUsed)
    }

    /// The first field's codes in each of the versions, newest first.
    private static func marks(inEach item: Item) throws -> [[Bool]] {
        try ItemHistoryList(item, limit: .max).rows.map { row in
            try marks(of: #require(EarlierVersion(row.id, of: item)))
        }
    }

    enum Leaves: CaseIterable { case takenOut, regenerated, fieldRemoved }

    /// One device marks a code used and then takes it out; the other, which has heard of neither, changes the password
    /// later, three times. So the versions it adds, the code unmarked, are next to the one that has the mark, and newer,
    /// by date and by number.
    @Test(
        "a code spent and taken out on one device stays spent beside a later version of another's",
        arguments: Leaves.allCases)
    func spentOnAnotherDevice(_ leaves: Leaves) async throws {
        let two = try await TwoDevices.make()
        let session = two.first.session
        let personal = try #require(await session.personalVaultID)
        let item = try await session.save(
            Item(
                vaultID: personal, title: "Library", scopes: [],
                fields: [Self.codes("a\nb"), Self.password("first")]))
        for device in [two.first, two.second] { try await device.session.sync() }
        let changes: [(inout Item) -> Void] = [
            { $0.fields[0].markRecoveryCode(at: 0, used: true) },
            {
                switch leaves {
                case .takenOut: $0.fields[0].replaceRecoveryCodes(with: "b")
                case .regenerated: $0.fields[0].replaceRecoveryCodes(with: "x\ny")
                case .fieldRemoved: $0.fields.remove(at: 0)
                }
            },
        ]
        for change in changes {
            await two.first.clock.advance(by: 1)
            var draft = try await session.item(id: item.id)
            change(&draft)
            try await session.save(draft)
        }
        for value in ["second", "third", "fourth"] {
            await two.second.clock.advance(by: 10)
            var draft = try await two.second.session.item(id: item.id)
            draft.fields[1].value = value
            try await two.second.session.save(draft)
        }
        for device in [two.first, two.second, two.first] { try await device.session.sync() }

        let shown = try await session.item(id: item.id)
        #expect(!shown.hasConflicts)
        #expect(shown.history.map { $0.fields[0].usedRecoveryCodeIndices } == [[], [], [], [0], []], "as it is stored")
        #expect(try Self.marks(inEach: shown) == Array(repeating: [true, false], count: 5))
        let model = ItemDecisionModel(context: ScreenContext(session: session)) {}
        let newest = try #require(EarlierVersion(ItemHistoryList(shown).rows[0].id, of: shown))
        try await model.putBack(newest.fields[0], in: shown)
        let after = try #require(try await session.item(id: item.id).fields.first { $0.kind == .recoveryCodes })
        #expect(after.recoveryCodes == ["a", "b"] && after.usedRecoveryCodeIndices == [0])
    }

    @Test("a version's own marks and older ones count, on screen and in what is put back")
    func olderMarks() throws {
        let used = Self.codes("a\nb", used: "0")
        let (field, item) = try Self.earlier(used, now: [])
        guard case .recoveryCodes(let shown) = field.display.content else { throw Failure() }
        #expect(shown.map(\.isUsed) == [true, false])
        #expect(field.putBack(into: item)?.fields[0].usedRecoveryCodeIndices == [0])

        // Spent, taken out, and typed in again: the version that has it again, and the item, know nothing of it.
        let again = Self.codes("a\nb", id: used.id)
        let history = [
            Self.entry([again], version: 3), Self.entry([Self.codes("b", id: used.id)], version: 2),
            Self.entry([used], version: 1),
        ]
        for now in [[], [again]] {
            let item = Self.item(now, history: history)
            #expect(try Self.marks(inEach: item) == [[true, false], [false], [true, false]])
            let field = try #require(EarlierVersion(ItemHistoryList(item).rows[0].id, of: item)).fields[0]
            #expect(field.putBack(into: item)?.fields[0].usedRecoveryCodeIndices == [0])
        }
    }

    /// The version without the code is between the mark and now, and only one of date and number says so: a device's
    /// clock was behind, or the item was moved to another vault and its numbers began again.
    @Test("a code typed in again keeps its mark where dates or numbers are out of order", arguments: [true, false])
    func outOfOrder(clockWasBehind: Bool) throws {
        let used = Self.codes("a\nb", used: "0")
        let without = [Self.codes("b", id: used.id)]
        let history =
            clockWasBehind
            ? [Self.entry([used], at: 200_000, version: 2), Self.entry(without, at: 100_000, version: 3)]
            : [Self.entry(without, at: 200_000, version: 1), Self.entry([used], at: 100_000, version: 9)]
        let marks = try Self.marks(inEach: Self.item([Self.codes("a\nb", id: used.id)], history: history))
        #expect(marks[clockWasBehind ? 0 : 1] == [true, false])
    }

    /// The codes of the only earlier version's one list, as used or not.
    private static func marks(_ old: Field, in item: Item) throws -> [Bool] {
        var item = item
        item.history = [entry([old])] + item.history
        let version = try #require(EarlierVersion(ItemHistoryList(item).rows[0].id, of: item))
        return try marks(of: version)
    }

    private static func codes(_ value: String, used: String? = nil, id: UUID = UUID()) -> Field {
        Field(
            id: id, kind: .recoveryCodes, label: "Codes", value: value,
            meta: used.map { [Field.usedCodesKey: $0] } ?? [:])
    }

    @Test("a code spent in another of the item's lists, or in a value put aside, does not look new")
    func codesElsewhere() throws {
        let old = Self.codes("a\nb")
        // Taken out, typed in again as a new list, and one spent.
        #expect(try Self.marks(old, in: Self.item([Self.codes("b\na", used: "0")], history: [])) == [false, true])
        // Spent before the list was typed in again, which knows nothing of it.
        let spent = Self.item([Self.codes("a\nb")], history: [])
        let between = Self.entry([Self.codes("a\nb", used: "0", id: old.id)], version: 2)
        var item = spent
        item.history = [between, Self.entry([old])]
        let version = try #require(EarlierVersion(ItemHistoryList(item).rows[1].id, of: item))
        guard case .recoveryCodes(let shown) = version.fields[0].display.content else { throw Failure() }
        #expect(shown.map(\.isUsed) == [true, false])
        // Spent, taken out of the list, and typed into the same list again.
        item.fields = [Self.codes("a\nb", id: old.id)]
        item.history = [
            Self.entry([Self.codes("b", id: old.id)], version: 3),
            Self.entry([Self.codes("a\nb", used: "0", id: old.id)], version: 2), Self.entry([old]),
        ]
        let first = try #require(EarlierVersion(ItemHistoryList(item).rows[2].id, of: item))
        guard case .recoveryCodes(let again) = first.fields[0].display.content else { throw Failure() }
        #expect(again.map(\.isUsed) == [true, false])
        // Marked on one of two devices, and the other's value is shown; or that value was since put aside.
        let stamp = GroupStamp(revision: Revision(version: 3, device: UUID()), seen: VersionVector())
        let aside = ConflictingValue(stamp: stamp, value: .field(Self.codes("a\nb", used: "1", id: old.id)))
        item = Self.item([old], history: [])
        item.conflicts[.field(old.id)] = [aside]
        #expect(try Self.marks(old, in: item) == [false, true])
        item.conflicts = [:]
        item.retainedValues = [aside]
        #expect(try Self.marks(old, in: item) == [false, true])
    }

    @Test("equal codes of one list are taken in order: one spent is one used")
    func equalCodes() throws {
        let old = Self.codes("a\nb\na")
        #expect(
            try Self.marks(old, in: Self.item([Self.codes("a\na", used: "0", id: old.id)], history: []))
                == [true, false, false])
        #expect(
            try Self.marks(old, in: Self.item([Self.codes("a", used: "0", id: old.id)], history: []))
                == [true, false, false])
        #expect(
            try Self.marks(old, in: Self.item([Self.codes("a\na", used: "1", id: old.id)], history: []))
                == [false, false, true])
        // Two were there and the second was spent; one is left, unmarked, and stands for the first.
        var twice = Self.item([Self.codes("a", id: old.id)], history: [])
        twice.history = [Self.entry([Self.codes("a\na", used: "1", id: old.id)])]
        #expect(try Self.marks(inEach: twice) == [[false, true]])
        // The version between holds both, unmarked: the item has held one since, so the second's mark was not taken back.
        let both = Self.codes("a\na", id: old.id)
        var three = twice
        three.history.insert(Self.entry([both], version: 2), at: 0)
        #expect(try Self.marks(inEach: three) == [[false, true], [false, true]])
        // The second was typed in again since: a version between has only the first.
        twice.fields = [Self.codes("a\na", id: old.id)]
        twice.history.insert(Self.entry([Self.codes("a", id: old.id)], at: 1_800_000_000, version: 2), at: 0)
        #expect(try Self.marks(inEach: twice) == [[false], [false, true]])
        // Two lists under one ID, which no app writes: a mark in either counts, whichever comes last.
        let (spent, unspent) = (Self.codes("a", used: "0", id: old.id), Self.codes("a", id: old.id))
        for lists in [[spent, unspent], [unspent, spent]] {
            #expect(try Self.marks(inEach: Self.item([], history: [Self.entry(lists)])) == [[true]])
        }
    }

    @Test("a past password a file gave is an earlier value of the item's one password")
    func imported() throws {
        var now = [Field(kind: .username, label: "User", value: "pat"), Self.password("now", label: "Mine")]
        var item = Self.item(now, history: [Self.entry([Self.password("past")], at: 0, version: 0)])
        #expect(ItemHistoryList(item).rows[0].changes == ItemHistoryList.imported)
        func field() throws -> EarlierField {
            try #require(EarlierVersion(ItemHistoryList(item).rows[0].id, of: item)?.fields.first)
        }
        #expect(try field().standing == .different)
        let result = try #require(try field().putBack(into: item))
        #expect(result.fields.map(\.value) == ["pat", "past"] && result.fields.map(\.id) == now.map(\.id))
        #expect(result.fields[1].label == "Mine", "the name was the import's and not the field's")
        // With two passwords it is nobody's to say which it was of: it is added.
        now.append(Self.password("second"))
        item.fields = now
        #expect(try field().standing == .removed)
        #expect(try #require(try field().putBack(into: item)).fields.map(\.value) == ["pat", "now", "second", "past"])
        // A version 0 with more than the password is no such entry: its fields are what they say they are.
        item = Self.item(
            [Self.password("now")],
            history: [Self.entry([Self.password("past"), Field(kind: .pin, label: "", value: "1")], version: 0)])
        #expect(try field().standing == .removed && ItemHistoryList(item).rows[0].changes != ItemHistoryList.imported)
    }

    @Test("what may not be put back is said, and is not put back")
    func refused() throws {
        let old = Self.password("old")
        func refused(
            _ standing: EarlierField.Standing, _ old: Field, now: [Field], change: (inout Item) -> Void = { _ in },
            line: SourceLocation = #_sourceLocation
        ) throws {
            let (field, item) = try Self.earlier(old, now: now, change: change)
            #expect(field.standing == standing && !field.standing.mayPutBack, sourceLocation: line)
            #expect(field.putBack(into: item) == nil && !field.standing.message.isEmpty, sourceLocation: line)
        }
        let now = Field(id: old.id, kind: .password, label: "Password", value: "now")
        try refused(.same, old, now: [old])
        try refused(.inTrash, old, now: [now]) { $0.trashedAt = Date(timeIntervalSince1970: 1) }
        try refused(.otherKind, old, now: [Field(id: old.id, kind: .pin, label: "", value: "1")])
        // An old value of nothing would only take away what is there.
        try refused(.empty, Field(id: old.id, kind: .password, label: "Password", value: ""), now: [now])
        try refused(.empty, Self.password(""), now: [])
        let full = (0..<ItemEditorForm.maximumFields).map { _ in Field(kind: .text, label: "", value: "a") }
        try refused(.noRoom, old, now: full)

        let passkey = try Self.passkey("pat")
        var renamed = passkey
        renamed.label = "sam"
        try refused(.passkeyPresent, passkey, now: [renamed])
        try refused(.same, passkey, now: [passkey])
        // Its site gave it another name; and another member put another key in its place, under its own ID or a new one.
        try refused(.passkeyPresent, passkey, now: [try Self.passkey("sam", id: passkey.id)])
        try refused(.otherPasskey, passkey, now: [try Self.passkey("pat", id: passkey.id, key: "other")])
        try refused(.otherPasskey, passkey, now: [try Self.passkey("pat", id: passkey.id, credential: 8)])
        try refused(.otherPasskey, passkey, now: [try Self.passkey("pat", id: passkey.id, site: "example.org")])
        try refused(.otherPasskey, passkey, now: [try Self.passkey("pat", id: passkey.id, handle: 2)])
        let unreadable = Field(id: passkey.id, kind: .passkey, label: "Passkey", value: "?")
        try refused(.otherPasskey, passkey, now: [unreadable])
        try refused(.otherPasskey, unreadable, now: [passkey])
        let passkeys = try (0..<CredentialProviderModel.maximumPasskeysPerItem).map { try Self.passkey("\($0)") }
        try refused(.noRoom, passkey, now: passkeys)
        let (gone, item) = try Self.earlier(passkey, now: Array(passkeys.dropLast()))
        #expect(gone.standing == .removed && gone.putBack(into: item)?.fields.last == passkey)
    }

    private static func passkey(
        _ name: String, id: UUID = UUID(), key: String = "key", credential: UInt8 = 7, site: String = "example.com",
        handle: UInt8 = 1
    ) throws -> Field {
        try Field.passkey(
            PasskeyCredential(
                credentialID: Data(repeating: credential, count: 16), relyingPartyID: site,
                userHandle: Data([handle]),
                userName: name,
                privateKeyPKCS8: Data(key.utf8), createdAt: Date(timeIntervalSince1970: 1_700_000_000)), id: id)
    }

    /// Two devices changed the password at the same time. A put-back is an edit, and would settle it unasked.
    @Test("a field in conflict is put back only after the person has chosen, and the others meanwhile")
    func inConflict() async throws {
        let two = try await TwoDevices.make()
        let personal = try #require(await two.first.session.personalVaultID)
        var item = try await two.first.session.save(
            login(personal, "Library", host: "citylibrary.org", username: "pat", password: "first"))
        item.fields[1].value = "second"
        item.fields[0].value = "sam"
        item = try await two.first.session.save(item)
        try await two.first.session.sync()
        try await two.second.session.sync()
        for (device, value) in [(two.first, "mine"), (two.second, "theirs")] {
            var draft = try await device.session.item(id: item.id)
            draft.fields[1].value = value
            try await device.session.save(draft)
        }
        for device in [two.first, two.second, two.first] { try await device.session.sync() }

        let session = two.first.session
        let shown = try await session.item(id: item.id)
        #expect(shown.hasConflicts)
        // What is in conflict is not among the earlier versions: neither value was replaced by the other.
        let model = ItemDecisionModel(context: ScreenContext(session: session)) {}
        let oldest = try #require(ItemHistoryList(shown).rows.last)
        let fields = try #require(EarlierVersion(oldest.id, of: shown)).fields
        #expect(fields.map(\.standing) == [.different, .inConflict])
        try await model.putBack(fields[1], in: shown)
        #expect(try await session.item(id: item.id) == shown, "nothing was written")

        try await model.putBack(fields[0], in: shown)
        let after = try await session.item(id: item.id)
        #expect(after.fields[0].value == "pat" && after.conflicts == shown.conflicts && after.hasConflicts)
        #expect(after.retainedValues == shown.retainedValues)
    }

    /// One device took the password out while the other changed it: the removal is shown and the change kept beside it,
    /// so the field is gone from the item and still in conflict.
    @Test("a field taken out on one device and changed on another is not put back over the choice")
    func removedInConflict() async throws {
        let two = try await TwoDevices.make()
        let session = two.first.session
        let personal = try #require(await session.personalVaultID)
        var item = try await session.save(
            login(personal, "Library", host: "citylibrary.org", username: "pat", password: "first"))
        item.fields[1].value = "second"
        item = try await session.save(item)
        try await session.sync()
        try await two.second.session.sync()
        var draft = try await session.item(id: item.id)
        draft.fields.remove(at: 1)
        try await session.save(draft)
        draft = try await two.second.session.item(id: item.id)
        draft.fields[1].value = "third"
        try await two.second.session.save(draft)
        for device in [two.first, two.second, two.first] { try await device.session.sync() }

        let shown = try await session.item(id: item.id)
        #expect(shown.fields.count == 1 && shown.hasConflicts)
        let oldest = try #require(ItemHistoryList(shown).rows.last)
        let field = try #require(EarlierVersion(oldest.id, of: shown)).fields[1]
        #expect(field.display.copied == "first" && field.standing == .inConflict)
        let model = ItemDecisionModel(context: ScreenContext(session: session)) {}
        try await model.putBack(field, in: shown)
        #expect(try await session.item(id: item.id) == shown, "nothing was written")
    }

    // MARK: Secrets

    @Test("what is revealed is hidden again as on the item's screen, and never stands for another value")
    func reveals() throws {
        let id = UUID()
        func field(_ value: String, version: UInt64) throws -> EarlierField {
            let old = Field(id: id, kind: .password, label: "Password", value: value)
            let item = Self.item([], history: [Self.entry([old], version: version)])
            return try #require(EarlierVersion(ItemHistoryList(item).rows[0].id, of: item)?.fields.first)
        }
        let (one, again, other) = (try field("a", version: 1), try field("a", version: 1), try field("b", version: 1))
        #expect(one.revealID == again.revealID && one.revealID != other.revealID)
        #expect(try one.revealID != field("a", version: 2).revealID)
        let privacy = ScreenPrivacy()
        var revealed = RevealedSecrets<EarlierField.RevealID>()
        revealed.reveal(one.revealID, under: privacy)
        #expect(
            revealed.isRevealed(again.revealID, under: privacy) && !revealed.isRevealed(other.revealID, under: privacy))
        privacy.resignedActive()
        #expect(!revealed.isRevealed(one.revealID, under: privacy))
    }
}
