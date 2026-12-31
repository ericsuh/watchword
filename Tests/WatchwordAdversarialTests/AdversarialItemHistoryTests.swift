import Foundation
import Testing
import WatchwordKit
import WatchwordModel
import WatchwordTestSupport

@testable import WatchwordPresentation

/// An item's earlier versions on screen, and one put back (PRD F1.4; docs/02-architecture.md §15). A history is what
/// the writers of the item say it is.
extension AdversarialAccountScreenTests {
    private static func history(_ entries: [[Field]], now: [Field]) -> Item {
        Item(
            vaultID: UUID(), title: "x", scopes: [], fields: now, version: 9_999,
            history: entries.enumerated().map {
                ItemHistoryEntry(
                    replacedAt: Date(timeIntervalSince1970: 1_700_000_000), version: UInt64(entries.count - $0.offset),
                    fields: $0.element)
            })
    }

    /// Threat: anyone who sees the screen, a log or a crash report (outside §2's list), and A4, who puts a passkey or a
    /// name with marks that turn the text round into a shared item's history. A passkey's stored value is its private
    /// key. Neither it nor any secret is in what the list says, in a sentence beside a field, or in a description.
    @Test("no value of an earlier version is in what names it, describes it or logs it, and a passkey's key is nowhere")
    func historySecrets() throws {
        let secret = "correct horse"
        let passkey = try Self.passkey(label: "pat")
        let hostile = "PIN\u{202E}\n\u{2066}Put Back\u{2028}" + String(repeating: "long", count: 1_000)
        let fields = [
            Field(kind: .password, label: hostile, value: secret), passkey,
            Field(kind: .recoveryCodes, label: "Codes", value: secret),
        ]
        let item = Self.history([fields], now: [])
        let list = ItemHistoryList(item)
        let version = try #require(EarlierVersion(list.rows[0].id, of: item))
        var said = [list.rows[0].changes, list.rows[0].title, "\(list)", "\(version)", "\(list.rows[0])"]
        for field in version.fields {
            said += [field.standing.message, "\(field)", "\(field.revealID)", String(reflecting: field.revealID)]
            var dumped = ""
            dump(field, to: &dumped)
            dump([field.revealID: 1], to: &dumped)
            said.append(dumped)
        }
        for text in said { #expect(!text.contains(secret) && !text.contains(passkey.value)) }
        let marks = list.rows[0].changes.unicodeScalars.filter {
            $0.properties.isBidiControl || CharacterSet.newlines.contains($0)
        }
        #expect(marks.isEmpty && list.rows[0].changes.utf8.count < 400)
        #expect(version.fields[1].display.copied == nil && !version.fields[1].display.isSecret)
        if case .passkey(let shown) = version.fields[1].display.content { #expect(!shown.text.contains(passkey.value)) }
    }

    /// Threat: A4. A member of a shared vault gives an item a history as long, with fields as many, as its size
    /// allows (1 MiB), lists of recovery codes among them, each of which is looked for in every later version. An item
    /// twice as long costs twice as much, counted; and the list reads no further than it shows.
    @Test("an earlier version costs in proportion to the history's length, and the list to what it shows")
    func longHistory() async throws {
        func item(_ count: Int) -> Item {
            let lists = (0..<count).map { _ in
                Field(kind: .recoveryCodes, label: "", value: "a", meta: ["used": "0"])
            }
            return Self.history([lists] + (0..<count).map { _ in [lists[0]] } + [lists], now: lists)
        }
        func costs(_ what: String, _ work: (Item) -> Void) async {
            let count = await ListMeter.counting { work(item(200)) }.count
            let doubled = await ListMeter.counting { work(item(400)) }.count
            #expect(count >= 200 && doubled < count * 3, "\(what): \(count), then \(doubled)")
        }
        await costs("the oldest version") {
            let id = EarlierVersion.ids(of: $0.history).last
            let version = id.flatMap { [item = $0] in EarlierVersion($0, of: item) }
            #expect(version?.fields.count == $0.fields.count)
        }
        await costs("the whole list") { #expect(!ItemHistoryList($0, limit: .max).hasMore) }
        await costs("putting one back") {
            var item = $0
            item.fields.removeLast()
            item.fieldOrder = $0.fields.map(\.id)
            let version = EarlierVersion.ids(of: item.history).first.flatMap { [item] in EarlierVersion($0, of: item) }
            #expect(version?.fields.last?.putBack(into: item) == nil, "a full item")
        }
        // Fields without end under the ID of one long list: each is compared with it, and none reads it again. Their
        // own text is short, or the list's marks are what is long and its text the same as theirs.
        for (name, value, used) in [("codes", "a\n", ""), ("marks", "", "0,")] {
            func item(_ count: Int) -> Item {
                let now = Field(
                    kind: .recoveryCodes, label: "", value: "a" + String(repeating: value, count: count * 20),
                    meta: [Field.usedCodesKey: "0" + String(repeating: used, count: count * 20)])
                let old = Field(
                    id: now.id, kind: .recoveryCodes, label: "", value: "a", meta: [Field.usedCodesKey: "0"])
                return Self.history([(0..<count).map { _ in old }], now: [now])
            }
            func costs(_ what: String, _ work: (Item) -> Void) async {
                let count = await ListMeter.counting { work(item(200)) }.count
                let doubled = await ListMeter.counting { work(item(400)) }.count
                #expect(count >= 200 && doubled < count * 3, "\(what), long \(name): \(count), then \(doubled)")
            }
            await costs("a version") { item in
                let version = EarlierVersion.ids(of: item.history).first.flatMap { EarlierVersion($0, of: item) }
                #expect(version?.fields.count == item.history[0].fields.count)
            }
            await costs("the list") { #expect(ItemHistoryList($0).rows.count == 1) }
        }
        // The same with a passkey, whose stored value is read to tell which it is.
        func passkey(_ blob: Int, id: UUID) throws -> Field {
            try .passkey(
                PasskeyCredential(
                    credentialID: Data(repeating: 7, count: 16), relyingPartyID: "example.com",
                    userHandle: Data([1]), userName: "pat", privateKeyPKCS8: Data([1]),
                    createdAt: Date(timeIntervalSince1970: 1_700_000_000), largeBlob: Data(repeating: 1, count: blob)),
                id: id)
        }
        func passkeys(_ count: Int) throws -> Item {
            let id = UUID()
            let old = try passkey(1, id: id)
            return Self.history([(0..<count).map { _ in old }], now: [try passkey(count * 20, id: id)])
        }
        var counts: [Int] = []
        for count in [200, 400] {
            let item = try passkeys(count)
            counts.append(
                await ListMeter.counting {
                    let version = EarlierVersion.ids(of: item.history).first.flatMap { EarlierVersion($0, of: item) }
                    #expect(version?.fields.last?.standing == .passkeyPresent)
                    _ = ItemHistoryList(item)
                }.count)
        }
        #expect(counts[0] >= 200 && counts[1] < counts[0] * 3, "passkeys: \(counts)")
        let (short, long) = (
            await ListMeter.counting { _ = ItemHistoryList(item(200)) }.count,
            await ListMeter.counting { _ = ItemHistoryList(item(200), limit: 2) }.count
        )
        #expect(long < short)
        let many = Self.history((0..<10_000).map { _ in [] }, now: [])
        #expect(await ListMeter.counting { _ = ItemHistoryList(many) }.count == 0)
        #expect(ItemHistoryList(many).rows.count == ItemHistoryList.step)
    }

    /// Threat: A4, who plants an entry in a shared item's history for the person to put back: a web address, a mark
    /// that makes it one of the item's websites, a report of a site's and a list whose codes it calls unused. Putting
    /// back changes the one field named and never where the item is filled in (F11.7), nor makes a spent code new.
    @Test("a planted earlier version widens nothing when it is put back")
    func plantedHistory() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let personal = try #require(await vault.session.personalVaultID)
        let codes = Field(kind: .recoveryCodes, label: "Codes", value: "a\nb", meta: ["used": "0"])
        let site = ServiceScope(host: "citylibrary.org")
        var planted = codes
        planted.meta = [:]
        let address = Field(
            kind: .url, label: "Website", value: "https://evil.example/", meta: ["interchange.type": "website"])
        let item = Item(
            vaultID: personal, title: "Library", scopes: [site], fields: [codes], version: 2,
            history: [
                ItemHistoryEntry(
                    replacedAt: Date(timeIntervalSince1970: 1_700_000_000), version: 1, fields: [planted, address])
            ])
        try await vault.session.plantAsAModifiedClient(item)
        let stored = try await vault.session.item(id: item.id)
        #expect(stored.history.count == 1)
        let row = ItemHistoryList(stored).rows[0]
        let version = try #require(EarlierVersion(row.id, of: stored))
        #expect(version.fields.map(\.standing) == [.same, .removed])
        guard case .recoveryCodes(let shown) = version.fields[0].display.content else {
            Issue.record("the recovery codes are not shown as such")
            return
        }
        #expect(shown.map(\.isUsed) == [true, false], "a spent code is not said to be unused")
        let model = ItemDecisionModel(context: Self.context(vault.session)) {}
        try await model.putBack(version.fields[1], in: stored)
        let after = try await vault.session.item(id: stored.id)
        #expect(after.fields.count == 2 && after.scopes == [site])
        #expect(after.fields[0].usedRecoveryCodeIndices == [0])
    }

    /// Threat: A4, who plants a version, later than every other, in which a code is unmarked that the person spent and
    /// took out. A version that lacks a mark is no evidence that it was taken back, so each still shows the code as
    /// used, and it is put back used.
    @Test("a planted version does not make a spent code new once the code is gone from the item")
    func plantedOverASpentCode() async throws {
        let vault = TestVault()
        try await vault.createAccount()
        let personal = try #require(await vault.session.personalVaultID)
        let spent = Field(kind: .recoveryCodes, label: "Codes", value: "a\nb", meta: ["used": "0"])
        var planted = spent
        planted.meta = [:]
        var left = spent
        left.replaceRecoveryCodes(with: "b")
        let entries = [(planted, 3), (spent, 2), (planted, 1)].map { field, number in
            ItemHistoryEntry(
                replacedAt: Date(timeIntervalSince1970: 1_700_000_000 + TimeInterval(number)), version: UInt64(number),
                fields: [field])
        }
        let item = Item(
            vaultID: personal, title: "Library", scopes: [], fields: [left], version: 4, history: entries)
        try await vault.session.plantAsAModifiedClient(item)
        let stored = try await vault.session.item(id: item.id)
        let versions = ItemHistoryList(stored).rows.compactMap { EarlierVersion($0.id, of: stored) }
        #expect(versions.count == 3)
        for version in versions {
            guard case .recoveryCodes(let shown) = version.fields[0].display.content else {
                Issue.record("the recovery codes are not shown as such")
                return
            }
            #expect(shown.map(\.isUsed) == [true, false])
        }
        let model = ItemDecisionModel(context: Self.context(vault.session)) {}
        try await model.putBack(versions[0].fields[0], in: stored)
        let after = try await vault.session.item(id: stored.id).fields[0]
        #expect(after.recoveryCodes == ["a", "b"] && after.usedRecoveryCodeIndices == [0])
    }
}
