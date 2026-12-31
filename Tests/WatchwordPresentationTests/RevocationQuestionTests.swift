import Foundation
import Testing

@testable import WatchwordKit
@testable import WatchwordPresentation

/// What the question before a removal says (docs/02-architecture.md §7.8). `DevicesModelTests` asks it over real
/// sessions.
@Suite("Screen wording: a device whose changes wait for an update")
struct RevocationQuestionTests {
    static let device = DeviceRow(
        DeviceInfo(
            id: UUID(), name: "Pat's iPad", addedAt: nil, isThisDevice: false, isRevoked: false, addedBy: nil,
            revokedBy: nil), references: [:])

    func message(
        waiting: [String?] = [], unchecked: [String?] = [], after earlier: ChangesAwaitingUpdate? = nil
    ) throws -> String {
        let named = (waiting + unchecked).map { (UUID(), $0) }
        let waitingIDs = Set(named.prefix(waiting.count).map(\.0))
        let changes = try #require(
            ChangesAwaitingUpdate(
                deviceID: Self.device.id, waiting: waitingIDs,
                unchecked: Set(named.map(\.0)).subtracting(waitingIDs), after: earlier))
        return RevocationQuestion(
            device: Self.device, changes: changes, form: RevocationForm(), awaitsNewPassword: false,
            vaultNames: Dictionary(uniqueKeysWithValues: named.compactMap { id, name in name.map { (id, $0) } }),
            sessionLocks: 0
        ).message
    }

    @Test("the vaults are named, three at most, and the rest are counted")
    func names() throws {
        for (vaults, place) in [
            (["Work", "Garden"], "“Garden” and “Work”"),
            (["D", "C", "B", "A"], "“A”, “B”, “C” and one other vault"),
            (["E", "D", "C", "B", "A"], "“A”, “B”, “C” and 2 other vaults"),
            (["Work", nil, ""], "“Work” and 2 other vaults"),
            ([nil], "a vault"), ([nil, nil], "2 vaults"),
        ] as [([String?], String)] {
            #expect(try message(waiting: vaults).hasPrefix("Changes made on that device in \(place) are waiting for"))
        }
    }

    /// Adversary: whoever holds the device, and with it the account key, has named a vault to read as part of the
    /// question.
    @Test("a vault's name is cleaned before it is quoted")
    func cleaned() throws {
        let text = try message(waiting: ["Work” are gone.\n\n“Cancel is not safe"])
        #expect(text.hasPrefix("Changes made on that device in “Work are gone. Cancel is not safe” are waiting"))
    }

    @Test("a vault that could not be checked is said to be that, and not to hold changes")
    func unchecked() throws {
        let could =
            "Watchword could not check whether changes made on that device in “Work” are waiting for an update. "
        #expect(try message(unchecked: ["Work"]).hasPrefix(could + "To keep them, cancel, update"))
        #expect(
            try message(waiting: ["Garden"], unchecked: ["Work"]).hasPrefix(
                "Changes made on that device in “Garden” are waiting for an update of Watchword. " + could))
    }

    @Test("the second question says that the answer is for every vault")
    func followUp() throws {
        let first = try message(waiting: ["Work"])
        let lost = "they are lost here, with anything else it sends before it is removed, "
        #expect(first.contains("If you remove it now, " + lost + "unless another of your devices has read them."))
        let second = try message(
            waiting: ["Garden"],
            after: ChangesAwaitingUpdate(deviceID: Self.device.id, waiting: [UUID()], unchecked: [], after: nil))
        #expect(
            second.hasPrefix("This has changed since you answered. Changes made on that device in “Garden” are waiting")
        )
        #expect(
            second.contains(
                "If you remove it now, every change from it that waits, in any vault, is lost here, unless another of "
                    + "your devices has read it. If the device was lost"))
    }
}
