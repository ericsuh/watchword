import Foundation
import WatchwordKit
import WatchwordSync
import XCTest

/// The check that decides whether a sync of the UI-test household's other device or other person published
/// (`UITestPublishCheck`, called by `UITestPeer.checkPublished(syncing:)`; docs/04-test-plan.md §5). No app is launched:
/// the check is pure, compiled into this bundle with the package's real report types, and the Mac runs of the hooks
/// only ever reach its passing branch. A check that let a sync which published nothing pass would make every hook that
/// synced report `succeeded` for a change nobody else can see, and no other UI test would notice (review of PR #32,
/// round 6). Each reason fails on its own, over a report that otherwise passes; only a shared vault the session lists
/// as held closed here may only download; the Personal vault never may.
///
/// XCTest, for the reason `HookReportTests` gives: the tools around this bundle read XCTest's identifiers.
final class PublishCheckTests: XCTestCase {
    private typealias Check = UITestPublishCheck

    private static let personal = UUID(uuidString: "00000000-0000-0000-0000-00000000000A")!
    /// A vault of the account's own, which every sync that may write publishes.
    private static let own = UUID(uuidString: "00000000-0000-0000-0000-00000000000B")!
    /// A shared vault with no verified ledger on the syncing device, listed so by its session.
    private static let closed = UUID(uuidString: "00000000-0000-0000-0000-00000000000C")!

    /// A sync that published in every vault, as each hook's sync reports on the paths the tests run.
    private static func published() -> AccountSyncReport {
        var report = AccountSyncReport()
        report.deviceStanding = .active
        report.vaults = [personal: SyncReport(), own: SyncReport()]
        return report
    }

    /// A vault's report from the download-only branch of `runSync`.
    private static func downloadedOnly() -> SyncReport {
        var report = SyncReport()
        report.deferredUntilUnlock = true
        return report
    }

    private static func reason(_ report: AccountSyncReport, closed: Set<UUID> = [closed]) -> String? {
        Check.unpublished(report, personalVaultID: personal, closedSharedVaults: closed)
    }

    func testASyncThatPublishedPasses() {
        XCTAssertNil(Self.reason(Self.published()))
        // A shared vault held closed here only downloaded, and is listed as such: the one excuse.
        var report = Self.published()
        report.vaults[Self.closed] = Self.downloadedOnly()
        report.sharing[Self.closed] = SharedVaultSyncReport()
        XCTAssertNil(Self.reason(report))
    }

    /// Each flag that says a sync published nothing, or stopped a stream, set alone over a report that otherwise
    /// passes, and the words it must fail with.
    func testEachReasonFailsAlone() {
        let cases: [(expected: String, change: (inout AccountSyncReport) -> Void)] = [
            ("the transport", { $0.transportUnavailable = true }),
            ("the transport", { $0.transportFailure = .unavailable }),
            ("the transport", { $0.vaults[Self.own]?.transportUnavailable = true }),
            ("the transport", { $0.vaults[Self.own]?.transportFailure = .unavailable }),
            ("revoked", { $0.deviceStanding = .revoked }),
            ("not registered", { $0.deviceStanding = .unknown }),
            ("could not be evaluated", { $0.deviceStanding = nil }),
            ("registry is unavailable", { $0.registryUnavailable = true }),
            ("password change", { $0.awaitingNewPassword = true }),
            ("move of its sync records", { $0.deviceMigrationIncomplete = true }),
            ("its own device key", { $0.ownDeviceKeyWait = .unreadable }),
            ("its own device key", { $0.ownDeviceKeyWait = .registering }),
            ("its own device key", { $0.ownDeviceKeyWait = .requiresNewerVersion }),
            ("is taken", { $0.vaults[Self.own]?.ownStreamConflict = 7 }),
            ("not yet verified", { $0.vaults[Self.own]?.ownStreamUnverified = 7 }),
            ("exhausted", { $0.vaults[Self.own]?.ownStreamExhausted = true }),
            ("cannot read", { $0.vaults[Self.own]?.requiresNewerVersion = true }),
            (
                "shared vault \(Self.closed): the transport",
                { $0.sharing[Self.closed, default: .init()].transportFailure = .unavailable }
            ),
            ("does not commit", { $0.sharing[Self.closed, default: .init()].deviceIDDoesNotCommit = true }),
            ("device key could not be read", { $0.sharing[Self.closed, default: .init()].deviceKeyUnreadable = true }),
            ("later format", { $0.sharing[Self.closed, default: .init()].requiresNewerVersion = true }),
            ("a step that failed", { $0.sharing[Self.closed, default: .init()].failure = "a step that failed" }),
            ("restore's carry", { $0.publishingHeldForCarry = [Self.own] }),
            ("unfinished take-out", { $0.takeOutUnfinishedSentNothing = [Self.own] }),
            ("no Personal vault", { $0.vaults[Self.personal] = nil }),
            ("the Personal vault too", { $0.vaults[Self.personal] = Self.downloadedOnly() }),
            ("vault \(Self.own) only downloaded", { $0.vaults[Self.own] = Self.downloadedOnly() }),
        ]
        for (number, (expected, change)) in cases.enumerated() {
            var report = Self.published()
            change(&report)
            let reason = Self.reason(report)
            XCTAssertNotNil(reason, "case \(number) (\(expected)) passed")
            XCTAssertTrue(reason?.contains(expected) == true, "case \(number): \"\(reason ?? "nil")\" for \(expected)")
        }
    }

    /// Every shared vault's pass is read, not only the first: the member's syncs hold two or three shared vaults, and a
    /// pass stopped on one that sorts after a clean one must still fail the check (review of PR #32, round 7).
    func testAStoppedPassOnALaterSharedVaultFails() {
        let later = UUID(uuidString: "00000000-0000-0000-0000-00000000000D")!
        var report = Self.published()
        report.sharing[Self.closed] = SharedVaultSyncReport()
        report.sharing[later] = SharedVaultSyncReport()
        XCTAssertNil(Self.reason(report))
        report.sharing[later]?.failure = "a step that failed"
        let reason = Self.reason(report)
        XCTAssertTrue(reason?.contains("shared vault \(later): a step that failed") == true, reason ?? "nil")
    }

    /// Every reason that holds a whole sync to downloading sends every vault down that branch, the Personal one too: so
    /// such a sync fails even where every other vault is excused, and the Personal vault is excused by no list.
    func testThePersonalVaultIsNeverExcused() {
        var report = Self.published()
        for vault in report.vaults.keys { report.vaults[vault] = Self.downloadedOnly() }
        XCTAssertNotNil(Self.reason(report, closed: [Self.own, Self.closed]))
        XCTAssertNotNil(Self.reason(report, closed: [Self.personal, Self.own, Self.closed]))
        XCTAssertNotNil(Check.unpublished(Self.published(), personalVaultID: nil, closedSharedVaults: []))
    }

    /// A vault that only downloaded is excused only if it is in the closed set: one that is not fails, whatever other
    /// vaults the set holds.
    func testOnlyAClosedSharedVaultMayOnlyDownload() {
        var report = Self.published()
        report.vaults[Self.own] = Self.downloadedOnly()
        report.vaults[Self.closed] = Self.downloadedOnly()
        XCTAssertNotNil(Self.reason(report, closed: [Self.closed]))
        XCTAssertNotNil(Self.reason(report, closed: []))
        XCTAssertNil(Self.reason(report, closed: [Self.own, Self.closed]))
    }

    private struct Listed: UITestListedVault {
        var id: UUID
        var isPersonal = false
        var isSharedUnavailable = false
        var isOwnerDisputed = false
    }

    /// The vaults a session lists that the check may excuse: shared with no verified ledger here, undisputed, and not
    /// the Personal vault.
    func testTheClosedSetIsTheUndisputedSharedVaultsWithNoLedgerHere() {
        let disputed = UUID()
        let personalMarkedClosed = UUID()
        let listed = [
            Listed(id: Self.personal, isPersonal: true),
            Listed(id: Self.own),
            Listed(id: Self.closed, isSharedUnavailable: true),
            Listed(id: disputed, isSharedUnavailable: true, isOwnerDisputed: true),
            Listed(id: personalMarkedClosed, isPersonal: true, isSharedUnavailable: true),
        ]
        XCTAssertEqual(Check.closedSharedVaults(among: listed), [Self.closed])
        XCTAssertEqual(Check.closedSharedVaults(among: [Listed]()), [])
    }

    /// The two together, as `checkPublished` runs them: a vault of the account's own that only downloaded fails though
    /// the session listed it, and a closed shared vault that only downloaded passes.
    func testAListedVaultIsExcusedOnlyIfItIsClosed() {
        let listed = [
            Listed(id: Self.personal, isPersonal: true),
            Listed(id: Self.own),
            Listed(id: Self.closed, isSharedUnavailable: true),
        ]
        let closed = Check.closedSharedVaults(among: listed)
        var report = Self.published()
        report.vaults[Self.closed] = Self.downloadedOnly()
        XCTAssertNil(Self.reason(report, closed: closed))
        report.vaults[Self.own] = Self.downloadedOnly()
        let reason = Self.reason(report, closed: closed)
        XCTAssertTrue(reason?.contains("vault \(Self.own) only downloaded") == true, reason ?? "nil")
    }
}
