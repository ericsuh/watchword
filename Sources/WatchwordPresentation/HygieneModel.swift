import Foundation
import Observation
import WatchwordHygiene
import WatchwordKit

/// One item in a section of the security report.
public struct HygieneRow: Hashable, Sendable, Identifiable {
    /// The item and the finding's kind and field, so one item can be listed once per field.
    public let id: String
    public let itemID: UUID
    public let title: String
    public let severity: HygieneSeverity
    public let summary: String
    public let explanation: String
    /// Where a breach status came from when it was not this device's own check (`ItemHygiene.breachSource`).
    public let source: String?
    /// For a reused password, the titles of the other items using it.
    public let sharedWith: [String]
}

public struct HygieneSection: Hashable, Sendable, Identifiable {
    public enum Kind: String, Hashable, Sendable {
        case breached, reused, weak, other
    }

    public let kind: Kind
    public let rows: [HygieneRow]
    public var id: String { kind.rawValue }

    public var title: String {
        switch kind {
        case .breached: return "Breached passwords"
        case .reused: return "Reused passwords"
        case .weak: return "Weak passwords"
        case .other: return "Other suggestions"
        }
    }

    public var footer: String {
        switch kind {
        case .breached:
            return "These passwords appear in known data breaches. Change them on the website, then here."
        case .reused:
            return "If one of these sites is breached, the others are at risk too. Give each its own password."
        case .weak: return "These passwords could be guessed. Generate a new one for each."
        case .other: return "Ways to make these items safer."
        }
    }
}

/// The security report (PRD F9.1–F9.3), and Check Now, which runs the breach scan from the screen through
/// `VaultSession.runHygieneStep()`; between times `BreachCheckDriver` runs it. The report is the core's, already
/// decided and worded; this model sorts it into the sections the screen shows and paces the scan as the schedule asks.
///
/// What it says about checks is never more than the report and the schedule say: an item that waits for a check, or a
/// scan that stopped because one did not complete, is not worded as checked (docs/02-architecture.md §13.8).
@MainActor
@Observable
public final class HygieneModel: LockSensitive {
    public typealias Sleep = @Sendable (Duration) async throws -> Void
    public typealias ReadReport = @Sendable (VaultSession) async throws -> HygieneReport

    public private(set) var sections: [HygieneSection] = []
    public private(set) var isAvailable = true
    /// Whether a report was read since the last lock: until then the counts below say nothing.
    public private(set) var hasReport = false
    public private(set) var itemsNeedingAttention = 0
    public private(set) var itemsAwaitingBreachCheck = 0
    /// Items the report says nothing about, because they could not be read.
    public private(set) var unreadableItems = 0
    /// The oldest breach check among the items that have one, so that stale results show (ADR 0005).
    public private(set) var oldestBreachCheck: Date?
    /// What the last "Check now" did, in words.
    public private(set) var scanStatus: String?
    /// When the schedule allows the next check, if it stopped on a wait.
    public private(set) var nextCheckAt: Date?
    public private(set) var isWorking = false
    public private(set) var isScanning = false
    public var errorMessage: String?
    /// Whether this launch can check passwords against Pwned Passwords (`VaultSession.isHygieneConfigured`).
    public let breachChecksAvailable: Bool

    /// When checks run and what one sends (PRD F9.1, F9.2). It promises what each check sends and no more: across
    /// checks the service learns more than nothing (§13.1).
    public static let checksExplanation =
        "While it is unlocked, Watchword checks new and changed passwords, and all of them again about once a week. "
        + "A check sends the first five characters of the password's SHA-1 hash to Have I Been Pwned, never the "
        + "password. Archived items are not checked, for breaches or reuse, and are not in this report."

    /// A wait the scan sits out on screen; anything longer ends the run and names the time.
    public static let longestInlineWait: TimeInterval = 10
    /// The most steps one Check Now takes, the waits it sits out included.
    public nonisolated static let maximumSteps = 200

    private let context: ScreenContext
    private let now: @Sendable () async -> Date
    private let sleep: Sleep
    private let readReport: ReadReport
    private let maximumSteps: Int
    private let noSignal = LockSignal()
    /// The report is read by the person's actions and by `refresh()` at once: the later read is the one shown.
    @ObservationIgnored private var reads = 0
    @ObservationIgnored private var shownRead = 0

    public init(
        context: ScreenContext, breachChecksAvailable: Bool, now: @escaping @Sendable () async -> Date = { Date() },
        sleep: @escaping Sleep = { try await Task.sleep(for: $0) },
        readReport: @escaping ReadReport = { try await $0.hygieneReport() },
        maximumSteps: Int = HygieneModel.maximumSteps
    ) {
        self.context = context
        self.readReport = readReport
        self.maximumSteps = maximumSteps
        self.breachChecksAvailable = breachChecksAvailable
        self.now = now
        self.sleep = sleep
        context.locks?.register(self)
    }

    /// The report names items; it goes with the keys, and what it says of them with it.
    public func dropOnLock() {
        hasReport = false
        sections = []
        itemsNeedingAttention = 0
        itemsAwaitingBreachCheck = 0
        unreadableItems = 0
        oldestBreachCheck = nil
        scanStatus = nil
        nextCheckAt = nil
    }

    /// Whether the report found nothing, with every item read and checked: the one state the screen may show as clear.
    public var isClear: Bool {
        hasReport && itemsNeedingAttention == 0 && itemsAwaitingBreachCheck == 0 && unreadableItems == 0
    }

    /// The report in one line. "Nothing needs your attention" only where `isClear`.
    public var headline: String {
        guard hasReport else { return "Not read yet." }
        if itemsNeedingAttention > 0 { return "\(itemsNeedingAttention) item(s) need your attention." }
        return isClear ? "Nothing needs your attention." : "Nothing found so far."
    }

    /// What the report leaves out, if it leaves anything out.
    public var unreadableNote: String? {
        guard unreadableItems > 0 else { return nil }
        return "\(unreadableItems) item(s) could not be read. This report says nothing about them."
    }

    public func load() async {
        await perform { try await reload() }
    }

    /// Reads the report again after `BreachCheckDriver` finished a check. Not the person's doing, so it records no
    /// activity (the auto-lock would otherwise wait for the scan, PRD F5.5) and shows no error: the report stays as
    /// it was.
    public func refresh() async {
        try? await reload()
    }

    /// Runs the breach scan until the schedule says everything is current or asks for a wait longer than
    /// `longestInlineWait`, sitting out shorter ones, for at most `maximumSteps` steps. Nothing is sent while locked,
    /// nor once the auto-lock is due.
    public func checkNow() async {
        guard breachChecksAvailable, !isScanning else { return }
        isScanning = true
        defer { isScanning = false }
        scanStatus = nil
        nextCheckAt = nil
        let mark = await locks.mark(context.session)
        await perform {
            var checked = 0
            var failed = 0
            var ending = Ending.cutShort
            var next: Date?
            steps: for _ in 0..<maximumSteps {
                // A lock ends the run, an unlock since then included: the driver starts again with that one.
                guard await locks.unchanged(since: mark, in: context.session) else { return }
                switch try await context.session.runHygieneStep() {
                case .scanned(_, let outcome):
                    switch outcome {
                    case .scanned: checked += 1
                    case .failed: failed += 1
                    default: break
                    }
                case .idle(let until):
                    (ending, next) = (.current, until)
                    break steps
                case .wait(let until, let reason):
                    let delay = until.timeIntervalSince(await self.now())
                    guard reason != .backoff, delay <= Self.longestInlineWait else {
                        ending = reason == .backoff || reason == .retry ? .afterFailure : .paused
                        next = until
                        break steps
                    }
                    if delay > 0 { try await self.sleep(.milliseconds(Int64((delay * 1000).rounded(.up)))) }
                case .lockDue:
                    break steps
                }
            }
            // The report first: the status says how many items it could not read. If the report cannot be read itself,
            // the checks were made all the same.
            var failure: (any Error)?
            do { try await reload() } catch { failure = error }
            guard await locks.unchanged(since: mark, in: context.session) else { return }
            scanStatus = Self.describe(checked: checked, failed: failed, unreadable: unreadableItems, ending: ending)
            nextCheckAt = next
            if let failure { throw failure }
        }
    }

    /// Why a run of checks ended.
    enum Ending {
        /// Nothing is due.
        case current
        /// A check that did not complete is holding the rest back, or is all that is left.
        case afterFailure
        /// More is due, and not just yet.
        case paused
        /// The run took all the steps it may, or the vault is about to lock. Whether more is due was not asked.
        case cutShort
    }

    static func describe(checked: Int, failed: Int, unreadable: Int, ending: Ending) -> String {
        var parts: [String] = []
        if checked > 0 { parts.append("\(checked) item(s) checked") }
        if failed > 0 { parts.append("\(failed) check(s) did not complete and will be retried") }
        switch ending {
        case .current:
            if parts.isEmpty { parts.append("Nothing is waiting to be checked") }
        case .afterFailure:
            if parts.isEmpty { parts.append("Nothing was checked now") }
            if failed == 0 { parts.append("an earlier check did not complete and will be retried") }
        case .paused:
            parts.append("more are waiting to be checked")
        case .cutShort:
            parts.append("there may be more to check")
        }
        if unreadable > 0 { parts.append("\(unreadable) item(s) could not be read") }
        let text = parts.joined(separator: "; ") + "."
        return text.prefix(1).uppercased() + text.dropFirst()
    }

    /// The signal of every lock; one that never fires where the app gave none, which leaves the session's own count.
    private var locks: LockSignal { context.locks ?? noSignal }

    /// Reads the report and stores it, unless a lock came between: what `dropOnLock` dropped is not put back
    /// (`LockSignal.unchanged(since:in:)`).
    private func reload() async throws {
        reads += 1
        let read = reads
        let mark = await locks.mark(context.session)
        let report: HygieneReport
        do {
            report = try await readReport(context.session)
        } catch VaultError.hygieneNotConfigured {
            isAvailable = false
            sections = []
            return
        }
        let sections = Self.sections(of: report)
        guard await locks.unchanged(since: mark, in: context.session), read > shownRead else { return }
        shownRead = read
        isAvailable = true
        hasReport = true
        self.sections = sections
        itemsNeedingAttention = report.totals.itemsNeedingAttention
        itemsAwaitingBreachCheck = report.totals.itemsAwaitingBreachCheck
        unreadableItems = report.totals.unreadableItems
        oldestBreachCheck = report.totals.oldestBreachCheck
    }

    /// Every item that `Totals.itemsNeedingAttention` counts is in a section: a count with nothing to show for it would
    /// send the person looking.
    static func sections(of report: HygieneReport) -> [HygieneSection] {
        let titles = Dictionary(
            report.items.map { ($0.id, $0.title.isEmpty ? "Untitled" : $0.title) },
            uniquingKeysWith: { first, _ in first })
        var grouped: [HygieneSection.Kind: [HygieneRow]] = [:]
        for item in report.items {
            for finding in item.findings where finding.severity >= .low {
                let kind: HygieneSection.Kind
                switch finding.kind {
                case .breachedPassword: kind = .breached
                case .reusedPassword: kind = .reused
                case .weakPassword: kind = .weak
                default: kind = .other
                }
                var sharedWith: [String] = []
                if case .reused(let others) = finding.detail { sharedWith = others.compactMap { titles[$0] } }
                let source: String? =
                    finding.kind == .breachedPassword && item.breachSource == .anotherDevice
                    ? "Reported by another device of this vault" : nil
                grouped[kind, default: []].append(
                    HygieneRow(
                        id: "\(item.id.uuidString)/\(finding.kind.rawValue)/\(finding.fieldID?.uuidString ?? "")",
                        itemID: item.id, title: titles[item.id] ?? "Untitled", severity: finding.severity,
                        summary: finding.summary, explanation: finding.explanation, source: source,
                        sharedWith: sharedWith))
            }
        }
        return [HygieneSection.Kind.breached, .reused, .weak, .other].compactMap { kind in
            guard let rows = grouped[kind], !rows.isEmpty else { return nil }
            return HygieneSection(kind: kind, rows: rows.sorted { ($0.severity, $1.title) > ($1.severity, $0.title) })
        }
    }

    private func perform(_ body: () async throws -> Void) async {
        isWorking = true
        defer { isWorking = false }
        errorMessage = await ScreenOperation(context: context).run(body)
    }
}
