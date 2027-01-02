import Foundation
import SecureMemory
import Testing

@testable import WatchwordKit

/// PRD F5.3/F5.4 as table tests (docs/04-test-plan.md §3, "F5.x unlock").
@Suite("Quick-unlock policy")
struct UnlockPolicyTests {
    static let enrolled = BiometricEnrolment.enrolled(domainState: [1, 2, 3])
    static let lastPassword = Date(timeIntervalSince1970: 1_800_000_000)

    static func state(failedAttempts: Int = 0, generation: UInt64 = 4, version: String = "1.0") -> QuickUnlockState {
        QuickUnlockState(
            enrolledAt: lastPassword,
            lastPasswordUnlockAt: lastPassword,
            failedAttempts: failedAttempts,
            appVersion: version,
            credentialGeneration: generation,
            biometricDomainState: Data([1, 2, 3]),
            unlockKeyID: UUID(),
            accountUnlockKeyID: UUID(),
            wrappedAccountUnlockKey: Data([0xAA])
        )
    }

    static func decide(
        state: QuickUnlockState? = state(),
        after interval: TimeInterval = 60,
        enrolment: BiometricEnrolment = enrolled,
        generation: UInt64 = 4,
        version: String = "1.0",
        role: SessionRole = .app
    ) -> UnlockDecision {
        UnlockPolicy.evaluate(
            now: lastPassword.addingTimeInterval(interval),
            state: state,
            currentAppVersion: version,
            currentCredentialGeneration: generation,
            enrolment: enrolment,
            settings: .standard,
            role: role
        )
    }

    /// The extension cannot compare the domain state the app recorded (§10); everything else it judges alike.
    @Test("in the extension only the comparison of the biometric domain state is left out")
    func extensionRole() {
        let role = SessionRole.autoFillExtension
        #expect(Self.decide(enrolment: .enrolled(domainState: [9]), role: role) == .allowed)
        let refused: [(UnlockDecision, QuickUnlockRefusal)] = [
            (Self.decide(state: nil, role: role), .notEnabled),
            (Self.decide(enrolment: .unavailable, role: role), .biometryUnavailable),
            (Self.decide(generation: 5, role: role), .credentialsChanged),
            (Self.decide(version: "1.1", role: role), .appUpdated),
            (Self.decide(after: -1, role: role), .clockMovedBackwards),
            (Self.decide(after: 14 * 86_400, role: role), .passwordIntervalExpired),
            (Self.decide(state: Self.state(failedAttempts: 3), role: role), .tooManyFailedAttempts),
        ]
        for (decision, reason) in refused { #expect(decision == .requirePassword(reason)) }
    }

    @Test("allowed inside the interval with an unchanged enrolment")
    func allowed() {
        #expect(Self.decide() == .allowed)
        #expect(Self.decide(after: 14 * 86_400 - 1) == .allowed)
        #expect(Self.decide(state: Self.state(failedAttempts: 2)) == .allowed)
    }

    @Test(
        "each F5.4 expiry reason requires the password",
        arguments: zip(
            [
                decide(state: nil),
                decide(enrolment: .unavailable),
                decide(enrolment: .enrolled(domainState: [1, 2, 4])),
                decide(generation: 5),
                decide(version: "1.1"),
                decide(after: -1),
                decide(after: 14 * 86_400),
                decide(state: state(failedAttempts: 3)),
            ],
            [
                QuickUnlockRefusal.notEnabled, .biometryUnavailable, .enrolmentChanged, .credentialsChanged,
                .appUpdated,
                .clockMovedBackwards, .passwordIntervalExpired, .tooManyFailedAttempts,
            ]
        )
    )
    func refusals(_ decision: UnlockDecision, _ reason: QuickUnlockRefusal) {
        #expect(decision == .requirePassword(reason))
    }

    /// Two enrolments that are both nameless would compare as one (F5.3). The extension compares nothing, so what an
    /// older build recorded says nothing to it.
    @Test("an enrolment without a name is none, and a state that recorded none equals no enrolment")
    func namelessEnrolments() {
        var nameless = Self.state()
        nameless.biometricDomainState = Data()
        let empty = BiometricEnrolment.enrolled(domainState: [])
        #expect(Self.decide(state: nameless) == .requirePassword(.enrolmentChanged))
        #expect(Self.decide(state: nameless, role: .autoFillExtension) == .allowed)
        for role in [SessionRole.app, .autoFillExtension] {
            for state in [nameless, Self.state()] {
                let decision = Self.decide(state: state, enrolment: empty, role: role)
                #expect(decision == .requirePassword(.biometryUnavailable))
            }
        }
    }

    /// What `LocalAuthenticationGate` passes on, system by system, and what it comes to: the decision of an adapter no
    /// Linux build compiles (docs/02-architecture.md §10). Bytes that are there are joined as every build so far has.
    @Test("what the system says of the biometrics and of the companions is one enrolment, or none to compare")
    func namedByItsParts() {
        let finger = Data([1, 2])
        let watch = Data([3])
        let cases: [(String, [Data?], BiometricEnrolment)] = [
            ("iOS", [finger], .enrolled(domainState: [1, 2])),
            ("iOS, nothing enrolled", [nil], .unavailable),
            ("iOS, no name", [Data()], .unavailable),
            ("Mac, a finger and a Watch", [finger, watch], .enrolled(domainState: [1, 2, 3])),
            ("Mac, a finger alone", [finger, nil], .enrolled(domainState: [1, 2])),
            ("Mac, a Watch alone", [nil, watch], .enrolled(domainState: [3])),
            ("Mac, neither", [nil, nil], .unavailable),
            ("Mac, a finger without a name beside a Watch", [Data(), watch], .unavailable),
            ("Mac, a Watch without a name beside a finger", [finger, Data()], .unavailable),
            ("macOS 14, its one state", [finger], .enrolled(domainState: [1, 2])),
            ("macOS 14, none given", [nil], .unavailable),
            ("no part at all", [], .unavailable),
        ]
        for (name, parts, enrolment) in cases {
            #expect(BiometricEnrolment.named(by: parts) == enrolment, "\(name)")
        }
        let both = BiometricEnrolment.named(by: [finger, watch])
        #expect(BiometricEnrolment.named(by: [nil, watch]) != both, "a first finger is a change")
    }

    /// The order of a dictionary's keys changes from one run of the process to the next, and a store that compares what
    /// it holds must not see another state in it.
    @Test("a state is stored as the same bytes each time, its keys in order, and read back from them")
    func storedForm() throws {
        let state = Self.state(failedAttempts: 2)
        let bytes = try state.encoded()
        let text = String(decoding: bytes, as: UTF8.self)
        let keys = [
            "accountUnlockKeyID", "appVersion", "biometricDomainState", "credentialGeneration", "enrolledAt",
            "failedAttempts", "lastPasswordUnlockAt", "unlockKeyID", "wrappedAccountUnlockKey",
        ]
        let places = keys.compactMap { text.range(of: "\"\($0)\":")?.lowerBound }
        #expect(places.count == keys.count && places == places.sorted(), "\(text)")
        #expect(QuickUnlockState(stored: SecureBytes(copying: bytes)) == state)
    }

    @Test("settings are honoured")
    func customSettings() {
        let settings = QuickUnlockSettings(passwordInterval: 3_600, maximumFailedAttempts: 1)
        let early = UnlockPolicy.evaluate(
            now: Self.lastPassword.addingTimeInterval(3_599), state: Self.state(), currentAppVersion: "1.0",
            currentCredentialGeneration: 4, enrolment: Self.enrolled, settings: settings)
        let late = UnlockPolicy.evaluate(
            now: Self.lastPassword.addingTimeInterval(3_600), state: Self.state(), currentAppVersion: "1.0",
            currentCredentialGeneration: 4, enrolment: Self.enrolled, settings: settings)
        let failed = UnlockPolicy.evaluate(
            now: Self.lastPassword, state: Self.state(failedAttempts: 1), currentAppVersion: "1.0",
            currentCredentialGeneration: 4, enrolment: Self.enrolled, settings: settings)
        #expect(early == .allowed)
        #expect(late == .requirePassword(.passwordIntervalExpired))
        #expect(failed == .requirePassword(.tooManyFailedAttempts))
    }
}

@Suite("Auto-lock policy")
struct AutoLockPolicyTests {
    static let start = Date(timeIntervalSince1970: 1_800_000_000)
    static let settings = AutoLockSettings(idleTimeout: 300, backgroundGracePeriod: 60)

    static func decide(_ event: AutoLockEvent, at offset: TimeInterval, backgroundedAt: TimeInterval? = nil)
        -> LockReason?
    {
        AutoLockPolicy.decide(
            event: event, now: start.addingTimeInterval(offset), lastActivity: start,
            backgroundedAt: backgroundedAt.map(start.addingTimeInterval), settings: settings)
    }

    @Test("idle timeout")
    func idle() {
        #expect(Self.decide(.tick, at: 299) == nil)
        #expect(Self.decide(.tick, at: 300) == .idleTimeout)
    }

    @Test("background grace period")
    func background() {
        #expect(Self.decide(.enteredBackground, at: 10) == nil)
        #expect(Self.decide(.enteringForeground, at: 69, backgroundedAt: 10) == nil)
        #expect(Self.decide(.enteringForeground, at: 70, backgroundedAt: 10) == .backgrounded)
        let immediate = AutoLockPolicy.decide(
            event: .enteredBackground, now: Self.start, lastActivity: Self.start, backgroundedAt: nil,
            settings: AutoLockSettings(idleTimeout: 300))
        #expect(immediate == .backgrounded)
    }

    @Test("sleep locks when configured")
    func sleep() {
        #expect(Self.decide(.systemSleep, at: 1) == .systemSleep)
        let keepAwake = AutoLockPolicy.decide(
            event: .systemSleep, now: Self.start, lastActivity: Self.start, backgroundedAt: nil,
            settings: AutoLockSettings(idleTimeout: 300, lockOnSleep: false))
        #expect(keepAwake == nil)
    }

    @Test("a clock that moved backwards locks rather than extending the session")
    func clockBackwards() {
        #expect(Self.decide(.tick, at: -1) == .idleTimeout)
        #expect(Self.decide(.enteringForeground, at: 5, backgroundedAt: 10) == .backgrounded)
    }

    @Test("an iPhone or iPad locks after five idle minutes and a Mac after ten, and either at once when left")
    func defaults() {
        #expect(AutoLockSettings.default(for: .mobile).idleTimeout == 300)
        #expect(AutoLockSettings.default(for: .mac).idleTimeout == 600)
        for device in DeviceClass.allCases {
            let settings = AutoLockSettings.default(for: device)
            #expect(settings.backgroundGracePeriod == 0 && settings.lockOnSleep)
        }
    }
}
