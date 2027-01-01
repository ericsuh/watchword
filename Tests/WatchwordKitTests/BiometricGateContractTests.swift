import SecureMemory
import Testing
import WatchwordKit
import WatchwordLinuxServices
import WatchwordTestSupport

/// One contract, every `BiometricGate` (docs/02-architecture.md §10). `LocalAuthenticationGate` runs it in
/// `WatchwordAppleServicesTests`.
@Suite("Biometric gate contract")
struct BiometricGateContractTests {
    @Test("the emulated gate meets the contract")
    func emulated() async throws {
        let device = EmulatedDevice()
        let found = try await BiometricGateContract.violations(
            EmulatedBiometricGate(on: device), enrolmentChanges: .checked { device.setEnrolment($0) })
        #expect(found == [])
    }

    @Test("the controls over the emulated gate keep its contract")
    func controlled() async throws {
        let gate = FakeBiometricGate(on: FakeKeychain())
        let found = try await BiometricGateContract.violations(
            gate, enrolmentChanges: .checked { await gate.set($0) })
        #expect(found == [])
    }

    @Test("the gate of a device without biometrics meets the contract, but for an enrolment it never has")
    func unavailable() async throws {
        let reason = "it stands for a device without biometrics, whatever the device has"
        let gate = UnavailableBiometricGate()
        let found = try await BiometricGateContract.violations(
            gate, enrolmentChanges: .declared(.unmet(reason: reason)))
        #expect(found == [])
        let unmet = await BiometricGateContract.followsTheEnrolment(gate) { _ in }
        withKnownIssue("\(reason)") { #expect(unmet == []) }
        #expect(unmet.allSatisfy { $0 == "an enrolment is reported as none" }, "\(unmet)")
    }

    /// Each with a finding that flaw leads to.
    enum Flaw: String, CaseIterable, Sendable {
        case answersByTurns = "two answers to one enrolment differ"
        case namesNoEnrolment = "an enrolment has an empty domain state"
        case keepsItsFirstAnswer = "a change of enrolment left the domain state"
        case looksAtTheFirstByteAlone = "a change of enrolment left the domain"
        case isNeverEnrolled = "an enrolment is reported as none"
        case isAlwaysEnrolled = "biometrics that are not available are reported as such"
    }

    private struct BrokenGate: BiometricGate {
        let device = EmulatedDevice()
        let asked = LockedValue(0)
        let flaw: Flaw?

        func enrolment() -> BiometricEnrolment {
            let turn = asked.withLock { count -> UInt8 in
                count += 1
                return UInt8(count % 2)
            }
            guard case .enrolled(let state) = device.enrolment else {
                return flaw == .isAlwaysEnrolled ? .enrolled(domainState: [1]) : .unavailable
            }
            switch flaw {
            case .answersByTurns: return .enrolled(domainState: state + [turn])
            case .namesNoEnrolment: return .enrolled(domainState: [])
            case .keepsItsFirstAnswer: return .enrolled(domainState: [1])
            case .looksAtTheFirstByteAlone: return .enrolled(domainState: Array(state.prefix(1)))
            case .isNeverEnrolled: return .unavailable
            case .isAlwaysEnrolled, nil: return .enrolled(domainState: state)
            }
        }
    }

    @Test("a gate that breaks one obligation is found by it", arguments: Flaw.allCases)
    func brokenImplementations(_ flaw: Flaw) async {
        #expect(await findings(of: nil) == [])
        let found = await findings(of: flaw)
        #expect(found.contains { $0.contains(flaw.rawValue) }, "\(found)")
    }

    private func findings(of flaw: Flaw?) async -> [String] {
        let gate = BrokenGate(flaw: flaw)
        return await BiometricGateContract.findings(
            gate, enrolmentChanges: .checked { gate.device.setEnrolment($0) })
    }
}
