import WatchwordKit

/// The `BiometricGate` contract (docs/02-architecture.md §10; ADR 0012, D2): what the unlock policy compares. Each
/// check returns what it found wrong. `mise-tasks/test/contract-runs.txt` lists every implementation and where it runs.
///
/// Two checks need nothing of the machine, so they hold on a CI runner as on a Mac with Touch ID, and expect no
/// particular answer of either.
package enum BiometricGateContract {
    package static let port = "BiometricGate"

    /// How a run answers `followsTheEnrolment`.
    package enum EnrolmentChanges {
        /// With a way to change what the gate reports.
        case checked(change: (BiometricEnrolment) async -> Void)
        case declared(ContractDeclaration.Kind)
    }

    /// The run of the contract over one gate, with the lines that say it ran and what it declares.
    package static func violations<Gate: BiometricGate>(
        _ gate: Gate, enrolmentChanges: EnrolmentChanges
    ) async throws -> [String] {
        try ContractRun.began(port, by: Gate.self)
        if case .declared(let kind) = enrolmentChanges {
            try ContractDeclaration(
                port: port, implementation: Gate.self, obligation: "followsTheEnrolment", kind: kind
            ).write()
        }
        return await findings(gate, enrolmentChanges: enrolmentChanges)
    }

    /// `violations` without the lines, for a test of the contract itself.
    package static func findings<Gate: BiometricGate>(
        _ gate: Gate, enrolmentChanges: EnrolmentChanges
    ) async -> [String] {
        var found: [String] = []
        found += await answersTheSameTwice(gate)
        found += await namesTheEnrolment(gate)
        if case .checked(let change) = enrolmentChanges { found += await followsTheEnrolment(gate, change) }
        return found
    }

    /// Nothing changed in between, so nor does the answer: a policy that compares it with the one it kept would take
    /// quick unlock away.
    package static func answersTheSameTwice(_ gate: some BiometricGate) async -> [String] {
        let first = await gate.enrolment()
        return await gate.enrolment() == first ? [] : ["two answers to one enrolment differ"]
    }

    /// An enrolment has a domain state: two that are both empty would compare as one.
    package static func namesTheEnrolment(_ gate: some BiometricGate) async -> [String] {
        await gate.enrolment() == .enrolled(domainState: []) ? ["an enrolment has an empty domain state"] : []
    }

    /// Another enrolment is another answer, and none is `.unavailable`.
    package static func followsTheEnrolment(
        _ gate: some BiometricGate, _ change: (BiometricEnrolment) async -> Void
    ) async -> [String] {
        var found: [String] = []
        var states: Set<[UInt8]> = []
        for state in [[1], [2], [2, 2]] as [[UInt8]] {
            await change(.enrolled(domainState: state))
            guard case .enrolled(let reported) = await gate.enrolment() else {
                found.append("an enrolment is reported as none")
                continue
            }
            found += await answersTheSameTwice(gate) + namesTheEnrolment(gate)
            if !states.insert(reported).inserted { found.append("a change of enrolment left the domain state") }
        }
        await change(.unavailable)
        if await gate.enrolment() != .unavailable {
            found.append("biometrics that are not available are reported as such")
        }
        return found
    }
}
