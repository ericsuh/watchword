#if canImport(Security) && canImport(LocalAuthentication)
    import Testing
    import WatchwordAppleServices
    import WatchwordKit
    import WatchwordTestSupport

    /// The real gate. It runs wherever `swift test` does, and expects no particular enrolment of the machine: a CI
    /// runner has none.
    @Suite("LocalAuthentication gate")
    struct LocalAuthenticationGateTests {
        @Test("the real gate meets the contract, but for a change of enrolment, which takes a person")
        func contract() async throws {
            let found = try await BiometricGateContract.violations(
                LocalAuthenticationGate(), enrolmentChanges: .declared(.manual(case: "quick-unlock")))
            #expect(found == [])
        }
    }
#endif
