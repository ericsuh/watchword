import Testing
import WatchwordCommonServicesTestSupport
import WatchwordLinuxServices

/// The policy the other suites give the common services (ADR 0012, D1). Runs on a Mac too, where it must still set
/// nothing.
@Suite("No file attributes")
struct NoFileAttributePolicyTests {
    @Test("the policy that sets nothing meets the contract")
    func contract() throws {
        let found = try FileAttributePolicyContract.violations(
            of: NoFileAttributePolicy(), excluding: [], classReadsBack: .checked)
        #expect(found == [])
    }
}
