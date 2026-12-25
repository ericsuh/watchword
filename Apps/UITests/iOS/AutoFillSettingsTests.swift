import XCTest

/// Best-effort attempt to enable the AutoFill provider from Settings (docs/04-test-plan.md §5). Enabling a third-party
/// provider from automation is unreliable on the simulator, and an unsigned build shares no vault with its extension, so
/// the CI step that runs this is `continue-on-error` and the test skips itself. `AutoFillRequestTests` drives the
/// extension's screen in the app; docs/manual-tests/autofill.md is the check of the extension itself.
final class AutoFillSettingsTests: XCTestCase {
    func testEnableAutoFillProvider() throws {
        throw XCTSkip("Turning on a provider needs a signed build and a person.")
    }
}
