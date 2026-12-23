import Testing

extension Tag {
    /// Tests that model an attacker (tampering, downgrade, spoofing, resource exhaustion).
    /// CI's `linux` job runs this target on its own (`mise run test:adversarial`) so a regression is visible as
    /// its own red step (docs/04-test-plan.md §6).
    @Tag static var adversarial: Self
}
