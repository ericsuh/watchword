/// A test's argument that may hold a zero byte, shown with it escaped.
///
/// Swift Testing prints a line as a C string: at a zero byte in an argument the line ends, its line break included, and
/// whatever is written next stands behind it. The gates that read a run's output look for whole lines
/// (`docs/04-test-plan.md` §2), so an argument with a zero byte in it is passed as one of these.
package struct PrintedArgument: Sendable, Hashable, ExpressibleByStringInterpolation, CustomStringConvertible {
    package let text: String

    package init(stringLiteral text: String) {
        self.text = text
    }

    package var description: String { text.debugDescription }
}
