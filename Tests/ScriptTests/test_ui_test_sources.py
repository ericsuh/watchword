"""What the UI tests' sources and the app-tests job must hold for app:test's allowances and app:screenshots to be
right, read from the files as they are (docs/04-test-plan.md §5.1, §5.2).

These are not UI tests: nothing here can build or run Swift. They check the shape the scripts rely on, which a Swift
compiler would accept either way:

- the tour's parts are `testTour<nn>…`, two digits, numbered 1 to `ScreenshotTourTests.parts` without a gap, each
  beginning the part its name says, so XCTest (which runs a class's tests in the order of their names) runs them in
  numeric order and a tenth part runs after the ninth (review of PR #33, I5); and no screen name is captured twice
  across the tour, which `Screens.capture` checks only within a part and app:screenshots only after a capture (I2);
- an allowance is set only through `allowance(_:)`, which refuses one above app:test's 600 s ceiling or not a whole
  number of minutes, and every call names its number as an integer literal (M1);
- the app under test is made in one place, which keeps it from copying the system log to its standard error;
- on iOS the app under test does not animate;
- the app-tests job prints its diagnosis when a leg is cancelled, as one that runs into its timeout is (L3)."""

import json
import os
import re
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

APPS = os.path.join(support.ROOT, "Apps")
TOUR = os.path.join(APPS, "UITests", "Shared", "ScreenshotTourTests.swift")
UIQUERY = os.path.join(APPS, "UITests", "Shared", "UIQuery.swift")
CI = os.path.join(support.ROOT, ".github", "workflows", "ci.yml")
AUDIT = os.path.join(support.ROOT, ".github", "scripts", "yaml-audit.py")
CEILING = 600

PART_TEST = re.compile(r"\bfunc (testTour[0-9A-Za-z_]*)\(")
NUMBERED = re.compile(r"testTour([0-9]{2})[A-Z][A-Za-z0-9]*")
CAPTURE = re.compile(r"Screens\.capture\(\s*\"([^\"]*)\"")


def read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def swift_files():
    for directory, _, files in os.walk(APPS):
        for name in sorted(files):
            if name.endswith(".swift"):
                yield os.path.join(directory, name)


def bodies(source):
    """{test name: its body's text}, each body running to the next `func` at the same indent or the end."""
    starts = [(match.group(1), match.start()) for match in PART_TEST.finditer(source)]
    found = {}
    for index, (name, start) in enumerate(starts):
        end = starts[index + 1][1] if index + 1 < len(starts) else len(source)
        found[name] = source[start:end]
    return found


class TourPartTests(unittest.TestCase):
    def setUp(self):
        self.source = read(TOUR)
        self.parts = bodies(self.source)
        match = re.search(r"static let parts = ([0-9]+)", self.source)
        self.assertIsNotNone(match, "ScreenshotTourTests.parts is not a literal")
        self.count = int(match.group(1))

    def test_parts_are_numbered_in_two_digits_from_one_without_a_gap(self):
        numbers = []
        for name in self.parts:
            match = NUMBERED.fullmatch(name)
            self.assertIsNotNone(match, f"{name} is not testTour<two digits><Name>")
            numbers.append(int(match.group(1)))
        self.assertEqual(sorted(numbers), list(range(1, self.count + 1)), self.parts.keys())

    def test_the_order_of_their_names_is_the_order_of_their_numbers(self):
        """XCTest runs a class's tests sorted by name: with two digits that is numeric order (testTour10 after
        testTour09, where testTour10 would sort before testTour2)."""
        names = list(self.parts)
        self.assertEqual(sorted(names), sorted(names, key=lambda name: int(NUMBERED.fullmatch(name).group(1))))

    def test_each_part_begins_the_part_its_name_says(self):
        for name, body in self.parts.items():
            number = int(NUMBERED.fullmatch(name).group(1))
            with self.subTest(part=name):
                begun = re.findall(r"launchedPart\(([0-9]+)\)|Screens\.begin\(part: ([0-9]+)", body)
                self.assertEqual([int(a or b) for a, b in begun], [number], body[:200])
                self.assertIn("Screens.attachIndex()", body)

    def test_no_screen_name_is_captured_twice_across_the_tour(self):
        names = CAPTURE.findall(self.source)
        self.assertTrue(names, "no Screens.capture found")
        repeated = sorted({name for name in names if names.count(name) > 1})
        self.assertEqual(repeated, [], "a screen name is captured in more than one place")
        for name in names:
            self.assertRegex(name, r"\A(?=[a-z0-9-]{1,40}\Z)[a-z0-9]+(?:-[a-z0-9]+)*\Z")


class AllowanceTests(unittest.TestCase):
    def test_only_allowance_sets_an_execution_time_allowance(self):
        """Only `allowance(_:)` sets one, so its checks (the ceiling, whole minutes) hold for every test: a test that
        set `executionTimeAllowance = 3000` itself would be clamped to 600 s by xcodebuild, quietly."""
        writers = []
        for path in swift_files():
            for number, line in enumerate(read(path).splitlines(), start=1):
                code = line.split("//", 1)[0]
                if re.search(r"\bexecutionTimeAllowance\s*=[^=]", code):
                    writers.append(f"{os.path.relpath(path, support.ROOT)}:{number}")
        self.assertEqual(writers, [os.path.relpath(UIQUERY, support.ROOT) + ":" + str(self.uiquery_line())])

    def uiquery_line(self):
        for number, line in enumerate(read(UIQUERY).splitlines(), start=1):
            if re.search(r"\bexecutionTimeAllowance\s*=[^=]", line.split("//", 1)[0]):
                return number
        self.fail("UIQuery.swift no longer sets executionTimeAllowance")

    def test_no_test_asks_for_more_than_the_ceiling(self):
        """Every call passes an integer literal of whole minutes up to the ceiling: XCTest rounds an allowance up to a
        minute, so any other number is not the one the run had. A call this cannot read (an expression, `1.5e2`, a
        name) is refused, not passed over (review of PR #33, round 17, L2), however the call is spelt (round 18, N1);
        only the definition and the comments and strings that name it are not calls."""
        asked, unread = [], []
        for path in swift_files():
            where = os.path.relpath(path, support.ROOT)
            for number, line in enumerate(read(path).splitlines(), 1):
                # Strings out first (a string can hold "//" or name the function), then the comment.
                code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', line).split("//", 1)[0]
                # A call however it is spelt: `self.allowance(…)`, `` `allowance`(…) ``, `allowance (…)`; the
                # definition is the one occurrence after `func`.
                for match in re.finditer(r"(?<![\w`])(`?)allowance\1\s*\(", code):
                    if re.search(r"\bfunc\s*$", code[: match.start()]):
                        continue
                    argument = re.match(r"\s*([^()]*?)\s*\)", code[match.end():])
                    if argument and re.fullmatch(r"[0-9]+", argument.group(1)):
                        asked.append((where, int(argument.group(1))))
                    else:
                        unread.append((where, number, line.strip()))
        self.assertTrue(asked, "no allowance(…) call found")
        self.assertEqual(unread, [], "allowance(…) takes an integer literal: write the number of seconds")
        self.assertEqual([entry for entry in asked if not (60 <= entry[1] <= CEILING and entry[1] % 60 == 0)], [])

    def test_allowance_refuses_more_than_the_ceiling_where_it_is_written(self):
        source = read(UIQUERY)
        self.assertRegex(source, r"static var maximumAllowance: TimeInterval \{ " + str(CEILING) + r" \}")
        self.assertRegex(
            source,
            r"guard seconds >= 60, seconds <= Self\.maximumAllowance, "
            r"seconds\.truncatingRemainder\(dividingBy: 60\) == 0 else \{\s*XCTFail",
        )


class LaunchTests(unittest.TestCase):
    MADE = re.compile(r"\bXCUIApplication\s*(?:\(|\.\s*init\b)|:\s*XCUIApplication\s*=\s*\.init\s*\(")
    REPLACED = re.compile(r"\blaunchEnvironment\s*(?:=[^=]|\.\s*(?:removeAll|removeValue|merge)\b)|\"OS_ACTIVITY_")

    def test_every_launch_goes_through_the_one_that_silences_the_copied_log(self):
        """An app made any other way copies XCTest's log to its standard error and stalls on a loaded runner
        (docs/04-test-plan.md §5)."""
        made, replaced = [], []
        for path in swift_files():
            for line in read(path).splitlines():
                code = line.split("//", 1)[0]
                if self.MADE.search(code):
                    made.append(os.path.relpath(path, support.ROOT))
                if self.REPLACED.search(code):
                    replaced.append(code.strip())
        self.assertEqual(made, [os.path.relpath(UIQUERY, support.ROOT)])
        self.assertEqual(replaced, ['app.launchEnvironment["OS_ACTIVITY_DT_MODE"] = "NO"'], "add to it by key")
        self.assertRegex(
            read(UIQUERY),
            r"static func underTest\(arguments: \[String\] = \[\"--uitest\"\]\) -> XCUIApplication \{\n"
            r" +let app = XCUIApplication\(\)\n"
            r" +app\.launchArguments = arguments\n"
            r" +app\.launchEnvironment\[\"OS_ACTIVITY_DT_MODE\"\] = \"NO\"\n"
            r" +return app\n",
        )

    def test_on_ios_the_app_under_test_does_not_animate(self):
        """XCTest waits for the app's animations by counting them, and a count it loses costs a minute at every step
        (docs/04-test-plan.md §5)."""
        self.assertRegex(
            read(os.path.join(APPS, "Shared", "WatchwordApp.swift")),
            r"    #if DEBUG && os\(iOS\)\n"
            r" +init\(\) \{ if AppEnvironment\.isUITestLaunch \{ PlatformLifecycle\.stopAnimating\(\) \} \}\n"
            r"    #endif\n",
        )
        self.assertRegex(
            read(os.path.join(APPS, "iOS", "PlatformLifecycle.swift")),
            r"#if DEBUG\n    extension PlatformLifecycle \{\n(?: +///.*\n)+ +@MainActor\n"
            r" +static func stopAnimating\(\) \{ UIView\.setAnimationsEnabled\(false\) \}\n    \}\n#endif\n",
        )


class AppTestsJobTests(unittest.TestCase):
    def test_a_cancelled_leg_still_prints_its_diagnosis(self):
        done = subprocess.run([sys.executable, "-I", AUDIT, "dump", CI], capture_output=True, text=True, check=True)
        steps = json.loads(done.stdout)["jobs"]["app-tests"]["steps"]
        diagnose = [step for step in steps if step.get("run", "").startswith("mise run app:diagnose")]
        self.assertEqual(len(diagnose), 1, steps)
        condition = diagnose[0].get("if", "")
        self.assertIn("failure()", condition)
        self.assertIn("cancelled()", condition)


if __name__ == "__main__":
    unittest.main()
