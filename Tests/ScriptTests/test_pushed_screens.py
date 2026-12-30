"""A screen pushed onto a navigation stack is an equal value from one redraw of the screen that pushes it to the next
(docs/02-architecture.md §15), read from the apps' sources as they are.

The screen that pushes another writes it in its own body, so each of its redraws makes the pushed value again. The
invitation screen made its model in its initialiser, so its value was a new one every time, and it and the vault screen
went on redrawing each other for as long as 161 seconds. No Swift compiler objects to that, and no test on Linux runs a
view, so this looks for the shape: a push is one screen and nothing else, given no closure and no call's result, and
that screen has no initialiser of its own and no stored property set from a call. A push written any other way is
refused, not passed over. It reads text, not types: a method passed by name (`model.close`, a new closure each time) and
a property that makes something (`Date.now`) look like any other value, and are not seen."""

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

APPS = os.path.join(support.ROOT, "Apps")
PUSH = re.compile(r"\bNavigationLink\b|\.navigationDestination\b")
OPENED = re.compile(r"\s*(?:\([^{}]*?\)\s*)?\{\s*(?:\w+\s+in\s+)?([A-Z]\w*)\s*(?=\()")
STORED = re.compile(r"\s*(?:@\w+(?:\([^)]*\))?\s+|(?:(?:file)?private|public|internal|package)(?:\(set\))?\s+"
                    r"|nonisolated(?:\(unsafe\))?\s+)*(?:let|var)\s+\w+[^{=]*=\s*(?:[^=\s].*\(|\{)")
STRING = re.compile(r'"(?:\\.|[^"\\])*"')
MAKES = re.compile(r"\binit\s*[(<?]|\bState\s*\(|\bStateObject\b")


def code(source):
    """`source` without what its strings and comments say, whose brackets would be counted as its own."""
    return "\n".join(re.sub(r"(^|\s)//.*$", r"\1", STRING.sub('""', line)) for line in source.splitlines())


def closing(source, opening):
    """The index just past the bracket that closes the one at `opening`."""
    depth = 0
    for index in range(opening, len(source)):
        depth += {"(": 1, "{": 1, ")": -1, "}": -1}.get(source[index], 0)
        if depth == 0:
            return index + 1
    raise AssertionError("a bracket that nothing closes")


def pushed(sources):
    """The names of the screens pushed anywhere in `sources`; fails on a push that is not one plain screen."""
    names = set()
    for source in sources:
        for push in PUSH.finditer(source):
            said = " ".join(source[push.start():push.start() + 160].split())
            opened = OPENED.match(source, push.end())
            if opened is None:
                raise AssertionError(f"a push whose screen this check cannot read: {said}")
            end = closing(source, opened.end())
            if not source[end:].lstrip().startswith("}"):
                raise AssertionError(f"a push of more than one plain screen (a modifier, a second view): {said}")
            if re.search(r"[({]", source[opened.end() + 1:end - 1]):
                raise AssertionError(f"a push that makes something, or a closure, for its screen: {said}")
            names.add(opened.group(1))
    return names


def bodies(kind, name, sources):
    for source in sources:
        for match in re.finditer(rf"(?m)\b{kind} {name}\b[^\n{{]*\{{", source):
            yield source[match.end():closing(source, match.end() - 1) - 1]


def makes_something(name, sources):
    """Whether the view `name` can make something each time its value is made."""
    declared = list(bodies("struct", name, sources))
    if len(declared) != 1:
        raise AssertionError(f"{name} is declared as a struct {len(declared)} times, as this check reads it")
    if any(MAKES.search(body) for body in declared + list(bodies("extension", name, sources))):
        return True
    depth = 0
    for line in re.sub(r"=[ \t]*\n\s*", "= ", declared[0]).splitlines():
        if depth == 0 and STORED.match(line):
            return True
        depth += line.count("{") - line.count("}")
    return False


class PushedScreenTests(unittest.TestCase):
    def test_every_pushed_screen_is_an_equal_value_from_one_redraw_to_the_next(self):
        sources = []
        for directory, _, files in os.walk(APPS):
            for file in sorted(files):
                if file.endswith(".swift"):
                    with open(os.path.join(directory, file), encoding="utf-8") as handle:
                        sources.append(code(handle.read()))
        names = pushed(sources)
        self.assertLessEqual({"InviteView", "VaultDetailView", "MemberVerificationView"}, names)
        self.assertEqual([name for name in sorted(names) if makes_something(name, sources)], [],
                         "make its model with MadeOnce (Apps/Shared/SharedComponents.swift)")

    def test_the_context_every_screen_is_given_is_made_once(self):
        """It holds closures: one made at each read would make every pushed value a new one."""
        with open(os.path.join(APPS, "Shared", "AppModel.swift"), encoding="utf-8") as handle:
            source = code(handle.read())
        self.assertRegex(source, r"@ObservationIgnored private\(set\) var screenContext: ScreenContext\?\n")
        self.assertEqual(len(re.findall(r"\bscreenContext = ", source)), 1)

    def test_what_a_push_may_be(self):
        for source, name in [
            ('NavigationLink("Invite") { InviteView(id: id) }', "InviteView"),
            ('NavigationLink("\\(count) change(s)") { HeldView(context: context) }', "HeldView"),
            ("NavigationLink {\n    DetailView(id: row.id)\n} label: {\n    Text(row.name)\n}", "DetailView"),
            (".navigationDestination(item: $checking) { member in\n    CheckView(id: member.id)\n}", "CheckView"),
        ]:
            with self.subTest(source):
                self.assertEqual(pushed([code(source)]), {name})

    def test_what_a_push_may_not_be(self):
        for source, reason in [
            ("NavigationLink(value: row) { label }", "cannot read"),
            ('NavigationLink("A", destination: AView())', "cannot read"),
            (".navigationDestination(for: Row.self) { row in screen(for: row) }", "cannot read"),
            ('NavigationLink("A") { AView(id: id).onDisappear { load() } }', "more than one plain screen"),
            ('NavigationLink("A") { AView(id: id)\n    BView(id: id) }', "more than one plain screen"),
            ('NavigationLink("A") { AView(model: AModel()) }', "makes something"),
            ('NavigationLink("A") { AView(model: .init(id: id)) }', "makes something"),
            ('NavigationLink("A") { AView(id: id, close: { done = true }) }', "makes something"),
            ('NavigationLink("A") { AView(model: makeModel()) }', "makes something"),
            ('NavigationLink("A") { AView(model: Self.make(id)) }', "makes something"),
        ]:
            with self.subTest(source), self.assertRaisesRegex(AssertionError, reason):
                pushed([code(source)])

    def test_what_counts_as_making_something(self):
        view = ("struct AView: View {{\n    let id: UUID\n{}\n    var body: some View {{\n"
                "        let a = f(id)\n    }}\n}}\n")
        for line in ("    init(id: UUID) {\n        _model = State(initialValue: AModel(id: id))\n    }",
                     "    @State private var model = AModel()", "    @StateObject var model: AModel",
                     "    let model = AModel()", "    private let model: AModel = AModel()",
                     "    #if DEBUG\n        @State private var model = AModel()\n    #endif",
                     "    @State private var model: AModel =\n        AModel()",
                     "    private(set) var model = AModel()", "    nonisolated let model = AModel()",
                     "    @State private var model: AModel = {\n        AModel()\n    }()",
                     '    private let open = "{"\n    let model = AModel()',
                     '    private let shut = "}"\n    let model = AModel()'):
            with self.subTest(line):
                self.assertTrue(makes_something("AView", [code(view.format(line))]))
        extended = "extension AView {\n    init() { id = UUID() }\n}\n"
        self.assertTrue(makes_something("AView", [view.format(""), extended]))
        for line in ("    let context: ScreenContext", "    @State private var asking = false",
                     "    private var name: String { model.name(of: id) }",
                     "    private static let row = Row(1)", '    private let title = "Changes (held aside)"'):
            with self.subTest(line):
                self.assertFalse(makes_something("AView", [code(view.format(line))]))
        self.assertFalse(makes_something("AView", ["private " + view.format("")]))
        with self.assertRaises(AssertionError):
            makes_something("BView", [view.format("")])


if __name__ == "__main__":
    unittest.main()
