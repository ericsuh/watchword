"""The account's own secrets are typed into secure fields only (docs/02-architecture.md §10).

A keyboard a person installed may type into any text field but a secure one, and a field the app swaps in to show what
was typed is such a field. No package test sees the views, and the compiler would accept it, so this reads them: every
call of a plain field, from its opening bracket to the end of its last modifier, label, binding and identifier alike.

It is a tripwire and reads no Swift grammar. It does not see: a raw string holding a bracket, `.searchable(text:)`, a
stored `TextField.init`, a binding spelled `$confirmation.wrappedValue`, or a `UITextField` of UIKit's."""

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

APPS = os.path.join(support.ROOT, "Apps")
CALL = re.compile(r"\b(?:TextField|TextEditor)(?:\s*<[^<>()]*>)?(?:\s*\.\s*init)?\s*(?=[({])")
# A modifier's name, after what may stand between two: comments, and the lines of a conditional. Each of those takes its
# whole line, so there is one way only to read it, and none that stops inside it at a full stop.
MODIFIER = re.compile(r"(?:\s|//[^\n]*\n|#(?:if|elseif|else|endif)\b[^\n]*\n)*\.\s*\w+")
SECRET = re.compile(r"password|passphrase|secret", re.I)
# A new password's second field is a bare `confirmation` in this app; `confirmation.typed` is another thing's member.
CONFIRMATION = re.compile(r"\bconfirmation\b(?!\s*[.?!\[])", re.I)
CLOSING = {"(": ")", "[": "]", "{": "}"}


def bracketed(text, start):
    """The end of the bracketed part that opens at `start`, with what of it is code: string literals blanked but for
    what is interpolated, comments left out."""
    code, waiting, at = [], [], start
    while at < len(text):
        # The innermost open thing: a closing bracket to come, or a string's own quotes.
        within = waiting[-1] if waiting else None
        if within in ('"', '"""'):
            if text.startswith("\\(", at):
                waiting.append(")")
                at += 2
            elif text[at] == "\\":
                at += 2
            elif text.startswith(within, at):
                waiting.pop()
                at += len(within)
            else:
                at += 1
            continue
        if text.startswith("//", at):
            end = text.find("\n", at)
            at = len(text) if end < 0 else end
            continue
        if text[at] == '"':
            quotes = '"""' if text.startswith('"""', at) else '"'
            waiting.append(quotes)
            at += len(quotes)
            continue
        code.append(text[at])
        if text[at] in CLOSING:
            waiting.append(CLOSING[text[at]])
        elif text[at] in ")]}":
            if text[at] != within:
                raise ValueError(f"unbalanced at {at}: {text[start:at + 1]}")
            waiting.pop()
            if not waiting:
                return at + 1, "".join(code)
        at += 1
    raise ValueError(f"never closed: {text[start:start + 80]}")


def plain_fields(text):
    """Each plain field: the text of its whole call with its modifiers, and the code in the call."""
    fields = []
    for call in CALL.finditer(text):
        start, end, code = call.end(), call.end(), ""
        while True:
            end, part = bracketed(text, end)
            code += part
            following = re.match(r"\s*\{", text[end:])
            if not following:
                break
            end += following.end() - 1
        while modifier := MODIFIER.match(text, end):
            end = modifier.end()
            while argument := re.compile(r"\s*(?=[({])").match(text, end):
                end, _ = bracketed(text, argument.end())
        fields.append((text[start:end], code))
    return fields


def takes_a_secret(field):
    text, code = field
    return bool(SECRET.search(text) or CONFIRMATION.search(code))


class SecretFields(unittest.TestCase):
    def test_a_secret_is_seen_however_the_field_is_written(self):
        for text in (
                'TextField("Key", text: $unlocking.secretKey)',
                'TextField(\n    "Twice",\n    text: $model.passphrase, axis: .vertical)',
                'TextEditor(text: $password)',
                'TextField("Key", text: Binding(get: { model.secretKey }, set: { model.secretKey = $0 }))',
                'TextField("Key", text: self.$secretKey)',
                'TextField("Secret Key", text: $typed)',
                'TextField("Password", text: $entry.value)',
                'TextField("Archive", text: $model.fields[.passphrase])',
                'TextField(text: $model.password) { Text("Archive") }',
                'TextField(text: $typed) { Text("Password") }',
                'TextField("Again", text: $model.passphraseConfirmation)',
                'TextField("Confirm", text: $model.revocation.confirmation)',
                'TextField("x", value: $secretKey, format: .key)',
                'TextField("Key", text: Bindable(model).secretKey)',
                'TextField("Key", text: model.$secretKey)',
                'TextField("a, text: b", text: $password)',
                'TextField("one (of \\(count(of: ")")) two", text: $password)',
                'TextField(\n    "x",  // the first )\n    text: $password)',
                'Section { TextField ("Key", text: $password) }',
                'TextField.init("Key", text: $password)',
                'TextField("Key", text: showsKey ? $secretKey : $other)',
                'TextField<Text>("Key", text: $password)',
                'TextField("Key", text: $typed).accessibilityIdentifier("unlock.secretKey")',
                'TextField("Key", text: $typed)\n    .onSubmit { go() }\n    .textContentType(.password)',
                'TextField("Key", text: $typed)\n    #if os(iOS)\n        .keyboardType(.URL)  // no\n    #endif\n'
                '    // and\n    .textContentType(.password)'):
            fields = plain_fields(text)
            self.assertEqual(len(fields), 1, text)
            self.assertTrue(takes_a_secret(fields[0]), text)

    def test_what_is_no_secret_is_let_through(self):
        for text in (
                'TextField("Full vault sharing code", text: $model.confirmation.typed)',
                'TextField("Type confirmation", text: $model.answer)',
                'TextField("Name", text: $name)\nSecureField("Password", text: $password)',
                'TextField("Name", text: $name)  // not the password\n',
                'TextField("Name", text: $name).focused($isFocused)\nSecureField("Password", text: $password)'):
            fields = plain_fields(text)
            self.assertEqual([takes_a_secret(field) for field in fields], [False], text)
        self.assertEqual(plain_fields('SecureField("Secret Key", text: $unlocking.secretKey)'), [])

    def test_what_stands_between_a_field_and_its_modifier_is_passed_over_whole(self):
        for between in ("// one. two, see a.b (it\n", "/// one. two\n", "////// . //\n", "#if os(iOS) // on a.phone\n"):
            text = f'TextField("Key", text: $typed)\n{between}    .textContentType(.password)\nText("next")'
            (field,) = plain_fields(text)
            self.assertTrue(field[0].endswith("\n    .textContentType(.password)"), field[0])
            self.assertTrue(takes_a_secret(field), text)
        # A comment that ends the file has no modifier after it, whatever it says.
        (field,) = plain_fields('TextField("Key", text: $typed) // see a.password')
        self.assertEqual(field[0], '("Key", text: $typed)')

    def test_a_call_that_cannot_be_read_is_no_pass(self):
        for text in ('TextField("Name", text: $name', 'TextField("Name", text: $name]'):
            with self.assertRaises(ValueError):
                plain_fields(text)

    def test_no_plain_text_field_takes_a_password_a_passphrase_or_the_secret_key(self):
        fields = 0
        for directory, _, names in os.walk(APPS):
            for name in (name for name in names if name.endswith(".swift")):
                path = os.path.join(directory, name)
                with open(path, encoding="utf-8") as file:
                    found = plain_fields(file.read())
                fields += len(found)
                secret = [text for text, code in found if takes_a_secret((text, code))]
                self.assertEqual(secret, [], f"{path}: typed into a plain text field")
        self.assertGreater(fields, 10, "the views were not read")


if __name__ == "__main__":
    unittest.main()
