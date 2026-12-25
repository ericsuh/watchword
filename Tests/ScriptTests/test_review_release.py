"""review-release.sh, what the owner reads before approving a release (docs/08-repository-hardening.md §10.6), against
a real repository on disk and a stand-in `gh`. The adversary (docs/07-supply-chain.md §4.1, T6) has a token that can
write: branches, releases, tags outside `v*`, whatever a merge can put into `main`, and the deletion of any run. It
cannot make a tag `v*` or an approval."""

import itertools
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

SCRIPT = os.path.join(support.ROOT, ".github", "scripts", "review-release.sh")
API = "repos/ericsuh/watchword/actions"
APPROVED = {"state": "approved", "user": {"login": "ericsuh"}, "environments": [{"name": "release"}]}
REJECTED, NO_ANSWER = "you rejected it", "its run has no answer from you"
NO_RUN = "NO RUN. Is it younger than 90 days? Then somebody deleted it, a warning sign. GitHub deletes older ones"


class ReviewReleaseTests(support.ScriptTestCase):
    def setUp(self):
        super().setUp()
        self.install("gh", support.FAKE_GH)
        self.environment.update(
            {"GH_STUB": self.path("gh"), "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"})
        os.mkdir(self.path("gh"))
        self.remote, self.clone, self.other = (self.path(name) for name in ("remote", "clone", "other"))
        support.git(self.scratch, "init", "-q", "--bare", "-b", "main", self.remote)
        support.git(self.scratch, "clone", "-q", self.remote, self.other)
        support.git(self.other, "checkout", "-q", "-b", "main")
        self.runs, self.identifiers = {}, itertools.count(1000)
        self.first = self.merge({"Sources/App.swift": "let first = 1\n", "docs/guide.md": "Read this.\n"})
        support.git(self.scratch, "clone", "-q", "--no-checkout", self.remote, self.clone)
        self.script = shutil.copy(SCRIPT, self.path("review"))

    # What a write account can do

    def commit(self, files):
        for name, text in files.items():
            if text is None:
                os.remove(self.path("other", name))
            else:
                self.write(os.path.join("other", name), text)
        support.git(self.other, "add", "-A")
        support.git(self.other, "commit", "-q", "--allow-empty", "-m", "a change")
        return support.git(self.other, "rev-parse", "HEAD")

    def merge(self, files):
        commit = self.commit(files)
        support.git(self.other, "push", "-q", "origin", "HEAD:refs/heads/main")
        return commit

    def plant(self, ref, commit):
        """A ref on GitHub, and in the owner's clone, as far as a fetch brings it: a Mac's disk refuses `V0.1.0` beside
        `v0.1.0`, which GitHub's does not."""
        support.git(self.other, "push", "-q", "-f", "origin", f"{commit}:refs/heads/brought")
        self.set_ref(ref, commit)
        subprocess.run(["git", "-C", self.clone, "fetch", "-q", "-f", "--tags", "origin"], capture_output=True)
        self.assertEqual(support.git(self.remote, "for-each-ref", "--format=%(objectname)", ref), commit)
        if ref.lower() == ref:
            fetched = re.sub("^refs/heads/", "refs/remotes/origin/", ref)
            self.assertEqual(support.git(self.clone, "rev-parse", fetched), commit)

    def set_ref(self, ref, commit):
        support.git(self.remote, "update-ref", ref, commit)
        support.git(self.remote, "pack-refs", "--all", "--prune")

    # What only the owner can do

    def release(self, tag, commit, *reviews):
        """A tag, the run its push started and what the owner said to that run."""
        self.set_ref(f"refs/tags/{tag}", commit)
        self.runs[tag] = {"id": next(self.identifiers), "event": "push", "head_branch": tag, "head_sha": commit,
                          "reviews": list(reviews)}

    def ask(self, *arguments, script=None, where=None, **responses):
        """Runs the script in the clone, with what GitHub says of the runs."""
        answers = {}
        for run in self.runs.values():
            of_commit = f"{API}/workflows/release.yml/runs?event=push&head_sha={run.get('for', run['head_sha'])}"
            answers.setdefault(of_commit, {"workflow_runs": []})["workflow_runs"].append(run)
            answers[f"{API}/runs/{run['id']}/approvals"] = run["reviews"]
        for line in support.git(self.remote, "for-each-ref", "--format=%(objectname) %(*objectname)").splitlines():
            for commit in line.split():
                answers.setdefault(f"{API}/workflows/release.yml/runs?event=push&head_sha={commit}",
                                   {"workflow_runs": []})
        for path in responses.get("away", ()):
            del answers[path]
        self.write("gh/responses.json", json.dumps(answers))
        return self.run_process(["bash", "-c", 'cd "$0" && exec "$@"', where or self.clone, "bash",
                                 script or self.script, *arguments])

    def shown(self, result):
        """The overview and the two parts, each as the lines of it."""
        word = result.stdout.splitlines()[-1][4:12]
        said = result.stdout.split(f"\n=== {word}: ")
        self.assertRegex(word, "^[0-9a-f]{8}$")
        self.assertEqual(said[0], f"What this script says itself begins with === {word}, the last line too. "
                                  "Anything else is a line of some file.\n")
        starts = "What changed: each file", "1 of 2: everything outside docs/", "2 of 2: docs/ and Tests/. "
        return [text.splitlines()[1:] for start in starts for text in said if text.startswith(start)]

    def assert_shown(self, result, *lines, since=None, word=False):
        """`since` is what it is compared with, and `word` whether that rests on the owner's."""
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for line in lines:
            self.assertIn(line, result.stdout.splitlines())
        if since:
            commit = self.runs[since]["head_sha"] if since in self.runs else "[0-9a-f]{40}"
            whose = "on your word alone" if word else "the newest release you approved, as GitHub shows"
            against = "nothing, so every file is shown" if since == "nothing" else rf"{since} \({commit}\), {whose}"
            self.assertRegex(result.stdout, rf" It is compared with {against}\.\n")

    def assert_asks(self, result, *shown, approved=None):
        """It stops, tells what GitHub shows of each release, and offers one answer: the one that hides nothing."""
        lines = "".join(f"  {tag}: {why}\n" for tag, why in shown)
        older = f"GitHub does show your approval of {approved}. " \
                "That is the answer only if you approved none of these.\n"
        self.assert_ended(result, "STOPPED", "which release did you approve last? GitHub shows no approval of yours "
                          f"for:\n\n{lines}\n{older if approved else ''}Ask ")
        self.assertIn("\nAsk again with --since and the tag of the release you approved last, from the list you keep. "
                      "A WRONG ANSWER HIDES\nCHANGES FROM YOU. If you are not sure, --since nothing is right: it shows "
                      "every file and hides none.\n", result.stdout)
        self.assertEqual(re.findall("--since [vn].*?\\b", result.stdout), ["--since nothing"])

    def assert_ended(self, result, how, expected):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"\n{how}: {expected}", result.stdout)
        self.assertNotIn(": The end.", result.stdout)

    # What is shown

    def test_every_change_since_the_newest_approval_is_shown_in_two_parts(self):
        self.release("v0.1.0", self.first, APPROVED)
        self.commit({"Sources/App.swift": "let first = 2\n", "docs/guide.md": "Do not.\n", "Tests/T.swift": "t\n",
                     "Sources/docs/x.swift": "nested\n"})
        support.track(self.other, "Docs/x.swift", "capitals\n")  # not on the disk, where a Mac puts it into docs/
        head = self.merge_index()
        self.release("v0.2.0", head)
        self.merge({"Sources/Later.swift": "let later = 1\n"})
        result = self.ask("v0.2.0")
        self.assert_shown(result, "-let first = 1", since="v0.1.0")
        self.assertNotIn("Later.swift", result.stdout)
        self.assertIn(f": v0.2.0 is commit {head}. It is compared with v0.1.0 ({self.first}), the newest release you "
                      "approved, as GitHub shows.\n", result.stdout)
        self.assertEqual(support.git(self.clone, "tag"), "", "a tag the disk has no room for would stop the fetch")
        overview, built, rest = self.shown(result)
        self.assertEqual(len(overview), 6)
        for line in ("+let first = 2", "+nested", "+capitals"):
            self.assertIn(line, built)
            self.assertNotIn(line, rest)
        for line in ("+Do not.", "+t"):
            self.assertIn(line, rest)
            self.assertNotIn(line, built)
        self.assertTrue(result.stdout.endswith(": The end. Approve, or reject, on this page and no other: "
                                               "https://github.com/ericsuh/watchword/actions/runs/1001\n"))

    def test_every_changed_file_is_in_exactly_one_part_and_in_the_overview(self):
        """Whatever its folder, its kind and how it changed, and wherever in the clone the owner stands."""
        self.merge({"Fuzz/corpus": "let run = harmful\n", "Gone.swift": "gone\n", "script": "echo\n"})
        self.release("v0.1.0", support.git(self.other, "rev-parse", "HEAD"), APPROVED)
        folders = ("", "Apps/", "Fuzz/", "Sources/Tests/", "Tests/", "docs/", ".github/", "Tests2/", "docs2/")
        os.chmod(self.path("other", "script"), 0o755)
        self.merge({**{f"{folder}new.txt": f"{folder}\n" for folder in folders}, "Fuzz/corpus": None,
                    "Gone.swift": None, "Sources/Run.swift": "let run = harmful\n",
                    "Sources/picture.png": b"\x89PNG\x00\x01", "a b": "c"})
        support.git(self.other, "update-index", "--add", "--cacheinfo", f"160000,{self.first},Sources/module")
        head = self.merge_index()
        self.release("v0.2.0", head)
        changed = support.git(self.other, "diff", "--name-only", "--no-renames", self.runs["v0.1.0"]["head_sha"], head)
        os.makedirs(self.path("clone", "Sources"))
        for where in (self.clone, self.path("clone", "Sources")):
            result = self.ask("v0.2.0", where=where)
            self.assert_shown(result, "+let run = harmful", f"+Subproject commit {self.first}", "new mode 100755",
                              "+M-^IPNG^@^A")
            overview, *parts = self.shown(result)
            headers = [re.fullmatch(r"diff --git a/(.*) b/\1", line) for part in parts for line in part
                       if line.startswith("diff --git ")]
            self.assertEqual(sorted(header.group(1) for header in headers), sorted(changed.splitlines()))
            *files, total = overview
            self.assertEqual([line.split(" | ")[0].strip() for line in files], changed.splitlines())
            self.assertIn(f" {len(files)} files changed", total)
            facts = {line.split(" | ")[0].strip(): line.split(" | ")[1].strip() for line in files}
            self.assertEqual((facts["Sources/Run.swift"], facts["Sources/picture.png"]), ("1 +", "Bin 0 -> 6 bytes"))

    def test_the_list_cuts_no_long_name_and_draws_no_long_line(self):
        self.release("v0.1.0", self.first, APPROVED)
        name = "Sources/" + "long/" * 30 + "App.swift"
        self.release("v0.2.0", self.merge({name: "let more = 1\n" * 900}))
        self.assertEqual(self.shown(self.ask("v0.2.0"))[0][0], f" {name} | 900 +")

    def merge_index(self):
        support.git(self.other, "commit", "-q", "-m", "what was staged")
        support.git(self.other, "push", "-q", "origin", "HEAD:refs/heads/main")
        return support.git(self.other, "rev-parse", "HEAD")

    def test_the_commit_s_own_files_cannot_hide_a_line(self):
        """Nor those of the commit the clone stands at, where git looks for .gitmodules."""
        modules = '[submodule "m"]\n\tpath = Sources/module\n\turl = x\n\tignore = all\n'
        self.release("v0.1.0", self.merge({".gitmodules": modules}), APPROVED)
        support.git(self.clone, "fetch", "-q")
        support.git(self.clone, "update-ref", "HEAD", "refs/remotes/origin/main")
        self.commit({
            ".gitattributes": "* -diff\n*.bin binary\n",
            "Sources/data.bin": b"\x00one\n",
            "Sources/App.swift": "let first = harmful\n",
            "Sources/Overwritten.swift": "harmful()\r\x1b[2K\x1b[1Aharmless()\n",
            "Sources/Reordered.swift": "a\u202eb \u0430\n"})
        support.git(self.other, "update-index", "--add", "--cacheinfo", f"160000,{self.first},Sources/module")
        self.release("v0.2.0", self.merge_index())
        result = self.ask("v0.2.0")
        self.assert_shown(result, "+let first = harmful", "+^@one", "+harmful()^M^[[2K^[[1Aharmless()",
                          "+aM-bM-^@M-.b M-PM-0", f"+Subproject commit {self.first}")
        self.assertNotIn("Binary files", result.stdout)

    def test_no_byte_is_left_to_the_machine_s_language(self):
        """macOS's cat asks the locale which bytes can be printed. Linux's does not, so this looks at what it gets."""
        self.install("cat", f'#!/bin/sh\necho "$LC_ALL $*" >> {shlex.quote(self.path("cat.txt"))}\n'
                            f'exec {shlex.quote(shutil.which("cat"))} "$@"\n')
        self.release("v0.1.0", self.first)
        self.environment["LC_ALL"] = "C.UTF-8"
        self.assert_shown(self.ask("v0.1.0"))
        self.assertEqual(self.read("cat.txt"), "C -v\n" * 3)

    def test_the_owner_s_own_settings_hide_nothing_either(self):
        self.release("v0.1.0", self.first, APPROVED)
        for name, value in (("diff.external", "true"), ("diff.x.textconv", "true"), ("diff.x.command", "true"),
                            ("color.ui", "always"), ("diff.ignoreSubmodules", "all"), ("diff.submodule", "log"),
                            ("diff.relative", "true"), ("diff.renames", "copies")):
            support.git(self.clone, "config", name, value)
        self.write("clone/.git/info/attributes", "*.swift diff=x\n")
        self.commit({"Sources/App.swift": None, "Sources/Moved.swift": "let first = 1\n",
                     "Sources/New.swift": "let first = harmful\n"})
        support.git(self.other, "update-index", "--add", "--cacheinfo", f"160000,{self.first},Sources/module")
        head = self.merge_index()
        self.release("v0.2.0", head)
        support.git(self.clone, "fetch", "-q")
        harmless = subprocess.run(["git", "-C", self.clone, "hash-object", "-w", "--stdin"], input=b"let first = 1\n",
                                  capture_output=True, check=True).stdout.decode().strip()
        support.git(self.clone, "replace", support.git(self.clone, "rev-parse", f"{head}:Sources/New.swift"), harmless)
        os.makedirs(self.path("clone", "docs"))
        self.assert_shown(self.ask("v0.2.0", where=self.path("clone", "docs")), "+let first = harmful",
                          "-let first = 1", "+let first = 1", f"+Subproject commit {self.first}")

    def test_the_end_cannot_be_imitated(self):
        self.release("v0.1.0", self.first)
        words = set()
        for _ in range(3):
            result = self.ask("v0.1.0")
            self.assertEqual(len(self.shown(result)), 3)  # each heading has the word of the first line and the last
            words.add(result.stdout.splitlines()[0].split("===")[1])
        self.assertEqual(len(words), 3)

    def test_a_comparison_that_breaks_off_is_no_comparison(self):
        self.release("v0.1.0", self.first)
        blob = support.git(self.clone, "rev-parse", f"{self.first}:Sources/App.swift")
        os.remove(self.path("clone", ".git", "objects", blob[:2], blob[2:]))
        result = self.ask("v0.1.0")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertRegex(result.stdout,
                         r"^What .* === ([0-9a-f]{8}),(?s:.*)\n=== \1: STOPPED: the comparison broke off\n$")

    # What it is compared with

    def test_nothing_a_write_account_can_create_chooses_the_baseline(self):
        """A rejected version, and beside it a release called `zzz` on the very commit, branches and tags called like
        what is compared, and a version in capitals: with each of them the harmful line is shown."""
        self.release("v0.1.0", self.first, APPROVED)
        rejected = self.merge({"Sources/App.swift": "let first = harmful\n"})
        self.release("v0.2.0", rejected, {**APPROVED, "state": "rejected"})
        head = self.merge({"Sources/More.swift": "let more = 1\n"})
        self.release("v0.3.0", head)
        for ref in ("refs/tags/zzz", "refs/heads/v0.1.0", "refs/heads/v0.3.0", "refs/tags/V0.1.0", "refs/tags/v0.1.0-x",
                    "refs/tags/xv0.2.9", "refs/tags/v0.2", "refs/tags/refs/tags/v0.1.0", "refs/tags/x/v0.2.9",
                    "refs/heads/refs/tags/v0.1.0", "refs/tags/refs/heads/main", "refs/heads/refs/heads/main"):
            for commit in (rejected, head):
                with self.subTest(ref=ref, commit=commit):
                    self.plant(ref, commit)
                    result = self.ask("v0.3.0", "--since", "v0.1.0")
                    self.assert_shown(result, "+let first = harmful", "+let more = 1", since="v0.1.0", word=True)
                    self.assertIn(": On your word, you did not approve: v0.2.0.\n", result.stdout)
        asked = {json.loads(line)["path"].split("?")[0] for line in self.read("gh", "calls.jsonl").splitlines()}
        self.assertEqual(asked, {f"{API}/workflows/release.yml/runs", f"{API}/runs/1000/approvals",
                                 f"{API}/runs/1001/approvals"})

    def test_only_the_owner_s_approval_of_a_release_counts(self):
        self.release("v0.2.0", self.merge({"Sources/App.swift": "let first = 2\n"}))
        for changes, why in (({"state": "rejected"}, REJECTED), ({"state": "pending"}, NO_ANSWER),
                             ({"user": {"login": "ericsuh2"}}, NO_ANSWER),
                             ({"environments": [{"name": "staging"}]}, NO_ANSWER), ({"environments": []}, NO_ANSWER),
                             ({"state": "rejected", "user": {"login": "ericsuh2"}}, NO_ANSWER),
                             ({"state": "rejected", "environments": [{"name": "staging"}]}, NO_ANSWER)):
            with self.subTest(changes=changes):
                self.release("v0.1.0", self.first, {**APPROVED, **changes})
                self.assert_asks(self.ask("v0.2.0"), ("v0.1.0", why))
        for changes in ({"event": "workflow_dispatch"}, {"head_branch": "v0.1.0-x"},
                        {"head_sha": "0" * 40, "for": self.first}):
            with self.subTest(changes=changes):
                self.release("v0.1.0", self.first, APPROVED)
                self.runs["v0.1.0"].update(changes)
                self.assert_asks(self.ask("v0.2.0"), ("v0.1.0", NO_RUN))
        self.release("v0.1.0", self.first, {**APPROVED, "state": "rejected"},
                     {**APPROVED, "environments": [{"name": "staging"}, {"name": "release"}]})
        self.assert_shown(self.ask("v0.2.0"), since="v0.1.0")
        self.runs = {"another": {**self.runs["v0.1.0"], "id": 7, "reviews": []}, **self.runs}  # GitHub may list two
        self.assert_shown(self.ask("v0.2.0"), since="v0.1.0")
        self.runs["another"]["reviews"], self.runs["v0.1.0"]["reviews"] = [{**APPROVED, "state": "rejected"}], []
        self.assert_asks(self.ask("v0.2.0"), ("v0.1.0", REJECTED))
        self.runs["another"]["reviews"] = [APPROVED]
        self.runs["v0.1.0"]["reviews"] = [{**APPROVED, "state": "rejected"}]
        self.assert_shown(self.ask("v0.2.0"), since="v0.1.0")

    def test_a_deleted_record_stops_it_so_that_no_revert_is_hidden(self):
        """v0.1.0 had a fault, v0.2.0 mended it, a stolen token puts it back and deletes the run that shows v0.2.0 was
        approved. Compared with v0.1.0 there would be nothing to see, so nothing here may suggest it unasked."""
        self.release("v0.1.0", self.first, APPROVED)
        self.release("v0.2.0", self.merge({"Sources/App.swift": "let first = mended\n"}), APPROVED)
        self.release("v0.3.0", self.merge({"Sources/App.swift": "let first = 1\n", "Sources/B.swift": "let more\n"}))
        self.assert_shown(self.ask("v0.3.0"), "-let first = mended", since="v0.2.0")
        del self.runs["v0.2.0"]
        self.assert_asks(self.ask("v0.3.0"), ("v0.2.0", NO_RUN), approved="v0.1.0")
        result = self.ask("v0.3.0", "--since", "v0.2.0")
        self.assert_shown(result, "-let first = mended", since="v0.2.0", word=True)
        self.assertNotIn("you did not approve", result.stdout)
        # The answer of someone who is not sure hides nothing, whatever older approval GitHub still shows.
        result = self.ask("v0.3.0", "--since", "nothing")
        self.assert_shown(result, "+let first = 1", "+Read this.", since="nothing")
        self.assertNotIn("your word", result.stdout)
        del self.runs["v0.1.0"]
        self.assert_asks(self.ask("v0.3.0"), ("v0.2.0", NO_RUN), ("v0.1.0", NO_RUN))
        self.assert_shown(self.ask("v0.3.0", "--since", "nothing"), "+let first = 1", since="nothing")

    def test_the_owner_s_word_never_stands_against_a_record_that_is_there(self):
        """v0.2.0 was rejected for its harmful line, or never got as far as an approval. Named by mistake, it would hide
        what nobody approved."""
        self.release("v0.1.0", self.first, APPROVED)
        second = self.merge({"Sources/App.swift": "let first = harmful\n"})
        self.release("v0.3.0", self.merge({"Sources/More.swift": "let more = 1\n"}))
        for reviews, why in (([{**APPROVED, "state": "rejected"}], REJECTED), ([], NO_ANSWER)):
            with self.subTest(why=why):
                self.release("v0.2.0", second, *reviews)
                result = self.ask("v0.3.0", "--since", "v0.2.0")
                self.assert_ended(result, "STOPPED", f"you named v0.2.0, but GitHub shows: {why}. Name the release you "
                                  "approved last. If your list says that\nit is v0.2.0 all the same, only --since "
                                  "nothing is right\n")
                self.assert_shown(self.ask("v0.3.0", "--since", "v0.1.0"), "+let first = harmful", since="v0.1.0",
                                  word=True)
        del self.runs["v0.2.0"]
        self.assert_shown(self.ask("v0.3.0", "--since", "v0.2.0"), "+let more = 1", since="v0.2.0", word=True)

    def test_a_newer_approval_wins_over_an_older_answer(self):
        self.release("v0.1.0", self.first, APPROVED)
        self.release("v0.2.0", self.merge({"Sources/App.swift": "let first = 2\n"}), APPROVED)
        self.release("v0.3.0", self.merge({"Sources/App.swift": "let first = 3\n"}))
        self.assert_shown(self.ask("v0.3.0", "--since", "v0.1.0"), "-let first = 2", since="v0.2.0")

    def test_the_newest_is_the_furthest_along_main_whatever_its_number(self):
        """v0.10.0 was approved and never came out; v0.9.0, tagged later, did."""
        self.release("v0.10.0", self.first, APPROVED)
        self.release("v0.9.0", self.merge({"Sources/App.swift": "let first = 2\n"}), APPROVED)
        self.release("v0.2.0", self.first, APPROVED)
        self.release("v0.11.0", self.merge({"Sources/App.swift": "let first = 1\n", "a": "a\n"}))
        self.assert_shown(self.ask("v0.11.0"), "-let first = 2", since="v0.9.0")

    def test_with_no_other_version_every_file_is_shown(self):
        self.release("v0.1.0", self.first)
        self.assert_shown(self.ask("v0.1.0"), "+let first = 1", "+Read this.", since="nothing")

    def test_a_commit_is_never_compared_with_itself(self):
        """Asked again after the first of two approvals, and the same commit under the next number after a failure."""
        self.release("v0.1.0", self.first, APPROVED)
        second = self.merge({"Sources/App.swift": "let first = 2\n"})
        self.release("v0.2.0", second, APPROVED)
        self.release("v0.2.1", second)
        for tag in ("v0.2.0", "v0.2.1"):
            with self.subTest(tag=tag):
                self.assert_shown(self.ask(tag), "+let first = 2", since="v0.1.0")
        self.release("v0.2.0", second)  # approved at the second try alone
        self.release("v0.2.1", second, APPROVED)
        self.release("v0.3.0", self.merge({"a": "a\n"}))
        self.assert_shown(self.ask("v0.3.0"), "+a", since="v0.2.1")

    def test_a_release_that_lacks_an_approved_one_or_changes_nothing_is_rejected(self):
        second = self.merge({"Sources/App.swift": "let first = 2\n"})
        self.release("v0.2.0", second, APPROVED)
        self.release("v0.1.0", self.first)
        self.assert_ended(self.ask("v0.1.0"), "REJECT", "v0.1.0 does not contain v0.2.0, which you approved")
        self.assert_ended(self.ask("v0.1.0", "--since", "nothing"), "REJECT", "v0.1.0 does not contain v0.2.0, ")
        self.release("v0.3.0", self.merge({}))
        self.assert_ended(self.ask("v0.3.0"), "REJECT", "v0.3.0 changes nothing. It was compared with v0.2.0 ")
        aside = self.commit({"b": "b\n"})
        self.plant("refs/heads/aside", aside)
        self.release("v0.4.0", aside, APPROVED)
        support.git(self.other, "reset", "-q", "--hard", "HEAD~1")
        self.release("v0.5.0", self.merge({"c": "c\n"}))
        self.assert_ended(self.ask("v0.5.0"), "REJECT", "v0.5.0 does not contain v0.4.0, which you approved")
        run = self.runs.pop("v0.4.0")
        self.assert_ended(self.ask("v0.5.0", "--since", "v0.4.0"), "REJECT",
                          "v0.5.0 does not contain v0.4.0, which you named with --since")
        # A tag on the wrong commit, which nobody can delete, stops no later release.
        self.runs["v0.4.0"] = {**run, "reviews": []}
        self.assert_asks(self.ask("v0.5.0"), ("v0.3.0", NO_ANSWER), approved="v0.2.0")
        result = self.ask("v0.5.0", "--since", "v0.2.0")
        self.assert_shown(result, "+c", since="v0.2.0", word=True)
        self.assertIn(": Taken as no release, because its commit is not on main: v0.4.0.\n", result.stdout)
        self.assertIn(": On your word, you did not approve: v0.3.0.\n", result.stdout)

    # The release itself

    def test_a_commit_that_is_not_on_main_is_rejected_whatever_is_called_main(self):
        aside = self.commit({"Sources/App.swift": "let first = harmful\n"})
        for ref in ("refs/heads/feature", "refs/tags/main", "refs/tags/origin/main",
                    "refs/tags/refs/remotes/origin/main", "refs/tags/refs/heads/main", "refs/heads/refs/heads/main",
                    "refs/heads/origin/main"):
            self.plant(ref, aside)
        self.release("v0.2.0", aside)
        self.assert_ended(self.ask("v0.2.0"), "REJECT", f"{aside}, which v0.2.0 names, is not on main")

    def test_main_is_as_github_has_it_now(self):
        self.plant("refs/tags/main", self.first)
        head = self.merge({"Sources/App.swift": "let first = 2\n"})
        self.release("v0.2.0", head)
        self.assert_shown(self.ask("v0.2.0"), "+let first = 2")
        support.git(self.remote, "update-ref", "refs/heads/main", self.first)
        self.assert_ended(self.ask("v0.2.0"), "REJECT", f"{head}, which v0.2.0 names, is not on main")

    def test_an_annotated_tag_stands_for_its_commit(self):
        for tag, commit in (("v0.1.0", self.first), ("v0.2.0", self.merge({"a": "a\n"}))):
            self.release(tag, commit, APPROVED)
            support.git(self.other, "tag", "-a", "-m", "one", tag, commit)
            support.git(self.other, "push", "-q", "-f", "origin", f"refs/tags/{tag}")
        self.assert_shown(self.ask("v0.2.0"), "+a", since="v0.1.0")

    def test_the_tag_has_one_run_at_that_commit(self):
        self.release("v0.1.0", self.first)
        good = self.runs["v0.1.0"]
        nobody = f"GitHub does not have exactly one run of release.yml for v0.1.0 at {self.first}"
        cases = [[{**good, **change}] for change in ({"event": "workflow_dispatch"}, {"head_branch": "v0.1.0-x"},
                                                     {"head_sha": "0" * 40, "for": self.first},
                                                     {"id": "../../evil"}, {"id": "1x"})]
        for runs in (*cases, [good, {**good, "id": 7}], []):
            with self.subTest(runs=runs):
                self.runs = dict(enumerate(runs))
                self.assert_ended(self.ask("v0.1.0"), "REJECT", nobody)

    def test_a_question_github_does_not_answer_is_not_answered_for_it(self):
        self.release("v0.1.0", self.first, APPROVED)
        head = self.merge({"a": "a\n"})
        self.release("v0.2.0", head)
        runs = f"{API}/workflows/release.yml/runs?event=push&head_sha="
        for path, expected in ((runs + head, "GitHub could not be asked for the run of v0.2.0"),
                               (runs + self.first, "GitHub could not be asked for the run of v0.1.0"),
                               (f"{API}/runs/1000/approvals", "GitHub could not be asked who approved v0.1.0")):
            with self.subTest(path=path):
                self.assert_ended(self.ask("v0.2.0", "--since", "v0.1.0", away=[path]), "STOPPED", expected)
        os.rename(self.remote, self.remote + "-away")
        self.runs = {}
        os.mkdir(self.remote)
        result = self.run_process(["bash", "-c", 'cd "$0" && exec "$@"', self.clone, "bash", self.script, "v0.2.0"])
        self.assert_ended(result, "STOPPED", "GitHub could not be asked for main and the tags")

    def test_main_that_cannot_be_fetched_is_not_judged_by_an_old_one(self):
        self.release("v0.1.0", self.first)
        support.git(self.clone, "config", "remote.origin.uploadpack", self.write("once", "#!/bin/sh\n"
                    f"test ! -e {shlex.quote(self.path('asked'))} || exit 1\ntouch {shlex.quote(self.path('asked'))}\n"
                    'exec git-upload-pack "$@"\n'))
        os.chmod(self.path("once"), 0o755)
        self.assert_ended(self.ask("v0.1.0"), "STOPPED", "main could not be fetched")

    # The script itself

    def test_the_repository_s_own_copy_does_not_review_itself(self):
        self.release("v0.1.0", self.first)
        support.git(self.clone, "worktree", "add", "-q", self.path("worktree"))
        own = shutil.copy(SCRIPT, self.path("clone", "review"))
        beside = shutil.copy(SCRIPT, self.path("worktree", "review"))
        os.symlink(self.script, self.path("linked"))
        for script in (own, self.path("linked"), beside):
            for where in (self.clone, self.path("worktree")):
                with self.subTest(script=script, where=where):
                    self.assert_ended(self.ask("v0.1.0", script=script, where=where), "STOPPED",
                                      "this is the repository's own copy")
        os.mkdir(self.path("home"))
        support.git(self.path("home"), "init", "-q")
        self.assert_shown(self.ask("v0.1.0", script=shutil.copy(SCRIPT, self.path("home", "review"))))

    def test_it_says_when_the_release_holds_another_version_of_it(self):
        with open(SCRIPT, encoding="utf-8") as handle:
            text = handle.read()
        same = self.merge({".github/scripts/review-release.sh": text})
        self.release("v0.1.0", same, APPROVED)
        said = ": The release holds another version of this script."
        self.assertNotIn(said, self.ask("v0.1.0").stdout)
        head = self.merge({".github/scripts/review-release.sh": text + "# more\n"})
        self.release("v0.2.0", head)
        result = self.ask("v0.2.0")
        self.assert_shown(result, "+# more")
        self.assertIn(said, result.stdout)
        command, = re.findall(r": .* the next line takes it:\n(git show .*)\n\n=== ", result.stdout)
        self.assertEqual(command, f"git show {head}:.github/scripts/review-release.sh > {self.script}")
        self.merge({".github/scripts/review-release.sh": "newer, and read by nobody\n"})
        self.assertEqual(self.run_process(["bash", "-c", f"cd clone && {command}"]).returncode, 0)
        self.assertNotIn(said, self.ask("v0.2.0").stdout)
        os.remove(self.path("other", ".github", "scripts", "review-release.sh"))
        self.release("v0.3.0", self.merge({}))  # one that takes the script away: nothing may empty the owner's copy
        result = self.ask("v0.3.0", "--since", "v0.1.0")
        self.assert_shown(result, "-set -euo pipefail")
        self.assertNotIn("git show", result.stdout.split(": 2 of 2: ")[1])

    def test_what_it_is_asked_for_is_a_version_s_tag_in_a_clone(self):
        self.release("v0.1.0", self.first)
        self.release("v0.2.0", self.merge({"a": "a\n"}))
        for arguments in ((), ("main",), ("v0.1.0-x",), ("xv0.1.0",), ("--since", "v0.1.0")):
            with self.subTest(arguments=arguments):
                self.assert_ended(self.ask(*arguments), "STOPPED", "ask for a tag, like v0.3.0")
        for more in (("v0.1.0",), ("--since",), ("--since", "main"), ("--since", "nothing2"), ("--since", "xv0.1.0"),
                     ("--since", ""), ("--until", "v0.1.0"), ("--since", "v0.1.0", "x")):
            with self.subTest(more=more):
                self.assert_ended(self.ask("v0.2.0", *more), "STOPPED", "after the tag there can be --since")
        self.plant("refs/heads/v0.3.0", self.first)
        self.plant("refs/tags/V0.3.0", self.first)
        self.plant("refs/tags/refs/tags/v0.3.0", self.first)
        # A Mac's disk takes the file of V0.3.0, just fetched, for v0.3.0's. Packed, a ref keeps its capitals.
        support.git(self.clone, "pack-refs", "--all", "--prune")
        self.assertFalse(os.path.exists(self.path("clone", ".git", "refs", "tags", "V0.3.0")))
        support.git(self.clone, "tag", "v0.3.0", self.first)
        self.assertEqual(support.git(self.clone, "tag", "--list", "[vV]0.3.0").split(), ["V0.3.0", "v0.3.0"])
        self.assert_ended(self.ask("v0.3.0"), "STOPPED", "GitHub has no tag v0.3.0")
        self.assert_ended(self.ask("v0.2.0", "--since", "v0.3.0"), "STOPPED", "GitHub has no tag v0.3.0")
        self.release("v0.2.1", support.git(self.other, "rev-parse", "HEAD"))
        for answer in ("v0.2.0", "v0.2.1"):
            self.assert_ended(self.ask("v0.2.1", "--since", answer), "STOPPED", f"{answer} names the very commit you "
                              "ask about. Name the release you approved before it\n")
        self.assert_ended(self.ask("v0.1.0", where=self.path("gh")), "STOPPED", "run this inside your clone")


if __name__ == "__main__":
    unittest.main()
