import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from provan.cli import bind, main, unique
from provan.source import Repository, git_executable


class Boundaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name) / "repo"
        cls.root.mkdir()

        def git(*args):
            return (
                subprocess.check_output(
                    ["git", "-C", str(cls.root), *args], stderr=subprocess.DEVNULL
                )
                .decode()
                .strip()
            )

        git("init")
        git("config", "user.name", "Test")
        git("config", "user.email", "test@example.com")
        (cls.root / "code.txt").write_text("old\n", encoding="utf-8")
        git("add", "code.txt")
        git("commit", "-m", "base")
        cls.base = git("rev-parse", "HEAD")
        (cls.root / "code.txt").write_text("new\nsecond\n", encoding="utf-8")
        git("add", "code.txt")
        git("commit", "-m", "head")
        cls.head = git("rev-parse", "HEAD")
        cls.repo = Repository(cls.root)
        cls.pins = cls.repo.comparison(cls.base, cls.head)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def record(self):
        return dict(
            version=1,
            comparison=self.pins.copy(),
            title="Title",
            summary="Summary",
            intent="Intent",
            basis="Basis",
            limits="Limits",
            sources=[dict(id="src", label="Source", side="head", path="code.txt", start=1, end=1)],
        )

    def test_reported_checks_follow_one_revision(self):
        from provan.render import render

        record = self.record()
        record.update(question="Does it agree?", request="Compare the two values.")
        hostile = "</li><script>alert(1)</script>"
        result = dict(
            label="Display",
            producer="probe",
            source="src",
            status="external",
            value="10",
            revision=self.head,
            checks=[dict(label="Receipt", value=hostile, source="src")],
        )
        record["scenarios"] = [
            dict(id="cart", input="sale", basis="rule", expected="18", results=[result])
        ]
        record["sources"].append(
            dict(id="old", label="Prior", side="base", path="code.txt", start=1, end=1)
        )
        bind(record, self.repo, self.base, self.head)
        html, md = render(record, "a" * 64)
        self.assertNotIn(hostile, html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("Receipt", md)
        self.assertIn("unverified", html)
        for change in [
            dict(revision=self.base),
            dict(source="old"),
            dict(status="failed"),
            dict(checks=[]),
            dict(checks=result["checks"] * 7),
            dict(checks=[dict(result["checks"][0], source="old")]),
            dict(checks=[dict(result["checks"][0], source="not-here")]),
            dict(checks=[dict(result["checks"][0], value="hidden\x00")]),
        ]:
            bad = copy.deepcopy(record)
            bad["scenarios"][0]["results"][0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                bind(bad, self.repo, self.base, self.head)

    def test_launcher_excludes_relative_and_in_repository_paths(self):
        actual = Path(self.repo.git)
        local = self.root / actual.name
        shutil.copy(actual, local)
        aliases = [".", str(self.root)]
        alternate = self.root.with_name("REPO")
        if alternate.exists() and alternate.samefile(self.root):
            aliases.append(str(alternate))
        with patch.dict(os.environ, {"PATH": os.pathsep.join(aliases)}):
            with self.assertRaises(ValueError):
                git_executable(self.root)
            os.environ["PATH"] += os.pathsep + str(actual.parent)
            self.assertEqual(Path(git_executable(self.root)), actual)

    def test_real_git_pins_and_excerpt_ignore_dirty_worktree(self):
        path = self.root / "code.txt"
        path.write_text("uncommitted\n", encoding="utf-8")
        before = path.read_bytes()
        bound = json.loads(bind(self.record(), self.repo, self.base, self.head))
        self.assertEqual(bound["sources"][0]["text"], "new")
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(self.pins["merge"], self.base)

    def test_git_inputs_and_ranges_refused(self):
        for base, head in [
            ("HEAD", self.head),
            ("-" + self.base, self.head),
            (self.base, self.base),
        ]:
            with self.subTest(base=base, head=head), self.assertRaises(ValueError):
                self.repo.comparison(base, head)
        for path, start, end in [
            ("../code.txt", 1, 1),
            ("code.txt", 0, 1),
            ("code.txt", 1, 3),
            ("missing", 1, 1),
            ("code.txt", True, 1),
        ]:
            with self.subTest(path=path, start=start, end=end), self.assertRaises(ValueError):
                self.repo.excerpt(self.head, path, start, end)

    def test_invalid_records(self):
        records = []
        r = self.record()
        r["comparison"]["head"] = self.base
        records.append(r)
        r = self.record()
        r["sources"][0]["text"] = "invented"
        records.append(r)
        r = self.record()
        r["sources"].append(copy.deepcopy(r["sources"][0]))
        records.append(r)
        r = self.record()
        r["sources"].append(dict(r["sources"][0], id="other"))
        records.append(r)
        r = self.record()
        r["scenarios"] = [
            dict(
                id="case",
                input="x",
                expected="y",
                basis="z",
                results=[
                    dict(
                        label="result",
                        producer="agent",
                        source="missing",
                        status="imported",
                        value="v",
                    )
                ],
            )
        ]
        records.append(r)
        r = self.record()
        r["scenarios"] = [
            dict(
                id="case",
                input="x",
                expected="y",
                basis="z",
                results=[
                    dict(
                        label="result",
                        producer="agent",
                        source="src",
                        status="observed",
                        value="v",
                    )
                ],
            )
        ]
        records.append(r)
        for record in records:
            with self.subTest(record=record), self.assertRaises(ValueError):
                bind(record, self.repo, self.base, self.head)
        with self.assertRaises(ValueError):
            json.loads('{"x": 1, "x": 2}', object_pairs_hook=unique)

    def test_cli_refuses_output_inside_target_and_bad_draft(self):
        draft = Path(self.tmp.name) / "draft.json"
        draft.write_text(json.dumps(self.record()), encoding="utf-8")
        target = self.root / "report"
        with patch.object(
            sys,
            "argv",
            ["provan", "render", str(self.root), self.base, self.head, str(draft), str(target)],
        ):
            self.assertEqual(main(), 2)
        self.assertFalse(target.exists())
        draft.write_text('{"x": 1, "x": 2}', encoding="utf-8")
        output = Path(self.tmp.name) / "output"
        with patch.object(
            sys,
            "argv",
            ["provan", "render", str(self.root), self.base, self.head, str(draft), str(output)],
        ):
            self.assertEqual(main(), 2)
        self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
