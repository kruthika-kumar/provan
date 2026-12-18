import copy
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from provan.cli import assess, bind, compare, encode
from provan.source import Repository


class History(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

        def git(*args):
            return (
                subprocess.check_output(
                    [
                        "git",
                        "-C",
                        self.root,
                        "-c",
                        "user.name=Test",
                        "-c",
                        "user.email=test@example.invalid",
                        *args,
                    ]
                )
                .decode()
                .strip()
            )

        git("init", "-q")
        self.ids = []
        for i in range(6):
            if i == 5:
                git("checkout", "-q", "-b", "side", self.ids[0])
            (self.root / "code").write_text(str(i))
            git("add", "code")
            git("commit", "-qm", f"revision {i}")
            self.ids.append(git("rev-parse", "HEAD"))
        self.git = git
        self.repo = Repository(self.root)
        self.record = dict(
            version=1,
            title="Key",
            summary="Cache",
            intent="Lookup",
            basis="Mapping",
            limits="Sample",
            question="Equal?",
            request="Check",
            sources=[dict(id="code", side="head", label="Key", path="code", start=1, end=1)],
            scenarios=[
                dict(
                    id="case",
                    input="x",
                    expected="one",
                    test="probe",
                    setup="local",
                    basis="Contract",
                    results=[
                        dict(
                            label="run",
                            producer="host",
                            status="imported",
                            source="code",
                            value="two",
                        )
                    ],
                )
            ],
        )

    def bound(self, i, value):
        record = copy.deepcopy(self.record)
        base, head = self.ids[min(i - 1, 2)], self.ids[i]
        record["comparison"] = self.repo.comparison(base, head)
        record["scenarios"][0]["results"][0]["value"] = value
        bind(record, self.repo, base, head)
        return record

    def test_same_tree_requires_a_distinct_descendant_and_reported_evidence(self):
        a, b = self.ids[2:4]
        git = self.git
        c = git("commit-tree", git("rev-parse", a + "^{tree}"), "-p", b, "-m", "return")
        with self.assertRaises(ValueError):
            self.repo.comparison(a, c)
        for invalid in (a, self.ids[5]):
            with self.assertRaises(ValueError):
                self.repo.comparison(a, invalid, recheck=True)
        pins = self.repo.comparison(a, c, recheck=True)
        self.assertEqual(pins["base_tree"], pins["head_tree"])
        latest = copy.deepcopy(self.record)
        latest["comparison"] = pins
        bind(latest, self.repo, a, c, recheck=True)
        scenario = latest["scenarios"][0]

        original = self.bound(2, "two")

        def status():
            return assess(original["scenarios"][0], scenario, original, latest, None, matched=True)

        self.assertIn("recurred", status())
        scenario["results"][0]["status"] = "unavailable"
        self.assertIn("Unresolved", status())
        scenario["expected"] = "two"
        self.assertIn("changed", status())

    def test_strict_history(self):
        record = self.bound(2, "two")
        src = record["sources"][0]
        src.update(side="history", commit=self.ids[0])
        for key in ("blob", "text"):
            del src[key]

        def check():
            bind(record, self.repo, *self.ids[1:3])

        check()
        self.assertEqual(src["text"], "0")
        for change in (
            dict(commit=self.ids[1]),
            dict(commit=self.ids[5]),
            dict(commit="HEAD"),
            dict(commit="0" * 40),
            dict(commit=src["blob"]),
            dict(side="base"),
            dict(path="../code"),
            dict(end=2),
            dict(text="new"),
        ):
            before = src.copy()
            src.update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                check()
            src.update(before)

    def test_return_requires_the_same_discrepancy_after_a_comparable_match(self):
        a, t, b = [self.root / n for n in ("original", "ticket", "step")]
        original = encode(self.bound(2, "two"))
        a.write_bytes(original)
        t.write_bytes(
            encode(
                dict(
                    version=1,
                    report=hashlib.sha256(original).hexdigest(),
                    scenario="case",
                    request="Keep one",
                )
            )
        )
        middle = self.bound(3, "one")
        compare(self.repo, middle, (a, t), None)
        b.write_bytes(encode(middle))
        latest = self.bound(4, "two")

        def review(value):
            return compare(self.repo, value, (a, t), None, [b])["status"]

        self.assertIn("recurred", review(latest))
        self.assertIn("recurred", review(json.loads(encode(latest))))
        self.assertNotIn("recurred", review(self.bound(4, "three")))
        with self.assertRaises(ValueError):
            compare(self.repo, latest, (a, t), None)
        with self.assertRaises(ValueError):
            review(self.bound(3, "two"))
        middle["scenarios"][0]["setup"] = "different"
        b.write_bytes(encode(middle))
        self.assertNotIn("recurred", review(self.bound(4, "two")))
        with self.assertRaises(ValueError):
            review(latest)
        middle["handoff"] = "0" * 64
        b.write_bytes(encode(middle))
        with self.assertRaises(ValueError):
            review(self.bound(4, "two"))
