import copy
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from provan.cli import assess, bind, compare, encode
from provan.source import Repository
from provan.render import render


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
            return assess(original["scenarios"][0], scenario, original, latest, None, matched=True)[0]

        self.assertIn("came back", status())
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

    def test_earlier_receipt_stays_with_its_commit(self):
        start, ticket, step = [self.root / n for n in ("original", "ticket", "step")]
        self.record["scenarios"][0]["expected"] = "$18"
        original = encode(self.bound(2, "$10"))
        start.write_bytes(original)
        ticket.write_bytes(encode(dict(
            version=1, report=hashlib.sha256(original).hexdigest(), scenario="case", request="Check"
        )))
        middle = self.bound(3, "$18")
        middle["scenarios"][0]["results"][0].update(
            revision=self.ids[3],
            checks=[dict(label="Receipt", source="code", value="$25 <script>bad()</script>")],
        )
        compare(self.repo, middle, (start, ticket), None)
        step.write_bytes(encode(middle))
        latest = self.bound(4, "$10")
        view = compare(self.repo, latest, (start, ticket), None, [step])
        self.assertEqual(view["steps"][0]["value"], "$18")
        html, markdown = render(latest, "a" * 64, view)
        for text in (html, markdown):
            self.assertIn("Original source", text)
            self.assertIn("code · head " + self.ids[2], text)
            self.assertIn("Receipt · $25", text)
            self.assertIn("code lines 1–1", text)
            self.assertIn(self.ids[3], text)
        self.assertNotIn("<script>bad()", html)
        self.assertIn("&#60;script&#62;bad()", markdown)
        self.assertIn("came back", view["status"])
        self.assertIn("Receipt · $25", html.split('id="context">')[1])

    def test_manual_update_must_come_from_the_previous_handoff(self):
        import sys
        from unittest.mock import patch
        from provan.cli import main

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp).resolve()
            start, ticket, step, draft, edit, out = [
                home / n for n in ("original", "ticket", "step", "draft", "edit", "out")
            ]
            start.write_bytes(encode(self.bound(2, "two")))
            body = dict(version=1, scenario="case", request="Check again",
                        report=hashlib.sha256(start.read_bytes()).hexdigest())
            ticket.write_bytes(encode(body))
            middle = self.bound(3, "one")
            compare(self.repo, middle, (start, ticket), None)
            step.write_bytes(encode(middle))
            latest = self.bound(4, "two")
            compare(self.repo, latest, (start, ticket), None, [step])
            update = dict(body, report=latest["via"][-1], request="Show the receipt")
            args = ["provan", "render", self.root, self.ids[2], self.ids[4], draft, out,
                    "--recheck", start, ticket, "--via", step]
            draft.write_bytes(encode(dict(latest, update=update)))
            with patch.object(sys, "argv", list(map(str, args))):
                self.assertEqual(main(), 2)
            self.assertFalse(out.exists())
            draft.write_bytes(encode(latest))
            with patch.object(sys, "argv", list(map(str, [*args, "--update", edit]))):
                edit.write_bytes(encode(body))
                self.assertEqual(main(), 2)
                self.assertFalse(out.exists())
                edit.write_bytes(encode(update))
                self.assertIsNone(main())
            self.assertEqual(json.loads((out / "record.json").read_bytes())["update"], update)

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

        self.assertIn("came back", review(latest))
        self.assertIn("came back", review(json.loads(encode(latest))))
        self.assertNotIn("came back", review(self.bound(4, "three")))
        with self.assertRaises(ValueError):
            compare(self.repo, latest, (a, t), None)
        with self.assertRaises(ValueError):
            review(self.bound(3, "two"))
        middle["scenarios"][0]["setup"] = "different"
        b.write_bytes(encode(middle))
        self.assertNotIn("came back", review(self.bound(4, "two")))
        with self.assertRaises(ValueError):
            review(latest)
        middle["handoff"] = "0" * 64
        b.write_bytes(encode(middle))
        with self.assertRaises(ValueError):
            review(self.bound(4, "two"))

    def test_saved_concern_survives_a_fresh_read_but_rejects_mixed_history(self):
        from argparse import Namespace
        from provan.cli import concern

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        # On macOS the system temporary path can start with a link such as /var.
        home = Path(tmp.name).resolve(strict=True)
        record, ticket, draft = (home / n for n in ("review", "ticket", "draft"))
        self.git("checkout", "-q", self.ids[3])
        original = encode(self.bound(2, "two"))
        record.write_bytes(original)
        body = dict(
            version=1,
            report=hashlib.sha256(original).hexdigest(),
            scenario="case",
            request="Retain one",
        )
        ticket.write_bytes(encode(body))
        workspace = home / "saved"

        def call(key=None, **opts):
            args = Namespace(
                update=None,
                workspace=workspace,
                id=key,
                start=None,
                append=None,
                output=None,
                changed_intent=None,
            )
            vars(args).update(opts)
            return concern(self.repo, args)

        # Another save stopped after writing only its original review.
        from contextlib import redirect_stderr
        from io import StringIO

        interrupted = workspace / ("a" * 24)
        interrupted.mkdir(parents=True)
        (interrupted / "record.json").write_bytes(original)
        with redirect_stderr(StringIO()) as warnings:
            key = call(start=[record, ticket])["id"]
        self.assertIn(interrupted.name, warnings.getvalue())
        with self.assertRaises(ValueError):
            call(interrupted.name)
        self.assertFalse((interrupted / "handoff.json").exists())
        interrupted.rename(home / "interrupted")
        with self.assertRaises(FileExistsError):
            call(start=[record, ticket])
        ticket.write_bytes(json.dumps(dict(reversed(list(body.items())))).encode())
        with self.assertRaisesRegex(FileExistsError, key):
            call(start=[record, ticket])
        ticket.write_bytes(encode(body))
        damaged = workspace / ("b" * 24)
        damaged.mkdir()
        (damaged / "record.json").write_text("{")
        with redirect_stderr(StringIO()) as warnings:
            self.assertEqual(call()[key], "Equal?")
        self.assertIn(damaged.name, warnings.getvalue())
        (damaged / "record.json").unlink()
        damaged.rmdir()
        with self.assertRaises(ValueError):
            call(key, output=workspace / "extra")
        with self.assertRaises(ValueError):
            call(key, workspace=self.root / "notes")
        with self.assertRaises(ValueError):
            call("../bad")
        other = workspace / (key[:8] + "0" * 16)
        other.mkdir()
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            call(key[:8])
        other.rmdir()
        step = self.bound(3, "one")
        step["scenarios"][0]["id"] = "different"
        draft.write_bytes(encode(step))
        with self.assertRaisesRegex(ValueError, "selected scenario"):
            call(key, append=draft)
        step["scenarios"][0]["id"] = "case"
        draft.write_bytes(encode(step))
        self.assertIn("matches", call(key, append=draft)["status"])
        with self.assertRaises(ValueError):
            call(key, append=draft)
        self.git("checkout", "-q", self.ids[4])
        draft.write_bytes(encode(self.bound(4, "two")))
        update = home / "update"
        earlier = next((workspace / key / "1").iterdir())
        for report, scenario in ((body["report"], "case"), (earlier.stem, "wrong")):
            update.write_bytes(encode(dict(body, report=report, scenario=scenario)))
            with self.assertRaisesRegex(ValueError, "same case"):
                call(key, append=draft, update=update)
        update.write_bytes(encode(dict(body, report=earlier.stem, request="Narrow check")))
        call(key, append=draft, update=update)
        saved = call(key)
        self.assertIn("came back", saved["status"])
        self.assertIn("Narrow check", saved["report"])
        self.assertEqual(saved["saved"]["request"], "Retain one")
        folder = workspace / key
        second = next((folder / "2").iterdir())
        original_second = second.read_bytes()
        altered = json.loads(original_second)
        altered["update"]["report"] = body["report"]
        bad_data = encode(altered)
        second.unlink()
        bad = second.parent / (hashlib.sha256(bad_data).hexdigest() + ".json")
        bad.write_bytes(bad_data)
        with self.assertRaises(ValueError):
            call(key)
        bad.unlink()
        second.write_bytes(original_second)
        (folder / "1").rename(home / "held")
        with self.assertRaisesRegex(ValueError, "missing"):
            call(key)
        (home / "held").rename(folder / "1")
        attempt = next((folder / "1").iterdir())
        data = attempt.read_bytes()
        attempt.write_bytes(data + b" ")
        with self.assertRaisesRegex(ValueError, "contents changed"):
            call(key)
        attempt.write_bytes(data)
        (folder / "handoff.json").write_bytes(encode(dict(body, request="Change")))
        with self.assertRaisesRegex(ValueError, "saved request changed"):
            call(key)
        (folder / "handoff.json").write_bytes(ticket.read_bytes())
        self.git("checkout", "-q", self.ids[5])
        with self.assertRaises(ValueError):
            call(key)

    def test_recurrence_uses_last_comparable_result(self):
        prior = encode(self.bound(2, "two"))
        a, t, b, c = [self.root / n for n in ("start", "ticket", "match", "unknown")]
        a.write_bytes(prior)
        t.write_bytes(
            encode(
                dict(
                    version=1,
                    report=hashlib.sha256(prior).hexdigest(),
                    scenario="case",
                    request="Check one",
                )
            )
        )
        first = self.bound(3, "one")
        compare(self.repo, first, (a, t), None)
        b.write_bytes(encode(first))
        self.git("checkout", "-q", self.ids[4])
        self.git("commit", "--allow-empty", "-qm", "new check")
        self.ids.append(self.git("rev-parse", "HEAD"))
        for kind in ("unavailable", "setup", "other"):
            next_check = self.bound(4, "three")
            scenario = next_check["scenarios"][0]
            if kind == "unavailable":
                scenario["results"][0]["status"] = "unavailable"
            elif kind == "setup":
                scenario["setup"] = "different"
            compare(self.repo, next_check, (a, t), None, [b])
            next_check["update"] = dict(
                version=1, report=next_check["via"][-1], scenario="case", request="# Check again"
            )
            c.write_bytes(encode(next_check))
            latest = self.bound(6, "two")
            check = compare(self.repo, latest, (a, t), None, [b, c])
            html, markdown = render(latest, "a" * 64, check)
            self.assertIn("# Check again", html.split('id="context">')[1])
            self.assertIn("Updated request\n\n```text\n# Check again\n```", markdown)
            self.assertEqual("came back" in check["status"], kind != "other")
            self.assertNotIn("matches", check["steps"][1]["status"])
