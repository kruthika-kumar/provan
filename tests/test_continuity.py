import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from provan.cli import assess, bind, compare
from provan.render import render


class Recheck(unittest.TestCase):
    def setUp(self):
        self.old = dict(
            id="copy",
            input="one",
            expected="value",
            basis="lookup",
            test="probe-v1",
            setup="seed 2",
            results=[
                dict(
                    label="worker", source="fn", producer="host", status="imported", value="missing"
                )
            ],
        )
        self.new = copy.deepcopy(self.old)
        self.new["results"][0]["value"] = "value"
        self.prior = dict(
            version=1,
            title="Cache",
            summary="Lookup",
            intent="Speed",
            basis="PR",
            limits="one input",
            comparison=dict(base="a", head="b", merge="a"),
            question="Lost?",
            request="Check",
            sources=[dict(id="fn", side="head", path="x", start=1, end=1, label="function")],
            scenarios=[self.old],
        )
        self.current = copy.deepcopy(self.prior)
        self.current.update(comparison=dict(base="b", head="c", merge="b"), scenarios=[self.new])

    def test_compare_one_reported_head_value(self):
        def status():
            return assess(self.old, self.new, self.prior, self.current, None)[0]

        self.assertIn("matches", status())
        self.assertIn("unverified", status())
        for field in ("input", "setup", "test", "expected", "basis"):
            original = self.new[field]
            self.new[field] = "different"
            self.assertIn("changed", status())
            self.new[field] = original
        x = self.new["results"][0]
        for key, value, word in [
            ("status", "failed", "Unresolved"),
            ("status", "unavailable", "Unresolved"),
            ("producer", "other", "Not comparable"),
            ("value", "missing", "Unresolved"),
        ]:
            original = x[key]
            x[key] = value
            self.assertIn(word, status())
            x[key] = original
        self.current["sources"][0]["side"] = "base"
        self.assertIn("Unresolved", status())
        self.assertIn(
            "Intent changed", assess(self.old, self.new, self.prior, self.current, "new rule")[0]
        )
        self.assertIn("missing", assess(self.old, None, self.prior, self.current, None)[0])
        self.assertIn("judgment", assess(None, None, self.prior, self.current, None)[0])

    def test_recheck_cannot_drop_a_declared_revision(self):
        def status():
            return assess(self.old, self.new, self.prior, self.current, None)[0]

        self.assertIn("matches", status())
        checks = [dict(label="Receipt", source="fn", value="reported")]
        self.old["results"][0].update(revision="b", checks=checks)
        self.assertIn("Not comparable", status())
        self.new["results"][0].update(revision="c", checks=checks)
        self.assertIn("matches", status())

    def test_no_test_on_either_side_is_not_a_changed_test(self):
        for case in (self.old, self.new):
            del case["test"]
        status = assess(self.old, self.new, self.prior, self.current, None)[0]
        self.assertIn("no test", status)
        self.assertNotIn("matches", status)

    def test_bind_ticket_and_edited_text(self):
        class Store:
            def comparison(self, base, head, *, recheck=False):
                return dict(base=base, head=head, merge=base)

            def gap(self, earlier, later):
                return False

            def excerpt(self, *location):
                return dict(blob="abc", text="source")

        repo = Store()
        with tempfile.TemporaryDirectory() as tmp:
            old, ticket = [Path(tmp) / n for n in ("record.json", "handoff.json")]
            data = bind(self.prior, repo, "a", "b")
            old.write_bytes(data)
            body = dict(
                version=1,
                report=hashlib.sha256(data).hexdigest(),
                scenario="copy",
                request="Do this\n</textarea><script>unexpected()</script>",
            )

            def check():
                ticket.write_text(json.dumps(body))
                return compare(repo, self.current, (old, ticket), None)

            view = check()
            self.assertEqual(view["request"], body["request"])
            self.assertEqual(view["result"]["value"], "value")
            self.new["setup"] = "different setup"
            self.assertIsNone(check()["result"])
            self.new["setup"] = "seed 2"
            for side in ("merge", "head", "base"):
                self.current["comparison"][side + "_tree"] = "123"
            bindable = copy.deepcopy(self.current)
            bindable["sources"][0].update(text="x", blob="abc")
            html, md = render(bindable, "a" * 64, view)
            quiet = dict(bindable)
            del quiet["question"], quiet["request"]
            page, note = render(quiet, "b" * 64, view)
            self.assertIn('data-fixed="copy"', page)
            self.assertIn("Save update", page)
            self.assertIn("Suggested request", note)
            self.assertNotIn("request", quiet)
            changed = compare(repo, dict(bindable), (old, ticket), "New rule")
            page, note = render(bindable, "b" * 64, changed)
            for text in (page, note):
                self.assertIn("Start a new review", text)
            self.assertNotIn('id="save"', page)
            self.assertIn("<h1>" + view["status"] + "</h1>", html)
            self.assertIn("Selected case · copy · Expected value · Latest report value", md)
            self.assertNotIn("<script>unexpected()", html)
            self.assertIn("Do this", md)
            self.new["setup"] = "incompatible"
            limited = check()
            bindable.update(title="Everything passed", request="Close it", summary="Resolved")
            limited_html, limited_md = render(bindable, "b" * 64, limited)
            self.assertIn("<title>Not comparable", limited_html)
            self.assertIn("<h1>" + limited["status"] + "</h1>", limited_html)
            self.assertTrue(limited_md.startswith("# Not comparable"))
            for text in (limited_html, limited_md):
                self.assertIn("Latest report value", text)
                self.assertLess(text.index("What the agent thinks"), text.index("Everything passed"))
                self.assertIn("Recheck the original case", text)
            self.assertNotIn(">Close it</textarea>", limited_html)
            self.assertEqual(bindable["request"], "Close it")
            self.new["setup"] = "seed 2"
            for key, value in [("scenario", "other"), ("report", "0" * 64), ("request", "edited")]:
                original = body[key]
                body[key] = value
                with self.assertRaises(ValueError):
                    check()
                body[key] = original
            old.write_bytes(data + b" ")
            with self.assertRaises(ValueError):
                check()
            old.unlink()
            with self.assertRaises(ValueError):
                check()
