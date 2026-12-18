import base64
import hashlib
import re
import unittest
from html.parser import HTMLParser

from provan.render import render


class Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.nodes = []

    def handle_starttag(self, tag, attrs):
        self.nodes.append((tag, dict(attrs)))


class Views(unittest.TestCase):
    def test_historical_source_location(self):
        from provan.render import location

        source = dict(side="history", commit="d" * 40, path="old.py", start=1, end=2, blob="b" * 40)
        result = location(source, {})
        self.assertIn("Earlier implementation", result)
        self.assertIn("d" * 40, result)
        self.assertIn("b" * 40, result)

    def test_offline_and_hostile(self):
        attack = "</textarea><script>bad()</script> ![x](https://example.org) & <img onerror=x>"
        pins = {
            key: "a" * 40
            for key in ("base", "head", "merge", "base_tree", "merge_tree", "head_tree")
        }
        source = dict(
            id="caller",
            label=attack,
            side="head",
            path="file.py",
            start=1,
            end=3,
            text="\n```\n" + attack,
            blob="b" * 40,
        )
        record = dict(
            comparison=pins,
            title=attack,
            summary=attack,
            intent=attack,
            basis=attack,
            limits=attack,
            sources=[source],
        )
        quiet, md = render(record, "c" * 64)
        self.assertNotIn('href="#followup"', quiet)
        self.assertNotIn("<textarea", quiet)
        self.assertIn("````text\n\n```\n" + attack + "\n````", md)
        result = dict(label=attack, status="failed", producer=attack, value=attack, source="caller")
        record.update(
            question=attack,
            request=attack,
            previous="d" * 64,
            scenarios=[
                dict(id="probe", input=attack, expected=attack, basis=attack, results=[result])
            ],
        )
        html, md = render(record, "c" * 64)
        self.assertEqual((html, md), render(record, "c" * 64))
        parser = Tags()
        parser.feed(html)
        ids = {attrs["id"] for _, attrs in parser.nodes if "id" in attrs}
        for tag, attrs in parser.nodes:
            self.assertNotIn(tag, ("img", "iframe", "object", "form"))
            self.assertNotIn("src", attrs)
            if tag == "a":
                self.assertIn(attrs["href"], {"#" + key for key in ids})
        for tag in ("script", "style"):
            blocks = re.findall(f"<{tag}>(.*?)</{tag}>", html, re.S)
            self.assertEqual(len(blocks), 1)
            digest = base64.b64encode(hashlib.sha256(blocks[0].encode()).digest()).decode()
            self.assertIn("'sha256-" + digest + "'", html)
        self.assertNotIn("unsafe-inline", html)
        for view in (html, md):
            for token in ("failed", "unverified", "c" * 64, "d" * 64, "b" * 40):
                self.assertIn(token, view)
        self.assertNotIn(attack, html)
