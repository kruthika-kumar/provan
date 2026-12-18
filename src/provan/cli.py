"""Pin a comparison or bind a draft and render it outside the target."""

import argparse
import hashlib
import json
import re
import sys
from importlib.resources import files
from pathlib import Path

from .render import render
from .source import Repository, plain


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def fields(obj, required, optional=""):
    keys = set(required.split())
    if not isinstance(obj, dict) or not keys <= obj.keys() <= keys.union(optional.split()):
        raise ValueError(f"expected fields {required}, optional [{optional}]")


def prose(obj, names):
    for name in names.split():
        value = plain(obj[name])
        if not value.strip() or len(value) > 2000 or "\n" in value or "\t" in value:
            raise ValueError(f"{name} needs one nonempty line up to 2000 characters")


def entries(items, limit):
    if not isinstance(items, list) or not 1 <= len(items) <= limit:
        raise ValueError(f"expected 1–{limit} entries")
    return items


def identify(item, seen):
    key = item["id"]
    if not isinstance(key, str) or not re.fullmatch("[a-z][a-z0-9-]{0,39}", key) or key in seen:
        raise ValueError("use unique lowercase slugs for IDs")
    seen.add(key)


def bind(record, repo, base, head):
    fields(
        record,
        "version comparison title summary intent basis limits sources",
        "question request scenarios previous",
    )
    if type(record["version"]) is not int or record["version"] != 1:
        raise ValueError("expected version 1")
    if ("question" in record) != ("request" in record):
        raise ValueError("supply question and request together")
    prose(record, "title summary intent basis limits")
    if "request" in record:
        prose(record, "question request")
    if "previous" in record and not re.fullmatch("[0-9a-f]{64}", plain(record["previous"])):
        raise ValueError("invalid prior report digest")

    pins = repo.comparison(base, head)
    if record["comparison"] != pins:
        raise ValueError("stale comparison, check base, merge, head and trees")
    ids = set()
    ranges = set()
    for item in entries(record["sources"], 16):
        fields(item, "id label side path start end", "blob text")
        identify(item, ids)
        prose(item, "label side path")
        if item["side"] not in ("base", "merge", "head"):
            raise ValueError("source side must be base, merge or head")
        location = pins[item["side"]], item["path"], item["start"], item["end"]
        excerpt = repo.excerpt(*location)
        if location in ranges:
            raise ValueError("duplicate source range")
        ranges.add(location)
        if any(k in item and item[k] != v for k, v in excerpt.items()):
            raise ValueError("source blob or excerpt disagrees with Git")
        item.update(excerpt)

    if "scenarios" in record:
        seen = ids.copy()
        for scenario in entries(record["scenarios"], 12):
            fields(scenario, "id input expected basis results")
            identify(scenario, seen)
            prose(scenario, "input expected basis")
            labels = set()
            for result in entries(scenario["results"], 6):
                fields(result, "label producer source status value")
                prose(result, "label producer source status value")
                if result["source"] not in ids or result["label"] in labels:
                    raise ValueError("unknown source or repeated result label")
                labels.add(result["label"])
                if result["status"] not in (
                    "imported",
                    "external",
                    "unavailable",
                    "failed",
                    "noncomparable",
                ):
                    raise ValueError(
                        "unsupported result status, no authenticated execution channel"
                    )
    data = (json.dumps(record, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()
    if len(data) > 512 * 1024:
        raise ValueError("bound record exceeds 512 KiB")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    cmds = parser.add_subparsers(dest="command", required=True)
    cmds.add_parser("skills", help="print the directory of portable skills")
    for name in ("pin", "render"):
        cmd = cmds.add_parser(name)
        cmd.add_argument("repo", type=Path)
        cmd.add_argument("base")
        cmd.add_argument("head")
        if name == "render":
            cmd.add_argument("draft", type=Path)
            cmd.add_argument("output", type=Path, help="new directory outside the repository")
    args = parser.parse_args()
    if args.command == "skills":
        print(files("provan").joinpath("skills"))
        return
    try:
        repo = Repository(args.repo)
        if args.command == "pin":
            print(json.dumps(repo.comparison(args.base, args.head), indent=2))
            return
        if any(args.output.resolve().is_relative_to(root) for root in (repo.root, repo.common)):
            raise ValueError("choose a new directory outside the reviewed repository")
        if not args.draft.is_file():
            raise ValueError("expected a regular draft file")
        with args.draft.open("rb") as stream:
            raw = stream.read(512 * 1024 + 1)
        if len(raw) > 512 * 1024:
            raise ValueError("draft exceeds 512 KiB")
        record = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
        data = bind(record, repo, args.base, args.head)
        digest = hashlib.sha256(data).hexdigest()
        html, markdown = render(record, digest)
        args.output.mkdir()
        for name, content in [
            ("record.json", data),
            ("review.html", html.encode()),
            ("review.md", markdown.encode()),
        ]:
            with (args.output / name).open("xb") as stream:
                stream.write(content)
        print(f"record.json SHA-256 {digest}")
    except (ValueError, OSError, RecursionError) as exc:
        print(f"provan: {exc}", file=sys.stderr)
        return 2
