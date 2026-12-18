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
        "question request scenarios previous advice focus handoff changed_intent",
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

    def refs(values):
        listed = entries(values, 16)
        if any(not isinstance(v, str) or v not in ids for v in listed) or len(set(listed)) != len(
            listed
        ):
            raise ValueError("unknown or repeated evidence reference")

    if "focus" in record:
        if "question" not in record:
            raise ValueError("focus needs a question")
        refs(record["focus"])
    if "advice" in record:
        for item in entries(record["advice"], 8):
            fields(item, "text refs")
            prose(item, "text")
            refs(item["refs"])
    if "handoff" in record:
        if "previous" not in record or not re.fullmatch("[0-9a-f]{64}", plain(record["handoff"])):
            raise ValueError("expected prior and handoff digests")
    if "changed_intent" in record:
        if "handoff" not in record:
            raise ValueError("changed intent needs a recheck")
        prose(record, "changed_intent")
    if "scenarios" in record:
        seen = ids.copy()
        for scenario in entries(record["scenarios"], 12):
            fields(scenario, "id input expected basis results", "test setup")
            if ("test" in scenario) != ("setup" in scenario):
                raise ValueError("supply test and setup together")
            if "test" in scenario:
                prose(scenario, "test setup")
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
    return encode(record)


def encode(record):
    data = (json.dumps(record, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()
    if len(data) > 512 * 1024:
        raise ValueError("bound record exceeds 512 KiB")
    return data


def load(path):
    if not path.is_file():
        raise ValueError("expected a regular file")
    with path.open("rb") as stream:
        raw = stream.read(512 * 1024 + 1)
    if len(raw) > 512 * 1024:
        raise ValueError("input exceeds 512 KiB")
    obj = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    if not isinstance(obj, dict):
        raise ValueError("expected a JSON object")
    return obj, raw


def selected(record, key):
    return next((s for s in record.get("scenarios", []) if s["id"] == key), None)


def observation(record, scenario):
    heads = {s["id"] for s in record["sources"] if s["side"] == "head"}
    results = [r for r in scenario["results"] if r["source"] in heads]
    if len(results) == 1 and results[0]["status"] in ("imported", "external"):
        return results[0]


def assess(old, new, prior, current, change):
    if change is not None:
        return "Intent changed by declaration · review separately against the new requirement"
    if old is None:
        return "Open for judgment · original question retained, no selected scenario"
    if new is None:
        return "Unresolved · selected scenario missing"
    if any(old[k] != new[k] for k in ("expected", "basis")):
        return "Expectation or basis changed · original question remains open"
    for key in ("input", "test", "setup"):
        if key not in old or old[key] != new.get(key):
            return f"Not comparable · {key} changed or missing"
    before, after = observation(prior, old), observation(current, new)
    if not before or not after:
        return "Unresolved · need one available head result per report"
    if (before["producer"], before["status"]) != (after["producer"], after["status"]):
        return "Not comparable · reported producer or evidence class changed"
    if after["value"] != old["expected"]:
        return "Unresolved · new reported value differs from the original expectation"
    return (
        "Reported value matches the original expectation · selected case only, execution unverified"
    )


def compare(repo, current, paths, change):
    prior, raw = load(paths[0])
    ticket, ticket_bytes = load(paths[1])
    fields(ticket, "version report scenario request")
    if type(ticket["version"]) is not int or ticket["version"] != 1:
        raise ValueError("unknown handoff version")
    request = plain(ticket["request"])
    if not request.strip() or len(request) > 4000:
        raise ValueError("empty or oversized edited request")
    digest = hashlib.sha256(raw).hexdigest()
    pins = prior.get("comparison")
    if not isinstance(pins, dict) or ticket["report"] != digest or "question" not in prior:
        raise ValueError("wrong prior record or missing question")
    if bind(prior, repo, pins.get("base"), pins.get("head")) != raw:
        raise ValueError("use the original bound record.json")
    if (
        current["comparison"]["merge"] != pins["head"]
        or current["comparison"]["base"] != pins["head"]
    ):
        raise ValueError("compare from the original head to a committed descendant")
    key = ticket["scenario"]
    old, new = selected(prior, key), selected(current, key)
    if (key is not None or prior.get("scenarios")) and not old:
        raise ValueError("handoff must select an original scenario")
    for name, value in (
        ("previous", digest),
        ("handoff", hashlib.sha256(ticket_bytes).hexdigest()),
    ):
        if current.setdefault(name, value) != value:
            raise ValueError("recheck reference mismatch")
    if change is not None:
        prose({"change": change}, "change")
        if current.setdefault("changed_intent", change) != change:
            raise ValueError("intent declaration mismatch")
    elif "changed_intent" in current:
        raise ValueError("confirm the changed requirement with --changed-intent")
    return dict(
        report=digest,
        head=pins["head"],
        question=prior["question"],
        request=request,
        scenario=key,
        old=old,
        new=new,
        change=change,
        sides={s["id"]: s["side"] for s in prior["sources"]},
        status=assess(old, new, prior, current, change),
    )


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
            cmd.add_argument("--recheck", type=Path, nargs=2, metavar=("ORIGINAL", "HANDOFF"))
            cmd.add_argument(
                "--changed-intent", help="explicit reviewer declaration of a changed requirement"
            )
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
        record, _ = load(args.draft)
        data = bind(record, repo, args.base, args.head)
        check = None
        if args.recheck:
            check = compare(repo, record, args.recheck, args.changed_intent)
            data = encode(record)
        elif "handoff" in record or args.changed_intent is not None:
            raise ValueError("use --recheck with both original files")
        digest = hashlib.sha256(data).hexdigest()
        html, markdown = render(record, digest, check)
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
