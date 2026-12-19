"""Pin a comparison or bind a draft and render it outside the target."""

import argparse
import hashlib
import json
import os
import re
import sys
from importlib.resources import files
from pathlib import Path

from .render import render
from .source import Repository, inside, plain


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


def bind(record, repo, base, head, *, recheck=False):
    fields(
        record,
        "version comparison title summary intent basis limits sources",
        "question request scenarios previous advice focus handoff changed_intent via update",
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

    pins = repo.comparison(base, head, recheck=recheck)
    if record["comparison"] != pins:
        raise ValueError("stale comparison, check base, merge, head and trees")
    ids = set()
    ranges = set()
    for item in entries(record["sources"], 16):
        fields(item, "id label side path start end", "blob text commit")
        identify(item, ids)
        prose(item, "label side path")
        side = item["side"]
        if side == "history":
            commit = item.get("commit")
            repo.earlier(commit, pins["merge"])
        elif side in ("base", "merge", "head") and "commit" not in item:
            commit = pins[side]
        else:
            raise ValueError("expected history, base, merge or head")
        location = commit, item["path"], item["start"], item["end"]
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
    if "via" in record:
        if "handoff" not in record or any(
            not re.fullmatch("[a-f0-9]{64}", plain(h)) for h in entries(record["via"], 8)
        ):
            raise ValueError("expected earlier recheck digests")
    if "update" in record:
        validate_ticket(record["update"])
        if not record.get("via") or record["update"]["report"] != record["via"][-1]:
            raise ValueError("updated request needs the last intermediate record")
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
                fields(result, "label producer source status value", "revision checks")
                prose(result, "label producer source status value")
                if result["source"] not in ids or result["label"] in labels:
                    raise ValueError("unknown source or repeated result label")
                if "checks" in result or "revision" in result:
                    if result.get("revision") != head or result["status"] not in (
                        "external",
                        "imported",
                    ):
                        raise ValueError("use a reported observation from this exact head")
                    heads = {item["id"] for item in record["sources"] if item["side"] == "head"}
                    if result["source"] not in heads:
                        raise ValueError("link the observation to head source")
                    for check in entries(result.get("checks"), 6):
                        fields(check, "label source value")
                        prose(check, "label source value")
                        if check["source"] not in heads:
                            raise ValueError("link each check to head source")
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


def limitation(old, new, prior, current, change):
    if change is not None:
        return "Intent changed · check the new rule separately"
    if old is None:
        return "Open for judgment · original question retained, no selected scenario"
    if new is None:
        return "Unresolved · selected scenario missing"
    if any(old[k] != new[k] for k in ("expected", "basis")):
        return "Expectation or basis changed · original question remains open"
    if "test" not in old and "test" not in new and old["input"] == new["input"]:
        return "Not comparable · no test identified for either revision"
    for key in ("input", "test", "setup"):
        if key not in old or old[key] != new.get(key):
            return f"Not comparable · {key} changed or missing"
    before, after = observation(prior, old), observation(current, new)
    if not before or not after:
        return "Unresolved · each report needs one result for the change"
    if "revision" in before and "revision" not in after:
        return "Not comparable · new observation lacks its revision and linked checks"
    if (before["producer"], before["status"]) != (after["producer"], after["status"]):
        return "Not comparable · the source or type of evidence changed"


def assess(old, new, prior, current, change, matched=False):
    """Return the status and only the evidence fit for comparison."""
    problem = limitation(old, new, prior, current, change)
    if problem:
        return problem, None
    after = observation(current, new)
    if after["value"] == old["expected"]:
        status = "The value matches for this case only · test run unverified"
    elif matched and after["value"] == observation(prior, old)["value"]:
        status = "The same mismatch came back"
    else:
        status = "Unresolved · the reported value differs from what you expected"
    return status, after


def validate_ticket(ticket):
    fields(ticket, "version report scenario request")
    if type(ticket["version"]) is not int or ticket["version"] != 1:
        raise ValueError("unknown handoff version")
    request = plain(ticket["request"])
    if not request.strip() or len(request) > 4000:
        raise ValueError("empty or oversized edited request")


def origin(repo, paths):
    prior, raw = load(paths[0])
    ticket, ticket_bytes = load(paths[1])
    validate_ticket(ticket)
    digest = hashlib.sha256(raw).hexdigest()
    pins = prior.get("comparison")
    if not isinstance(pins, dict) or ticket["report"] != digest or "question" not in prior:
        raise ValueError("wrong prior record or missing question")
    if bind(prior, repo, pins.get("base"), pins.get("head")) != raw:
        raise ValueError("use the original bound record.json")
    key = ticket["scenario"]
    if (key is not None or prior.get("scenarios")) and not selected(prior, key):
        raise ValueError("handoff must select an original scenario")
    return prior, raw, ticket, ticket_bytes


def compare(repo, current, paths, change, via=(), *, managed=False):
    prior, _, ticket, ticket_bytes = paths if managed else origin(repo, paths)
    digest = ticket["report"]
    request = ticket["request"]
    pins = prior["comparison"]
    key = ticket["scenario"]
    old, new = selected(prior, key), selected(current, key)
    if managed and old and not new:
        raise ValueError("retain the selected scenario, mark missing results unavailable")
    if (
        current["comparison"]["merge"] != pins["head"]
        or current["comparison"]["base"] != pins["head"]
    ):
        raise ValueError("compare from the original head to a committed descendant")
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
    if len(via) > 8:
        raise ValueError("supply at most eight intermediate checks")
    steps, hashes = [], []
    matched = False
    for path in via:
        step, data = load(path)
        prev = step.get("comparison")
        if (
            not isinstance(prev, dict)
            or bind(step, repo, pins["head"], prev.get("head"), recheck=True) != data
        ):
            raise ValueError("use a bound intermediate record from the same origin")
        if (
            prev["merge"] != pins["head"]
            or step.get("previous") != digest
            or step.get("handoff") != current["handoff"]
            or ((managed or "via" in step) and step.get("via", []) != hashes)
        ):
            raise ValueError("different origin, request or intermediate records")
        if steps:
            repo.earlier(steps[-1]["head"], prev["head"])
        scenario = selected(step, key)
        if "update" in step and step["update"]["scenario"] != key:
            raise ValueError("updated request changed the selected case")
        if "changed_intent" in step:
            raise ValueError("requirement changed, keep that review separate")
        if managed and old and not scenario:
            raise ValueError("missing selected scenario in earlier check")
        status, comparable = assess(old, scenario, prior, step, None, matched)
        result = observation(step, scenario) if scenario else None
        value = result["value"] if result else "Unavailable"
        # Only a comparable check can replace the last comparable outcome.
        if comparable:
            matched = value == old["expected"]
        hashes.append(hashlib.sha256(data).hexdigest())
        steps.append(
            dict(
                record=step,
                scenario=scenario,
                head=prev["head"],
                report=hashes[-1],
                title=step["title"],
                status=status,
                value=value,
            )
        )
    if steps:
        repo.earlier(steps[-1]["head"], current["comparison"]["head"])
        current.setdefault("via", hashes)
    if current.get("via", []) != hashes:
        raise ValueError("supply the same --via records in order")
    if "update" in current and current["update"]["scenario"] != key:
        raise ValueError("updated request changed the selected case")
    last = pins["head"]
    for step in steps:
        step["gap"] = repo.gap(last, step["head"])
        last = step["head"]
    reported = observation(current, new) if new else None
    status, comparable = assess(old, new, prior, current, change, matched)
    return dict(
        prior=prior,
        gap=repo.gap(last, current["comparison"]["head"]),
        report=digest,
        head=pins["head"],
        question=prior["question"],
        request=request,
        scenario=key,
        old=old,
        new=new,
        reported=reported,
        result=comparable,
        change=change,
        sides={s["id"]: s["side"] for s in prior["sources"]},
        steps=steps,
        status=status,
    )


def attach_update(record, check, path):
    """Only a separate handoff can supply edits for a new recheck."""
    if "update" in record:
        raise ValueError("provide the edited handoff separately with --update")
    if path:
        update, _ = load(local(path))
        validate_ticket(update)
        if (
            not record.get("via")
            or update["report"] != record["via"][-1]
            or update["scenario"] != check["scenario"]
        ):
            raise ValueError("update must select the same case on the latest check")
        record["update"] = update


def publish(output, record, data, check):
    digest = hashlib.sha256(data).hexdigest()
    html, markdown = render(record, digest, check)
    output.mkdir()
    for name, content in [
        ("record.json", data),
        ("review.html", html.encode()),
        ("review.md", markdown.encode()),
    ]:
        with (output / name).open("xb") as stream:
            stream.write(content)
    return digest


def local(path):
    # Never follow links or Windows junctions in a shared folder.
    for part in (path, *path.parents):
        try:
            info = part.lstat()
        except FileNotFoundError:
            continue
        if part.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("use a history path without links or junctions")
    if path.is_file() and path.stat().st_nlink > 1:
        raise ValueError("use independent history files")
    return path


def children(folder, limit):
    items = []
    for path in folder.iterdir():
        if len(items) >= limit:
            raise ValueError("history exceeds its limit, inspect the full folder separately")
        items.append(local(path))
    return sorted(items)


def concern(repo, args):
    project = hashlib.sha256(os.fsencode(os.path.normcase(str(repo.common)))).hexdigest()
    root = args.workspace or Path.home() / ".provan" / "history" / project[:24]
    if ".." in root.parts:
        raise ValueError("use a direct workspace path")
    root = local(root.absolute())
    if args.output:
        local(args.output.absolute())
        if not args.output.parent.is_dir():
            raise ValueError("choose an existing report parent directory")
    for path in (root, args.output):
        if path:
            parent = next(p for p in (path, *path.parents) if p.exists())
            for protected in (repo.root, repo.common):
                if parent.samefile(protected) or inside(parent, protected):
                    raise ValueError("keep history and reports outside the project")
    if args.output and (args.output.exists() or (root.exists() and inside(args.output, root))):
        raise ValueError("choose a new report directory outside history")
    if args.update and not args.append:
        raise ValueError("use --update with --append")
    if args.changed_intent is not None and not args.append:
        raise ValueError("use --changed-intent with --append")
    folders = children(root, 64) if root.exists() else []
    if any(not re.fullmatch("[a-f0-9]{24}", f.name) or not f.is_dir() for f in folders):
        raise ValueError("use a dedicated workspace containing only concern folders")
    head = repo.line("rev-parse", "--verify", "HEAD")
    if args.start:
        if args.id or args.output or len(folders) == 64:
            raise ValueError("start in a workspace with room, without an ID or --output")
        record, data, ticket, raw = origin(repo, [local(p) for p in args.start])
        if "previous" in record:
            raise ValueError("start with the original review")
        original = record["comparison"]["head"]
        if original != head:
            repo.earlier(original, head)
        # Retain original bytes and EL-1 IDs. Reserializing a ticket is not a new request.
        for existing in folders:
            try:
                prior, saved = load(local(existing / "handoff.json"))
                validate_ticket(prior)
            except (OSError, ValueError, RecursionError):
                print(f"provan: could not check {existing.name} for duplicates", file=sys.stderr)
                continue
            if prior == ticket:
                if hashlib.sha256(data + saved).hexdigest()[:24] != existing.name:
                    raise ValueError("saved request changed, check the original files")
                raise FileExistsError(f"already saved, inspect concern {existing.name}")
        key = hashlib.sha256(data + raw).hexdigest()[:24]
        folder = root / key
        folder.mkdir(mode=0o700, parents=True)
        for name, content in (("record.json", data), ("handoff.json", raw)):
            with (folder / name).open("xb") as stream:
                stream.write(content)
        return dict(id=key, scenario=ticket["scenario"], folder=str(folder))
    if args.id is None:
        if args.append or args.output:
            raise ValueError("choose one concern ID first")
        listed = {}
        for f in folders:
            try:
                path = local(f / "record.json")
                listed[f.name] = plain(load(path)[0].get("question"))[:200]
            except (OSError, ValueError, RecursionError):
                print(f"provan: could not read concern {f.name}", file=sys.stderr)
        return listed
    if not re.fullmatch("[a-f0-9]{8,24}", args.id):
        raise ValueError("use at least eight characters of a listed concern ID")
    matches = [f for f in folders if f.name.startswith(args.id)]
    if len(matches) != 1:
        raise ValueError("unknown or ambiguous ID, list concerns and choose one")
    folder = matches[0]
    paths = [local(folder / name) for name in ("record.json", "handoff.json")]
    attempts = [p for p in children(folder, 11) if p not in paths]
    saved = origin(repo, paths)
    record, data, ticket, raw = saved
    if "previous" in record or hashlib.sha256(data + raw).hexdigest()[:24] != folder.name:
        raise ValueError("original record or saved request changed")
    original = record["comparison"]["head"]
    via = []
    for index, sub in enumerate(attempts, 1):
        if sub.name != str(index) or not sub.is_dir():
            raise ValueError("missing or unexpected attempt, restore the complete concern")
        files_here = children(sub, 1)
        if not files_here:
            raise ValueError("empty attempt, restore the complete concern")
        path = files_here[0]
        record, data = load(path)
        if path.name != hashlib.sha256(data).hexdigest() + ".json":
            raise ValueError("attempt contents changed")
        via.append(path)
    if args.append:
        if len(via) >= 9:
            raise ValueError(
                "eight intermediate checks plus latest saved, retain this history "
                "and review further revisions separately"
            )
        record, _ = load(local(args.append))
        bind(record, repo, original, head, recheck=True)
        check = compare(repo, record, saved, args.changed_intent, via, managed=True)
        attach_update(record, check, args.update)
        data = encode(record)
        sub = folder / str(len(via) + 1)
        attempt = sub / (hashlib.sha256(data).hexdigest() + ".json")
        via.append(attempt)
        sub.mkdir()
        with attempt.open("xb") as stream:
            stream.write(data)
    elif via:
        pins = record.get("comparison")
        if (
            not isinstance(pins, dict)
            or bind(record, repo, original, pins.get("head"), recheck=True) != data
        ):
            raise ValueError("use a bound recheck")
        check = compare(repo, record, saved, record.get("changed_intent"), via[:-1], managed=True)
        if encode(record) != data:
            raise ValueError("missing history links")
    else:
        check = None
    latest = record["comparison"]["head"]
    if head != latest:
        repo.earlier(latest, head)
    if check:
        check["history_id"] = folder.name
    if args.output:
        publish(args.output, record, data, check)
    return dict(
        id=folder.name,
        original=original,
        head=head,
        latest=latest,
        saved=ticket,
        files=[str(p) for p in paths + via],
        status=check["status"] if check else "Original review",
        report=str(args.output)
        if args.output
        else render(record, hashlib.sha256(data).hexdigest(), check)[1],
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
        if name == "pin":
            cmd.add_argument(
                "--recheck",
                action="store_true",
                help="pin a distinct descendant even if the original tree returned",
            )
        else:
            cmd.add_argument(
                "--via",
                action="append",
                type=Path,
                default=[],
                help="earlier bound recheck, repeat in order (up to eight)",
            )
            cmd.add_argument("--update", type=Path, metavar="EDITED_HANDOFF")
            cmd.add_argument("--recheck", type=Path, nargs=2, metavar=("ORIGINAL", "HANDOFF"))
            cmd.add_argument(
                "--changed-intent",
                help="explicit reviewer declaration of a changed requirement",
            )
            cmd.add_argument("draft", type=Path)
            cmd.add_argument("output", type=Path, help="new directory outside the repository")
    history = cmds.add_parser("history", help="find, inspect or extend a saved concern")
    history.add_argument("repo", type=Path)
    history.add_argument("id", nargs="?")
    history.add_argument("--workspace", type=Path)
    group = history.add_mutually_exclusive_group()
    group.add_argument("--start", type=Path, nargs=2, metavar=("RECORD", "HANDOFF"))
    group.add_argument("--append", type=Path, metavar="DRAFT")
    history.add_argument("--changed-intent")
    history.add_argument("--update", type=Path, metavar="EDITED_HANDOFF")
    history.add_argument("--output", type=Path, help="write a fresh report outside history")
    args = parser.parse_args()
    if args.command == "skills":
        # Agents capture this path through a pipe, often a legacy code page on Windows.
        sys.stdout.reconfigure(encoding="utf-8")
        print(files("provan").joinpath("skills"))
        return
    try:
        repo = Repository(args.repo)
        if args.command == "history":
            print(json.dumps(concern(repo, args), indent=2))
            return
        if args.command == "pin":
            print(
                json.dumps(
                    repo.comparison(args.base, args.head, recheck=args.recheck),
                    indent=2,
                )
            )
            return
        if any(inside(args.output, root) for root in (repo.root, repo.common)):
            raise ValueError("choose a new directory outside the reviewed repository")
        record, _ = load(args.draft)
        data = bind(record, repo, args.base, args.head, recheck=bool(args.recheck))
        check = None
        if args.recheck:
            check = compare(repo, record, args.recheck, args.changed_intent, args.via)
            attach_update(record, check, args.update)
            data = encode(record)
        elif args.via or "handoff" in record or args.changed_intent is not None or args.update:
            raise ValueError("use --recheck with both original files")
        digest = publish(args.output, record, data, check)
        print(f"record.json SHA-256 {digest}")
    except (ValueError, OSError, RecursionError) as exc:
        print(f"provan: {exc}", file=sys.stderr)
        return 2
