"""Rebuild this example from stored fixture values. Never run the shipping functions."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

here = Path(__file__).resolve().parent
fixtures = here.parent / "shipping"
out = Path(sys.argv[1]).resolve()
repo = out / "demo"
provan = shutil.which("provan")
if not provan:
    sys.exit("Install Provan in a trusted environment first")
out.mkdir()
repo.mkdir()
env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
env.update(
    GIT_CONFIG_NOSYSTEM="1",
    GIT_CONFIG_GLOBAL=os.devnull,
    GIT_AUTHOR_DATE="2026-01-01T00:00:00Z",
    GIT_COMMITTER_DATE="2026-01-01T00:00:00Z",
)


def git(*args):
    return (
        subprocess.check_output(
            [
                "git",
                "-C",
                repo,
                "-c",
                "user.name=Example",
                "-c",
                "user.email=example@example.invalid",
                "-c",
                "core.autocrlf=false",
                *args,
            ],
            env=env,
        )
        .decode()
        .strip()
    )


def commit(message):
    git("add", ".")
    git("commit", "-qm", message)
    return git("rev-parse", "HEAD")


receipt = json.loads((fixtures / "observations.json").read_bytes())


def fixture(name):
    data = (fixtures / name).read_bytes()
    if hashlib.sha256(data).hexdigest() != receipt["sha256"][name]:
        sys.exit("Fixture changed")
    return data


git("init", "-q", "--object-format=sha1", "-b", "main")
code = repo / "delivery.py"
code.write_bytes(fixture("before.py"))
commit("Charge a flat fee")
(repo / "policy.json").write_bytes(fixture("policy.json"))
commit("Adopt a threshold after discounts")
git("checkout", "-qb", "change")
for label, name in (("original", "bug"), ("correction", "fixed"), ("latest", "bug")):
    code.write_bytes(fixture(name + ".py"))
    head = commit("Use " + name + " arithmetic")
    record = here / label / "record.json"
    pins = json.loads(record.read_bytes())["comparison"]
    if head != pins["head"]:
        sys.exit("Unexpected example revision")
    extra = (
        []
        if label == "original"
        else ["--recheck", out / "original/record.json", here / "handoff.json"]
    )
    if label == "latest":
        extra += ["--via", out / "correction/record.json"]
    subprocess.run(
        [provan, "render", repo, pins["base"], head, record, out / label, *extra], check=True
    )
sys.stdout.reconfigure(encoding="utf-8")
print(out / "latest/review.html")
