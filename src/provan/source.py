"""Read committed objects only. Never check out files, run filters or fetch."""

import os
import re
import shutil
import subprocess
import unicodedata
from pathlib import Path


def plain(text):
    if not isinstance(text, str) or any(
        unicodedata.category(c) in {"Cc", "Cf", "Cs", "Zl", "Zp"} and c not in "\n\t" for c in text
    ):
        raise ValueError("expected text without hidden controls")
    return text


def inside(path, root):
    # Compare directory identities across short names, links and case aliases.
    return any(parent.samefile(root) for parent in path.resolve().parents)


def git_executable(root):
    # On Windows a bare which("git") may search the working directory first.
    for folder in os.get_exec_path():
        directory = Path(folder)
        if not directory.is_absolute():
            continue
        candidate = directory / ("git.exe" if os.name == "nt" else "git")
        if shutil.which(str(candidate)):
            if not inside(candidate, root):
                return str(candidate.resolve())
    raise ValueError("Git is required on a trusted absolute PATH outside the repository")


class Repository:
    def __init__(self, root):
        self.root = Path(root).resolve(strict=True)
        self.git = git_executable(self.root)
        self.env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
        self.env.update(
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_NO_LAZY_FETCH="1",
            GIT_ALLOW_PROTOCOL="",
            GIT_OPTIONAL_LOCKS="0",
            GIT_TERMINAL_PROMPT="0",
            GIT_NO_REPLACE_OBJECTS="1",
        )
        if self.read("rev-parse", "--show-prefix").strip():
            raise ValueError("select the repository root")
        common = Path(self.line("rev-parse", "--path-format=absolute", "--git-common-dir"))
        self.common = common.resolve()
        if (common / "info/grafts").exists() or self.line(
            "rev-parse", "--is-shallow-repository"
        ) != "false":
            raise ValueError("use complete Git history without grafts")
        self.width = {"sha1": 40, "sha256": 64}.get(self.line("rev-parse", "--show-object-format"))

    def read(self, *args):
        try:
            return subprocess.run(
                [
                    self.git,
                    "--no-pager",
                    "--literal-pathspecs",
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "core.hooksPath=" + os.devnull,
                    *args,
                ],
                cwd=self.root,
                env=self.env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=15,
                check=True,
            ).stdout
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            raise ValueError(f"Git {args[0]} failed, check local objects and comparison") from exc

    def line(self, *args):
        return self.read(*args).decode().rstrip("\n")

    def commit(self, oid):
        if not isinstance(oid, str) or len(oid) != self.width or not re.fullmatch("[0-9a-f]+", oid):
            raise ValueError("supply full lowercase commit hashes")
        if self.line("cat-file", "-t", oid) != "commit":
            raise ValueError("expected a commit")
        return oid

    def gap(self, earlier, later):
        return self.line("rev-list", "--parents", "-1", later) != f"{later} {earlier}"

    def earlier(self, oid, later):
        self.commit(oid)
        if oid == later:
            raise ValueError("expected a strictly earlier commit")
        self.read("merge-base", "--is-ancestor", oid, later)

    def comparison(self, base, head, *, recheck=False):
        self.commit(base)
        self.commit(head)
        merges = self.line("merge-base", "--all", base, head).splitlines()
        if len(merges) != 1:
            raise ValueError("expected one merge base")
        pins = dict(base=base, merge=merges[0], head=head)
        trees = {k + "_tree": self.line("rev-parse", v + "^{tree}") for k, v in pins.items()}
        if recheck:
            if head == base or pins["merge"] != base:
                raise ValueError("a recheck needs a distinct committed descendant")
        elif trees["head_tree"] == trees["merge_tree"]:
            raise ValueError("no proposed tree change")
        return pins | trees

    def excerpt(self, commit, path, start, end):
        if (
            len(path.encode()) > 512
            or any(x in path for x in "\\:\n\t")
            or any(p in {"", ".", ".."} for p in path.split("/"))
        ):
            raise ValueError("expected a literal relative Git path")
        if type(start) is not int or type(end) is not int or not (1 <= start <= end < start + 80):
            raise ValueError("expected 1â€“80 lines with positive one-based endpoints")
        entry = self.read("ls-tree", "-z", commit, "--", path)
        meta, _, name = entry.partition(b"\t")
        if name != path.encode() + b"\0" or not meta.startswith((b"100644 blob ", b"100755 blob ")):
            raise ValueError("expected one regular file at the cited revision")
        blob = meta.split()[2].decode("ascii")
        if int(self.line("cat-file", "-s", blob)) > 2_000_000:
            raise ValueError("source blob exceeds 2 MB")
        raw = self.read("cat-file", "blob", blob)
        lines = raw.removesuffix(b"\n").split(b"\n")
        if not raw or b"\0" in raw or end > len(lines):
            raise ValueError("binary, empty or missing source range")
        text = b"\n".join(line.removesuffix(b"\r") for line in lines[start - 1 : end])
        if len(text) > 16_384:
            raise ValueError("excerpt exceeds 16 KiB")
        return {"blob": blob, "text": plain(text.decode())}
