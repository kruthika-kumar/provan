"""Exercise both packages outside the checkout. Requires Python 3.11+, pip and Git."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib

root = Path(__file__).resolve().parents[1]
dist = Path(sys.argv[1]).resolve()
version = tomllib.loads((root / "pyproject.toml").read_text("utf-8"))["project"]["version"]
example = root / "examples/continuity"
wheel, = dist.glob("*.whl")
source, = dist.glob("*.tar.gz")

for artifact in (wheel, source):
    with tempfile.TemporaryDirectory(prefix="Provan 雪 ") as tmp:
        home = Path(tmp).resolve(strict=True)
        env = home / ".provan" / version
        bin_dir = env / ("Scripts" if os.name == "nt" else "bin")
        python = bin_dir / ("python.exe" if os.name == "nt" else "python")
        cli = bin_dir / ("provan.exe" if os.name == "nt" else "provan")

        def run(*args, **kwargs):
            subprocess.run(args, cwd=home, check=True, **kwargs)

        print("Checking", artifact.name, flush=True)
        run(sys.executable, "-I", "-m", "venv", "--without-pip", env)
        run(sys.executable, "-I", "-m", "pip", "--isolated", "--python", env,
            "install", "--no-deps", artifact)
        run(python, "-I", "-c", "import importlib.metadata as m, sys; "
            "assert m.version('provan-assurance') == sys.argv[1]", version)
        skills = Path(subprocess.check_output([cli, "skills"], cwd=home,
                      env=dict(os.environ, PYTHONIOENCODING="ascii")).decode().strip())
        assert skills.resolve().is_relative_to(env.resolve())
        package = root / "src/provan"
        for path in package.rglob("*"):
            if path.is_file() and "__pycache__" not in path.parts:
                installed = skills.parent / path.relative_to(package)
                assert installed.read_text("utf-8") == path.read_text("utf-8"), path
        run(cli, "render", "--help")
        run(python, "-I", "-m", "unittest", "discover", "-s", root / "tests")
        run(python, "-I", example / "replay.py", home / "trial",
            env=dict(os.environ, PATH=str(bin_dir) + os.pathsep + os.environ["PATH"]))
        for step in ("original", "correction", "latest"):
            for name in ("record.json", "review.md", "review.html"):
                expected = example / step / name
                if step == "latest" and name == "review.html":
                    expected = root / "docs/recurrence.html"
                actual = home / "trial" / step / name
                assert actual.read_bytes() == expected.read_bytes(), actual

        # A fresh process must find the saved question in this isolated home.
        profile = dict(os.environ, HOME=str(home), USERPROFILE=str(home))
        trial = home / "trial"
        history = [cli, "history", trial / "demo"]
        start = ["--start", trial / "original/record.json", example / "handoff.json"]
        saved = json.loads(subprocess.check_output([*history, *start], cwd=home, env=profile))
        assert Path(saved["folder"]).is_relative_to(home / ".provan" / "history")
        reopened = json.loads(subprocess.check_output(
            [*history, saved["id"]], cwd=home, env=profile
        ))
        assert reopened["saved"] == json.loads((example / "handoff.json").read_bytes())

        if os.name == "posix":
            alias = home / "alias"
            alias.symlink_to(home, target_is_directory=True)
            refused = subprocess.run(
                [*history, "--workspace", alias / "shared", *start],
                cwd=home, env=profile, capture_output=True,
            )
            assert refused.returncode == 2 and b"without links" in refused.stderr
            assert not (home / "shared").exists()
