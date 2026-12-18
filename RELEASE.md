# Provan 0.7.0rc2 · Local preview

This preview fixes a Windows installation problem. Agents can now read the installed skill path even when the user’s directory contains characters outside the local code page. The Git lookup now checks directory identity even when a path has a short name or different capitalization. Reports put the evidence limits near the title. A recheck now says when neither revision names a test.

[Install or roll back](INSTALL.md) · [Earlier Windows preview](https://github.com/kruthika-kumar/provan/releases/tag/v0.7.0rc1)

## Compatibility

| Capability | What to check |
|---|---|
| Local CLI | [Installed-package checks](https://github.com/kruthika-kumar/provan/actions/workflows/qualify.yml) cover Windows, macOS and Linux with Python 3.11 and 3.15. Check the run for your revision. |
| Browser | Open the self-contained HTML locally. JavaScript enables switching cases, copying and saving a handoff. The Markdown report works without a browser. |
| Codex and Claude Code | Both have demonstrated Windows reviews with project skills and a supplied launcher. See the [release notes](https://github.com/kruthika-kumar/provan/releases/tag/v0.7.0rc2) for the exact user-level trials. Host permissions and discovery vary. |
| Other agents | Use the same [Agent Skills](https://agentskills.io/specification) files manually. No other host is certified. |

A passing package check does not test a signed-in agent. The reports contain agent judgments and reported results. Provan verifies Git locations and compares declared values literally. It cannot authenticate authors, runs or conclusions.

Keep the original review, handoff and earlier rechecks. Use a complete, trusted local Git store. Uncommitted edits stay outside the report. No automatic fetch. Legacy assurance and Shiproom formats are unsupported.

## Reproduce the example

With the verified launcher on a trusted PATH, run `python examples/continuity/replay.py NEW_DIRECTORY` from this checkout. It rebuilds the history with saved observations. It does not execute the example functions.

To contribute, build in a clean environment with `python -m build` and run `python .github/installed.py dist`. Include the user-visible case, a negative control and any change in trust assumptions.
