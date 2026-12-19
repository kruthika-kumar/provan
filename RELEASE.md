# Provan 0.7.0rc4 · Local preview

After a match you can still edit and save the next request. [See the bug we fixed](examples/recheck/).

The previous preview failed a test on macOS. The test tried to save a review through a link. It now uses the temporary folder directly. Provan still refuses links in saved review paths.

You can return to a saved question after several attempts. The report puts the original rule and the latest result first. It shows earlier checks and flags missing evidence. You can also follow a reported result across several parts of an application.

[Install or roll back](INSTALL.md) · [Earlier preview](https://github.com/kruthika-kumar/provan/releases/tag/v0.7.0rc2)

## Where to use it

- Use a trusted local checkout with Git, Python 3.11 or later and complete history for the commits under review. Provan never fetches missing code.
- Both rc4 packages passed [installed tests on Windows, Linux and macOS](https://github.com/kruthika-kumar/provan/actions/runs/50496010138). We tried signed-in agents on Windows during development. Setup sometimes needed help. We have not checked those agent workflows on Linux or macOS.
- Codex and Claude Code can use the supplied skills. You may need to name a skill or give your agent its instructions and the full path to the program. A package test does not test a signed-in agent.
- Use a recent desktop browser for the interactive report. JavaScript enables case selection, copy and save. Without it, read the report and copy the request by hand. The Markdown file works on its own.

## What a result means

Provan checks the saved code against Git. It compares the exact words or numbers supplied for the selected case. It checks that the input, rule, test, setup and source of the result still agree. A new test or a missing result can leave the question open. A repeated wrong value can have a different cause.

A receipt cannot prove who wrote it or whether a test ran. A missing last check may leave no trace. Keep the originals. Older manual handoffs need both the review record and the saved request. Early Shiproom formats do not work.

## Reproduce the example

Ask your agent to run `python examples/continuity/replay.py NEW_DIRECTORY` from this trusted checkout. Choose a new folder outside it. The script looks for `provan` by name. Put the verified program folder first on a trusted PATH for that process only. Leave your settings unchanged. It reads saved values and builds a local Git example. It does not run the shop code.

## Contribute

Describe what someone saw and what they expected. Include the smallest case that shows the problem and a valid case that should keep working. Explain any changes to how Provan handles private data or checks evidence.

Use a clean Python environment with the build package. Run `python -m build`, then `python .github/installed.py dist`. This checks both the ready-to-install package and the source archive outside your checkout. Keep private reports out of contributions.
