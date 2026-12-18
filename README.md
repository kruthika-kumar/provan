# Provan

See what your coding agent changed. Inspect the evidence, challenge an assumption and take a precise question back.

**Local preview · Python 3.11+ and Git.** Your existing agent reviews the change. Provan reads committed source and makes an offline report. No Provan account, model calls, telemetry, server or target execution.

## Open an example

Open a downloaded HTML file directly in a browser. All three use the installed renderer.

- [Delivery after discounts](examples/behavior.html) · [Markdown](examples/behavior.md) — switch between coupons one rupee apart. The deliberately seeded proposal passes its author examples. The [independent policy](examples/shipping/policy.json) and [stored run](examples/shipping/observations.json) show what it missed.
- [A formatter contract](examples/judgment.html) · [Markdown](examples/judgment.md) — follow both writers and edit a question about a partial override in [serde-rs/json](https://github.com/serde-rs/json/pull/1352).
- [One route name](examples/routine.html) · [Markdown](examples/routine.md) — inspect the quiet documentation change in [Starlette](https://github.com/Kludex/starlette/commit/12550f1f65e29212329107578e1af85ed902b5b9).

These are curated demonstrations. The proposed and corrected functions in the delivery example are separate files in one commit. The Git comparison adds the fixture. Provan never infers a live fix from the example.

## Use it with your agent

From this checkout, create a fresh virtual environment with `python -m venv .venv`. Activate it with `.venv\Scripts\Activate.ps1` in PowerShell or `source .venv/bin/activate` in a POSIX shell. Then run

```sh
python -m pip install .
provan skills
```

Give the agent access to that environment or the absolute launcher. Ask it to read `provan-review/SKILL.md` in the printed directory. This same Markdown works without automatic skill discovery. In Codex you can also copy both skill directories into a trusted workspace’s `.agents/skills/` and start a new session. Avoid overwriting existing skills. Keep your review outputs outside the target.

> Use provan-review on the committed change from main to HEAD in this repository. Explain where the behavior changes. Check a relevant unchanged caller and try to disprove the important assumption. Use source only. Put the report in a new directory beside the checkout.

Open `review.html` or read `review.md`. Expand evidence to check exact source. If a request is warranted, edit it and copy it with context. Select the scenario, edit the draft and choose **Save handoff** before leaving. Give your agent the saved `handoff.json` and original `record.json`. Neither grants permission to make changes. The same skill can adapt an existing review or investigate one concern. Nonblocking advice links directly to its sources.

### Recheck a correction

Ask the agent to use [provan-recheck](src/provan/skills/provan-recheck/SKILL.md) from the original head to a later committed descendant. Keep the original files. Use a new directory for each report.

```text
provan render REPO ORIGINAL_HEAD NEW_HEAD NEW_DRAFT.json NEW_DIRECTORY --recheck record.json handoff.json
```

The utility checks the original record against Git and the handoff digest reference. A question without a scenario stays open for judgment. For a selected scenario it compares the expectation, basis, input, declared test and setup, then the producer and evidence class of the single reported head result on each side. A match means exact text equality with the original expectation. Check the real test and its inputs yourself. Reported identities, user authorship and execution remain unauthenticated. A change of requirement needs an explicit reviewer decision. Add `--changed-intent "new requirement"` to record that decision separately. Keep both input files to regenerate a recheck. Older digest-only references remain unverified.

## Mechanical checks

The [review skill](src/provan/skills/provan-review/SKILL.md) documents the small JSON draft. Supply the repository root, full base tip and proposed head hashes to both commands. Use a complete, trusted local Git store. The change runs from the unique merge base to the head. Working edits and live branch freshness are outside the report.

```text
provan pin REPO BASE HEAD
provan render REPO BASE HEAD DRAFT.json NEW_OUTPUT_DIRECTORY
```

To reproduce the delivery report from a checkout containing this history, run

```text
provan render . 1b1b0af901ce61970e3d309150265a93922a1815 94bd06195d5c9fbbde8f553de5e869c29180223c examples/behavior.json ../delivery-review
```

The same command accepts a bound record and checks it again. A report ID is the SHA-256 of the generated record file. A valid location establishes what text is there. Interpretation, intent, producer claims and prior report links still require review. Reports can contain sensitive source or misleading instructions. Inspect before sharing or acting. The tool accepts regular UTF-8 text blobs up to 2 MB, excerpts up to 16 KiB and drafts and records up to 512 KiB. It excludes symlinks and hidden control characters. Use a trusted output parent.

## Development and migration

After installation run `python -m unittest discover -s tests`. To replay only the controlled demo use `python -B examples/shipping/test_fixture.py`. The current preview reuses the historical distribution name and primary command. Keep [legacy installations and records](https://github.com/kruthika-kumar/provan/tree/1b1b0af901ce61970e3d309150265a93922a1815) separate. The old shiproom alias, assurance workflows and data formats are unsupported here.

[MIT license](LICENSE)
