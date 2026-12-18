# Provan

**Your code changes. Your engineering expectations shouldn't change by accident.**

Ask your coding agent to review a branch. Open a local report, challenge the reasoning and send back an edited request. Months later you can compare the next revision with the original expectation, even if the agent and the code have both changed.

![A local delivery-fee recheck with the earlier correction and the returned discrepancy](examples/continuity/preview.png)

**Try the example** · [Read the recheck](examples/continuity/latest/review.md) · [Download the interactive HTML](examples/continuity/latest/review.html) · [See the original question](examples/continuity/original/review.md)

A ₹1 change to a coupon crosses the free delivery threshold. A correction handles it, then a later commit restores the old tree. The report shows what was checked on each revision. This is a controlled example with declared observations drawn from the [stored fixture](examples/shipping/observations.json). No live execution is implied. Download the HTML as a file and open it locally.

## Start with your coding agent

Local preview **0.7.0rc1** · Python 3.11+, pip 22.3+ and Git. The public install prompt requires the matching GitHub release. Before publication use the nominated wheel and verified SHA-256 instead.

> Install Provan from https://github.com/kruthika-kumar/provan for use across my projects. Follow the repository's installation instructions, register the skills and verify the installation.

[Agent installation, update, rollback and removal](INSTALL.md) · [Release notes](RELEASE.md)

In a fresh session in any trusted local project, ask one question.

> Review this branch against main using Provan.

> Why was this condition introduced? Use Provan to check whether our change undoes the earlier fix.

Codex users can explicitly select `$provan-review` or `$provan-recheck`. With hosts that support local Markdown skills, including Claude Code, try the installed skills by name or use the manual fallback. Native routing depends on your client. See the release notes for tested boundaries.

## Make the review yours

Open review.html to inspect the agent's reasoning against pinned source. Switch scenarios, expand earlier checks and read the limits. Prefer text? Use review.md. Routine work can stay [quiet](examples/routine.md). A [compatibility question](examples/judgment.md) can stay open without a test result.

Select the important case, edit the request and **Save handoff**. Keep the original record.json with handoff.json. Give both to the agent, plus any earlier recheck records, and ask it to recheck the same concern against the latest commit. Authorize changes separately. Reuse a normal regression test whenever it can protect the rule.

### Teach a project decision once

> In this project we intentionally export plain dictionaries for JSON. Please record that in our contributor guide. Skip suggestions to use a row class just for consistency. Reopen the question if we lose required fields.

The agent proposes or edits the relevant **project document** with your permission. Review it like any other team change. Update or remove that paragraph to supersede it. Fresh reviews consult the applicable guide, ADRs, tests and current requirements. No registration, index or global project memory. Private or temporary instructions stay in the conversation unless you authorize a durable edit. Guidance depends on the agent reading and applying it. No note can authorize execution or silence evidence of harm.

## How it works

Your agent investigates using its ordinary tools. Two [portable skills](src/provan/skills) describe the workflow. A small Python command reads committed Git objects, checks source ranges and identity, binds a JSON record and renders offline HTML and Markdown. No runtime dependencies beyond Python and Git. No Provan account, telemetry, model service or test runner. Your agent's own data handling and permissions still apply.

- Reviews cover the unique merge base to the committed head. Working, staged and untracked changes are excluded. Reports are snapshots. Recheck the refs before acting.
- Earlier source needs a full commit strictly before the merge base and the path at that commit. Use a trusted complete Git store and trusted absolute PATH entries outside the checkout. No implicit fetch. A similar patch or rebased branch cannot stand in for ancestry.
- The correction workflow compares one selected case against a distinct descendant. It checks the declared expectation, basis, input, test, setup, result class, producer and exact value. Up to eight earlier checks can be supplied in order. Gaps stay unknown. Matching trees alone prove no outcome.
- Evidence can be incomplete or untrusted. Provan verifies source location. It cannot authenticate execution, authorship or judgment. Reports contain source. Inspect before sharing.

## Manual use and development

Use the [review draft format](src/provan/skills/provan-review/SKILL.md) and full local commit hashes. Use a new output directory outside the target under a trusted parent.

```text
provan pin REPO BASE HEAD
provan render REPO BASE HEAD DRAFT.json NEW_DIRECTORY
provan pin REPO ORIGINAL_HEAD LATER_HEAD --recheck
provan render REPO ORIGINAL_HEAD LATER_HEAD LATER.json NEXT_DIRECTORY --recheck record.json handoff.json --via EARLIER_RECORD.json
```

Omit `--via` on a first recheck. See [the recheck skill](src/provan/skills/provan-recheck/SKILL.md) for changed requirements. Recreate the controlled history with `python examples/continuity/replay.py NEW_DIRECTORY` using an installed Provan on PATH.

For contributions use a fresh environment, install this checkout with `python -m pip install .` and run `python -m unittest discover -s tests`. Include the user-visible case, a negative control and any change in trust assumptions. Keep generated evaluations and private source outside this repository.

[MIT license](LICENSE) · [Example notices](examples/NOTICES.md)
