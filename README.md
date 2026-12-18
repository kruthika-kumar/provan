# Provan

**Your code changes. Your engineering expectations shouldn't change by accident.**

Provan turns your coding agent’s review into a report you can open, question and use again. See the exact code behind a concern. Edit the fix you want. Ask the same agent or a different one to check the next revision against the original rule.

[**Try the interactive review →**](https://kruthika-kumar.github.io/provan/) · [Read it as text](examples/continuity/latest/review.md) · [Install](INSTALL.md)

A shop offers free delivery from ₹1,000. A coupon drops the total to ₹999. The shop should charge ₹60, but delivery is still free. Someone fixes it. Then a later change brings the bug back.

In the example, expand the earlier check to see when the fee was right. Follow the evidence to the line that ignores the coupon. Try editing the request under **Decide**. The example uses [saved results](examples/shipping/observations.json). Nothing runs or gets sent when you edit.

[![The ₹60 fee disappears again after an earlier correction](examples/continuity/preview.png)](https://kruthika-kumar.github.io/provan/)

## Try it in your project

You need Git, Python 3.11 or later with venv, pip 22.3 or later, and a coding agent that can read files and run local commands. Use a trusted project with its full Git history. [Check the preview limits](RELEASE.md).

> Install Provan from https://github.com/kruthika-kumar/provan and make it available for my coding projects. Follow INSTALL.md and verify the installation.

Start a fresh session in your project.

> Review this branch against main using Provan.

Provan covers committed changes. Tell your agent if you want a different base branch. If it needs a hint, invoke `$provan-review` in Codex or `/provan-review` in Claude Code. [Other agents can use the same instructions manually](INSTALL.md#other-agents).

## From a question to a recheck

1. **Understand the change.** Open `review.html`. Compare the agent’s explanation with the exact lines it cites. Ask why a safeguard was added. Your agent can trace earlier revisions and check whether that reasoning still applies. A [routine change](examples/routine.md) may need no action.
2. **Challenge the result.** Pick a concrete case. What should happen, and why? Edit the proposed request and choose **Save handoff**. Keep `handoff.json` with the original `record.json`. Review the request before authorizing any edits.
3. **Check the fix.** Once the fix is committed, give your agent both files and access to the same Git history. Include any earlier recheck records in order.

> Recheck my saved Provan request against the latest commit. Show me what changed and what’s still uncertain.

Your agent does the investigation. Provan preserves the question, the source and the evidence across sessions. It checks that the new commit follows the original and shows when a reported result, test or expectation changed. It can’t prove a test ran or decide whether your agent is right. Review the current branch before acting. Reports include source code. Check them before sharing.

## Keep a team decision

> We use plain dictionaries for JSON. Please record that in our contributor guide. Skip style suggestions about row classes. Speak up if a required field disappears.

Review the edit like any team change. The decision lives in your project. Change or remove it there. Future reviews depend on the agent reading and applying the guidance.

## Under the hood

Two [portable skills](src/provan/skills) and a Python command produce local HTML, Markdown and JSON. No Provan account, server, telemetry or third-party Python runtime packages. Your agent’s own permissions and data policies still apply.

[Installation and manual commands](INSTALL.md) · [Compatibility and release notes](RELEASE.md) · [MIT license](LICENSE) · [Example notices](examples/NOTICES.md)
