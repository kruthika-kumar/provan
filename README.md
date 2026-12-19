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

## When the screen and the receipt disagree

Suppose checkout shows $10 and the order records $18. Which amount did the customer agree to? Ask your agent to trace one purchase from the screen to the saved order. Give it the test result and the earlier investigation if you have them.

> Review the checkout change with Provan. Check the displayed amount against the quote and payment. Look for earlier decisions in our checkout notes. Which ones still apply?

Keep the reasoning in ordinary Markdown. Search by the old field name as well as the new one. A past workaround can explain a bug without being the right fix today. Your agent checks the current code. Provan links the reported steps to that revision and keeps the original question for the next check.

This is a private development build. The installation guide and public example describe the released preview. To try this build, install its wheel in a separate environment and give your agent the absolute launcher and the skills it lists.

## From a question to a recheck

1. **Understand the change.** Open `review.html`. Compare the agent’s explanation with the exact lines it cites. Ask why a safeguard was added. Your agent can trace earlier revisions and check whether that reasoning still applies. A [routine change](examples/routine.md) may need no action.
2. **Challenge the result.** Pick a concrete case. What should happen, and why? Edit the proposed request and choose **Save handoff**. Keep `handoff.json` with the original `record.json`. Review the request before authorizing any edits.
3. **Check the fix.** Give your agent both files once and ask it to remember this concern. After each commit, ask for a recheck. Your agent can find the earlier attempts in the same checkout.

> Recheck the checkout concern using Provan. What have we tried? What should we check next?

This local development build adds `provan history`. The linked public preview still uses manual handoffs. Your agent saves records under ~/.provan/history in a folder for this Git checkout. Nothing syncs. To share one concern, copy just its ID folder into a new folder outside the other checkout. Check for sensitive code first. Tell the agent to use that parent folder as --workspace. Keep the original files byte for byte. A Git checkout can change line endings and break the saved link. If that happens, ask for the original folder. Never edit a record to make it pass. The other checkout needs the same Git objects. It will never fetch them for you.

For manual use, run `provan history REPO --start RECORD HANDOFF` once. List with `provan history REPO`, inspect with `provan history REPO ID` and add a recheck with `provan history REPO ID --append DRAFT --output NEW_DIRECTORY`. If you edit the request again, choose **Save update** and give your agent update.json for the next check. It adds `--update FILE` to the append command. Use an empty dedicated workspace or the default. Keep one writer at a time. Preserve the entire folder. Keep up to 64 active concerns per dedicated workspace. Move complete folders into a separate private archive when needed. Use ordinary file search there and reopen the chosen workspace explicitly. After eight intermediate checks and a latest result, keep the record and start a separate review. Hashes catch inconsistent edits. They cannot prove who wrote a record, detect a removed tail or prove a test ran.

Your agent does the investigation. Provan preserves the question, the source and the evidence across sessions. It checks that the new commit follows the original and shows when a reported result, test or expectation changed. It can’t prove a test ran or decide whether your agent is right. Review the current branch before acting. Reports include source code. Check them before sharing.

## Turn a hard fix into a team check

Start with the next mistake someone could make. Two orders can cost the same. A test that checks only the amount can pass even when the wrong order gets the payment.

> Look at our recent fixes and tests. What could still go wrong? Show me one change that catches it, and a valid case it must accept.

Ask your agent to try the check on the old and corrected code in a safe copy, with your permission. Read the failure. Did it catch the right mistake? If the test tells the whole story, stop there.

If a failed approach still matters, add a few lines to the project guide. Link the change. Say what ruled it out and when to try it again. For an open question, share the selected Provan concern privately. Check the current code before relying on any old answer. A note becomes policy only through team review.

> Before we drop this reminder, compare the same task with and without it. Keep the rules and tests fixed. What did the agent actually check? What would we lose?

Try both a known failure and a valid change in separate copies. Keep safety rules in place. One good result without a reminder still leaves its value uncertain.

## Keep a team decision

> We use plain dictionaries for JSON. Please record that in our contributor guide. Skip style suggestions about row classes. Speak up if a required field disappears.

Review the edit like any team change. The decision lives in your project. Change or remove it there. Future reviews depend on the agent reading and applying the guidance.

## Under the hood

Two [portable skills](src/provan/skills) and a Python command produce local HTML, Markdown and JSON. No Provan account, server, telemetry or third-party Python runtime packages. Your agent’s own permissions and data policies still apply.

[Installation and manual commands](INSTALL.md) · [Compatibility and release notes](RELEASE.md) · [MIT license](LICENSE) · [Example notices](examples/NOTICES.md)
