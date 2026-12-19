# Provan

**Did the fix hold?**

Give your coding agent a question you want to come back to. Provan keeps the question, the code and the results together. When the code changes, you can check the same case again, even with a different agent.

[**Open the interactive example →**](https://kruthika-kumar.github.io/provan/) · [Read the report](examples/continuity/latest/review.md) · [Install](INSTALL.md) · [Preview limits](RELEASE.md)

A shop offers free delivery on orders of ₹1,000 or more. A coupon brings an order down to ₹999. The customer should now pay ₹60 for delivery. The shop charges nothing.

An engineer fixes it. A later change brings the mistake back. Open **History** to see when the fee was right. Follow the link to the code. Then edit the request you would send back. The example uses [saved results](examples/shipping/observations.json). Editing sends nothing.

[![The report shows the return of the wrong fee and the earlier fix](examples/continuity/preview.png)](https://kruthika-kumar.github.io/provan/)

## Try it

You need Git, Python 3.11 or later and a coding agent that can read local files and run commands. Ask the agent to install the preview.

> Install Provan from https://github.com/kruthika-kumar/provan. Follow INSTALL.md and verify the installation.

Start a fresh session in a trusted project.

> Review this branch against main using Provan. What matters, and what evidence supports it?

The report covers commits, the versions you saved in Git. It leaves out pending edits. If the agent needs a hint, use `$provan-review` in Codex or `/provan-review` in Claude Code. [Other agents can follow the same steps](INSTALL.md#other-agents).

## Keep one question open

1. **Inspect.** Open `review.html`. Pick the case that matters. Read the exact lines behind the claim. A [routine change](examples/routine.md) may need no further work.
2. **Challenge.** Ask what would prove the agent wrong. For example, [does the payment agree with the price on screen?](examples/checkout/review.md) Check that both belong to the same order.
3. **Correct.** Edit the request. Choose **Save handoff**. Give your agent the downloaded `handoff.json` and the report’s `record.json`. Ask it to remember this concern. Review the fix and commit it.
4. **Return.** Open a new session in the same checkout. Ask the agent to check the fix.

> Reopen the delivery fee question with Provan. What did we try? Check the latest commit against the original rule. What should we do next?

The agent can find questions saved for this checkout. It can show earlier attempts and explain gaps. A report that says the values match covers only the selected case. It cannot prove that a test ran.

## Hand it to a teammate

Ask your agent to find the saved folder for this question. Check it for private code. Copy that whole folder into an empty folder outside your teammate’s project. Keep the files exactly as they are. Git can change line endings, which breaks the link to the original review.

Tell the receiving agent where that new parent folder is. Ask it to reopen the concern there. The other checkout needs the same commits. If a file changed in transit, ask for the original. [Sharing and recovery](INSTALL.md#share-one-question)

## Turn a fix into a test

> What did we learn? Show me one test that would have caught the mistake and one valid case it must accept.

For delivery, try ₹999 and ₹1,000 after coupons. With your permission, run the test on the old and corrected code in a safe copy. Read the failure. Did it catch the right mistake?

If the test tells the whole story, stop there. If a failed approach could waste someone’s time again, explain why in the project guide. Link the change. Say when to reconsider. A suggestion becomes a team rule only after review.

> Before we drop this reminder, what does it protect? Did the agent use it? Would our tests catch the same mistake?

Try the same task with and without the optional reminder in separate copies. Keep the rules, tests and safety checks fixed. Include a known failure and a valid change. An installed skill may never run. One good answer without it tells you little.

## How it works

Two [skills](src/provan/skills) give your agent instructions. Your agent explains the change. A local Python command checks the cited code against Git, links each check to the original request and compares the reported values. You decide what to accept.

The report opens offline. You can also read it as Markdown, a plain text file. Provan needs no account or server. Your agent’s own data policies still apply.

[Install or remove](INSTALL.md) · [Compatibility and contributing](RELEASE.md) · [License](LICENSE) · [Example notices](examples/NOTICES.md)
