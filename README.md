# Provan

**Did the fix hold?**

Your agent fixed a bug last week. Today the same order gets the wrong delivery fee. Can you find the exact case that passed, the code that changed and the rule the fix was meant to protect?

Provan keeps that trail on your computer. Your coding agent investigates. Provan checks the code it cites against the exact Git commits. You choose the case and edit the request. A teammate or a different agent can pick up where you left off, without the chat.

[**Try the delivery example**](https://kruthika-kumar.github.io/provan/) · [**See a real bug in Provan**](examples/recheck/) · [Install the preview](INSTALL.md)

## Try it in your browser

A coupon brings a ₹1,100 order down to ₹999. Delivery should cost ₹60. The shop charges nothing.

In the [interactive report](https://kruthika-kumar.github.io/provan/), open **History**. Find the fix that restored the fee. Compare it with the latest result. Follow the link to the code. Then **Edit request** and **Save update**. The file downloads to your computer. Nothing goes to an agent until you share it.

[![The original fee, the earlier fix and the return of free delivery](examples/continuity/preview.png)](https://kruthika-kumar.github.io/provan/)

The shop uses [saved sample results](examples/shipping/observations.json). For a real example, [open our own recheck](https://kruthika-kumar.github.io/provan/#recheck). An earlier version showed a matching fee but hid the box for the next question. [See how we reproduced it](examples/recheck/).

## When is it worth using?

For a routine change, an agent, a GitHub issue and a good test may be all you need. Use Provan when a fix takes several tries, a bug returns or someone else has to finish the investigation. It helps you ask a precise question. Did the same case pass, or did someone change the test?

## Start in your project

You need Git, Python 3.11 or later and an agent that can read files and run commands. Ask it to install [the preview](INSTALL.md).

> Install Provan from https://github.com/kruthika-kumar/provan. Follow INSTALL.md, make it available for my projects and verify the installation.

Start a fresh session in a trusted project. Use committed changes and make sure both branches and their history are available locally.

> Review this branch against main using Provan. What matters, and what evidence supports it?

1. **Inspect.** Open `review.html`. Pick the case that matters. Read the cited lines. Ask what could prove the explanation wrong.
2. **Request a fix.** Edit the request and choose **Save handoff**. Give the agent `handoff.json` and the report’s `record.json`. Ask it to save this question in Provan history. Review the fix and commit it.
3. **Recheck.** In a new session in the same checkout, name the question. For example, ask “Reopen the delivery fee question with Provan. What did we try? Check the latest commit against the original rule.” If you edit the next request, give the agent the new `update.json` too.

If the agent needs a hint, name `$provan-review` in Codex or `/provan-review` in Claude Code. Use `provan-recheck` with the same prefix when you return.

## What Provan checks

Two [skills](src/provan/skills) tell your agent how to investigate and write a local record. The agent chooses the evidence and explains it. Provan has no model of its own.

- [Source](src/provan/source.py) reads committed files from Git. [The local command](src/provan/cli.py) checks the revisions, file contents and cited lines. It leaves out pending edits. A true quote can still support a bad argument.
- Each saved request names the report by a fingerprint of its record. An update must name the last supplied check and the same case. A change to the expected value, input, test or setup can stop a match. Provan compares the supplied values exactly. It cannot tell whether a test ran or who wrote a request.
- [The renderer](src/provan/render.py) writes an offline report and a [plain text version in Markdown](examples/continuity/latest/review.md). You decide whether the evidence is enough. Even a match covers only that case. Missing attempts can leave gaps.

## Common questions

**Why not just use Markdown?** Do that if a note is enough. Provan adds repeatable checks. For example, it refuses a saved update for a different case even if the words sound right.

**Does it run my app or send code anywhere?** The local review command does neither. Your coding agent may run tools or send context to its provider. Check its permissions before sharing code.

**Which languages work?** The checks read text in Git. They need no language plugin. Your agent needs to understand the project. Provan needs the relevant commits and never fetches them for you.

**What if the rule changes?** Tell the agent. Confirm the new rule and start a new review. Keep the old one for reference.

**Can a teammate continue?** Yes, with the same commits and [a private copy of the question](INSTALL.md#share-one-question). Reports go where you and your agent choose. Saved questions live under `~/.provan/history`. Check for private code before sharing. There is no automatic sync.

**Where has it worked?** The rc4 package passed checks on Windows, Linux and macOS. We exercised Codex and Claude Code on Windows during development, with help where needed. Automatic setup and skill selection can vary. [Other agents can follow the steps by hand](INSTALL.md#other-agents). [How to remove Provan](INSTALL.md#update-undo-or-remove)

## Leave the project safer

Ask your agent for a test that catches the failure and a valid case it must accept. For delivery, check ₹999 and ₹1,000 after coupons. With permission, try the test on both versions in a safe copy. Read the failure. If the test protects the rule, you can stop there.

If a failed approach could waste time again, explain why in the project guide. Before dropping a reminder, check whether the agent used it. Try the task with and without it in separate copies. Keep the tests and safety rules fixed. One good answer proves little.

[Preview limits and contributing](RELEASE.md) · [License](LICENSE) · [Example notices](examples/NOTICES.md)
