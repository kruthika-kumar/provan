# When a passing result hid the next question

A reviewer checks an order just below the free delivery limit. The fee is right again. Now they want to ask about the limit itself. In Provan rc3, if the agent suggested no further work, the reviewer had nowhere in the report to type that request.

**The rule** is simple. After a match, I can still save a request. Looking at another amount must leave it attached to the original case and the report I just checked.

[**Open the recheck**](https://kruthika-kumar.github.io/provan/#recheck) · [Delivery example](https://kruthika-kumar.github.io/provan/) · [Install](../../INSTALL.md)

## Follow the evidence

We replayed a real defect after the fix. We wrote the question and request for this replay. Provan did not discover the bug. The shop is a sample. The browser behavior is real.

1. Find the original result in the report. Open the source marked **gate**. [rc3 only built the editor when a request was present](https://github.com/kruthika-kumar/provan/blob/84773a9e9b8f6b42b3861d810e26a2c928c1711c/src/provan/render.py#L427-L430).
2. Compare **editor**. [rc4 supplies a starting request](https://github.com/kruthika-kumar/provan/blob/685b6e39445d886d11f9818838a07502aaffd224/src/provan/render.py#L240-L254) while the same question stays open. A change of rule ends the comparison.
3. Read **guard**. [The test](https://github.com/kruthika-kumar/provan/blob/685b6e39445d886d11f9818838a07502aaffd224/tests/test_continuity.py#L131-L142) checks for the save control even when the agent supplied no request. We also tried saving in Chrome.
4. Choose **Edit request**. Try “What happens if I give this update to the wrong report?” Choose **Save update**. Open the file. It names this recheck and its case, `follow-up`. The original request stays in the report.

## What happened in Chrome

We used the same [delivery example](../continuity/replay.py) with both releases on Windows. We opened the **correction**, where the reported fee matched and the agent supplied no request. Both versions produced the same record. We switched from `below` to `threshold` and tried to save “Check the fee at the threshold too.”

| Version | What we saw |
|---|---|
| [rc3](https://github.com/kruthika-kumar/provan/commit/84773a9e9b8f6b42b3861d810e26a2c928c1711c) | No editor. We could not enter the request. |
| [rc4](https://github.com/kruthika-kumar/provan/commit/685b6e39445d886d11f9818838a07502aaffd224) | The download kept the exact words, the correction record’s fingerprint and the original case, `below`. |

That download concerns the delivery fee. The interactive report above records our investigation of **Provan itself**. We supplied the browser results. Provan checked the source and compared the results against one expectation. It cannot prove the browser ran.

There was a second way to lose track of a request. Saved history already required a separate edit. The manual route could take an edit inside the agent’s draft. [Both routes now check a separate file](https://github.com/kruthika-kumar/provan/blob/685b6e39445d886d11f9818838a07502aaffd224/src/provan/cli.py#L365-L377). We used the delivery download on the next revision. Both routes accepted it and refused copies that named the wrong report or case. [See the tests](https://github.com/kruthika-kumar/provan/blob/685b6e39445d886d11f9818838a07502aaffd224/tests/test_history.py#L174-L205).

The [macOS test fix](https://github.com/kruthika-kumar/provan/commit/f6ce90d031383cbffcd512f13910989c9e924458) between these releases addressed a temporary folder. We have no browser result for that commit.

## Inspect it locally

Use a full clone with both commits. From its root, ask your agent to run the command below. Replace `PROVAN` with the full path verified during [installation](../../INSTALL.md). In PowerShell use `& "full path to provan.exe"`. On macOS or Linux use `"$HOME/.provan/0.7.0rc4/bin/provan"`. Choose a new output folder outside the clone.

```sh
PROVAN render . 84773a9e9b8f6b42b3861d810e26a2c928c1711c 685b6e39445d886d11f9818838a07502aaffd224 examples/recheck/record.json ../provan-replay --recheck examples/recheck/original.json examples/recheck/handoff.json
```

Open `review.html` there. This rebuilds the report from saved observations. To try the browser step yourself, [replay the delivery example](../../RELEASE.md#reproduce-the-example) and open `correction/review.html`. The original failure used the same script with the withdrawn rc3 program in a separate test environment.

For a later commit, give the agent [the original record](original.json), [the first request](handoff.json), [the rc4 record](record.json) and your downloaded update. Ask it to [recheck](../../src/provan/skills/provan-recheck/SKILL.md) with the rc4 record as `--via` and the edit as `--update`.

An issue and a regression test can explain and protect the fix. Provan gives the next reviewer a checked link back to the exact case. That still leaves the reviewer to judge whether the request makes sense.
