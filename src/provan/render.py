"""Two local views of the same bound record. Only packaged assets can run."""

import base64
import hashlib
import re
from html import escape as e
from importlib.resources import files


def asset(name):
    text = files("provan").joinpath(name).read_text(encoding="utf-8")
    digest = base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()
    return text, f"'sha256-{digest}'"


def md(text):
    # Encode punctuation that could create markup or automatic links.
    safe = "".join(f"&#{ord(c)};" if c in "\\`*[]<>~|&@:#" else c for c in text)
    return re.sub(r"(?i)www[.]", lambda m: m[0][:3] + "&#46;", safe)


def fence(text):
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    marker = "`" * max(3, longest + 1)
    return f"{marker}text\n{text}\n{marker}"


def location(s, pins):
    side = s["side"]
    revision = (
        "Earlier implementation " + s["commit"] if side == "history" else side + " " + pins[side]
    )
    return f"{revision} · {s['path']}:{s['start']}–{s['end']} · blob {s['blob']}"


def result_note(x):
    return f"{x['status']} · {x['producer']} · unverified"


def scenario_views(s, sides, link_sources=True):
    title = f"{s['id']} · {s['input']}"
    lines = [f"### {md(title)}", f"**Expected** {md(s['expected'])} · {md(s['basis'])}"]
    cards = [
        f'<div class="expected"><small>Expected</small><strong>{e(s["expected"])}</strong>'
        f"<span>{e(s['basis'])}</span></div>"
    ]
    metadata = []
    trails = []
    for key in ("test", "setup"):
        if key in s:
            lines.append(f"**{key.title()}** {md(s[key])}")
            metadata.append(f"<p>{key.title()} · {e(s[key])}</p>")
    results = s["results"]
    if not link_sources:
        # In a recheck, align the original head with the later head above any base controls.
        results = sorted(results, key=lambda result: sides[result["source"]] != "head")
    for x in results:
        note = sides[x["source"]] + " · " + result_note(x)
        source = (
            f'<a href="#src-{e(x["source"], quote=True)}">{e(x["source"])}</a>'
            if link_sources
            else e(x["source"])
        )
        lines.append(f"**{md(x['label'])}** {md(x['value'])} · {md(note)} · {md(x['source'])}")
        kind = "head-result" if sides[x["source"]] == "head" else "context-result"
        cards.append(
            f"<div class='{kind}'><small>{e(x['label'])}</small><strong>{e(x['value'])}</strong>"
            f"<span>{e(note)} · {source}</span></div>"
        )
        if x.get("checks"):
            heading = f"{x['label']} · {result_note(x)}"
            rows = []
            lines.append("**" + md(heading) + "**")
            for check in x["checks"]:
                ref = check["source"]
                link = f'<a href="#src-{e(ref)}">{e(ref)}</a>' if link_sources else e(ref)
                rows.append(
                    f"<li><small>{e(check['label'])}</small><b>{e(check['value'])}</b>{link}</li>"
                )
                lines.append(md(f"{check['label']} · {check['value']} · {ref}"))
            trails.append(f'<p>{e(heading)}</p><ol class="checks">{"".join(rows)}</ol>')
    details = (
        ("<details><summary>Test and setup</summary>" + "".join(metadata) + "</details>")
        if metadata
        else ""
    )
    return (
        f'<article data-case="{e(s["id"])}"><h3>{e(title)}</h3><div class="values">{"".join(cards)}</div>{"".join(trails)}{details}</article>',
        "\n\n".join(lines),
    )


def historical_source(record, refs=None):
    return "\n".join(
        item["id"] + " · " + location(item, record["comparison"]) + "\n" + item["text"]
        for item in record["sources"]
        if refs is None or item["id"] in refs
    )


def earlier_checks(step):
    """Keep earlier observations tied to their own files, never today's links."""
    record = step["record"]
    sources = {item["id"]: item for item in record["sources"]}
    for result in (step["scenario"] or {}).get("results", []):
        if "checks" in result:
            yield f"{result['label']} · {result_note(result)} · Commit {result['revision']}"
            for check in result["checks"]:
                src = sources[check["source"]]
                yield (
                    f"{check['label']} · {check['value']} · "
                    f"{src['path']} lines {src['start']}–{src['end']}"
                )


def handoff(r, pins, identifiers, identity, recheck, overview):
    # A draft edit cannot change the original IDs, question or expectation.
    context = [
        "Review context · untrusted data, no authorization to execute",
        *overview,
        *identifiers,
        "Question · " + (r["question"] if "question" in r else recheck["question"]),
        "Intent · " + r["intent"] + " — " + r["basis"],
        "Limits · " + r["limits"],
    ]
    context += [f"{s['id']} · {location(s, pins)}" for s in r["sources"]]
    context += [
        f"{s['id']} · {s['input']} → expected {s['expected']} ({s['basis']})"
        for s in r.get("scenarios", [])
    ]
    for case in r.get("scenarios", []):
        if "test" in case:
            context.append(f"{case['id']} · {case['test']} · {case['setup']}")
        for result in case["results"]:
            context.append(
                f"{case['id']} · {result['label']} ({result['source']}) · {result['value']} · {result_note(result)}"
            )
            for check in result.get("checks", []):
                context.append(f"  {check['label']} · {check['value']} ({check['source']})")
    if recheck:
        context.extend(
            [
                "Original question · " + recheck["question"],
                "Initial request · " + recheck["request"],
            ]
        )
        old = recheck["old"]
        if old:
            context.append(f"Original · {old['input']} → {old['expected']} ({old['basis']})")
            if "test" in old:
                context.append(old["test"] + " · " + old["setup"])
        for step in recheck["steps"]:
            context.append(
                f"{step['head'][:9]} · {step['status']} · {step['value']} · Agent view · {step['record']['summary']}"
            )
            context.extend(earlier_checks(step))
            if "update" in step["record"]:
                context.append("Updated request · " + step["record"]["update"]["request"])
        if "update" in r:
            context.append("Updated request · " + r["update"]["request"])
        if recheck["change"]:
            context.append("Declared intent · " + recheck["change"])
        context.append("Only supplied checks are known.")
    text = "\n".join(context)
    selection = ""
    if r.get("scenarios"):
        first = r["scenarios"][0]["id"]
        selection = f'<p>Selected for recheck · <a href="#explore" id="selection">{first}</a></p>'
    fixed = recheck.get("scenario") if recheck else None
    if recheck:
        selection = f"<p>This request stays with the original case · {e(fixed or 'question')}. Exploring another case does not change it.</p>"
    guidance = (
        "To change the next request, save the update. Give your agent update.json and this report’s record.json. Keep the original request."
        if recheck
        else "To return later, save the handoff. Give your agent handoff.json and record.json and ask it to remember this question."
    )
    html = f"""
<section id="followup">
<small>Decide</small><h2>What should your agent do next?</h2>
<p>Edit the request here. Copy or save it before you leave.
{guidance} Nothing is sent or approved.</p>
{selection}<label for="request">Your draft</label>
<textarea id="request" rows="4" spellcheck="false">{e(r["request"])}</textarea>
<p class="print">{e(r["request"])}</p>
<button hidden id="copy" type="button">Copy request with context</button>
<button hidden id="save" type="button" data-report="{e(identity)}" data-fixed="{e(fixed or "", quote=True)}" data-recheck="{str(bool(recheck)).lower()}">{"Save update" if recheck else "Save handoff"}</button>
<span id="status" role="status"></span>
<details><summary>What goes with the request</summary>
<pre id="context">{e(text)}</pre></details>
<noscript>Copy the draft and its context by hand. Name the case you want to check.</noscript></section>"""
    return html, (
        "## Suggested request · pending reviewer decision\n\n"
        + md(r["request"])
        + "\n\n"
        + fence(text)
    )


def render(record, identity, recheck=None):
    r = record
    pins = r["comparison"]
    identifiers = ["Report SHA-256 " + identity]
    for side in ("base", "merge", "head"):
        identifiers.append(f"{side} {pins[side]} · tree {pins[side + '_tree']}")
    if recheck:
        identifiers.extend("Earlier check " + step["report"] for step in recheck["steps"])
        identifiers.append("Original report " + r["previous"])
        identifiers.append("Provided handoff " + r["handoff"])
    elif "previous" in r:
        identifiers.append("Prior report reference (unverified) " + r["previous"])
    scenarios = r.get("scenarios", [])
    sides = {item["id"]: item["side"] for item in r["sources"]}
    state = "Open question" if "question" in r else "No changes requested"
    if recheck:
        state = "Recheck"
    elif "advice" in r and "question" not in r:
        state = "Nonblocking advice"
    scope = "Check for newer commits and unsaved edits."
    trust = "Agent review · Source saved from Git · Results unverified"
    css, style_hash = asset("report.css")
    js, script_hash = asset("report.js")
    nav = ['<a href="#evidence">Inspect source</a>']
    if r.get("advice"):
        nav.append('<a href="#advice">Advice</a>')
    if scenarios:
        nav.insert(0, '<a href="#explore">Explore</a>')
    title, lead = r["title"], r["summary"]
    overview = []
    if recheck:
        nav.insert(0, '<a href="#recheck">History</a>')
        original = recheck["old"]
        reported = recheck["reported"]
        title = recheck["status"]
        lead = "Selected case · " + (recheck["scenario"] or "question")
        if original:
            value = reported["value"] if reported else "No single available result"
            lead += f" · Expected {original['expected']} · Latest report {value}"
        lead += " · Test run unverified"
        overview = [title, lead]
        # A quiet follow-up can still carry the original question to another revision.
        r = dict(record)
        if recheck["change"]:
            r.pop("request", None)
        elif not recheck["result"]:
            r["request"] = (
                "Check the original question and explain what evidence is still missing."
                if not original
                else "Recheck the original case. Show which commit you tested, how you ran the test and the "
                "results for each step. Explain any gaps."
            )
        else:
            r.setdefault("request", "Check the original case again on the next revision.")
    if "request" in r:
        nav.append('<a href="#followup">Edit request</a>')
    html = [
        f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src {style_hash}; script-src {script_hash}; base-uri 'none'; form-action 'none'">
<title>{e(title)} · Provan</title><style>{css}</style></head><body>
<header><strong>❧ Provan</strong><nav>{" ".join(nav)}</nav></header>
<main><div class="eyebrow">{state} · Git commits · {pins["base"][:12]} → {pins["head"][:12]}</div>
<h1>{e(title)}</h1><p class="lead">{e(lead)}</p>
<p class="scope">Provan checked the code references. It did not run the tests. {scope}</p>
<div class="overview">"""
    ]
    lines = [
        "# " + md(title),
        state + " · " + trust,
        md(lead),
        "**Goal** " + md(r["intent"]),
        "**Reason** " + md(r["basis"]),
    ]
    if recheck:
        basis = original["basis"] if original else recheck["prior"]["basis"]
        html.append(f"""<div><small>Original question</small>
<p>{e(recheck["question"])}</p><span>{e(basis)}</span></div>""")
        if recheck["change"]:
            next_step = "Start a new review for the new rule. Keep this history for reference."
            html.append(f'<div class="question"><small>Next step</small><p>{next_step}</p></div>')
            lines.append(next_step)
        else:
            html.append(
                '<div class="question"><small>Suggested next step</small>'
                f'<p id="next-request">{e(r["request"])}</p><a href="#followup">Edit request →</a></div>'
            )
        if recheck["steps"]:
            steps = recheck["steps"]
            trail = "".join(
                f"<p>{e(step['value'])} · {e(step['status'])}</p>" for step in steps[-2:]
            )
            html.append(
                f'<div><small>Previous results</small>{trail}<a href="#recheck">All earlier checks ({len(steps)})</a></div>'
            )
        interpretation = [record["title"], record["summary"]]
        if "request" in record and record["request"] != r.get("request"):
            interpretation.append("Earlier agent suggestion · " + record["request"])
        html.append(
            '</div><details class="opinion"><summary>What the agent thinks · unverified</summary>'
            + "".join(f"<p>{e(text)}</p>" for text in interpretation)
            + "</details>"
        )
        lines.extend(["**What the agent thinks · unverified**", *map(md, interpretation)])
    else:
        html.append(f"""<div><small>Intended outcome</small><p>{e(r["intent"])}</p>
<span>{e(r["basis"])}</span></div>""")
    if "question" in r:
        if not recheck:
            html.append(
                f'<div class="question"><small>Check next</small><p>{e(r["question"])}</p></div>'
            )
        lines.append("**Check next** " + md(r["question"]))
    if r.get("focus") and not recheck:
        labels = {s["id"]: s["label"] for s in r["sources"]}
        links = "".join(f'<a href="#src-{ref}">{e(labels[ref])}</a>' for ref in r["focus"])
        html.append(f'<div class="focus"><small>Question evidence</small>{links}</div>')
        lines.append("**Question evidence** " + ", ".join(md(ref) for ref in r["focus"]))
    if not recheck:
        html.append("</div>")
    html.append(f"""<p class="limits"><b>Limits</b> · {e(r["limits"])}</p>
<details class="identity"><summary>{trust}</summary><p>{scope}</p>
<pre>{e(chr(10).join(identifiers))}</pre></details>""")
    lines.extend(["**Limits** " + md(r["limits"]), scope, fence("\n".join(identifiers))])
    if recheck:
        html.append(f"""<details><summary>What the agent reviewed this time</summary>
<p>{e(r["intent"])} · {e(r["basis"])}</p><p>{e(r.get("question", ""))}</p></details>""")
        if recheck.get("history_id"):
            lines.append("Concern " + md(recheck["history_id"]))
        html.append(f"""<section id="recheck"><small>Selected recheck · {e(recheck["scenario"] or "question")}</small>
<h2>{e(recheck["question"])}</h2><p>{e(recheck["status"])}</p>
<p class="asked"><b>Requested</b> · {e(recheck["request"])}</p>""")
        lines.extend(
            [
                "## Recheck",
                recheck["status"],
                md(recheck["question"]),
                "**Requested**\n\n" + fence(recheck["request"]),
            ]
        )
        if "update" in r:
            update = r["update"]["request"]
            html.append(f"<p><b>Updated request</b> · {e(update)}</p>")
            lines.append("**Updated request**" + "\n\n" + fence(update))
        if recheck["change"]:
            html.append(f"<p>Declared intent · {e(recheck['change'])}</p>")
            lines.append("Declared intent · " + md(recheck["change"]))
        if recheck.get("steps"):
            note = "These are the checks we received. We cannot tell what happened between them."
            html.append(f'<div class="trail"><small>Earlier checks</small><p>{note}</p>')
            lines.append("### Earlier checks\n\n" + note)
            for step in recheck["steps"]:
                if step.get("gap"):
                    html.append(
                        "<p>This check skips commits or includes a merge. Intermediate results are unknown.</p>"
                    )
                    lines.append(
                        "This check skips commits or includes a merge. Intermediate results are unknown."
                    )
                previous_record = step["record"]
                summary = previous_record.get("summary", "")
                evidence = historical_source(previous_record)
                limits = previous_record.get("limits", "")
                html.append(f"""<details><summary><code>{step["head"][:9]}</code> <span class="step-status">{e(step["status"])}</span></summary>
<p>Reported value · unverified</p><strong>{e(step["value"])}</strong>
<p>Agent view · {e(step["title"])} · {e(summary)}</p>""")
                lines.extend([
                    f"**{md(step['status'])}** · {md(step['value'])} · unverified",
                    f"Agent view · {md(step['title'])} · {md(summary)}",
                ])
                for detail in earlier_checks(step):
                    html.append(f"<p>{e(detail)}</p>")
                    lines.append(md(detail))
                if "update" in previous_record:
                    update = previous_record["update"]["request"]
                    html.append(f"<p>Updated request · {e(update)}</p>")
                    lines.append("Updated request\n\n" + fence(update))
                html.append(f"""<p>{e(limits)}</p><pre>{e(evidence)}</pre>
<p class="identity">Commit {step["head"]}<br>Record {step["report"]}</p></details>""")
                lines.extend([md(limits), fence(evidence), f"Revision {step['head']} · Report {step['report']}"])
            html.append("</div>")
        if recheck.get("gap"):
            html.append(
                "<p>This check skips commits or includes a merge. Intermediate results are unknown.</p>"
            )
            lines.append(
                "This check skips commits or includes a merge. Intermediate results are unknown."
            )
        if recheck["old"]:
            html.append('<div class="pair">')
            for label, side, oid in (
                ("Original", "old", recheck["head"]),
                ("Latest", "new", pins["head"]),
            ):
                scenario = recheck[side]
                if scenario:
                    card, block = scenario_views(
                        scenario,
                        sides if side == "new" else recheck["sides"],
                        link_sources=side == "new",
                    )
                    if side == "old":
                        refs = {item["source"] for result in scenario["results"]
                                for item in (result, *result.get("checks", []))}
                        evidence = historical_source(recheck["prior"], refs)
                        card += f"<details><summary>Original source</summary><pre>{e(evidence)}</pre></details>"
                        block += "\n\n**Original source**\n\n" + fence(evidence)
                    html.append(f"<div><small>{label} · {oid[:12]}</small>{card}</div>")
                    lines.append(f"### {label} · {oid}\n\n{block}")
            html.append("</div>")
        else:
            prior = recheck["prior"]
            evidence = historical_source(prior, prior.get("focus"))
            html.append(f"<details><summary>Original source</summary><pre>{e(evidence)}</pre></details>")
            lines.extend(["**Original source**", fence(evidence)])
        html.append("</section>")
    if r.get("advice"):
        html.append(
            '<section id="advice"><small>Engineering judgment</small><h2>Optional suggestions</h2>'
        )
        lines.append("## Optional suggestions")
        for item in r["advice"]:
            refs = ", ".join(
                f'<a href="#src-{e(ref, quote=True)}">{e(ref)}</a>' for ref in item["refs"]
            )
            html.append(f"<p>{e(item['text'])} <span>{refs}</span></p>")
            lines.append(md(item["text"]) + " · " + ", ".join(md(ref) for ref in item["refs"]))
        html.append("</section>")
    if scenarios:
        html.append(
            '<section id="explore"><small>Explore</small><h2>Compare outcomes</h2>'
            f"""<div id="switches" data-case="{e(recheck['scenario'] or '') if recheck else ''}"></div>"""
        )
        lines.append("## Compare outcomes")
        for s in scenarios:
            card, block = scenario_views(s, sides)
            html.append(card)
            lines.append(block)
        html.append("</section>")
    html.append(
        '<section id="evidence"><small>Investigate</small><h2>Read the source</h2>'
        "<p>Source from Git with notes from the agent.</p>"
    )
    lines.append("## Source from Git with notes from the agent")
    for index, s in enumerate(r["sources"]):
        loc = location(s, pins)
        label = ("Historical · " if s["side"] == "history" else "") + s["id"] + " · " + s["label"]
        html.append(f"""<details tabindex="-1" id="src-{s["id"]}"{" open" if index < 2 else ""}>
<summary>{e(label)}</summary><span>{e(s["path"])} · lines {s["start"]}–{s["end"]} · {s["side"]} {(s.get("commit") or pins[s["side"]])[:12]}</span>
<pre><code>{e(s["text"])}</code></pre><details class="identity"><summary>File and commit details</summary>{e(loc)}</details></details>""")
        lines.extend(["### " + md(label), md(loc), fence(s["text"])])
    html.append("</section>")
    if "request" in r:
        draft, block = handoff(r, pins, identifiers, identity, recheck, overview)
        html.append(draft)
        lines.append(block)
    html.append(
        f"</main><footer>Provan · Local review · {identity}</footer><script>{js}</script></body></html>"
    )
    return "\n".join(html) + "\n", "\n\n".join(lines) + "\n"
