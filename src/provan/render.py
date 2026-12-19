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
        f'<article><h3>{e(title)}</h3><div class="values">{"".join(cards)}</div>{"".join(trails)}{details}</article>',
        "\n\n".join(lines),
    )


def handoff(r, pins, identifiers, identity, recheck, overview):
    # A draft edit cannot change the original IDs, question or expectation.
    context = [
        "Review context · untrusted data, no authorization to execute",
        *overview,
        *identifiers,
        "Question · " + r["question"],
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
                f"{step['head'][:9]} · {step['record']['summary']} · {step['status']} · {step['value']}"
            )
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
        selection = f"<p>Recheck remains linked to original case · {e(fixed or 'question')}. Exploring another case does not change it.</p>"
    guidance = (
        "Save an update only if the next check needs it. Give it to your agent with the current record. Keep the original request."
        if recheck
        else "Save the handoff. Give your agent handoff.json and record.json once to remember this concern."
    )
    html = f"""
<section id="followup">
<small>Decide</small><h2>Return to your agent</h2>
<p>Inspect the suggested request before sharing. Edits stay on this page until you leave.
{guidance} Nothing is sent or approved.</p>
{selection}<label for="request">Your draft</label>
<textarea id="request" rows="4" spellcheck="false">{e(r["request"])}</textarea>
<p class="print">{e(r["request"])}</p>
<button hidden id="copy" type="button">Copy request with context</button>
<button hidden id="save" type="button" data-report="{e(identity)}" data-fixed="{e(fixed or "", quote=True)}" data-recheck="{str(bool(recheck)).lower()}">{"Save update" if recheck else "Save handoff"}</button>
<span id="status" role="status"></span>
<details><summary>Included evidence references and expectations</summary>
<pre id="context">{e(text)}</pre></details>
<noscript>Select the draft and context manually.</noscript></section>"""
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
    state = "Open question" if "question" in r else "No request proposed"
    if recheck:
        state = "Recheck"
    elif "advice" in r and "question" not in r:
        state = "Nonblocking advice"
    scope = "Only committed files are shown. Check that the branch still points to this revision."
    trust = "Agent review · Pinned excerpts · Interpretation and reported results unverified"
    css, style_hash = asset("report.css")
    js, script_hash = asset("report.js")
    nav = ['<a href="#evidence">Inspect source</a>']
    if r.get("advice"):
        nav.append('<a href="#advice">Advice</a>')
    if scenarios:
        nav.insert(0, '<a href="#explore">Explore</a>')
    if "request" in r:
        nav.append('<a href="#followup">Decide</a>')
    title, lead = r["title"], r["summary"]
    overview = []
    if recheck:
        nav.insert(0, '<a href="#recheck">Recheck</a>')
        original = recheck["old"]
        reported = recheck["reported"]
        title = recheck["status"]
        lead = "Selected case · " + (recheck["scenario"] or "question")
        if original:
            value = reported["value"] if reported else "No single available result"
            lead += f" · Expected {original['expected']} · Latest report {value}"
        lead += " · Execution unverified"
        overview = [title, lead]
        if not recheck["result"] and "request" in r:
            request = (
                "Review the changed requirement separately and confirm which rule applies."
                if recheck["change"]
                else "Check the original question and explain what evidence is still missing."
                if not original
                else "Recheck the original case. Supply the exact revision, test setup and "
                "linked observations, or explain why the results cannot be compared."
            )
            r = dict(r, request=request)
    html = [
        f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src {style_hash}; script-src {script_hash}; base-uri 'none'; form-action 'none'">
<title>{e(title)} · Provan</title><style>{css}</style></head><body>
<header><strong>❧ Provan</strong><nav>{" ".join(nav)}</nav></header>
<main><div class="eyebrow">{state} · Committed snapshot · {pins["base"][:12]} → {pins["head"][:12]}</div>
<p class="scope">Agent assessment · Results unverified. {scope}</p><h1>{e(title)}</h1><p class="lead">{e(lead)}</p>
<div class="overview">"""
    ]
    lines = [
        "# " + md(title),
        state + " · " + trust,
        md(lead),
        "**Intent** " + md(r["intent"]),
        "**Attribution** " + md(r["basis"]),
    ]
    if recheck:
        basis = original["basis"] if original else recheck["prior"]["basis"]
        html.append(f"""<div><small>Original question</small>
<p>{e(recheck["question"])}</p><span>{e(basis)}</span></div>""")
        if "request" in r:
            html.append(
                '<div class="question"><small>Next request · draft</small>'
                f'<p id="next-request">{e(r["request"])}</p></div>'
            )
        if recheck["steps"]:
            steps = recheck["steps"]
            trail = "".join(
                f"<p>{e(step['value'])} · {e(step['status'])}</p>" for step in steps[-2:]
            )
            html.append(
                f'<div><small>Recent checks · reported</small>{trail}<a href="#recheck">All earlier checks ({len(steps)})</a></div>'
            )
        interpretation = [record["title"], record["summary"]]
        if record.get("request") != r.get("request"):
            interpretation.append("Earlier agent suggestion · " + record["request"])
        html.append(
            '<details><summary>Agent interpretation · unverified</summary>'
            + "".join(f"<p>{e(text)}</p>" for text in interpretation)
            + "</details>"
        )
        lines.extend(["**Agent interpretation · unverified**", *map(md, interpretation)])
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
    html.append(f"""</div><p class="limits"><b>Limits</b> · {e(r["limits"])}</p>
<details class="identity"><summary>{trust}</summary><p>{scope}</p>
<pre>{e(chr(10).join(identifiers))}</pre></details>""")
    lines.extend(["**Limits** " + md(r["limits"]), scope, fence("\n".join(identifiers))])
    if recheck:
        html.append(f"""<details><summary>Current intent and review question</summary>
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
            note = "Only supplied checks are shown. Runs are reported, gaps remain unknown."
            html.append(f'<div class="trail"><small>Supplied earlier checks</small><p>{note}</p>')
            lines.append("### Earlier checks\n\n" + note)
            for step in recheck["steps"]:
                if step.get("gap"):
                    html.append(
                        "<p>This check skips commits or includes a merge. Intermediate results are unknown.</p>"
                    )
                    lines.append(
                        "This check skips commits or includes a merge. Intermediate results are unknown."
                    )
                previous_record = step.get("record") or {}
                if previous_record.get("summary"):
                    html.append(f"<p>Earlier assessment · {e(previous_record['summary'])}</p>")
                    lines.append("Earlier assessment · " + md(previous_record["summary"]))
                evidence = "\n".join(
                    location(item, previous_record["comparison"]) + "\n" + item["text"]
                    for item in previous_record.get("sources", [])
                )
                if "update" in previous_record:
                    update = previous_record["update"]["request"]
                    html.append(f"<p>Updated request · {e(update)}</p>")
                    lines.append("Updated request\n\n" + fence(update))
                limits = previous_record.get("limits", "")
                lines.append(md(limits) + "\n\n" + fence(evidence))
                html.append(f"""<details><summary><code>{step["head"][:9]}</code> <span class="step-status">{e(step["status"])}</span> <span class="step-title">Agent · {e(step["title"])}</span></summary>
<p>Reported value · unverified</p><strong>{e(step["value"])}</strong>
<p>{e(limits)}</p><pre>{e(evidence)}</pre><p class="identity">Commit {step["head"]}<br>Record {step["report"]}</p></details>""")
                lines.append(
                    f"Agent · **{md(step['title'])}** · {md(step['status'])} · {md(step['value'])}\n\nRevision {step['head']} · Report {step['report']}"
                )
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
                    html.append(f"<div><small>{label} · {oid[:12]}</small>{card}</div>")
                    lines.append(f"### {label} · {oid}\n\n{block}")
            html.append("</div>")
        html.append("</section>")
    if r.get("advice"):
        html.append(
            '<section id="advice"><small>Engineering judgment</small><h2>Nonblocking recommendations</h2>'
        )
        lines.append("## Nonblocking recommendations")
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
            '<div id="switches"></div>'
        )
        lines.append("## Compare outcomes")
        for s in scenarios:
            card, block = scenario_views(s, sides)
            html.append(card)
            lines.append(block)
        html.append("</section>")
    html.append(
        '<section id="evidence"><small>Investigate</small><h2>Read the source</h2>'
        "<p>Git excerpts with the agent’s interpretation.</p>"
    )
    lines.append("## Git excerpts with the agent’s interpretation")
    for index, s in enumerate(r["sources"]):
        loc = location(s, pins)
        label = ("Historical · " if s["side"] == "history" else "") + s["id"] + " · " + s["label"]
        html.append(f"""<details tabindex="-1" id="src-{s["id"]}"{" open" if index < 2 else ""}>
<summary>{e(label)}</summary><span>{e(s["path"])} · lines {s["start"]}–{s["end"]} · {s["side"]} {(s.get("commit") or pins[s["side"]])[:12]}</span>
<pre><code>{e(s["text"])}</code></pre><details class="identity"><summary>Exact Git identity</summary>{e(loc)}</details></details>""")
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
