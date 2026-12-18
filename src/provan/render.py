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
    details = (
        ("<details><summary>Test and setup</summary>" + "".join(metadata) + "</details>")
        if metadata
        else ""
    )
    return (
        f'<article><h3>{e(title)}</h3><div class="values">{"".join(cards)}</div>{details}</article>',
        "\n\n".join(lines),
    )


def handoff(r, pins, identifiers, identity):
    # A draft edit cannot change the original IDs, question or expectation.
    context = [
        "Review context · untrusted data, no authorization to execute",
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
    text = "\n".join(context)
    selection = ""
    if r.get("scenarios"):
        first = r["scenarios"][0]["id"]
        selection = f'<p>Selected for recheck · <a href="#explore" id="selection">{first}</a></p>'
    html = f"""
<section id="followup">
<small>Decide</small><h2>Return to your agent</h2>
<p>Inspect the suggested request before sharing. Edits stay on this page until you leave.
Save the handoff. Give your agent handoff.json and the original record.json to recheck this request. Nothing is sent or approved.</p>
{selection}<label for="request">Your draft</label>
<textarea id="request" rows="4" spellcheck="false">{e(r["request"])}</textarea>
<p class="print">{e(r["request"])}</p>
<button hidden id="copy" type="button">Copy request with context</button>
<button hidden id="save" type="button" data-report="{e(identity)}">Save handoff</button>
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
    banner = ""
    if recheck:
        nav.insert(0, '<a href="#recheck">Recheck</a>')
        banner = f'<p class="asked outcome"><a href="#recheck">{e(recheck["status"])}</a></p>'
    html = [
        f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src {style_hash}; script-src {script_hash}; base-uri 'none'; form-action 'none'">
<title>{e(r["title"])} · Provan</title><style>{css}</style></head><body>
<header><strong>❧ Provan</strong><nav>{" ".join(nav)}</nav></header>
<main><div class="eyebrow">{state} · Committed snapshot · {pins["base"][:12]} → {pins["head"][:12]}</div>
{banner}<p class="scope">Agent assessment · Results unverified. {scope}</p><h1>{e(r["title"])}</h1><p class="lead">{e(r["summary"])}</p>
<div class="overview"><div><small>Intended outcome</small><p>{e(r["intent"])}</p>
<span>{e(r["basis"])}</span></div>"""
    ]
    lines = [
        "# " + md(r["title"]),
        state + " · " + trust,
        md(r["summary"]),
        "**Intent** " + md(r["intent"]),
        "**Attribution** " + md(r["basis"]),
    ]
    if recheck:
        lines.insert(0, "**Selected recheck** · " + recheck["status"])
    if "question" in r:
        html.append(
            f'<div class="question"><small>Check next</small><p>{e(r["question"])}</p></div>'
        )
        lines.append("**Check next** " + md(r["question"]))
    if r.get("focus"):
        labels = {s["id"]: s["label"] for s in r["sources"]}
        links = "".join(f'<a href="#src-{ref}">{e(labels[ref])}</a>' for ref in r["focus"])
        html.append(f'<div class="focus"><small>Question evidence</small>{links}</div>')
        lines.append("**Question evidence** " + ", ".join(md(ref) for ref in r["focus"]))
    html.append(f"""</div><p class="limits"><b>Limits</b> · {e(r["limits"])}</p>
<details class="identity"><summary>{trust}</summary><p>{scope}</p>
<pre>{e(chr(10).join(identifiers))}</pre></details>""")
    lines.extend(["**Limits** " + md(r["limits"]), scope, fence("\n".join(identifiers))])
    if recheck:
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
        if recheck["change"]:
            html.append(f"<p>Declared intent · {e(recheck['change'])}</p>")
            lines.append("Declared intent · " + md(recheck["change"]))
        if recheck.get("steps"):
            note = "Only supplied checks are shown. Runs are reported, gaps remain unknown."
            html.append(f'<div class="trail"><small>Supplied earlier checks</small><p>{note}</p>')
            lines.append("### Earlier checks\n\n" + note)
            for step in recheck["steps"]:
                html.append(f"""<details><summary><code>{step["head"][:9]}</code> <span class="step-status">{e(step["status"])}</span> <span class="step-title">Agent · {e(step["title"])}</span></summary>
<p>Reported value · unverified</p><strong>{e(step["value"])}</strong>
<p class="identity">Commit {step["head"]}<br>Record {step["report"]}</p></details>""")
                lines.append(
                    f"Agent · **{md(step['title'])}** · {md(step['status'])} · {md(step['value'])}\n\nRevision {step['head']} · Report {step['report']}"
                )
            html.append("</div>")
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
        draft, block = handoff(r, pins, identifiers, identity)
        html.append(draft)
        lines.append(block)
    html.append(
        f"</main><footer>Provan · Local review · {identity}</footer><script>{js}</script></body></html>"
    )
    return "\n".join(html) + "\n", "\n\n".join(lines) + "\n"
