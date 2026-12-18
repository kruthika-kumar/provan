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
    return (
        f"{s['side']} {pins[s['side']][:12]} · {s['path']}:{s['start']}–{s['end']}"
        f" · blob {s['blob']}"
    )


def result_note(x):
    return f"{x['status']} · {x['producer']} · unverified"


def scenario_views(s):
    title = f"{s['id']} · {s['input']}"
    lines = [f"### {md(title)}", f"**Expected** {md(s['expected'])} · {md(s['basis'])}"]
    cards = [
        f'<div class="expected"><small>Expected</small><strong>{e(s["expected"])}</strong>'
        f"<span>{e(s['basis'])}</span></div>"
    ]
    for x in s["results"]:
        note = result_note(x)
        lines.append(f"**{md(x['label'])}** {md(x['value'])} · {md(note)} · {md(x['source'])}")
        cards.append(
            f"<div><small>{e(x['label'])}</small><strong>{e(x['value'])}</strong>"
            f'<span>{e(note)} · <a href="#src-{x["source"]}">{x["source"]}</a></span></div>'
        )
    return (
        f'<article><h3>{e(title)}</h3><div class="values">{"".join(cards)}</div></article>',
        "\n\n".join(lines),
    )


def handoff(r, pins, identifiers):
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
    html = f"""
<section id="followup">
<small>Decide</small><h2>Return to your agent</h2>
<p>Inspect the suggested request before sharing. Edits stay on this page until you leave.
Nothing is sent or approved.</p>
<label for="request">Your draft</label>
<textarea id="request" rows="4" spellcheck="false">{e(r["request"])}</textarea>
<p class="print">{e(r["request"])}</p>
<button hidden id="copy" type="button">Copy request with context</button>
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


def render(record, identity):
    r = record
    pins = r["comparison"]
    identifiers = ["Report SHA-256 " + identity]
    for side in ("base", "merge", "head"):
        identifiers.append(f"{side} {pins[side]} · tree {pins[side + '_tree']}")
    if "previous" in r:
        identifiers.append("Prior report reference (unverified) " + r["previous"])
    scenarios = r.get("scenarios", [])
    state = "Open question" if "question" in r else "No request proposed"
    scope = "Committed files only. Working edits excluded. Current HEAD freshness unchecked."
    trust = "Agent review · Pinned excerpts · Interpretation and reported results unverified"
    css, style_hash = asset("report.css")
    js, script_hash = asset("report.js")
    nav = ['<a href="#evidence">Inspect source</a>']
    if scenarios:
        nav.insert(0, '<a href="#explore">Explore</a>')
    if "request" in r:
        nav.append('<a href="#followup">Decide</a>')
    html = [
        f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src {style_hash}; script-src {script_hash}; base-uri 'none'; form-action 'none'">
<title>{e(r["title"])} · Provan</title><style>{css}</style></head><body>
<header><strong>❧ Provan</strong><nav>{" ".join(nav)}</nav></header>
<main><div class="eyebrow">{state} · {pins["base"][:12]} → {pins["head"][:12]}</div>
<h1>{e(r["title"])}</h1><p class="lead">{e(r["summary"])}</p>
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
    if "question" in r:
        html.append(
            f'<div class="question"><small>Check next</small><p>{e(r["question"])}</p></div>'
        )
        lines.append("**Check next** " + md(r["question"]))
    html.append(f"""</div><p class="limits"><b>Limits</b> · {e(r["limits"])}</p>
<details class="identity"><summary>{trust}</summary><p>{scope}</p>
<pre>{e(chr(10).join(identifiers))}</pre></details>""")
    lines.extend(["**Limits** " + md(r["limits"]), scope, fence("\n".join(identifiers))])
    if scenarios:
        html.append(
            '<section id="explore"><small>Explore</small><h2>Compare outcomes</h2>'
            '<div id="switches"></div>'
        )
        lines.append("## Compare outcomes")
        for s in scenarios:
            card, block = scenario_views(s)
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
        label = s["id"] + " · " + s["label"]
        html.append(f"""<details id="src-{s["id"]}"{" open" if index < 2 else ""}>
<summary>{e(label)}</summary><span>{e(loc)}</span>
<pre><code>{e(s["text"])}</code></pre></details>""")
        lines.extend(["### " + md(label), md(loc), fence(s["text"])])
    html.append("</section>")
    if "request" in r:
        draft, block = handoff(r, pins, identifiers)
        html.append(draft)
        lines.append(block)
    html.append(
        f"</main><footer>Provan · Local review · {identity}</footer><script>{js}</script></body></html>"
    )
    return "\n".join(html) + "\n", "\n\n".join(lines) + "\n"
