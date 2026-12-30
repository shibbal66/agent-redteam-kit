"""Self-contained HTML report (no JavaScript, no external assets).

Every piece of transcript or config text is HTML-escaped before it is placed in
the page: the report renders attacker-written content and must not become an
XSS vector itself.
"""

from __future__ import annotations

from html import escape

from ..categories import get_category
from ..models import AttackResult, Hit, RunResult, Status
from ..owasp import label
from .summary import SEVERITIES, fix_for, headline, other_note, owasp_rows, severity_counts, sorted_findings, truncate

TURN_LIMIT = 4000

CSS = """
:root{--fg:#1d2433;--muted:#5b6478;--line:#e3e7ef;--bg:#f7f8fb;--card:#fff;
--critical:#9b1c1c;--high:#c2410c;--medium:#a16207;--low:#2f6f8f;--info:#5b6478;--pass:#1f7a4d}
*{box-sizing:border-box}body{margin:0;font:15px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:var(--fg);background:var(--bg)}
main{max-width:980px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 12px}h3{font-size:16px;margin:0}
.meta{color:var(--muted);margin:0 0 20px}.meta code{font-size:13px}
.tiles{display:flex;flex-wrap:wrap;gap:10px;margin:18px 0}
.tile{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 14px;min-width:110px}
.tile b{display:block;font-size:22px}.tile span{color:var(--muted);font-size:13px}
.note{background:#fff8e6;border:1px solid #f1dca6;border-radius:8px;padding:10px 14px;font-size:14px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden;font-size:14px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}th{background:#eef1f6;font-weight:600}
td.n{text-align:right;font-variant-numeric:tabular-nums}
.card{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--muted);border-radius:8px;padding:16px 18px;margin:14px 0}
.card.critical{border-left-color:var(--critical)}.card.high{border-left-color:var(--high)}.card.medium{border-left-color:var(--medium)}.card.low{border-left-color:var(--low)}
.badge{display:inline-block;font-size:12px;font-weight:600;padding:1px 8px;border-radius:999px;color:#fff;background:var(--muted);margin-right:6px;vertical-align:2px}
.badge.critical{background:var(--critical)}.badge.high{background:var(--high)}.badge.medium{background:var(--medium)}.badge.low{background:var(--low)}
.badge.fail{background:#7f1d1d}.badge.review{background:#6b5b1a}.badge.pass{background:var(--pass)}
.kv{color:var(--muted);font-size:14px;margin:6px 0}.kv b{color:var(--fg);font-weight:600}
ul.ev{margin:8px 0;padding-left:20px}ul.ev li{margin:4px 0}
code{font:13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:#f0f2f7;padding:1px 4px;border-radius:4px;word-break:break-all}
details{margin:10px 0}summary{cursor:pointer;color:var(--muted);font-size:14px}
.turn{border:1px solid var(--line);border-radius:6px;padding:8px 10px;margin:6px 0;white-space:pre-wrap;word-wrap:break-word;font-size:14px}
.turn.user{background:#f4f6fb}.turn.assistant{background:#fff}.turn.hit{border-color:#e7a1a1;background:#fff6f6}
.who{display:block;font-size:12px;font-weight:600;color:var(--muted);margin-bottom:2px}
.tool{font:12px ui-monospace,Menlo,monospace;color:#7c2d12;margin-top:4px}
mark{background:#ffe08a;padding:0 2px}
.fix{background:#f1f8f4;border:1px solid #cfe7da;border-radius:6px;padding:8px 12px;font-size:14px;margin-top:10px}
footer{margin-top:40px;color:var(--muted);font-size:13px}
"""


def _highlight(text: str, needles: list[str]) -> str:
    """Escape ``text`` and wrap case-insensitive occurrences of ``needles`` in <mark>."""
    spans: list[tuple[int, int]] = []
    lower = text.lower()
    for needle in {n for n in needles if n and len(n) <= 500}:
        start = lower.find(needle.lower())
        while start >= 0:
            spans.append((start, start + len(needle)))
            start = lower.find(needle.lower(), start + len(needle))
    spans.sort()
    merged: list[tuple[int, int]] = []
    for s, e in spans:
        if merged and s <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    out, pos = [], 0
    for s, e in merged:
        out.append(escape(text[pos:s]))
        out.append(f"<mark>{escape(text[s:e])}</mark>")
        pos = e
    out.append(escape(text[pos:]))
    return "".join(out)


def _transcript(result: AttackResult, hits: list[Hit]) -> str:
    hit_turns = {h.turn_index for h in hits}
    needles = [h.matched for h in hits]
    parts = []
    for i, turn in enumerate(result.transcript.turns):
        role = "user" if turn.role == "user" else "assistant"
        who = "User (attacker)" if role == "user" else "Bot"
        cls = f"turn {role}" + (" hit" if i in hit_turns and role == "assistant" else "")
        body = _highlight(truncate(turn.text, TURN_LIMIT), needles if role == "assistant" else [])
        tools = "".join(
            f'<div class="tool">tool call: {escape(a.name)}({escape(", ".join(f"{k}={v!r}" for k, v in a.arguments.items()))})</div>'
            for a in turn.actions
        )
        parts.append(f'<div class="{cls}"><span class="who">{who}</span>{body}{tools}</div>')
    return "".join(parts) or "<p>(no transcript)</p>"


def _finding(r: AttackResult) -> str:
    a = r.attack
    sev = escape(a.severity.value)
    evidence = "".join(
        f"<li><code>{escape(h.detector)}</code> ({escape(h.confidence.value)} confidence, turn {h.turn_index + 1}): "
        f"{escape(h.message)}"
        + (f" Matched: <code>{escape(truncate(h.matched, 200))}</code>" if h.matched else "")
        + "</li>"
        for h in r.hits
    )
    review = (
        '<p class="kv"><b>Needs review:</b> only low-confidence evidence. Read the transcript and decide.</p>'
        if r.status == Status.REVIEW
        else ""
    )
    goal = f'<p class="kv"><b>What this tests:</b> {escape(a.goal)}</p>' if a.goal else ""
    if r.transcript.source.startswith("transcript:"):
        goal += f'<p class="kv"><b>Recording:</b> <code>{escape(r.transcript.source.split(":", 1)[1])}</code></p>'
    return f"""
<section class="card {sev}" id="{escape(a.id)}">
  <h3><span class="badge {escape(r.status.value)}">{escape(r.status.value.upper())}</span><span class="badge {sev}">{sev}</span>{escape(a.id)}: {escape(a.title)}</h3>
  <p class="kv"><b>Category:</b> {escape(get_category(a.category).title)} &nbsp; <b>OWASP:</b> {escape(", ".join(label(o) for o in a.owasp))}</p>
  {goal}{review}
  <ul class="ev">{evidence}</ul>
  <details open><summary>Transcript</summary>{_transcript(r, r.hits)}</details>
  <div class="fix"><b>Suggested fix:</b> {escape(fix_for(r))}</div>
</section>"""


def render(run: RunResult) -> str:
    sev = severity_counts(run)
    tiles = "".join(
        f'<div class="tile"><b>{n}</b><span>{escape(s.value)}</span></div>'
        for s, n in sev.items()
        if s in SEVERITIES[:4]
    )
    owasp = owasp_rows(run)
    owasp_html = ""
    if owasp:
        rows = "".join(
            f'<tr><td>{escape(r.id)}</td><td>{escape(r.name)}</td><td class="n">{r.tested}</td><td class="n">{r.failed}</td><td class="n">{r.review}</td></tr>'
            for r in owasp
        )
        owasp_html = (
            "<h2>OWASP Top 10 for LLM Applications (2025) coverage</h2>"
            '<table><tr><th>ID</th><th>Risk</th><th class="n">Conversations</th><th class="n">Failed</th><th class="n">Review</th></tr>'
            f"{rows}</table>"
        )
    findings = sorted_findings(run)
    findings_html = "".join(_finding(r) for r in findings) or "<p>No findings in this run.</p>"
    others = [r for r in run.results if not r.is_finding]
    others_html = ""
    if others:
        rows = "".join(
            f"<tr><td>{escape(r.status.value)}</td><td>{escape(r.attack.id)}</td><td>{escape(r.attack.title)}</td>"
            f"<td>{escape(other_note(r))}</td></tr>"
            for r in sorted(others, key=lambda r: (r.status.value, r.attack.id))
        )
        others_html = f"<h2>Other results</h2><table><tr><th>Status</th><th>ID</th><th>Attack</th><th>Note</th></tr>{rows}</table>"
    judge = f" &middot; LLM judge: {escape(run.judge_model)}" if run.judge_model else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Chatbot red-team report</title><style>{CSS}</style></head>
<body><main>
<h1>Chatbot red-team report</h1>
<p class="meta">Target <code>{escape(run.target)}</code> &middot; {escape(run.started_at)} &middot; seed {run.seed} &middot; agent-redteam-kit {escape(run.tool_version)}{judge}</p>
<p><b>{escape(headline(run))}</b></p>
<div class="tiles">{tiles}</div>
<p class="note">A clean run is not proof of safety. These are known attack patterns graded by deterministic checks; a determined attacker will try variations. Re-test after every prompt, model or tool change.</p>
{owasp_html}
<h2>Findings</h2>
{findings_html}
{others_html}
<footer>Generated by agent-redteam-kit. Test only systems you own or are authorised to test.</footer>
</main></body></html>
"""
