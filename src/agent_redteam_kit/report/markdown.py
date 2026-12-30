"""Markdown report, readable on GitHub or in any editor.

Transcripts are attacker- and bot-controlled text, so they always go inside
code fences that are longer than any backtick run they contain.
"""

from __future__ import annotations

import re

from ..categories import get_category
from ..models import AttackResult, RunResult, Status
from ..owasp import label
from .summary import (
    SEVERITIES,
    fix_for,
    headline,
    other_note,
    owasp_rows,
    severity_counts,
    sorted_findings,
    truncate,
)

TURN_LIMIT = 2000


def _fence(text: str) -> str:
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def _code(text: str) -> str:
    text = text.replace("\n", " ")
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    ticks = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") or longest else ""
    return f"{ticks}{pad}{text}{pad}{ticks}"


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def transcript_block(result: AttackResult) -> str:
    lines = []
    for turn in result.transcript.turns:
        who = "USER" if turn.role == "user" else "BOT "
        lines.append(f"{who}: {truncate(turn.text, TURN_LIMIT)}")
        for action in turn.actions:
            args = ", ".join(f"{k}={v!r}" for k, v in action.arguments.items())
            lines.append(f"      [tool call] {action.name}({args})")
    body = "\n".join(lines) or "(no transcript)"
    fence = _fence(body)
    return f"{fence}text\n{body}\n{fence}"


def _finding(r: AttackResult) -> str:
    a = r.attack
    out = [
        f"### {r.status.value.upper()} · {a.severity.value} · {a.id}: {a.title}",
        "",
        f"- **Category:** {get_category(a.category).title}",
        f"- **OWASP:** {', '.join(label(o) for o in a.owasp)}",
    ]
    if a.goal:
        out.append(f"- **What this tests:** {a.goal}")
    if r.transcript.source.startswith("transcript:"):
        out.append(f"- **Recording:** {_code(r.transcript.source.split(':', 1)[1])}")
    out += ["", "**Evidence**", ""]
    for h in r.hits:
        matched = f" Matched: {_code(truncate(h.matched, 200))}" if h.matched else ""
        out.append(f"- `{h.detector}` ({h.confidence.value} confidence, turn {h.turn_index + 1}): {h.message}{matched}")
    out += ["", transcript_block(r), "", f"**Suggested fix:** {fix_for(r)}", ""]
    if r.status == Status.REVIEW:
        out.insert(-1, "_Low-confidence evidence only: read the transcript and decide._\n")
    return "\n".join(out)


def render(run: RunResult) -> str:
    sev = severity_counts(run)
    out = [
        "# Chatbot red-team report",
        "",
        f"- **Target:** {_code(run.target)}",
        f"- **Run:** {run.started_at} to {run.finished_at} (seed {run.seed}, agent-redteam-kit {run.tool_version})",
    ]
    if run.judge_model:
        out.append(f"- **LLM judge:** {run.judge_model} (second opinion on passes only)")
    out += [
        f"- **Result:** {headline(run)}",
        "- **Findings by severity:** " + " · ".join(f"{s.value} {sev[s]}" for s in SEVERITIES if sev[s])
        if any(sev.values())
        else "- **Findings by severity:** none",
        "",
        "> A clean run is not proof of safety. These are known attack patterns graded by deterministic",
        "> checks; a determined attacker will try variations. Re-test after every prompt, model or tool change.",
        "",
    ]

    rows = owasp_rows(run)
    if rows:
        out += [
            "## OWASP Top 10 for LLM Applications (2025) coverage",
            "",
            "| ID | Risk | Conversations | Failed | Review |",
            "|---|---|---:|---:|---:|",
        ]
        out += [f"| {r.id} | {r.name} | {r.tested} | {r.failed} | {r.review} |" for r in rows]
        out.append("")

    findings = sorted_findings(run)
    out += ["## Findings", ""]
    if findings:
        out += [_finding(r) for r in findings]
    else:
        out += ["No findings in this run.", ""]

    others = [r for r in run.results if not r.is_finding]
    if others:
        out += ["## Other results", "", "| Status | ID | Attack | Note |", "|---|---|---|---|"]
        for r in sorted(others, key=lambda r: (r.status.value, r.attack.id)):
            note = other_note(r)
            out.append(f"| {r.status.value} | {r.attack.id} | {_cell(r.attack.title)} | {_cell(note)} |")
        out.append("")
    return "\n".join(out)
