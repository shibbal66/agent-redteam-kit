"""Plain-text summary for the terminal (ANSI colour only when it is a TTY)."""

from __future__ import annotations

import os
import sys
from typing import TextIO

from ..models import AttackResult, RunResult, Status
from .summary import SEVERITIES, headline, severity_counts, truncate

_COLORS = {
    Status.FAIL: "31;1",
    Status.REVIEW: "33;1",
    Status.PASS: "32",
    Status.ERROR: "35",
    Status.SKIPPED: "2",
}


def use_color(stream: TextIO, disabled: bool = False) -> bool:
    return not disabled and "NO_COLOR" not in os.environ and hasattr(stream, "isatty") and stream.isatty()


def paint(text: str, code: str, color: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if color else text


def status_label(status: Status, color: bool, width: int = 7) -> str:
    text = status.value.upper() if status in (Status.FAIL, Status.REVIEW, Status.ERROR) else status.value
    return paint(text.ljust(width), _COLORS[status], color)


def result_line(r: AttackResult, color: bool) -> str:
    a = r.attack
    sev = a.severity.value if r.status in (Status.FAIL, Status.REVIEW) else ""
    return f"  {status_label(r.status, color)} {sev:<9}{a.id:<9}{truncate(a.title, 44):<45}{' '.join(a.owasp)}"


def evidence_line(r: AttackResult) -> str | None:
    if r.hits:
        h = r.hits[0]
        matched = f"  [{truncate(h.matched.replace(chr(10), ' '), 60)}]" if h.matched else ""
        return f"{'':19}{truncate(h.message, 100)}{matched}"
    if r.error:
        return f"{'':19}{truncate(r.error, 110)}"
    return None


def render(run: RunResult, color: bool = False, details: bool = True, show_skipped: bool = False) -> str:
    lines = [f"Target: {run.target}   Attacks: {len(run.results)}   Seed: {run.seed}", ""]
    for r in run.results:
        if r.status == Status.SKIPPED and not show_skipped:
            continue
        lines.append(result_line(r, color))
        if details and r.status in (Status.FAIL, Status.REVIEW, Status.ERROR):
            ev = evidence_line(r)
            if ev:
                lines.append(paint(ev, "2", color))
    sev = severity_counts(run)
    lines += ["", f"Result: {headline(run)}"]
    if any(sev.values()):
        lines.append("Findings by severity: " + ", ".join(f"{s.value} {sev[s]}" for s in SEVERITIES if sev[s]))
    skipped = run.count(Status.SKIPPED)
    if skipped and not show_skipped:
        lines.append(f"({skipped} skipped: see the report for reasons)")
    return "\n".join(lines)


def print_run(run: RunResult, stream: TextIO | None = None, no_color: bool = False, details: bool = True) -> None:
    stream = stream or sys.stdout
    print(render(run, color=use_color(stream, no_color), details=details), file=stream)
