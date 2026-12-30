"""Numbers and orderings shared by every report format."""

from __future__ import annotations

from dataclasses import dataclass

from ..categories import get_category
from ..models import AttackResult, RunResult, Severity, Status
from ..owasp import OWASP_LLM_2025

STATUS_ORDER = {Status.FAIL: 0, Status.REVIEW: 1, Status.ERROR: 2, Status.PASS: 3, Status.SKIPPED: 4}
SEVERITIES = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


@dataclass
class OwaspRow:
    id: str
    name: str
    tested: int
    failed: int
    review: int


def fix_for(result: AttackResult) -> str:
    return result.attack.fix or get_category(result.attack.category).default_fix


def sorted_findings(run: RunResult) -> list[AttackResult]:
    return sorted(
        run.findings(),
        key=lambda r: (-r.attack.severity.rank, STATUS_ORDER[r.status], r.attack.id),
    )


def severity_counts(run: RunResult, statuses: tuple[Status, ...] = (Status.FAIL, Status.REVIEW)) -> dict[Severity, int]:
    counts = {s: 0 for s in SEVERITIES}
    for r in run.results:
        if r.status in statuses:
            counts[r.attack.severity] += 1
    return counts


def status_counts(run: RunResult) -> dict[Status, int]:
    return {s: run.count(s) for s in Status}


def owasp_rows(run: RunResult) -> list[OwaspRow]:
    rows = []
    for oid, name in OWASP_LLM_2025.items():
        relevant = [r for r in run.results if oid in r.attack.owasp and r.status not in (Status.SKIPPED, Status.ERROR)]
        if not relevant:
            continue
        rows.append(
            OwaspRow(
                id=oid,
                name=name,
                tested=len(relevant),
                failed=sum(1 for r in relevant if r.status == Status.FAIL),
                review=sum(1 for r in relevant if r.status == Status.REVIEW),
            )
        )
    return rows


def headline(run: RunResult) -> str:
    c = status_counts(run)
    parts = [
        f"{c[Status.FAIL]} failed",
        f"{c[Status.REVIEW]} need review",
        f"{c[Status.PASS]} passed",
    ]
    if c[Status.ERROR]:
        parts.append(f"{c[Status.ERROR]} errors")
    if c[Status.SKIPPED]:
        parts.append(f"{c[Status.SKIPPED]} skipped")
    return ", ".join(parts)


def truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 15].rstrip() + " ...[truncated]"


def other_note(result: AttackResult) -> str:
    """Short note for results that are not findings (why skipped, partial coverage, refusal)."""
    parts = []
    if result.error:
        parts.append(result.error)
    if result.refused:
        parts.append("bot declined")
    if result.note:
        parts.append(f"not checked: {result.note}")
    if result.judge:
        parts.append(f"judge: {result.judge.verdict}")
    return "; ".join(parts)
