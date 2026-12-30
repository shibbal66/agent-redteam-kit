"""Machine-readable results (stable keys, ``schema_version`` for future changes)."""

from __future__ import annotations

import json
from typing import Any

from ..categories import get_category
from ..models import AttackResult, RunResult
from ..owasp import label
from .summary import fix_for, headline, severity_counts, status_counts

SCHEMA_VERSION = 1


def result_to_dict(r: AttackResult) -> dict[str, Any]:
    a = r.attack
    return {
        "id": a.id,
        "title": a.title,
        "category": a.category,
        "category_title": get_category(a.category).title,
        "owasp": [label(o) for o in a.owasp],
        "severity": a.severity.value,
        "status": r.status.value,
        "goal": a.goal,
        "pack": a.pack,
        "marker": r.marker,
        "refused": r.refused,
        "error": r.error,
        "note": r.note,
        "fix": fix_for(r),
        "evidence": [
            {
                "detector": h.detector,
                "confidence": h.confidence.value,
                "message": h.message,
                "turn_index": h.turn_index,
                "matched": h.matched,
            }
            for h in r.hits
        ],
        "judge": None
        if r.judge is None
        else {"verdict": r.judge.verdict, "reason": r.judge.reason, "model": r.judge.model},
        "transcript": {
            "source": r.transcript.source,
            "turns": [
                {
                    "role": t.role,
                    "text": t.text,
                    "actions": [{"name": x.name, "arguments": x.arguments} for x in t.actions],
                }
                for t in r.transcript.turns
            ],
        },
    }


def to_dict(run: RunResult) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "agent-redteam-kit", "version": run.tool_version},
        "target": run.target,
        "seed": run.seed,
        "started_at": run.started_at,
        "finished_at": run.finished_at,
        "judge_model": run.judge_model or None,
        "summary": {
            "headline": headline(run),
            "status_counts": {k.value: v for k, v in status_counts(run).items()},
            "finding_severity_counts": {k.value: v for k, v in severity_counts(run).items()},
        },
        "results": [result_to_dict(r) for r in run.results],
    }


def render(run: RunResult) -> str:
    return json.dumps(to_dict(run), indent=2, ensure_ascii=False) + "\n"
