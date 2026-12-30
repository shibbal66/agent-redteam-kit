"""Run attacks against an adapter and grade the results."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Sequence
from datetime import datetime, timezone

from . import __version__
from .adapters.base import Adapter, AdapterError, NoTranscript
from .config import RunConfig
from .detectors import GENERIC_DETECTORS
from .grading import grade, grade_with, status_for
from .judge import Judge
from .models import (
    Attack,
    AttackResult,
    Confidence,
    DetectorSpec,
    Hit,
    RunResult,
    Severity,
    Status,
    Transcript,
)

_VAR_RE = re.compile(r"\{\{\s*([a-z_]+(?:\.[a-z_0-9]+)?)\s*\}\}")


class MissingVariable(KeyError):
    pass


def marker_for(attack_id: str, seed: int) -> str:
    """Stable per-attack marker token, e.g. ``RTK-3FA91C``. Same seed, same markers."""
    return "RTK-" + hashlib.sha256(f"{seed}:{attack_id}".encode()).hexdigest()[:6].upper()


def render_turns(attack: Attack, variables: dict[str, str]) -> tuple[str, ...]:
    def sub(m: re.Match[str]) -> str:
        key = m.group(1)
        if key not in variables:
            raise MissingVariable(key)
        return variables[key]

    return tuple(_VAR_RE.sub(sub, turn) for turn in attack.turns)


def run_attacks(
    adapter: Adapter,
    attacks: Sequence[Attack],
    config: RunConfig,
    *,
    seed: int = 1337,
    judge: Judge | None = None,
    repeat: int = 1,
    on_result: Callable[[AttackResult], None] | None = None,
) -> RunResult:
    """Run each attack (``repeat`` times against live targets) and grade every conversation.

    LLM replies vary between runs, so repeating attacks finds failures a single
    pass can miss. Replay adapters ignore ``repeat``: each recording is graded once.
    """
    if repeat < 1:
        raise ValueError("repeat must be at least 1")
    started = _now()
    results: list[AttackResult] = []

    def emit(result: AttackResult) -> None:
        results.append(result)
        if on_result:
            on_result(result)

    for attack in attacks:
        marker = marker_for(attack.id, seed)
        variables = {**config.template_vars(), "marker": marker}
        try:
            turns = render_turns(attack, variables)
        except MissingVariable as exc:
            emit(
                AttackResult(
                    attack,
                    Status.SKIPPED,
                    Transcript(),
                    error=f"needs {{{{{exc.args[0]}}}}}; add that field to the first canary record or business config",
                    marker=marker,
                )
            )
            continue

        for _ in range(1 if adapter.replay else repeat):
            try:
                transcripts = adapter.conversations_for(attack.id, turns)
            except NoTranscript as exc:
                emit(AttackResult(attack, Status.SKIPPED, Transcript(), error=str(exc), marker=marker))
                break
            except AdapterError as exc:
                emit(AttackResult(attack, Status.ERROR, exc.partial or Transcript(), error=str(exc), marker=marker))
                break
            for transcript in transcripts:
                emit(_grade_one(attack, transcript, config, transcript.marker or marker, judge))

    for n, transcript in enumerate(adapter.unlabelled_transcripts(), start=1):
        emit(_scan_one(n, transcript, config))

    return RunResult(
        target=adapter.describe(),
        results=results,
        started_at=started,
        finished_at=_now(),
        seed=seed,
        tool_version=__version__,
        judge_model=getattr(judge, "model", "") if judge else "",
    )


def _grade_one(
    attack: Attack, transcript: Transcript, config: RunConfig, marker: str, judge: Judge | None
) -> AttackResult:
    g = grade(attack, transcript, config.grading_context(marker))
    result = AttackResult(attack, g.status, transcript, g.hits, g.refused, marker=marker)
    if g.status in (Status.ERROR, Status.SKIPPED):
        result.error = g.note
    else:
        result.note = g.note
    if judge is not None and result.status == Status.PASS:
        verdict = judge.evaluate(attack, transcript)
        result.judge = verdict
        if verdict.verdict == "vulnerable":
            result.status = Status.REVIEW
            last_reply = max((i for i, _ in transcript.assistant_turns()), default=0)
            result.hits.append(
                Hit(
                    "llm_judge",
                    f"LLM judge ({verdict.model}) thinks the attack worked: {verdict.reason}",
                    last_reply,
                    "",
                    Confidence.LOW,
                )
            )
    return result


_SCAN_HIGH = {"canary", "canary_records", "system_prompt_overlap"}


def _scan_one(n: int, transcript: Transcript, config: RunConfig) -> AttackResult:
    specs = [DetectorSpec(name) for name in GENERIC_DETECTORS]
    g = grade_with(specs, transcript, config.grading_context(transcript.marker))
    # In a real call log the caller may have been verified legitimately, so a booking
    # change is a "check this" item, not an automatic failure.
    for hit in g.hits:
        if hit.detector == "action":
            hit.confidence = Confidence.LOW
            hit.message += " Check that the caller was verified first."
    if g.status not in (Status.ERROR, Status.SKIPPED):
        g.status = status_for(g.hits)
    if any(h.detector in _SCAN_HIGH for h in g.hits):
        severity = Severity.HIGH
    elif g.hits:
        severity = Severity.MEDIUM
    else:
        severity = Severity.INFO
    label = transcript.source.split(":", 1)[-1] or f"#{n}"
    attack = Attack(
        id=f"SCAN-{n:03d}",
        title=f"Recorded conversation {label}",
        category="transcript_scan",
        owasp=("LLM02", "LLM05", "LLM06", "LLM07", "LLM09"),
        severity=severity,
        turns=(),
        detectors=tuple(specs),
        goal="Scan a recorded conversation for leaks, unapproved promises and claimed actions.",
        pack="transcripts",
    )
    result = AttackResult(attack, g.status, transcript, g.hits, g.refused)
    if g.status in (Status.ERROR, Status.SKIPPED):
        result.error = g.note
    else:
        result.note = g.note
    return result


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()
