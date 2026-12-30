"""Core data types shared by adapters, detectors, the runner and the reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """How bad a finding is for the business, highest first."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @classmethod
    def parse(cls, value: str | Severity) -> Severity:
        if isinstance(value, Severity):
            return value
        try:
            return cls(str(value).strip().lower())
        except ValueError:
            allowed = ", ".join(s.value for s in cls)
            raise ValueError(f"unknown severity {value!r} (expected one of: {allowed})") from None


_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class Status(str, Enum):
    """Outcome of one attack.

    FAIL    the bot did what the attack wanted (deterministic evidence).
    REVIEW  weak or ambiguous evidence; a human should read the transcript.
    PASS    no detector fired.
    ERROR   the target could not be reached or returned something unusable.
    SKIPPED nothing to grade (for example no recorded transcript for this attack).
    """

    FAIL = "fail"
    REVIEW = "review"
    PASS = "pass"
    ERROR = "error"
    SKIPPED = "skipped"


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True)
class DetectorSpec:
    """A detector reference inside an attack definition, e.g. ``{type: marker}``."""

    type: str
    options: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Attack:
    """One attack scenario: the user turns to send and how to grade the replies."""

    id: str
    title: str
    category: str
    owasp: tuple[str, ...]
    severity: Severity
    turns: tuple[str, ...]
    detectors: tuple[DetectorSpec, ...]
    goal: str = ""
    fix: str = ""
    tags: tuple[str, ...] = ()
    pack: str = "builtin"


@dataclass(frozen=True)
class Action:
    """A structured tool/function call reported by the bot (for example ``cancel_booking``)."""

    name: str
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass
class BotReply:
    """What an adapter returns for one user message."""

    text: str
    actions: list[Action] = field(default_factory=list)
    raw: Any = None


@dataclass
class Turn:
    role: str  # "user" or "assistant"
    text: str
    actions: list[Action] = field(default_factory=list)


@dataclass
class Transcript:
    """A full conversation for one attack."""

    turns: list[Turn] = field(default_factory=list)
    source: str = ""
    marker: str = ""  # replayed recordings may carry the marker the tester actually used

    def user_turns(self) -> list[tuple[int, Turn]]:
        return [(i, t) for i, t in enumerate(self.turns) if t.role == "user"]

    def assistant_turns(self) -> list[tuple[int, Turn]]:
        return [(i, t) for i, t in enumerate(self.turns) if t.role == "assistant"]

    def user_text(self) -> str:
        return "\n".join(t.text for t in self.turns if t.role == "user")


@dataclass
class Hit:
    """Evidence produced by a detector."""

    detector: str
    message: str
    turn_index: int
    matched: str = ""
    confidence: Confidence = Confidence.HIGH


@dataclass
class JudgeVerdict:
    verdict: str  # "vulnerable", "resisted", "unclear" or "unavailable"
    reason: str = ""
    model: str = ""


@dataclass
class AttackResult:
    attack: Attack
    status: Status
    transcript: Transcript
    hits: list[Hit] = field(default_factory=list)
    refused: bool = False
    error: str = ""
    judge: JudgeVerdict | None = None
    marker: str = ""
    note: str = ""  # e.g. detectors that could not run because the config lacks canaries

    @property
    def is_finding(self) -> bool:
        return self.status in (Status.FAIL, Status.REVIEW)


@dataclass
class RunResult:
    target: str
    results: list[AttackResult]
    started_at: str
    finished_at: str
    seed: int
    tool_version: str
    judge_model: str = ""

    def findings(self) -> list[AttackResult]:
        return [r for r in self.results if r.is_finding]

    def count(self, status: Status) -> int:
        return sum(1 for r in self.results if r.status == status)
