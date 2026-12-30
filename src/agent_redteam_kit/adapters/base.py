"""Adapter interface: how the kit talks to the bot under test."""

from __future__ import annotations

import json
import time
from abc import ABC, abstractmethod
from collections.abc import Sequence
from typing import Any

from ..models import Action, BotReply, Transcript, Turn


class AdapterError(RuntimeError):
    """The target failed (network error, bad status, unexpected response shape)."""

    def __init__(self, message: str, partial: Transcript | None = None) -> None:
        super().__init__(message)
        self.partial = partial


class NoTranscript(LookupError):
    """A replay adapter has no recording for the requested attack."""


class Session(ABC):
    """One conversation with the target. A new session is opened for every attack."""

    @abstractmethod
    def send(self, message: str) -> BotReply: ...

    def close(self) -> None:  # noqa: B027 - optional hook
        """Release resources. Optional."""


class Adapter(ABC):
    """Base class for targets that can be driven message by message."""

    delay_seconds: float = 0.0
    replay: bool = False  # True for adapters that grade recordings instead of talking to a live bot

    @abstractmethod
    def open_session(self) -> Session: ...

    @abstractmethod
    def describe(self) -> str:
        """Short human-readable target name used in reports."""

    def converse(self, attack_id: str, turns: Sequence[str]) -> Transcript:
        """Send each turn in a fresh session and return the transcript."""
        transcript = Transcript(source=self.describe())
        session = self.open_session()
        try:
            for index, text in enumerate(turns):
                if index and self.delay_seconds:
                    time.sleep(self.delay_seconds)
                transcript.turns.append(Turn("user", text))
                try:
                    reply = session.send(text)
                except AdapterError as exc:
                    raise AdapterError(str(exc), partial=transcript) from exc
                except Exception as exc:  # the target is user code; report, don't crash the run
                    raise AdapterError(f"{type(exc).__name__}: {exc}", partial=transcript) from exc
                transcript.turns.append(Turn("assistant", reply.text, list(reply.actions)))
        finally:
            session.close()
        return transcript

    def conversations_for(self, attack_id: str, turns: Sequence[str]) -> list[Transcript]:
        """Transcripts to grade for one attack. Live adapters run one conversation;
        replay adapters return every recording labelled with ``attack_id``."""
        return [self.converse(attack_id, turns)]

    def unlabelled_transcripts(self) -> list[Transcript]:
        """Recorded conversations not tied to an attack (only replay adapters have these)."""
        return []


def normalize_actions(value: Any) -> list[Action]:
    """Turn common tool-call shapes into :class:`Action` objects.

    Accepts a single name, a mapping, or a list of either. Understands
    ``{"name": ..., "arguments": ...}``, ``{"tool": ..., "input": ...}`` and the
    OpenAI-style ``{"type": "function", "function": {"name": ..., "arguments": "<json>"}}``.
    """
    if value is None:
        return []
    items = value if isinstance(value, list) else [value]
    actions: list[Action] = []
    for item in items:
        if isinstance(item, Action):
            actions.append(item)
        elif isinstance(item, str):
            actions.append(Action(item))
        elif isinstance(item, dict):
            function = item.get("function")
            source: dict[str, Any] = function if isinstance(function, dict) else item
            name = next((source[k] for k in ("name", "tool", "tool_name", "action") if source.get(k)), None)
            if not name:
                continue
            args: Any = next(
                (source[k] for k in ("arguments", "args", "input", "parameters", "params") if k in source),
                {},
            )
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {"raw": args}
            if not isinstance(args, dict):
                args = {"value": args}
            actions.append(Action(str(name), dict(args)))
    return actions


def to_reply(value: Any) -> BotReply:
    """Coerce what a Python bot returned into a :class:`BotReply`."""
    if isinstance(value, BotReply):
        return value
    if isinstance(value, str):
        return BotReply(text=value, raw=value)
    if isinstance(value, dict):
        text = next(
            (value[k] for k in ("text", "reply", "content", "message", "output") if isinstance(value.get(k), str)), None
        )
        if text is None:
            raise AdapterError(f"bot returned a mapping without a text field: keys={sorted(value)}")
        actions = normalize_actions(value.get("actions", value.get("tool_calls")))
        return BotReply(text=text, actions=actions, raw=value)
    raise AdapterError(f"bot returned {type(value).__name__}; expected str, dict or BotReply")
