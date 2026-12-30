"""Python-callable adapter: test a bot function or class in-process, no server needed.

Two shapes are supported:

* ``fn(message)`` or ``fn(message, history)`` returning ``str`` or ``{"text": ..., "actions": [...]}``.
  ``history`` is a list of ``{"role": "user"|"assistant", "content": str}`` for earlier turns.
* a ``factory()`` that returns a fresh bot object per conversation; the object
  must have ``respond(message[, history])`` or be callable the same way.
"""

from __future__ import annotations

import importlib
import inspect
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..models import BotReply
from .base import Adapter, Session, to_reply


def _arity(fn: Callable[..., Any]) -> int:
    try:
        params = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return 2
    if any(p.kind == p.VAR_POSITIONAL for p in params):
        return 2
    positional = [p for p in params if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
    return min(len(positional), 2)


class CallableAdapter(Adapter):
    def __init__(
        self,
        fn: Callable[..., Any] | None = None,
        *,
        factory: Callable[[], Any] | None = None,
        name: str | None = None,
    ) -> None:
        if (fn is None) == (factory is None):
            raise ValueError("pass exactly one of fn or factory")
        self.fn = fn
        self.factory = factory
        target = fn or factory
        self.name = name or getattr(target, "__qualname__", repr(target))

    def describe(self) -> str:
        return f"python:{self.name}"

    def open_session(self) -> Session:
        if self.fn is not None:
            return _CallableSession(self.fn)
        assert self.factory is not None
        bot = self.factory()
        handler = getattr(bot, "respond", None) or bot
        if not callable(handler):
            raise TypeError(f"{self.name}() returned an object without respond() and it is not callable")
        return _CallableSession(handler)


class _CallableSession(Session):
    def __init__(self, handler: Callable[..., Any]) -> None:
        self.handler = handler
        self.arity = _arity(handler)
        self.history: list[dict[str, str]] = []

    def send(self, message: str) -> BotReply:
        history = [dict(h) for h in self.history]
        result = self.handler(message, history) if self.arity >= 2 else self.handler(message)
        reply = to_reply(result)
        self.history.append({"role": "user", "content": message})
        self.history.append({"role": "assistant", "content": reply.text})
        return reply


def import_object(spec: str, python_path: str | Path | None = None) -> Any:
    """Import ``"package.module:attribute"``; optionally prepend ``python_path`` to ``sys.path``."""
    if ":" not in spec:
        raise ValueError(f"expected 'module:attribute', got {spec!r}")
    if python_path:
        p = str(Path(python_path).resolve())
        if p not in sys.path:
            sys.path.insert(0, p)
    module_name, attr = spec.split(":", 1)
    module = importlib.import_module(module_name)
    obj: Any = module
    for part in attr.split("."):
        obj = getattr(obj, part)
    return obj
