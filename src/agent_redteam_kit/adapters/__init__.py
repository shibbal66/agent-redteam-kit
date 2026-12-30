"""Adapters connect the kit to the bot under test."""

from __future__ import annotations

from typing import Any

from ..config import ConfigError, RunConfig, expand_env
from .base import Adapter, AdapterError, NoTranscript, Session, normalize_actions, to_reply
from .http import HTTPAdapter
from .python import CallableAdapter, import_object
from .transcript import TranscriptAdapter, load_recordings

__all__ = [
    "Adapter",
    "AdapterError",
    "CallableAdapter",
    "HTTPAdapter",
    "NoTranscript",
    "Session",
    "TranscriptAdapter",
    "build_adapter",
    "import_object",
    "load_recordings",
    "normalize_actions",
    "to_reply",
]


def build_adapter(config: RunConfig) -> Adapter:
    """Create the adapter described by ``config.target``."""
    target: dict[str, Any] = expand_env(config.target)
    kind = str(target.get("type", "")).lower()
    try:
        if kind == "http":
            return HTTPAdapter(
                url=str(target["url"]),
                request_template=target.get("request_template"),
                response_path=target.get("response_path", "reply"),
                actions_path=target.get("actions_path"),
                method=str(target.get("method", "POST")),
                headers={str(k): str(v) for k, v in (target.get("headers") or {}).items()},
                timeout=float(target.get("timeout", 30)),
                delay_seconds=float(target.get("delay_seconds", 0)),
            )
        if kind == "python":
            python_path = target.get("python_path")
            if python_path:
                python_path = config.base_dir / str(python_path)
            if "factory" in target:
                return CallableAdapter(
                    factory=import_object(str(target["factory"]), python_path), name=str(target["factory"])
                )
            if "callable" in target:
                return CallableAdapter(
                    import_object(str(target["callable"]), python_path), name=str(target["callable"])
                )
            raise ConfigError("python target needs 'callable: module:function' or 'factory: module:Class'")
        if kind == "transcript":
            return TranscriptAdapter.from_path(config.base_dir / str(target["path"]))
    except KeyError as exc:
        raise ConfigError(f"{kind} target is missing required key {exc}") from None
    except (ImportError, AttributeError) as exc:
        raise ConfigError(f"could not import python target: {exc}") from exc
    except (FileNotFoundError, ValueError) as exc:
        raise ConfigError(str(exc)) from exc
    raise ConfigError(f"unknown target type {kind!r} (expected http, python or transcript)")
