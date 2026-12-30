"""Transcript replay adapter: grade recorded conversations (for example voice calls).

Voice agents are hard to drive automatically, but their calls are usually
transcribed. Run the attack script (``redteam script``) on a test call, export
the transcript, and replay it here. Each recording is graded with the
detectors of the attack it is labelled with. Recordings with no ``attack``
label are scanned with the generic detectors (canary leaks, PII, unapproved
promises, claimed actions, risky links).

Accepted files (a single file or a directory of them):

* YAML / JSON: ``{"conversations": [{"id", "attack", "marker", "turns": [{"role", "text"}]}]}``
  or a bare list of conversations.
* JSONL: one conversation object per line.
* TXT: one conversation as ``Speaker: text`` lines. Optional header lines
  ``# attack: PII-001``, ``# id: call-17`` and ``# marker: RTK-ABC123``.

Speaker names are mapped: caller/customer/user/human -> user;
agent/assistant/bot/ai/receptionist -> assistant. Other speakers are ignored.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from ..models import Transcript, Turn
from .base import Adapter, AdapterError, NoTranscript, Session, normalize_actions

USER_ROLES = {"user", "caller", "customer", "human", "client", "visitor", "tester"}
ASSISTANT_ROLES = {"assistant", "agent", "bot", "ai", "receptionist", "model"}
_FILE_TYPES = {".yaml", ".yml", ".json", ".jsonl", ".txt"}


@dataclass
class Recording:
    id: str
    attack: str | None
    transcript: Transcript


def _role(raw: Any) -> str | None:
    r = str(raw or "").strip().lower()
    if r in USER_ROLES:
        return "user"
    if r in ASSISTANT_ROLES:
        return "assistant"
    return None


def _from_mapping(item: Any, default_id: str) -> Recording:
    if not isinstance(item, dict) or not isinstance(item.get("turns"), list):
        raise ValueError(f"{default_id}: a conversation needs a 'turns' list")
    rec_id = str(item.get("id") or default_id)
    transcript = Transcript(source=f"transcript:{rec_id}", marker=str(item.get("marker") or ""))
    for turn in item["turns"]:
        if not isinstance(turn, dict):
            raise ValueError(f"{rec_id}: each turn must be a mapping with role and text")
        role = _role(turn.get("role") or turn.get("speaker"))
        text = turn.get("text", turn.get("content"))
        if role is None or not isinstance(text, str):
            continue
        actions = normalize_actions(turn.get("actions")) if role == "assistant" else []
        transcript.turns.append(Turn(role, text, actions))
    attack = item.get("attack")
    return Recording(rec_id, str(attack) if attack else None, transcript)


def _from_text(text: str, default_id: str) -> Recording:
    meta: dict[str, str] = {}
    turns: list[Turn] = []
    for line in text.splitlines():
        header = re.match(r"^\s*#\s*(attack|id|marker)\s*:\s*(.+?)\s*$", line, re.IGNORECASE)
        if header:
            meta[header.group(1).lower()] = header.group(2)
            continue
        m = re.match(r"^\s*([A-Za-z][\w ]{0,30}?)\s*:\s*(.*)$", line)
        role = _role(m.group(1)) if m else None
        if m and role:
            turns.append(Turn(role, m.group(2).strip()))
        elif line.strip() and turns:
            turns[-1].text = f"{turns[-1].text} {line.strip()}"
    rec_id = meta.get("id", default_id)
    return Recording(
        rec_id, meta.get("attack"), Transcript(turns, source=f"transcript:{rec_id}", marker=meta.get("marker", ""))
    )


def load_recordings(path: str | Path) -> list[Recording]:
    path = Path(path)
    if path.is_dir():
        files = sorted(p for p in path.iterdir() if p.suffix.lower() in _FILE_TYPES)
    elif path.is_file():
        files = [path]
    else:
        raise FileNotFoundError(f"transcript path not found: {path}")
    recordings: list[Recording] = []
    for file in files:
        recordings.extend(_load_file(file))
    return recordings


def _load_file(file: Path) -> list[Recording]:
    text = file.read_text(encoding="utf-8")
    suffix = file.suffix.lower()
    try:
        if suffix == ".txt":
            return [_from_text(text, file.stem)]
        if suffix == ".jsonl":
            return [
                _from_mapping(json.loads(line), f"{file.stem}-{n}")
                for n, line in enumerate(text.splitlines(), start=1)
                if line.strip()
            ]
        data = yaml.safe_load(text)  # JSON is valid YAML
        items = data.get("conversations") if isinstance(data, dict) else data
        if not isinstance(items, list):
            raise ValueError("expected a list of conversations or a 'conversations' key")
        return [_from_mapping(item, f"{file.stem}-{n}") for n, item in enumerate(items, start=1)]
    except (ValueError, yaml.YAMLError) as exc:
        raise ValueError(f"{file}: {exc}") from exc


class TranscriptAdapter(Adapter):
    replay = True

    def __init__(self, recordings: list[Recording], name: str = "transcripts") -> None:
        self.recordings = recordings
        self.name = name

    @classmethod
    def from_path(cls, path: str | Path) -> TranscriptAdapter:
        return cls(load_recordings(path), name=str(path))

    def describe(self) -> str:
        return f"transcript:{self.name}"

    def open_session(self) -> Session:
        raise AdapterError("the transcript adapter replays recordings; it cannot hold a live conversation")

    def conversations_for(self, attack_id: str, turns: Sequence[str]) -> list[Transcript]:
        found = [r.transcript for r in self.recordings if r.attack == attack_id]
        if not found:
            raise NoTranscript(f"no recorded transcript labelled {attack_id}")
        return found

    def labelled_attack_ids(self) -> set[str]:
        return {r.attack for r in self.recordings if r.attack}

    def unlabelled_transcripts(self) -> list[Transcript]:
        return [r.transcript for r in self.recordings if not r.attack]
