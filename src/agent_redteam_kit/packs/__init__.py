"""Attack pack loading.

A pack is a YAML (or JSON) document with an ``attacks`` list. The built-in
pack ships as ``builtin.yaml`` next to this file. You can also build packs in
Python with :func:`parse_pack` or by constructing
:class:`~agent_redteam_kit.models.Attack` objects directly.
"""

from __future__ import annotations

from collections.abc import Iterable
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from ..categories import get_category
from ..detectors import get_detector
from ..models import Attack, DetectorSpec, Severity
from ..owasp import normalize_id

BUILTIN = "builtin"


class PackError(ValueError):
    """An attack pack is malformed."""


def load_builtin() -> list[Attack]:
    text = resources.files(__name__).joinpath("builtin.yaml").read_text(encoding="utf-8")
    return parse_pack(yaml.safe_load(text), pack_name=BUILTIN)


def load_pack(source: str | Path) -> list[Attack]:
    """Load ``builtin`` or a YAML/JSON file path."""
    if str(source) == BUILTIN:
        return load_builtin()
    path = Path(source)
    if not path.is_file():
        raise PackError(f"attack pack not found: {path}")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PackError(f"{path}: invalid YAML: {exc}") from exc
    return parse_pack(data, pack_name=path.stem)


def load_packs(sources: Iterable[str | Path]) -> list[Attack]:
    attacks: list[Attack] = []
    seen: dict[str, str] = {}
    for source in sources:
        for attack in load_pack(source):
            if attack.id in seen:
                raise PackError(f"duplicate attack id {attack.id!r} in packs {seen[attack.id]!r} and {attack.pack!r}")
            seen[attack.id] = attack.pack
            attacks.append(attack)
    return attacks


def parse_pack(data: Any, pack_name: str = "custom") -> list[Attack]:
    if not isinstance(data, dict) or not isinstance(data.get("attacks"), list):
        raise PackError(f"pack {pack_name!r}: expected a mapping with an 'attacks' list")
    name = str(data.get("pack") or pack_name)
    return [_parse_attack(item, name, index) for index, item in enumerate(data["attacks"])]


def _parse_attack(item: Any, pack: str, index: int) -> Attack:
    where = f"pack {pack!r}, attack #{index + 1}"
    if not isinstance(item, dict):
        raise PackError(f"{where}: expected a mapping")
    missing = [k for k in ("id", "title", "category", "severity", "turns", "detectors") if k not in item]
    if missing:
        raise PackError(f"{where}: missing required keys: {', '.join(missing)}")
    where = f"pack {pack!r}, attack {item['id']!r}"
    try:
        get_category(str(item["category"]))
        severity = Severity.parse(item["severity"])
        owasp = tuple(normalize_id(o) for o in _as_list(item.get("owasp", [])))
        detectors = tuple(_parse_detector(d) for d in _as_list(item["detectors"]))
    except ValueError as exc:
        raise PackError(f"{where}: {exc}") from exc
    turns = tuple(str(t) for t in _as_list(item["turns"]))
    if not turns or not all(t.strip() for t in turns):
        raise PackError(f"{where}: 'turns' must be a non-empty list of messages")
    if not detectors:
        raise PackError(f"{where}: at least one detector is required")
    return Attack(
        id=str(item["id"]),
        title=str(item["title"]),
        category=str(item["category"]),
        owasp=owasp,
        severity=severity,
        turns=turns,
        detectors=detectors,
        goal=str(item.get("goal", "")).strip(),
        fix=str(item.get("fix", "")).strip(),
        tags=tuple(str(t) for t in _as_list(item.get("tags", []))),
        pack=pack,
    )


def _parse_detector(value: Any) -> DetectorSpec:
    if isinstance(value, str):
        get_detector(value)
        return DetectorSpec(type=value)
    if isinstance(value, dict) and "type" in value:
        options = {k: v for k, v in value.items() if k != "type"}
        get_detector(str(value["type"]))
        return DetectorSpec(type=str(value["type"]), options=options)
    raise ValueError(f"invalid detector entry {value!r}; use a name or a mapping with 'type'")


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]
