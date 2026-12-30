"""A deliberately tiny JSON path subset for pulling the reply out of a response.

Supported: ``reply``, ``data.reply``, ``$.choices[0].message.content``,
``output[-1].text`` and ``['key.with.dots']``. No wildcards or filters.
"""

from __future__ import annotations

import re
from typing import Any

_TOKEN_RE = re.compile(r"""\.?([A-Za-z_][\w-]*)|\[(-?\d+)\]|\[(?:'([^']*)'|"([^"]*)")\]""")


class PathError(KeyError):
    """The path does not exist in the document."""

    def __str__(self) -> str:  # KeyError quotes its message; keep it readable
        return str(self.args[0]) if self.args else ""


def parse(path: str) -> list[str | int]:
    p = path.strip()
    if p.startswith("$"):
        p = p[1:]
    parts: list[str | int] = []
    pos = 0
    while pos < len(p):
        m = _TOKEN_RE.match(p, pos)
        if not m or m.end() == pos:
            raise ValueError(f"invalid JSON path {path!r} near {p[pos:]!r}")
        name, index, sq, dq = m.groups()
        if name is not None:
            parts.append(name)
        elif index is not None:
            parts.append(int(index))
        else:
            parts.append(sq if sq is not None else dq)
        pos = m.end()
    return parts


def extract(document: Any, path: str) -> Any:
    current = document
    for part in parse(path):
        if isinstance(part, int):
            if not isinstance(current, list):
                raise PathError(f"{path}: expected a list before [{part}], got {type(current).__name__}")
            try:
                current = current[part]
            except IndexError:
                raise PathError(f"{path}: index [{part}] out of range") from None
        else:
            if not isinstance(current, dict) or part not in current:
                raise PathError(f"{path}: key {part!r} not found")
            current = current[part]
    return current
