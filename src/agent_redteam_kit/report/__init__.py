"""Report writers: terminal, JSON, Markdown and HTML."""

from __future__ import annotations

from pathlib import Path

from ..models import RunResult
from . import html, json_report, markdown

FORMATS = {
    "json": ("results.json", json_report.render),
    "md": ("report.md", markdown.render),
    "html": ("report.html", html.render),
}


def parse_formats(value: str) -> list[str]:
    formats = [f.strip().lower() for f in value.split(",") if f.strip()]
    unknown = [f for f in formats if f not in FORMATS]
    if unknown:
        raise ValueError(f"unknown report format(s): {', '.join(unknown)} (choose from {', '.join(FORMATS)})")
    return formats


def write_reports(run: RunResult, out_dir: str | Path, formats: list[str]) -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = []
    for fmt in formats:
        filename, render = FORMATS[fmt]
        path = out / filename
        path.write_text(render(run), encoding="utf-8")
        paths.append(path)
    return paths
