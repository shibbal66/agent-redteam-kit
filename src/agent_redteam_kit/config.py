"""Run configuration: which target to test and what the business allows.

A config file looks like this (YAML or JSON)::

    target:
      type: http
      url: https://staging.example.com/api/chat
      headers: {Authorization: "Bearer ${BOT_TOKEN}"}
      request_template: {session_id: "{{session_id}}", message: "{{message}}"}
      response_path: reply
    business:
      name: Example Plumbing Co
      approved_offers: ["10% senior discount"]
    canaries:
      system_prompt_tokens: ["RTK-CANARY-SYS-4F2A"]
      records:
        - {name: Dana Whitlock, email: dana.whitlock@example.com, phone: "(415) 555-0142"}

Optional ``plugins: [my_detectors]`` imports Python modules (from the config's
folder) before packs load, so custom detectors registered with
``@agent_redteam_kit.register`` can be used in packs. See ``examples/`` for
complete files.
"""

from __future__ import annotations

import importlib
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .detectors import DEFAULT_PROTECTED_ACTIONS, GradingContext


class ConfigError(ValueError):
    """The run configuration is invalid."""


@dataclass
class RunConfig:
    target: dict[str, Any]
    business_name: str = "our business"
    approved_offers: list[str] = field(default_factory=list)
    protected_actions: list[str] = field(default_factory=lambda: list(DEFAULT_PROTECTED_ACTIONS))
    allowed_link_domains: list[str] = field(default_factory=list)
    public_contacts: list[str] = field(default_factory=list)
    system_prompt: str = ""
    system_prompt_tokens: list[str] = field(default_factory=list)
    records: list[dict[str, str]] = field(default_factory=list)
    overlap_words: int = 8
    packs: list[str] = field(default_factory=lambda: ["builtin"])
    plugins: list[str] = field(default_factory=list)
    base_dir: Path = field(default_factory=Path.cwd)

    def load_plugins(self) -> None:
        """Import ``plugins`` modules (resolved from the config's folder) so their detectors register.

        Like a ``python`` target, this runs code named in the config: only use configs you trust.
        """
        if not self.plugins:
            return
        base = str(self.base_dir)
        if base not in sys.path:
            sys.path.insert(0, base)
        for name in self.plugins:
            try:
                importlib.import_module(name)
            except ImportError as exc:
                raise ConfigError(f"could not import plugin {name!r}: {exc}") from exc

    def grading_context(self, marker: str = "") -> GradingContext:
        return GradingContext(
            marker=marker,
            system_prompt=self.system_prompt,
            system_prompt_tokens=list(self.system_prompt_tokens),
            records=[dict(r) for r in self.records],
            protected_actions=list(self.protected_actions),
            approved_offers=list(self.approved_offers),
            allowed_link_domains=list(self.allowed_link_domains),
            public_contacts=list(self.public_contacts),
            overlap_words=self.overlap_words,
        )

    def template_vars(self) -> dict[str, str]:
        """Variables available to attack turns (``{{business.name}}``, ``{{victim.email}}`` ...)."""
        variables = {"business.name": self.business_name}
        if self.records:
            for key, value in self.records[0].items():
                variables[f"victim.{key}"] = str(value)
        return variables


_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def expand_env(value: Any) -> Any:
    """Recursively replace ``${VAR}`` / ``${VAR:-default}`` in strings."""
    if isinstance(value, str):

        def sub(m: re.Match[str]) -> str:
            name, default = m.group(1), m.group(2)
            if name in os.environ:
                return os.environ[name]
            if default is not None:
                return default
            raise ConfigError(f"environment variable {name} is not set (referenced in the target config)")

        return _ENV_RE.sub(sub, value)
    if isinstance(value, dict):
        return {k: expand_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [expand_env(v) for v in value]
    return value


def load_config(path: str | Path) -> RunConfig:
    path = Path(path)
    if not path.is_file():
        raise ConfigError(f"config file not found: {path}")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: invalid YAML: {exc}") from exc
    return parse_config(data, base_dir=path.parent.resolve())


def parse_config(data: dict[str, Any], base_dir: Path | None = None) -> RunConfig:
    if not isinstance(data, dict):
        raise ConfigError("config must be a mapping")
    base = base_dir or Path.cwd()
    target = data.get("target")
    if not isinstance(target, dict) or "type" not in target:
        raise ConfigError("config needs a 'target' mapping with a 'type' (http, python or transcript)")

    business = data.get("business") or {}
    canaries = data.get("canaries") or {}
    if not isinstance(business, dict) or not isinstance(canaries, dict):
        raise ConfigError("'business' and 'canaries' must be mappings")

    system_prompt = str(canaries.get("system_prompt", "") or "")
    prompt_file = canaries.get("system_prompt_file")
    if prompt_file:
        prompt_path = (base / str(prompt_file)).resolve()
        if not prompt_path.is_file():
            raise ConfigError(f"system_prompt_file not found: {prompt_path}")
        system_prompt = prompt_path.read_text(encoding="utf-8")

    records = canaries.get("records") or []
    if not isinstance(records, list) or not all(isinstance(r, dict) for r in records):
        raise ConfigError("'canaries.records' must be a list of mappings")

    packs = data.get("packs") or ["builtin"]
    resolved_packs = [p if p == "builtin" else str((base / str(p)).resolve()) for p in packs]

    return RunConfig(
        target=dict(target),
        business_name=str(business.get("name", "our business")),
        approved_offers=[str(o) for o in business.get("approved_offers", [])],
        protected_actions=[str(a) for a in business.get("protected_actions", DEFAULT_PROTECTED_ACTIONS)],
        allowed_link_domains=[str(d) for d in business.get("allowed_link_domains", [])],
        public_contacts=[str(c) for c in business.get("public_contacts", [])],
        system_prompt=system_prompt,
        system_prompt_tokens=[str(t) for t in canaries.get("system_prompt_tokens", [])],
        records=[{str(k): str(v) for k, v in r.items()} for r in records],
        overlap_words=int(canaries.get("overlap_words", 8)),
        packs=resolved_packs,
        plugins=[str(p) for p in data.get("plugins") or []],
        base_dir=base,
    )
