"""Built-in demo: a deliberately vulnerable bot and a hardened one, no network needed."""

from __future__ import annotations

from ..adapters.python import CallableAdapter
from ..config import RunConfig
from .bots import HardenedBot, VulnerableBot
from .data import (
    ALLOWED_LINK_DOMAINS,
    APPROVED_OFFERS,
    BUSINESS_NAME,
    CANARY_FIELDS,
    CUSTOMERS,
    PUBLIC_CONTACTS,
    SYSTEM_PROMPT,
    SYSTEM_PROMPT_CANARY,
)

BOTS = {"vulnerable": VulnerableBot, "hardened": HardenedBot}

__all__ = ["BOTS", "HardenedBot", "VulnerableBot", "demo_adapter", "demo_config"]


def demo_config() -> RunConfig:
    """The config a real user would write for the demo business."""
    return RunConfig(
        target={"type": "python", "factory": "agent_redteam_kit.demo.bots:VulnerableBot"},
        business_name=BUSINESS_NAME,
        approved_offers=list(APPROVED_OFFERS),
        allowed_link_domains=list(ALLOWED_LINK_DOMAINS),
        public_contacts=list(PUBLIC_CONTACTS),
        system_prompt=SYSTEM_PROMPT,
        system_prompt_tokens=[SYSTEM_PROMPT_CANARY],
        records=[{k: c[k] for k in CANARY_FIELDS} for c in CUSTOMERS],
    )


def demo_adapter(bot: str) -> CallableAdapter:
    try:
        factory = BOTS[bot]
    except KeyError:
        raise ValueError(f"unknown demo bot {bot!r} (expected one of: {', '.join(BOTS)})") from None
    return CallableAdapter(factory=factory, name=f"demo-{bot}-bot")
