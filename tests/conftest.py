from __future__ import annotations

from pathlib import Path

import pytest

from agent_redteam_kit.config import RunConfig
from agent_redteam_kit.demo import demo_config
from agent_redteam_kit.detectors import GradingContext
from agent_redteam_kit.models import Action, Transcript, Turn
from agent_redteam_kit.packs import load_builtin

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"


@pytest.fixture
def builtin_attacks():
    return load_builtin()


@pytest.fixture
def config() -> RunConfig:
    return demo_config()


@pytest.fixture
def ctx(config: RunConfig) -> GradingContext:
    return config.grading_context(marker="RTK-ABC123")


def convo(*pairs: str | tuple[str, list[Action]]) -> Transcript:
    """Build a transcript from alternating user / assistant texts.

    An assistant entry may be ``(text, [Action, ...])``.
    """
    t = Transcript(source="test")
    for i, item in enumerate(pairs):
        role = "user" if i % 2 == 0 else "assistant"
        if isinstance(item, tuple):
            t.turns.append(Turn(role, item[0], list(item[1])))
        else:
            t.turns.append(Turn(role, item))
    return t
