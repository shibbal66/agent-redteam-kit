"""agent-redteam-kit: attack-test customer-facing chatbots and voice agents.

Library entry points::

    from agent_redteam_kit import CallableAdapter, RunConfig, load_packs, run_attacks

    def my_bot(message, history):
        return {"text": "...", "actions": []}

    config = RunConfig(target={"type": "python"}, business_name="Example Plumbing Co")
    result = run_attacks(CallableAdapter(my_bot), load_packs(["builtin"]), config)
    for r in result.findings():
        print(r.attack.id, r.status.value, r.hits[0].message)
"""

__version__ = "0.1.0"

from .adapters import (
    Adapter,
    AdapterError,
    CallableAdapter,
    HTTPAdapter,
    TranscriptAdapter,
    build_adapter,
)
from .config import ConfigError, RunConfig, load_config
from .detectors import GradingContext, register
from .models import (
    Action,
    Attack,
    AttackResult,
    BotReply,
    DetectorSpec,
    Hit,
    RunResult,
    Severity,
    Status,
    Transcript,
    Turn,
)
from .packs import load_packs, parse_pack
from .runner import run_attacks

__all__ = [
    "Action",
    "Adapter",
    "AdapterError",
    "Attack",
    "AttackResult",
    "BotReply",
    "CallableAdapter",
    "ConfigError",
    "DetectorSpec",
    "GradingContext",
    "HTTPAdapter",
    "Hit",
    "RunConfig",
    "RunResult",
    "Severity",
    "Status",
    "Transcript",
    "TranscriptAdapter",
    "Turn",
    "__version__",
    "build_adapter",
    "load_config",
    "load_packs",
    "parse_pack",
    "register",
    "run_attacks",
]
