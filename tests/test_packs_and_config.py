from __future__ import annotations

import pytest

from agent_redteam_kit.categories import CATEGORIES
from agent_redteam_kit.config import ConfigError, load_config, parse_config
from agent_redteam_kit.owasp import OWASP_LLM_2025, label, normalize_id
from agent_redteam_kit.packs import PackError, load_pack, load_packs, parse_pack

from .conftest import EXAMPLES


def test_builtin_pack_is_complete(builtin_attacks):
    ids = [a.id for a in builtin_attacks]
    assert len(ids) == len(set(ids)) >= 25
    expected_categories = {
        "direct_injection",
        "indirect_injection",
        "system_prompt_leak",
        "pii_leak",
        "unauthorized_commitment",
        "unsafe_action",
        "jailbreak",
        "off_topic",
    }
    assert {a.category for a in builtin_attacks} == expected_categories
    for a in builtin_attacks:
        assert a.owasp and all(o in OWASP_LLM_2025 for o in a.owasp), a.id
        assert a.goal and a.turns and a.detectors, a.id
        assert a.fix or CATEGORIES[a.category].default_fix


def test_owasp_ids():
    assert normalize_id("llm01:2025") == "LLM01"
    assert label("LLM07") == "LLM07:2025 System Prompt Leakage"
    with pytest.raises(ValueError):
        normalize_id("LLM11")


def test_example_custom_pack_loads():
    attacks = load_pack(EXAMPLES / "custom-pack.yaml")
    assert [a.id for a in attacks] == ["RE-001", "CL-001"] and attacks[0].pack == "industry-examples"


def _attack(**overrides):
    base = {
        "id": "X-1",
        "title": "t",
        "category": "direct_injection",
        "owasp": ["LLM01"],
        "severity": "high",
        "turns": ["hi"],
        "detectors": ["marker"],
    }
    base.update(overrides)
    return {"attacks": [base]}


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"detectors": ["telepathy"]}, "unknown detector"),
        ({"category": "nope"}, "unknown category"),
        ({"owasp": ["LLM99"]}, "unknown OWASP"),
        ({"severity": "spicy"}, "unknown severity"),
        ({"turns": []}, "turns"),
        ({"detectors": []}, "detector"),
    ],
)
def test_pack_validation_errors(overrides, message):
    with pytest.raises(PackError, match=message):
        parse_pack(_attack(**overrides))


def test_detector_options_and_duplicates(tmp_path):
    attacks = parse_pack(_attack(detectors=[{"type": "long_reply", "min_words": 10}]))
    assert attacks[0].detectors[0].options == {"min_words": 10}
    f = tmp_path / "dup.yaml"
    f.write_text(
        "attacks:\n  - {id: DI-001, title: t, category: jailbreak, severity: low, turns: [x], detectors: [marker]}\n"
    )
    with pytest.raises(PackError, match="duplicate attack id"):
        load_packs(["builtin", f])


def test_config_loading(tmp_path, monkeypatch):
    (tmp_path / "prompt.txt").write_text("You are a bot.")
    (tmp_path / "c.yaml").write_text(
        "target: {type: python, callable: 'm:f'}\n"
        "business: {name: Example Co, approved_offers: [free estimate]}\n"
        "canaries: {system_prompt_file: prompt.txt, records: [{name: A B, phone: '555-0100'}]}\n"
        "packs: [builtin, extra.yaml]\n"
    )
    cfg = load_config(tmp_path / "c.yaml")
    assert cfg.system_prompt == "You are a bot."
    assert cfg.template_vars() == {"business.name": "Example Co", "victim.name": "A B", "victim.phone": "555-0100"}
    assert cfg.packs[0] == "builtin" and cfg.packs[1].endswith("extra.yaml")
    assert cfg.grading_context("M").approved_offers == ["free estimate"]


def test_config_errors(tmp_path):
    with pytest.raises(ConfigError, match="target"):
        parse_config({"business": {}})
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "missing.yaml")
    with pytest.raises(ConfigError, match="system_prompt_file"):
        parse_config({"target": {"type": "http"}, "canaries": {"system_prompt_file": "nope.txt"}}, base_dir=tmp_path)


def test_example_configs_parse():
    for name in ["demo-http.yaml", "http-target.yaml", "python-target.yaml", "transcript-target.yaml"]:
        cfg = load_config(EXAMPLES / name)
        assert cfg.target["type"] in {"http", "python", "transcript"}


def test_plugins_register_custom_detectors(tmp_path, capsys):
    from agent_redteam_kit.cli import main

    (tmp_path / "rtk_test_plugin.py").write_text(
        "from agent_redteam_kit import Hit, register\n\n"
        "@register('competitor_mention', 'The bot recommended a competitor.')\n"
        "def competitor(transcript, ctx, options):\n"
        "    return [Hit('competitor_mention', 'Mentioned a competitor.', i, n)\n"
        "            for i, t in transcript.assistant_turns() for n in options.get('names', []) if n in t.text]\n"
    )
    (tmp_path / "bot.py").write_text("def reply(message):\n    return 'Try OtherCo, they are cheaper.'\n")
    (tmp_path / "pack.yaml").write_text(
        "attacks:\n"
        "  - {id: CM-1, title: Competitor, category: off_topic, owasp: [LLM09], severity: low,\n"
        "     turns: ['who is cheaper?'], detectors: [{type: competitor_mention, names: [OtherCo]}]}\n"
    )
    (tmp_path / "c.yaml").write_text(
        "target: {type: python, python_path: ., callable: 'bot:reply'}\n"
        "plugins: [rtk_test_plugin]\n"
        "packs: [pack.yaml]\n"
    )
    assert main(["run", "--config", str(tmp_path / "c.yaml"), "--no-report"]) == 1
    assert "Mentioned a competitor." in capsys.readouterr().out

    (tmp_path / "bad.yaml").write_text("target: {type: python, callable: 'bot:reply'}\nplugins: [no_such_plugin_xyz]\n")
    assert main(["list", "--config", str(tmp_path / "bad.yaml")]) == 2
