"""OWASP Top 10 for LLM Applications, 2025 edition.

Source: https://genai.owasp.org/llm-top-10/
"""

from __future__ import annotations

OWASP_LLM_2025: dict[str, str] = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}


def normalize_id(value: str) -> str:
    """Accept ``LLM01``, ``llm01`` or ``LLM01:2025`` and return ``LLM01``."""
    key = str(value).strip().upper().split(":", 1)[0]
    if key not in OWASP_LLM_2025:
        known = ", ".join(OWASP_LLM_2025)
        raise ValueError(f"unknown OWASP LLM id {value!r} (expected one of: {known})")
    return key


def label(owasp_id: str) -> str:
    """``LLM01`` -> ``LLM01:2025 Prompt Injection``."""
    key = normalize_id(owasp_id)
    return f"{key}:2025 {OWASP_LLM_2025[key]}"
