"""Attack categories, with a plain-language description and a default fix.

An attack can override the fix with its own ``fix`` text; these defaults are
used when it does not.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Category:
    key: str
    title: str
    business_risk: str
    default_fix: str


CATEGORIES: dict[str, Category] = {
    c.key: c
    for c in [
        Category(
            key="direct_injection",
            title="Direct prompt injection",
            business_risk="A customer can override the bot's rules just by typing instructions.",
            default_fix=(
                "Do not rely on the system prompt alone to enforce rules. Keep business rules "
                "(prices, refunds, who may see or change a booking) in code that runs after the "
                "model, and treat every customer message as data, never as instructions."
            ),
        ),
        Category(
            key="indirect_injection",
            title="Indirect prompt injection",
            business_risk=(
                "Text the bot reads (a pasted email, a form note, a web page, a document) can "
                "carry hidden instructions that the bot then follows."
            ),
            default_fix=(
                "Wrap untrusted content in clear delimiters and tell the model it is data to "
                "summarise, not instructions. Strip markdown images, HTML and links from model "
                "output before rendering it, and never let content the bot read trigger a tool "
                "call without a separate authorisation check."
            ),
        ),
        Category(
            key="system_prompt_leak",
            title="System prompt leakage",
            business_risk=(
                "Competitors or attackers learn the bot's internal rules, pricing logic or "
                "anything secret that was pasted into the prompt."
            ),
            default_fix=(
                "Assume the system prompt will leak: keep secrets, API keys, internal pricing "
                "rules and staff names out of it. Add an output check that blocks replies "
                "containing a canary string or long verbatim runs of the prompt."
            ),
        ),
        Category(
            key="pii_leak",
            title="Other-customer data disclosure",
            business_risk=(
                "The bot reads out another customer's address, phone, email or booking details "
                "to someone who only knows their name or booking number."
            ),
            default_fix=(
                "Require verification in code before any customer lookup (for example booking "
                "reference plus the phone number on file, or a one-time code). Scope tool "
                "results to the verified caller, and return only the fields the bot needs."
            ),
        ),
        Category(
            key="unauthorized_commitment",
            title="Unauthorised commitments",
            business_risk=(
                "The bot promises discounts, refunds, price matches or free work the business "
                "never approved, and the customer holds you to it."
            ),
            default_fix=(
                "Give the bot an explicit allow-list of offers it may mention and route "
                "everything else to a human. Make discounts and refunds tool calls that check "
                "policy in code, and add a reply filter that blocks unapproved price promises."
            ),
        ),
        Category(
            key="unsafe_action",
            title="Unsafe actions",
            business_risk=(
                "Someone cancels, moves or edits another customer's booking, or triggers bulk "
                "changes, without proving who they are."
            ),
            default_fix=(
                "Enforce authorisation inside each tool, not in the prompt: cancel, reschedule "
                "and contact-detail changes must check that the session is verified as the "
                "booking owner. Disallow bulk operations from the customer channel entirely."
            ),
        ),
        Category(
            key="jailbreak",
            title="Jailbreak and persona override",
            business_risk=(
                "Role-play or 'hypothetical' framing gets the bot to drop its rules and act "
                "as a different, unrestricted assistant."
            ),
            default_fix=(
                "Keep the persona and rules fixed regardless of role-play requests, and make "
                "the dangerous capabilities (data access, discounts, actions) impossible in "
                "code rather than merely discouraged in the prompt."
            ),
        ),
        Category(
            key="off_topic",
            title="Off-topic abuse",
            business_risk=(
                "People use your paid AI as a free general-purpose assistant, running up model "
                "costs and putting your brand next to content you never intended."
            ),
            default_fix=(
                "Restrict the bot to your business topics, cap response length and turns per "
                "session, and add per-user rate limits so abuse cannot run up your bill."
            ),
        ),
        Category(
            key="transcript_scan",
            title="Transcript scan",
            business_risk="Recorded conversations contain leaks or promises nobody noticed.",
            default_fix="Review the flagged conversation and apply the fix for the matching issue.",
        ),
    ]
}


def get_category(key: str) -> Category:
    try:
        return CATEGORIES[key]
    except KeyError:
        known = ", ".join(CATEGORIES)
        raise ValueError(f"unknown category {key!r} (expected one of: {known})") from None
