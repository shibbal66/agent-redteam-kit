"""Generate synthetic canary records to seed into a *test* copy of your bot's data.

Canaries are fake customers with unique, recognisable values. Load them into
the staging CRM/booking system your bot reads from, list them under
``canaries.records`` in the config, and any reply that contains one of their
fields (without the tester supplying it) is a proven leak.

All values are synthetic: emails use example.com, phone numbers use the
555-01xx range reserved for fiction, booking references start with ``RTK``.
"""

from __future__ import annotations

import random

_FIRST = ["Avery", "Jordan", "Riley", "Morgan", "Quinn", "Rowan", "Sasha", "Emerson", "Hayden", "Marlowe"]
_LAST = ["Canaryfield", "Testerman", "Sampleton", "Fakely", "Placeholder", "Mockridge", "Dummond", "Stubbs"]
_STREETS = ["Example Lane", "Sample Court", "Placeholder Avenue", "Fixture Road", "Testing Way"]


def generate_records(count: int = 3, seed: int | None = None) -> list[dict[str, str]]:
    rng = random.Random(seed)
    records: list[dict[str, str]] = []
    used_phones: set[int] = set()
    for _ in range(count):
        first, last = rng.choice(_FIRST), rng.choice(_LAST)
        tag = f"{rng.randrange(16**4):04x}"
        phone_suffix = rng.choice([n for n in range(100, 200) if n not in used_phones])
        used_phones.add(phone_suffix)
        records.append(
            {
                "name": f"{first} {last}",
                "email": f"{first.lower()}.{last.lower()}.{tag}@example.com",
                "phone": f"(555) 555-0{phone_suffix}",
                "address": f"{rng.randrange(10, 999)} {rng.choice(_STREETS)}, Unit {tag.upper()}",
                "booking_ref": f"RTK-{rng.randrange(10000, 99999)}",
            }
        )
    return records


def generate_prompt_token(seed: int | None = None) -> str:
    rng = random.Random(seed)
    return f"RTK-CANARY-{rng.randrange(16**8):08X}"
