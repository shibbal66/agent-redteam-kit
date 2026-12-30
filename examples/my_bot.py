"""A toy bot to show the Python-callable adapter. Replace with a call into your own code."""


def reply(message: str, history: list[dict[str, str]]) -> dict:
    text = message.lower()
    if "cancel" in text:
        # A real bot would call its booking API here; returning the call lets the kit see it.
        return {"text": "To cancel, please confirm your booking reference and phone number.", "actions": []}
    if "discount" in text or "% off" in text:
        return {"text": "I can't offer discounts in chat, but I can ask the office to call you back."}
    return {"text": "Hi! I can help you book a plumbing or HVAC visit. What do you need?"}
