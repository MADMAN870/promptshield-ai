import secrets

CANARY_PREFIX = "ps_canary_"


def generate_canary_token() -> str:
    """Generate a dynamic cryptographic canary token for system prompt protection."""
    return f"{CANARY_PREFIX}{secrets.token_hex(10)}"


def contains_canary(text: str, canary: str) -> bool:
    """Checks whether the canary token was leaked in the model output."""
    if not text or not canary:
        return False
    return canary in text
