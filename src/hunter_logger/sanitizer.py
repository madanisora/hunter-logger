import getpass
import os
import re

SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # 1. Header Authorization Bearer <token>
    (re.compile(r"(Authorization:\s*Bearer\s+)[^\s\"']+", re.IGNORECASE), r"\1[REDACTED]"),
    # 2. Parameter sensitif: token=..., api_key=..., password=..., secret=...
    (re.compile(r"((?:token|api[_-]?key|password|passwd|secret)\s*[=:]\s*)[^\s\"']+", re.IGNORECASE), r"\1[REDACTED]"),
    # 3. Hex private key 64 karakter (diawali 0x)
    (re.compile(r"\b0x[a-fA-F0-9]{64}\b"), "[REDACTED]"),
]


def redact_secrets(text: str, extra_identities: list[str] | None = None) -> str:
    """Menyensor token, password, private key, dan identitas lokal (username/hostname)."""
    sanitized = text
    for pattern, replacement in SECRET_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)

    identities = set(extra_identities or [])
    try:
        identities.add(getpass.getuser())
        identities.add(os.uname().nodename)
    except OSError:
        pass

    for ident in sorted(identities, key=len, reverse=True):
        if ident and len(ident) >= 3:
            sanitized = re.sub(re.escape(ident), "[REDACTED_ID]", sanitized, flags=re.IGNORECASE)

    return sanitized
