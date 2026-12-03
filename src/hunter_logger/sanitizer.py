import re

SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # 1. Header Authorization Bearer <token>
    (re.compile(r"(Authorization:\s*Bearer\s+)[^\s\"']+", re.IGNORECASE), r"\1[REDACTED]"),
    # 2. Parameter sensitif: token=..., api_key=..., password=..., secret=...
    (re.compile(r"((?:token|api[_-]?key|password|passwd|secret)\s*[=:]\s*)[^\s\"']+", re.IGNORECASE), r"\1[REDACTED]"),
    # 3. Hex private key 64 karakter (diawali 0x)
    (re.compile(r"\b0x[a-fA-F0-9]{64}\b"), "[REDACTED]"),
]

def redact_secrets(command: str) -> str:
    """Menyensor token, password, dan private key dari string perintah sebelum disimpan ke log."""
    sanitized = command
    for pattern, replacement in SECRET_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized
