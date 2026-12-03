from hunter_logger.sanitizer import redact_secrets

def test_redact_bearer_token():
    cmd = 'curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret" https://example.com'
    assert redact_secrets(cmd) == 'curl -H "Authorization: Bearer [REDACTED]" https://example.com'

def test_redact_key_value_secrets():
    cmd = "export API_KEY=sk_live_987654321 password=rahasiaKu123"
    assert redact_secrets(cmd) == "export API_KEY=[REDACTED] password=[REDACTED]"

def test_redact_hex_private_key():
    cmd = "cast send 0x1234 --private-key 0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
    assert "[REDACTED]" in redact_secrets(cmd)
    assert "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318" not in redact_secrets(cmd)

def test_redact_local_identity():
    cmd = "cat /home/madanisora/secret.txt # host Harits"
    result = redact_secrets(cmd, extra_identities=["madanisora", "Harits"])
    assert "madanisora" not in result
    assert "Harits" not in result
    assert "[REDACTED_ID]" in result

def test_preserve_safe_commands():
    cmd = "python3 -m pytest -v && git status"
    assert redact_secrets(cmd, extra_identities=["madanisora", "Harits"]) == cmd
