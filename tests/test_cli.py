import json
import os
from pathlib import Path
from hunter_logger.cli import record_from_env

def test_record_from_env_writes_sanitized_logs(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("HUNTER_SESSION_DIR", str(tmp_path))
    monkeypatch.setenv("_H_CMD", 'curl -H "Authorization: Bearer topSecret999" https://example.com')
    monkeypatch.setenv("_H_TS", "2026-12-03T06:50:00Z")
    monkeypatch.setenv("_H_DUR", "0.250")
    monkeypatch.setenv("_H_USER", "madanisora")
    monkeypatch.setenv("_H_CWD", str(tmp_path))
    monkeypatch.setenv("_H_EXIT", "0")
    monkeypatch.setenv("_H_SID", "test1234")
    monkeypatch.setenv("_H_TTP", "ctf0")
    monkeypatch.setenv("_H_CNT", "1")

    record_from_env()

    log_text = (tmp_path / "commands.log").read_text(encoding="utf-8")
    jsonl_text = (tmp_path / "commands.jsonl").read_text(encoding="utf-8").strip()

    assert "topSecret999" not in log_text
    assert "[REDACTED]" in log_text
    record = json.loads(jsonl_text)
    assert record["command"] == 'curl -H "Authorization: Bearer [REDACTED]" https://example.com'
    assert record["ttp_tag"] == "ctf0"
