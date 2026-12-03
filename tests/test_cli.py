import json
from pathlib import Path
import subprocess
from hunter_logger.cli import record_from_env, start_session


def test_record_from_env_writes_sanitized_logs(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("HUNTER_SESSION_DIR", str(tmp_path))
    monkeypatch.setenv("_H_CMD", 'curl -H "Authorization: Bearer topSecret999" https://example.com')
    monkeypatch.setenv("_H_TS", "2026-12-03T06:50:00Z")
    monkeypatch.setenv("_H_DUR", "0.250")
    monkeypatch.setenv("_H_USER", "madanisora")
    monkeypatch.setenv("_H_CWD", "/home/madanisora/project")
    monkeypatch.setenv("_H_EXIT", "0")
    monkeypatch.setenv("_H_SID", "test1234")
    monkeypatch.setenv("_H_TTP", "ctf0")
    monkeypatch.setenv("_H_CNT", "1")

    record_from_env()

    log_text = (tmp_path / "commands.log").read_text(encoding="utf-8")
    jsonl_text = (tmp_path / "commands.jsonl").read_text(encoding="utf-8").strip()

    assert "topSecret999" not in log_text
    assert "madanisora" not in log_text
    assert "[REDACTED]" in log_text
    assert "[REDACTED_ID]" in log_text
    record = json.loads(jsonl_text)
    assert record["user"] == "[REDACTED_ID]"
    assert record["cwd"] == "/home/[REDACTED_ID]/project"


def test_start_session_creates_anonymous_directory(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(subprocess, "call", lambda *args, **kwargs: 0)
    monkeypatch.setattr("hunter_logger.cli.STATE_FILE", tmp_path / ".hunter_state")

    start_session(outdir=tmp_path, name="ctf0_test", verbose=False)

    created_dirs = [p for p in tmp_path.iterdir() if p.is_dir()]
    assert len(created_dirs) == 1
    assert "madanisora" not in created_dirs[0].name
    assert "Harits" not in created_dirs[0].name
    assert created_dirs[0].name.endswith("_ctf0_test")
