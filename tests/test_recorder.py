import json
from pathlib import Path
from hunter_logger.recorder import audit_session_jsonl, format_jsonl_entry

def test_jsonl_handles_quotes_and_secrets():
    tricky_cmd = 'curl -X POST -H "Authorization: Bearer mySecret123" -d \'{"key":"val\\n"}\''
    raw_line = format_jsonl_entry(
        timestamp="2026-12-03T06:45:00Z",
        duration=0.125,
        user="madanisora",
        cwd="/home/madanisora",
        command=tricky_cmd,
        exit_status=0,
        session_id="abcd1234",
        ttp_tag="recon",
    )
    parsed = json.loads(raw_line)
    assert "mySecret123" not in parsed["command"]
    assert "[REDACTED]" in parsed["command"]
    assert parsed["exit_status"] == 0

def test_audit_session_jsonl(tmp_path: Path):
    log_file = tmp_path / "commands.jsonl"
    line1 = format_jsonl_entry("2026-12-03T06:45:01Z", 0.01, "madanisora", "/tmp", "ls -la", 0, "s1")
    line2 = format_jsonl_entry("2026-12-03T06:45:02Z", 0.05, "madanisora", "/tmp", "cat missing.txt", 1, "s1")
    log_file.write_text(f"{line1}\n{line2}\n{{bad_json_line\n", encoding="utf-8")

    report = audit_session_jsonl(log_file)
    assert report["total_commands"] == 2
    assert report["failed_commands"] == 1
    assert report["corrupted_lines"] == 1
    assert len(str(report["sha256"])) == 64
