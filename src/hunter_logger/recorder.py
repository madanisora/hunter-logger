from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
from hunter_logger.sanitizer import redact_secrets


def format_jsonl_entry(
    timestamp: str,
    duration: float,
    user: str,
    cwd: str,
    command: str,
    exit_status: int,
    session_id: str,
    ttp_tag: str = "none",
) -> str:
    """Menyerialisasi satu entri log perintah menjadi baris JSON valid setelah redaksi secret & PII."""
    entry = {
        "timestamp": timestamp,
        "duration": round(duration, 3),
        "user": redact_secrets(user),
        "cwd": redact_secrets(cwd),
        "command": redact_secrets(command),
        "exit_status": exit_status,
        "session_id": session_id,
        "ttp_tag": ttp_tag,
    }
    return json.dumps(entry, separators=(",", ":"), ensure_ascii=False)


def compute_file_sha256(filepath: Path) -> str:
    """Menghitung hash SHA-256 file secara bertahap (chunked) untuk bukti integritas."""
    hasher = hashlib.sha256()
    with filepath.open("rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def audit_session_jsonl(jsonl_path: Path) -> dict[str, object]:
    """Membaca commands.jsonl, memvalidasi tiap baris JSON, dan mengembalikan ringkasan sesi."""
    total_commands = 0
    failed_commands = 0
    corrupted_lines = 0

    with jsonl_path.open("r", encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
                total_commands += 1
                if int(record.get("exit_status", 0)) != 0:
                    failed_commands += 1
            except (json.JSONDecodeError, ValueError, TypeError):
                corrupted_lines += 1

    return {
        "file": str(jsonl_path),
        "sha256": compute_file_sha256(jsonl_path),
        "total_commands": total_commands,
        "failed_commands": failed_commands,
        "corrupted_lines": corrupted_lines,
    }


def audit_many_sessions(jsonl_paths: list[Path], max_workers: int = 4) -> list[dict[str, object]]:
    """Mengaudit banyak file commands.jsonl secara konkuren menggunakan ThreadPoolExecutor (PY14)."""
    if not jsonl_paths:
        return []
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        return list(executor.map(audit_session_jsonl, jsonl_paths))
