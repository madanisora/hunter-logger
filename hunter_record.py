#!/usr/bin/env python3
"""Append one JSON object to a session JSONL file; called by the Zsh hook."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def append_record(path: Path, record: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    payload = (json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, payload)
    finally:
        os.close(fd)


def main(argv: list[str]) -> int:
    if len(argv) != 10:
        return 2
    timestamp, duration, user, cwd, command, exit_status, session_id, ttp_tag, output_path = argv[1:]
    try:
        record = {
            "timestamp": timestamp,
            "duration_seconds": int(duration),
            "user": user,
            "cwd": cwd,
            "command": command,
            "exit_status": int(exit_status),
            "session_id": session_id,
            "tag": ttp_tag,
        }
        append_record(Path(output_path), record)
        return 0
    except (OSError, ValueError, TypeError):
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
