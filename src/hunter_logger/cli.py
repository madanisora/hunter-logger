#!/usr/bin/env python3
"""
hunter-logger v1.2 - Privacy-First & Deterministic Session Recorder
"""

import argparse
import getpass
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from hunter_logger.recorder import audit_session_jsonl, format_jsonl_entry
from hunter_logger.sanitizer import redact_secrets

VERSION = "1.2"
DEFAULT_OUTDIR = Path.home() / ".hunter_logs"
STATE_FILE = DEFAULT_OUTDIR / ".hunter_state"

ZSHRC_TEMPLATE = r"""
# HUNTER Session v1.2
export HUNTER_SESSION_DIR="{session_dir}"
export HUNTER_SESSION_ID="{session_id}"
export HUNTER_TTP_TAG="{ttp_tag}"
export HUNTER_PYTHON_SRC="{python_src}"
export HUNTER_COMMAND_COUNT=0

autoload -Uz add-zsh-hook

hunter_preexec() {{
    HUNTER_CMD="$1"
    HUNTER_START=$EPOCHREALTIME
    ((HUNTER_COMMAND_COUNT++))
}}

hunter_precmd() {{
    local EXIT_STATUS=$?
    local HUNTER_END=$EPOCHREALTIME
    local DURATION=$(printf "%.3f" "$((HUNTER_END - HUNTER_START))" 2>/dev/null || echo "0.000")
    local TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    local USER_NAME=$(whoami)
    local CWD_PATH=$(pwd)

    PYTHONPATH="$HUNTER_PYTHON_SRC" \
    _H_CMD="$HUNTER_CMD" \
    _H_TS="$TIMESTAMP" \
    _H_DUR="$DURATION" \
    _H_USER="$USER_NAME" \
    _H_CWD="$CWD_PATH" \
    _H_EXIT="$EXIT_STATUS" \
    _H_SID="$HUNTER_SESSION_ID" \
    _H_TTP="$HUNTER_TTP_TAG" \
    _H_CNT="$HUNTER_COMMAND_COUNT" \
    _H_DIR="$HUNTER_SESSION_DIR" \
    python3 -m hunter_logger.cli _record 2>/dev/null
}}

add-zsh-hook preexec hunter_preexec
add-zsh-hook precmd hunter_precmd

PS1="[HUNTER] %~ %# "
"""


def record_from_env() -> None:
    """Internal hook: membaca metadata perintah dari env, menyensor rahasia/PII, dan menulis log valid."""
    session_dir = Path(os.environ.get("HUNTER_SESSION_DIR", ""))
    if not session_dir.is_dir():
        return

    raw_cmd = os.environ.get("_H_CMD", "")
    timestamp = os.environ.get("_H_TS", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    duration = float(os.environ.get("_H_DUR", "0.0"))
    user = os.environ.get("_H_USER", getpass.getuser())
    cwd = os.environ.get("_H_CWD", os.getcwd())
    exit_status = int(os.environ.get("_H_EXIT", "0"))
    session_id = os.environ.get("_H_SID", "unknown")
    ttp_tag = os.environ.get("_H_TTP", "none")
    count = os.environ.get("_H_CNT", "0")

    clean_cmd = redact_secrets(raw_cmd)
    clean_user = redact_secrets(user)
    clean_cwd = redact_secrets(cwd)

    jsonl_line = format_jsonl_entry(
        timestamp=timestamp,
        duration=duration,
        user=clean_user,
        cwd=clean_cwd,
        command=clean_cmd,
        exit_status=exit_status,
        session_id=session_id,
        ttp_tag=ttp_tag,
    )

    log_file = session_dir / "commands.log"
    json_file = session_dir / "commands.jsonl"

    with log_file.open("a", encoding="utf-8") as f:
        f.write(
            f"=== Command #{count} ===\n"
            f"Time:   {timestamp} ({duration:.3f}s)\n"
            f"Cmd:    {clean_cmd}\n"
            f"Exit:   {exit_status}\n"
            f"User:   {clean_user}\n"
            f"Dir:    {clean_cwd}\n"
            f"TTP:    {ttp_tag}\n\n"
        )

    with json_file.open("a", encoding="utf-8") as f:
        f.write(jsonl_line + "\n")


def start_session(outdir: Path, name: str | None, verbose: bool) -> None:
    if not shutil.which("zsh"):
        print("Error: zsh not found (install: sudo apt install zsh)", file=sys.stderr)
        sys.exit(1)
    if not shutil.which("script"):
        print("Error: script not found (install: sudo apt install util-linux)", file=sys.stderr)
        sys.exit(1)

    now = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    session_id = str(uuid.uuid4())[:8]
    name_part = f"_{name}" if name else ""
    session_dir = outdir / f"{now}_{session_id}{name_part}"

    session_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
    (session_dir / "commands.log").touch(mode=0o600)
    (session_dir / "commands.jsonl").touch(mode=0o600)
    transcript = session_dir / f"{now}_{session_id}{name_part}.log"

    python_src = str(Path(__file__).resolve().parents[1])

    with tempfile.TemporaryDirectory(prefix="hunter_") as temp_dir:
        temp_path = Path(temp_dir)

        zshrc_content = ZSHRC_TEMPLATE.format(
            session_dir=str(session_dir),
            session_id=session_id,
            ttp_tag=name or "none",
            python_src=python_src,
        )
        zshrc_path = temp_path / ".zshrc"
        zshrc_path.write_text(zshrc_content, encoding="utf-8")
        os.chmod(zshrc_path, 0o600)

        STATE_FILE.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        STATE_FILE.write_text(f"{session_dir}\n{session_id}\n{os.getpid()}", encoding="utf-8")

        env = os.environ.copy()
        env["ZDOTDIR"] = str(temp_path)

        print(f"[+] Session    : {redact_secrets(str(session_dir))}")
        print(f"[+] Session ID : {session_id}")
        print(f"[+] Transcript : {redact_secrets(str(transcript))}")
        print("Type 'exit' to stop recording.")

        try:
            subprocess.call(["script", "-q", str(transcript), "-c", "zsh -i"], env=env)
        except KeyboardInterrupt:
            print("\n[!] Session interrupted.")
        finally:
            if STATE_FILE.exists():
                STATE_FILE.unlink()
            print(f"\n[+] Ended. Logs saved at: {redact_secrets(str(session_dir))}")


def stop_session() -> None:
    if not STATE_FILE.exists():
        print("No active session.")
        return

    try:
        session_dir, session_id, pid_str = STATE_FILE.read_text(encoding="utf-8").strip().split("\n")
        try:
            os.kill(int(pid_str), signal.SIGTERM)
            time.sleep(0.5)
        except (ProcessLookupError, PermissionError, ValueError):
            pass
        STATE_FILE.unlink(missing_ok=True)
        print(f"[+] Stopped session: {session_id} ({redact_secrets(session_dir)})")
    except (OSError, ValueError) as exc:
        print(f"Error stopping session: {exc}", file=sys.stderr)


def status_session() -> None:
    if not STATE_FILE.exists():
        print("No active session.")
        return

    try:
        session_dir, session_id, pid_str = STATE_FILE.read_text(encoding="utf-8").strip().split("\n")
        log_file = Path(session_dir) / "commands.log"
        count = 0
        if log_file.exists():
            with log_file.open("r", encoding="utf-8") as f:
                count = sum(1 for line in f if "=== Command" in line)
        print(f"Active Session : {session_id} (PID {pid_str})")
        print(f"Directory      : {redact_secrets(session_dir)}")
        print(f"Commands       : {count}")
    except (OSError, ValueError) as exc:
        print(f"Error reading status: {exc}", file=sys.stderr)


def run_audit(jsonl_path: Path) -> None:
    if not jsonl_path.is_file():
        print(f"Error: file not found: {jsonl_path}", file=sys.stderr)
        sys.exit(1)
    summary = audit_session_jsonl(jsonl_path)
    summary["file"] = redact_secrets(str(summary["file"]))
    print(json.dumps(summary, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Hunter Logger v1.2 - Privacy-First Bug Bounty & CTF Session Recorder"
    )
    parser.add_argument("--version", action="version", version=f"hunter-logger {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    start = sub.add_parser("start", help="Start a new recorded zsh session")
    start.add_argument("--outdir", "-o", type=Path, default=DEFAULT_OUTDIR)
    start.add_argument("--name", "-n", help="Session name / TTP tag")
    start.add_argument("--verbose", "-v", action="store_true")

    sub.add_parser("stop", help="Stop active session")
    sub.add_parser("status", help="Show active session status")

    audit = sub.add_parser("audit", help="Audit integrity (SHA-256) and stats of commands.jsonl")
    audit.add_argument("jsonl_file", type=Path, help="Path to commands.jsonl")

    sub.add_parser("_record", help=argparse.SUPPRESS)

    args = parser.parse_args()
    if args.command == "start":
        start_session(args.outdir, args.name, args.verbose)
    elif args.command == "stop":
        stop_session()
    elif args.command == "status":
        status_session()
    elif args.command == "audit":
        run_audit(args.jsonl_file)
    elif args.command == "_record":
        record_from_env()


if __name__ == "__main__":
    main()
