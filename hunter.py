#!/usr/bin/env python3
"""Hunter Logger: local terminal-session recorder for authorized research."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

VERSION = "1.1"
DEFAULT_OUTDIR = Path.home() / ".hunter_logs"
STATE_FILE = DEFAULT_OUTDIR / ".hunter_state"
RECORDER_FILE = Path(__file__).with_name("hunter_record.py").resolve()

# This template receives configuration only through environment variables.
# User-supplied names, paths, commands, and tags are never interpolated into shell code.
ZSHRC_TEMPLATE = r"""
# Hunter Logger session hook
zmodload zsh/datetime
autoload -Uz add-zsh-hook

HUNTER_COMMAND_COUNT=0
HUNTER_RECORDED_COUNT=0
HUNTER_CMD=''
HUNTER_START=$SECONDS

hunter_preexec() {
    HUNTER_CMD="$1"
    HUNTER_START=$SECONDS
    (( HUNTER_COMMAND_COUNT++ ))
}

hunter_precmd() {
    # Capture the preceding command's status before running any helper command.
    local exit_status=$?
    if (( HUNTER_COMMAND_COUNT > HUNTER_RECORDED_COUNT )); then
        local duration=$(( SECONDS - HUNTER_START ))
        local timestamp=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
        local current_user=${USER:-unknown}
        local current_dir=$PWD

        python3 "$HUNTER_RECORDER" \
            "$timestamp" "$duration" "$current_user" "$current_dir" \
            "$HUNTER_CMD" "$exit_status" "$HUNTER_SESSION_ID" \
            "$HUNTER_TTP_TAG" "$HUNTER_SESSION_DIR/commands.jsonl" \
            >/dev/null 2>&1

        {
            printf '=== Command #%s ===\n' "$HUNTER_COMMAND_COUNT"
            printf 'Time: %s (%ss)\n' "$timestamp" "$duration"
            printf 'Cmd: %s\n' "$HUNTER_CMD"
            printf 'Exit: %s\n' "$exit_status"
            printf 'User: %s\n' "$current_user"
            printf 'Dir: %s\n' "$current_dir"
            printf 'Tag: %s\n\n' "$HUNTER_TTP_TAG"
        } >> "$HUNTER_SESSION_DIR/commands.log"
        HUNTER_RECORDED_COUNT=$HUNTER_COMMAND_COUNT
    fi
}

add-zsh-hook preexec hunter_preexec
add-zsh-hook precmd hunter_precmd
PS1="[HUNTER] $PS1"
"""


def _slug(value: str, fallback: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", value).strip("-._")
    return (cleaned[:48] or fallback)


def _write_state(session_dir: Path, session_id: str, process_group: int) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    payload = {
        "session_dir": str(session_dir),
        "session_id": session_id,
        "process_group": process_group,
        "started_at": datetime.now(timezone.utc).isoformat(),
    }
    temp_path = STATE_FILE.with_name(STATE_FILE.name + f".{os.getpid()}.tmp")
    fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(payload, handle)
        handle.write("\n")
    os.replace(temp_path, STATE_FILE)
    os.chmod(STATE_FILE, 0o600)


def _read_state() -> dict | None:
    try:
        with STATE_FILE.open("r", encoding="utf-8") as handle:
            state = json.load(handle)
        if not isinstance(state, dict):
            return None
        if not {"session_dir", "session_id", "process_group"}.issubset(state):
            return None
        return state
    except (OSError, ValueError, TypeError):
        return None


def _group_is_alive(process_group: int) -> bool:
    try:
        os.killpg(process_group, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def start_session(outdir: Path, name: str | None, verbose: bool = False) -> int:
    if not shutil.which("zsh"):
        print("Error: zsh was not found. On Ubuntu/WSL, install it with: sudo apt install zsh", file=sys.stderr)
        return 1
    if not shutil.which("script"):
        print("Error: util-linux 'script' was not found. On Ubuntu/WSL: sudo apt install util-linux", file=sys.stderr)
        return 1
    if not RECORDER_FILE.is_file():
        print(f"Error: recorder helper is missing: {RECORDER_FILE}", file=sys.stderr)
        return 1

    existing = _read_state()
    if existing and _group_is_alive(int(existing["process_group"])):
        print(f"A session is already active: {existing['session_id']}", file=sys.stderr)
        return 1
    if STATE_FILE.exists():
        STATE_FILE.unlink()

    outdir = outdir.expanduser().resolve()
    # Do not chmod a user-supplied parent directory; protect the session
    # subdirectory and its files instead.
    outdir.mkdir(parents=True, exist_ok=True, mode=0o700)

    now = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    hostname = _slug(os.uname().nodename, "host")
    username = _slug(getpass.getuser(), "user")
    name_part = f"_{_slug(name, 'session')}" if name else ""
    session_dir = outdir / f"{now}_{hostname}_{username}{name_part}"
    try:
        session_dir.mkdir(mode=0o700, parents=False, exist_ok=False)
    except FileExistsError:
        print(f"Session directory already exists: {session_dir}", file=sys.stderr)
        return 1

    log_file = session_dir / "commands.log"
    json_file = session_dir / "commands.jsonl"
    for path in (log_file, json_file):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)

    transcript = session_dir / f"{now}{name_part}.terminal.log"
    session_id = uuid.uuid4().hex[:12]

    print(f"Session: {session_dir}")
    print(f"Session ID: {session_id}")
    print(f"Terminal transcript: {transcript}")
    print("Type 'exit' to end the session. Run 'hunter.py stop' from another terminal to stop it.")
    print("WARNING: transcripts and command logs may contain passwords, tokens, cookies, or private data.")

    with tempfile.TemporaryDirectory(prefix="hunter-zsh-") as temp_dir:
        temp_path = Path(temp_dir)
        zshrc_path = temp_path / ".zshrc"
        zshrc_path.write_text(ZSHRC_TEMPLATE, encoding="utf-8")
        os.chmod(zshrc_path, 0o600)

        env = os.environ.copy()
        env.update({
            "ZDOTDIR": str(temp_path),
            "HUNTER_SESSION_DIR": str(session_dir),
            "HUNTER_SESSION_ID": session_id,
            "HUNTER_TTP_TAG": name or "none",
            "HUNTER_RECORDER": str(RECORDER_FILE),
        })

        command = ["script", "-q", "-e", "-f", "-c", "zsh -i", str(transcript)]
        process = subprocess.Popen(command, env=env, start_new_session=True)
        try:
            _write_state(session_dir, session_id, process.pid)
        except OSError as exc:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            process.wait()
            print(f"Could not write session state: {exc}", file=sys.stderr)
            return 1
        if verbose:
            print(f"Recorder PID/process group: {process.pid}")
        try:
            return process.wait()
        except KeyboardInterrupt:
            print("\nInterrupt received; stopping the recorded shell…")
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            return process.wait()
        finally:
            state = _read_state()
            if state and state.get("session_id") == session_id:
                try:
                    STATE_FILE.unlink()
                except FileNotFoundError:
                    pass
            print(f"Session ended. Logs: {session_dir}")


def stop_session() -> int:
    state = _read_state()
    if not state:
        print("No active session.")
        return 0
    process_group = int(state["process_group"])
    if not _group_is_alive(process_group):
        try:
            STATE_FILE.unlink()
        except FileNotFoundError:
            pass
        print("No active session (stale state was removed).")
        return 0
    try:
        os.killpg(process_group, signal.SIGTERM)
        print(f"Stop signal sent to session {state['session_id']}.")
        return 0
    except ProcessLookupError:
        try:
            STATE_FILE.unlink()
        except FileNotFoundError:
            pass
        print("Session had already ended.")
        return 0
    except OSError as exc:
        print(f"Could not stop session: {exc}", file=sys.stderr)
        return 1


def status_session() -> int:
    state = _read_state()
    if not state:
        print("No active session.")
        return 0
    process_group = int(state["process_group"])
    active = _group_is_alive(process_group)
    session_dir = Path(state["session_dir"])
    json_file = session_dir / "commands.jsonl"
    count = 0
    try:
        with json_file.open("r", encoding="utf-8") as handle:
            count = sum(1 for line in handle if line.strip())
    except OSError:
        pass
    print(f"Session ID: {state['session_id']}")
    print(f"Active: {'yes' if active else 'no'}")
    print(f"Process group: {process_group}")
    print(f"Directory: {session_dir}")
    print(f"Recorded commands: {count}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Local terminal session logger for authorized security research."
    )
    parser.add_argument("--version", action="version", version=f"hunter.py {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    start = sub.add_parser("start", help="Start a recorded Zsh session")
    start.add_argument("--outdir", "-o", type=Path, default=DEFAULT_OUTDIR)
    start.add_argument("--name", "-n", help="Optional session name/tag (sanitized for directory names)")
    start.add_argument("--verbose", "-v", action="store_true")
    sub.add_parser("stop", help="Stop the active recorded shell process group")
    sub.add_parser("status", help="Show the current session state")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if args.command == "start":
        return start_session(args.outdir, args.name, args.verbose)
    if args.command == "stop":
        return stop_session()
    if args.command == "status":
        return status_session()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
