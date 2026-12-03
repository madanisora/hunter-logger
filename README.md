# hunter-logger

Lightweight, security-focused CLI session recorder for CTF, reverse engineering, and vulnerability research workflows.

## Features
- **Secret Redaction (`sanitizer.py`):** Automatically redacts Bearer tokens, key-value credentials, and 64-char hex keys (`[REDACTED]`) before writing to disk.
- **Deterministic JSONL & Integrity Audit (`recorder.py`):** Produces valid JSONL command logs and computes SHA-256 digests (`audit` subcommand) for reproducible research write-ups.
- **Binary Frame Packer/Parser (`binary_frame.py`):** Packs and unpacks deterministic big-endian binary headers (`struct` + `@dataclass`).

## Usage
```bash
PYTHONPATH=src python3 -m hunter_logger.cli start --name ctf0_practice
PYTHONPATH=src python3 -m hunter_logger.cli status
PYTHONPATH=src python3 -m hunter_logger.cli audit ~/.hunter_logs/<session>/commands.jsonl
```

## Testing
```bash
PYTHONPATH=src pytest -v
```
