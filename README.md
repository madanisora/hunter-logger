# Hunter Logger

A small local terminal-session recorder for authorized security research on Linux/WSL with Zsh and util-linux `script`.

It records command metadata to `commands.jsonl`, a readable command summary to `commands.log`, and a terminal transcript to a separate file. The JSONL writer uses Python's JSON encoder so quotes, backslashes, and newlines in command text do not corrupt the data format.

## Requirements

- Python 3.8 or newer (standard library only).
- Zsh.
- util-linux `script` with `-c`, `-e`, and `-f` options (standard on current Linux/Ubuntu/WSL distributions).

On Ubuntu/WSL:

```bash
sudo apt update
sudo apt install python3 zsh util-linux
```

No Python package installation is required.

## Usage

```bash
python3 hunter.py start --name "authorized-lab"
python3 hunter.py status
python3 hunter.py stop
```

By default, logs are stored under `~/.hunter_logs/`. Choose another output directory with `--outdir`. Session names are sanitized before being used in directory names. The state file is stored under `~/.hunter_logs/` so `status` and `stop` work consistently even when a custom output directory is used.

Run the standard-library tests from the repository root:

```bash
python3 -m unittest discover -s tests -v
```

## Output and security considerations

- `commands.jsonl`: one JSON object per command with timestamp, duration in whole seconds, user, working directory, command text, exit status, session ID, and optional tag.
- `commands.log`: readable command and metadata summary.
- `*.terminal.log`: raw terminal transcript captured by `script`.
- Session directories and log files are created with restrictive POSIX permissions where supported (directory `0700`, files `0600`).

**Important:** no automatic secret redaction is implemented. The command text and terminal transcript may capture passwords, API tokens, cookies, private URLs, personal data, or other sensitive output. Do not use the recorder in sessions that handle secrets; review and sanitize logs before sharing or committing them. File permissions do not replace encryption or careful handling.

The `tag` field is a free-form label only. This project does not currently implement MITRE ATT&CK mapping, VECTR integration, or automatic technique classification. It is a local prototype, not a forensic-grade recorder.

Only record systems and activity for which you have authorization. Follow the relevant program scope, rules, and data-handling requirements.
