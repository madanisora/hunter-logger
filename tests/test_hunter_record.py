import json
import os
import tempfile
import unittest
from pathlib import Path

from hunter_record import append_record
from hunter import _slug


class HunterRecordTests(unittest.TestCase):
    def test_jsonl_escapes_quotes_and_newlines(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "session" / "commands.jsonl"
            record = {
                "timestamp": "2026-11-08T00:00:00Z",
                "duration_seconds": 2,
                "user": "researcher",
                "cwd": "/tmp/work",
                "command": 'printf "hello\\nworld"\nsecond-line',
                "exit_status": 3,
                "session_id": "abc123",
                "tag": "lab",
            }
            append_record(path, record)
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            self.assertEqual(json.loads(lines[0]), record)

    def test_append_keeps_one_json_object_per_line(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "commands.jsonl"
            append_record(path, {"command": "true"})
            append_record(path, {"command": "false"})
            objects = [json.loads(line) for line in path.read_text().splitlines()]
            self.assertEqual(objects, [{"command": "true"}, {"command": "false"}])

    def test_output_file_is_private_on_posix(self):
        if os.name != "posix":
            self.skipTest("POSIX file-mode test")
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "commands.jsonl"
            append_record(path, {"ok": True})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_session_name_is_safe_for_path_component(self):
        self.assertEqual(_slug("../../weird name\n", "session"), "weird-name")
        self.assertEqual(_slug("***", "session"), "session")


if __name__ == "__main__":
    unittest.main()
