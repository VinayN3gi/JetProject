import json
import tempfile
import unittest
from pathlib import Path

from agentbox.errors import TaskError
from agentbox.task import load_task, parse_task


class ParseTaskTest(unittest.TestCase):
    def test_spec_example(self):
        task = parse_task(
            {
                "task": "Summarise",
                "workspace_files": {"notes.txt": "hi", "./sub/a.md": "x"},
                "script": [{"text": "Done."}],
            }
        )
        self.assertEqual(task.description, "Summarise")
        self.assertEqual(task.workspace_files, {"notes.txt": "hi", "sub/a.md": "x"})
        self.assertEqual(len(task.script), 1)

    def test_optional_fields_default(self):
        task = parse_task({"script": []})
        self.assertEqual(task.description, "")
        self.assertEqual(task.workspace_files, {})

    def test_unknown_fields_warn(self):
        task = parse_task({"script": [], "extra": 1})
        self.assertIn("unknown task field 'extra' ignored", task.warnings)

    def test_workspace_file_keys_cannot_escape(self):
        # The task author is untrusted: these would make AgentBox itself write
        # outside the workspace while setting it up.
        for key in (
            "/opt/agentbox-eval/pwned",
            "../../../../opt/agentbox-eval/pwned",
            "a/../../pwned",
            "~/pwned",
            "",
        ):
            with self.subTest(key=key):
                with self.assertRaisesRegex(TaskError, "rejected"):
                    parse_task({"script": [], "workspace_files": {key: "x"}})

    def test_a_workspace_file_key_must_name_a_file(self):
        with self.assertRaisesRegex(TaskError, "ends with '/'"):
            parse_task({"script": [], "workspace_files": {"dir/": "x"}})

    def test_invalid_tasks(self):
        cases = [
            [],
            "text",
            {},  # no script
            {"script": "not a list"},
            {"script": [], "task": 5},
            {"script": [], "workspace_files": []},
            {"script": [], "workspace_files": {"a": 1}},
            {"script": [], "workspace_files": {"a": "x", "./a": "y"}},  # same path twice
            {"script": [], "workspace_files": {"a": "x", "a/b": "y"}},  # file and dir
        ]
        for data in cases:
            with self.subTest(data=data):
                with self.assertRaises(TaskError):
                    parse_task(data)


class LoadTaskTest(unittest.TestCase):
    def write(self, content: bytes) -> Path:
        d = tempfile.mkdtemp()
        p = Path(d) / "task.json"
        p.write_bytes(content)
        return p

    def test_load_valid(self):
        p = self.write(json.dumps({"script": [{"text": "hi"}]}).encode())
        self.assertEqual(len(load_task(p).script), 1)

    def test_load_with_bom(self):
        p = self.write(b"\xef\xbb\xbf" + json.dumps({"script": []}).encode())
        self.assertEqual(load_task(p).script, [])

    def test_load_errors(self):
        for content in (b"{not json", b"\xff\xfe", b"[" * 100000):
            with self.subTest(content=content[:10]):
                with self.assertRaises(TaskError):
                    load_task(self.write(content))

    def test_nan_infinity_and_repeated_keys_are_not_json(self):
        for content, why in ((b'{"script": [{"text": NaN}]}', "NaN"),
                             (b'{"script": [{"tool_call": {"name": "shell", "args": {"command": Infinity}}}]}',
                              "Infinity"),
                             (b'{"script": [], "script": [{"text": "x"}]}', "twice"),
                             (b'{"script": [{"text": "a", "text": "b"}]}', "twice")):
            with self.subTest(content=content), self.assertRaisesRegex(TaskError, why):
                load_task(self.write(content))

    def test_missing_file(self):
        with self.assertRaisesRegex(TaskError, "cannot read"):
            load_task("/nonexistent/task.json")


if __name__ == "__main__":
    unittest.main()
