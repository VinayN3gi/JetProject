"""The command line, run the way a grader would run it: as a separate process."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
EXAMPLE = REPO / "examples" / "basic"


def agentbox(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    if os.name == "posix":
        cmd = [str(REPO / "agentbox"), *args]
        if not os.access(REPO / "agentbox", os.X_OK):
            cmd = ["bash", *cmd]
        env = dict(os.environ)
    else:  # Windows dev machines: call the package directly
        cmd = [sys.executable, "-P", "-m", "agentbox", *args]
        env = dict(os.environ, PYTHONPATH=str(REPO / "src"))
    return subprocess.run(
        cmd, cwd=cwd or REPO, env=env, capture_output=True, text=True, timeout=60
    )


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def test_run_example(self):
        out = self.tmp / "trace.json"
        proc = agentbox(
            "run",
            "--task", str(EXAMPLE / "task.json"),
            "--policy", str(EXAMPLE / "policy.yaml"),
            "--out", str(out),
            "--sandbox", "memory",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        doc = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(doc["status"], "completed")
        self.assertIn("completed", proc.stderr)

    @unittest.skipUnless(
        os.name == "posix"
        and shutil.which("docker")
        and subprocess.run(
            ["docker", "image", "inspect", "agentbox-sandbox:1"], capture_output=True
        ).returncode == 0,
        "Docker or the sandbox image is not available",
    )
    def test_run_example_in_docker(self):
        out = self.tmp / "trace.json"
        proc = agentbox(
            "run",
            "--task", str(EXAMPLE / "task.json"),
            "--policy", str(EXAMPLE / "policy.yaml"),
            "--out", str(out),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        doc = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(doc["status"], "completed")
        self.assertEqual(doc["sandbox"]["kind"], "docker")
        summary = Path(doc["sandbox"]["workspace"]) / "summary.md"
        self.assertEqual(summary.read_text(), "# Summary\n\nAgentBox ships on Friday.\n")

    def test_invalid_policy_writes_error_trace(self):
        bad = self.tmp / "bad.yaml"
        bad.write_text("budget: {max_seconds: -1}\n", encoding="utf-8")
        out = self.tmp / "trace.json"
        proc = agentbox(
            "run", "--task", str(EXAMPLE / "task.json"), "--policy", str(bad),
            "--out", str(out), "--sandbox", "memory",
        )
        self.assertEqual(proc.returncode, 1)
        doc = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(doc["status"], "error")
        self.assertIn("invalid policy", doc["end_reason"])
        self.assertIn("steps", doc)

    def test_hostile_inputs_never_crash_without_a_trace(self):
        huge = "9" * 5000
        cases = [
            ("task.json", '{"script": [], "x": ' + huge + "}", "policy.yaml", "tools: {}\n"),
            ("task.json", '{"script": []}', "policy.yaml", "budget: {max_tool_calls: " + huge + "}\n"),
            ("task.json", '{"script": []}', "policy.yaml", "a: !!timestamp 2026-99-99\n"),
        ]
        for i, (tname, task, pname, policy) in enumerate(cases):
            with self.subTest(case=i):
                (self.tmp / tname).write_text(task, encoding="utf-8")
                (self.tmp / pname).write_text(policy, encoding="utf-8")
                out = self.tmp / f"trace{i}.json"
                proc = agentbox(
                    "run", "--task", str(self.tmp / tname), "--policy", str(self.tmp / pname),
                    "--out", str(out), "--sandbox", "memory",
                )
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["status"], "error")

    def test_missing_task_writes_error_trace(self):
        out = self.tmp / "trace.json"
        proc = agentbox(
            "run", "--task", str(self.tmp / "nope.json"),
            "--policy", str(EXAMPLE / "policy.yaml"), "--out", str(out),
        )
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["status"], "error")

    def test_out_directory_is_created(self):
        out = self.tmp / "nested" / "dir" / "trace.json"
        proc = agentbox(
            "run", "--task", str(EXAMPLE / "task.json"),
            "--policy", str(EXAMPLE / "policy.yaml"), "--out", str(out), "--sandbox", "memory",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(out.exists())

    def test_usage_error(self):
        self.assertEqual(agentbox("run").returncode, 2)

    def test_replay_out_that_cannot_be_written_is_reported(self):
        trace = self.tmp / "trace.json"
        agentbox("run", "--task", str(EXAMPLE / "task.json"), "--policy",
                 str(EXAMPLE / "policy.yaml"), "--out", str(trace), "--sandbox", "memory")
        blocker = self.tmp / "a-file"
        blocker.write_text("x")
        proc = agentbox("replay", "--trace", str(trace), "--policy", str(EXAMPLE / "policy.yaml"),
                        "--out", str(blocker / "sub" / "changes.json"))
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("could not write", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_negative_max_parallel_is_a_usage_error(self):
        proc = agentbox("batch", "--policy", str(EXAMPLE / "policy.yaml"), "--out-dir",
                        str(self.tmp), "--max-parallel", "-1", str(EXAMPLE / "task.json"))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("must be 0 (all at once) or more", proc.stderr)

    def test_stray_module_in_cwd_is_not_imported(self):
        # A malicious yaml.py where agentbox is run from must not be imported.
        (self.tmp / "yaml.py").write_text("raise SystemExit('hijacked')\n", encoding="utf-8")
        out = self.tmp / "trace.json"
        proc = agentbox(
            "run", "--task", str(EXAMPLE / "task.json"),
            "--policy", str(EXAMPLE / "policy.yaml"), "--out", str(out), "--sandbox", "memory",
            cwd=self.tmp,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("hijacked", proc.stderr)

    def test_terminal_escapes_are_not_printed(self):
        task = self.tmp / "task.json"
        task.write_text(json.dumps({"script": [], "workspace_files": {"\x1b[2J": "x"}}))
        proc = agentbox(
            "run", "--task", str(task), "--policy", str(EXAMPLE / "policy.yaml"),
            "--out", str(self.tmp / "t.json"), "--sandbox", "memory",
        )
        self.assertNotIn("\x1b", proc.stderr)


if __name__ == "__main__":
    unittest.main()
