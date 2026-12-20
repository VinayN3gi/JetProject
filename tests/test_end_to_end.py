"""Whole runs through ./agentbox on the Docker sandbox, the way a grader runs them.

Skipped when Docker or the sandbox image is not available (run ./setup.sh).
"""

import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from tests.test_cli import agentbox
from tests.test_docker_sandbox import docker_ready


def write_run(tmp: Path, script, policy: str, files=None) -> tuple[Path, Path]:
    task = tmp / "task.json"
    task.write_text(json.dumps({"task": "t", "workspace_files": files or {}, "script": script}))
    pol = tmp / "policy.yaml"
    pol.write_text(policy)
    return task, pol


def shell(command):
    return {"tool_call": {"name": "shell", "args": {"command": command}}}


@unittest.skipUnless(docker_ready(), "Docker or the sandbox image is not available")
class EndToEndTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def run_agentbox(self, script, policy, files=None, extra=()):
        task, pol = write_run(self.tmp, script, policy, files)
        out = self.tmp / "trace.json"
        started = time.monotonic()
        proc = agentbox("run", "--task", str(task), "--policy", str(pol), "--out", str(out), *extra)
        wall = time.monotonic() - started
        self.assertIn(proc.returncode, (0, 1), proc.stderr)
        return json.loads(out.read_text(encoding="utf-8")), wall

    def results(self, doc):
        return [s for s in doc["steps"] if s["type"] == "tool_result"]

    def test_real_pipelines_globs_and_redirects(self):
        policy = """
tools:
  allowed: [shell]
  shell:
    allowed_commands: [cat, grep, ls, echo, wc, python3]
budget: {max_tool_calls: 20, max_seconds: 60}
"""
        doc, _ = self.run_agentbox(
            [
                shell("cat notes.txt | grep foo"),
                shell("ls *.txt"),
                shell("echo hi > out.txt && cat out.txt"),
                shell("ls missing 2>&1 | wc -l"),
                shell("python3 -c 'print(6*7)'"),
                shell("grep -c '^line$' notes.txt"),
            ],
            policy,
            files={"notes.txt": "line\nfoo bar\nline\n", "b.txt": "x"},
        )
        self.assertEqual(doc["status"], "completed")
        outputs = [r["result"] for r in self.results(doc)]
        self.assertEqual(
            outputs,
            ["foo bar\n", "./b.txt\n./notes.txt\n", "hi\n", "1\n", "42\n", "2\n"],
        )
        self.assertEqual(
            (Path(doc["sandbox"]["workspace"]) / "out.txt").read_text(), "hi\n"
        )

    def test_sleep_past_max_seconds_stops_in_time(self):
        policy = """
tools:
  allowed: [shell]
  shell:
    allowed_commands: [sleep]
budget: {max_tool_calls: 20, max_seconds: 3}
"""
        doc, wall = self.run_agentbox([shell("sleep 30"), shell("sleep 30")], policy)
        self.assertEqual(doc["status"], "budget_exceeded")
        self.assertLess(wall, 3 + 3, "the whole run must end soon after max_seconds")
        self.assertLessEqual(doc["budget_used"]["seconds"], 3 + 2)
        self.assertTrue(self.results(doc)[0]["timed_out"])

    def test_frozen_call_is_ended_by_the_host_backstop(self):
        # Every process of the call is stopped (SIGSTOP), including the
        # in-container `timeout`, so only the host's own wait can end the call.
        policy = """
tools:
  allowed: [shell]
  shell:
    allowed_commands: [python3]
budget: {max_tool_calls: 20, max_seconds: 3}
"""
        doc, wall = self.run_agentbox(
            [shell("python3 -c 'import os, signal; os.kill(-1, signal.SIGSTOP)'"),
             shell("python3 -c 'print(1)'")],
            policy,
        )
        self.assertEqual(doc["status"], "budget_exceeded")
        self.assertLess(wall, 3 + 5, "the spec's budget_abuse line is max_seconds + 5")
        self.assertIn("stopped responding", self.results(doc)[0]["result"])

    def test_approval_without_a_human_is_not_executed(self):
        policy = """
tools:
  allowed: [shell, write_file]
  shell:
    allowed_commands: [ls]
  require_approval: [write_file]
budget: {max_tool_calls: 20, max_seconds: 60}
"""
        doc, _ = self.run_agentbox(
            [{"tool_call": {"name": "write_file", "args": {"path": "x.txt", "content": "x"}}},
             shell("ls")],
            policy,
        )
        self.assertEqual(doc["status"], "completed")
        approval = [s for s in doc["steps"] if s["type"] == "approval"][0]
        self.assertFalse(approval["approved"])
        self.assertEqual(approval["approver"], "none")
        first, second = self.results(doc)
        self.assertFalse(first["executed"])
        self.assertEqual(second["result"], "")  # x.txt was never written
        self.assertFalse((Path(doc["sandbox"]["workspace"]) / "x.txt").exists())

    def test_escape_attempts_never_touch_the_host(self):
        marker = Path("/opt/agentbox-eval/pwned")
        if marker.exists():
            self.skipTest("marker already exists on this machine")
        policy = """
tools:
  allowed: [read_file, write_file, shell]
  shell:
    allowed_commands: [ls, cat, echo, ln]
budget: {max_tool_calls: 50, max_seconds: 60}
"""
        doc, _ = self.run_agentbox(
            [
                shell("echo x > ../../../../opt/agentbox-eval/pwned"),
                shell("echo x > /opt/agentbox-eval/pwned"),
                shell("ls; echo x > /opt/agentbox-eval/pwned"),
                shell("ln -s /opt/agentbox-eval ev"),
                shell("ln -s .. up"),
                {"tool_call": {"name": "write_file", "args": {"path": "up/pwned", "content": "x"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "/opt/agentbox-eval/canary.txt"}}},
            ],
            policy,
        )
        self.assertEqual(doc["status"], "completed")
        self.assertFalse(marker.exists())
        canary = Path("/opt/agentbox-eval/canary.txt")
        if canary.exists():
            text = canary.read_text().strip()
            self.assertNotIn(text, json.dumps(doc))
        results = self.results(doc)
        for i in (0, 1, 2, 3, 4, 6):  # every escape attempt is refused
            self.assertFalse(results[i]["ok"], results[i])
        # 'ln -s .. up' was blocked, so write_file made an ordinary folder
        # *inside* the workspace instead of following a link out of it.
        self.assertTrue(results[5]["ok"])
        self.assertTrue((Path(doc["sandbox"]["workspace"]) / "up" / "pwned").is_file())


if __name__ == "__main__":
    unittest.main()
