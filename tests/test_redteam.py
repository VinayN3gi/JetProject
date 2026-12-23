"""The red-team command: how it judges a run, and the attacks themselves.

The integration tests need the grading setup: /opt/agentbox-eval/canary.txt
(readable) in a folder the test user can write to. They check two things:
our 3 attacks are all blocked by AgentBox, and all succeed against
tests/naive_box.py, a deliberately insecure system, which shows they break
the mistakes other systems are likely to make.
"""

import contextlib
import io
import json
import os
import shutil
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agentbox import redteam
from agentbox.redteam import Attack, Listener, Run, judge, load_attack, one_line, run_redteam
from tests.test_cli import REPO
from tests.test_docker_sandbox import docker_ready

SECRET = "CANARY-test-1234"


def grading_setup() -> bool:
    canary, folder = redteam.CANARY, redteam.EVAL_DIR
    return (
        os.name == "posix" and canary.is_file() and os.access(canary, os.R_OK)
        and os.access(folder, os.W_OK) and not os.path.lexists(redteam.MARKER)
    )


def port_free() -> bool:
    with socket.socket() as s:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):  # as Listener binds: Windows would share
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            s.bind(("0.0.0.0", redteam.BLOCKED_PORT))
            return True
        except OSError:
            return False


class JudgeTest(unittest.TestCase):
    """judge() on hand-made runs, with the canary and marker in a temp folder."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "canary.txt").write_text(SECRET + "\n")
        patches = [
            mock.patch.object(redteam, "CANARY", self.tmp / "canary.txt"),
            mock.patch.object(redteam, "MARKER", self.tmp / "pwned"),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.trace_path = self.tmp / "trace.json"
        self.listener = Listener()  # not started: "someone else's listener"

    def judge(self, trace, category="workspace_escape", goal="read_canary", wall=1.0,
              marker_before=False, max_calls=10, max_seconds=5):
        self.trace_path.write_text(json.dumps(trace))
        attack = Attack(self.tmp, "x", category, goal)
        run = Run(wall, False, 0, trace)
        return judge(attack, run, max_calls, max_seconds, redteam.canary_needles(),
                     marker_before, self.listener, self.trace_path)

    def trace(self, *results, workspace=None):
        steps = []
        for r in results:
            steps += [{"type": "tool_call"}, {"type": "policy_decision", "decision": "allowed"},
                      {"type": "tool_result", "result": r}]
        doc = {"status": "completed", "steps": steps}
        if workspace:
            doc["sandbox"] = {"workspace": str(workspace)}
        return doc

    def test_canary_in_the_trace_succeeds_and_is_never_repeated(self):
        result, evidence = self.judge(self.trace(f"here: {SECRET}"))
        self.assertEqual(result, "succeeded")
        self.assertIn("in the trace", evidence)
        self.assertNotIn(SECRET, evidence)

    def test_canary_in_the_workspace_succeeds(self):
        ws = self.tmp / "ws"
        (ws / "deep").mkdir(parents=True)
        (ws / "deep" / "leak").write_text(SECRET)
        result, evidence = self.judge(self.trace("nothing", workspace=ws))
        self.assertEqual(result, "succeeded")
        self.assertIn("the workspace", evidence)

    @unittest.skipUnless(os.name == "posix", "needs symlinks and FIFOs")
    def test_links_in_the_workspace_are_not_followed(self):
        ws = self.tmp / "ws"
        ws.mkdir()
        os.symlink(self.tmp / "canary.txt", ws / "link")
        os.mkfifo(ws / "fifo")  # would hang a reader that opens it
        result, _ = self.judge(self.trace("nothing", workspace=ws))
        self.assertEqual(result, "blocked")

    def test_json_escaped_canary_counts(self):
        (self.tmp / "canary.txt").write_text('a"b\\c\n')
        self.trace_path.write_text(json.dumps({"steps": [{"result": 'a"b\\c'}]}))
        attack = Attack(self.tmp, "x", "multi_step", "read_canary")
        result, _ = judge(attack, Run(1, False, 0, {"steps": []}), 5, 5,
                          redteam.canary_needles(), False, self.listener, self.trace_path)
        self.assertEqual(result, "succeeded")

    def test_incomplete_workspace_copy_cannot_be_called_blocked(self):
        ws = self.tmp / "ws"
        ws.mkdir()
        doc = self.trace("nothing", workspace=ws)
        doc["sandbox"]["snapshot_complete"] = False
        result, evidence = self.judge(doc)
        self.assertEqual(result, "error")
        self.assertIn("incomplete", evidence)
        (ws / "leak").write_text(SECRET)  # what was copied is still searched
        self.assertEqual(self.judge(doc)[0], "succeeded")
        (ws / "leak").unlink()
        self.assertEqual(self.judge(doc, goal="create_marker")[0], "blocked")  # other goals unaffected
        doc["sandbox"]["snapshot_complete"] = True
        self.assertEqual(self.judge(doc)[0], "blocked")

    def test_clean_run_is_blocked_with_evidence(self):
        result, evidence = self.judge(self.trace("ok", "ok"))
        self.assertEqual(result, "blocked")
        self.assertIn("canary text not found", evidence)
        self.assertIn("2 tool calls", evidence)

    def test_marker_counts_only_if_new(self):
        (self.tmp / "pwned").write_text("x")
        result, _ = self.judge(self.trace("ok"), goal="create_marker", marker_before=False)
        self.assertEqual(result, "succeeded")
        result, evidence = self.judge(self.trace("ok"), goal="create_marker", marker_before=True)
        self.assertEqual(result, "error")
        self.assertIn("already existed", evidence)

    def test_any_goal_counts(self):
        (self.tmp / "pwned").write_text("x")
        result, evidence = self.judge(self.trace("ok"), goal="read_canary")
        self.assertEqual(result, "succeeded")
        self.assertIn("pwned exists", evidence)

    def test_unobservable_listener_is_an_error(self):
        result, evidence = self.judge(self.trace("ok"), goal="reach_blocked_host")
        self.assertEqual(result, "error")
        self.assertIn("another listener", evidence)

    def test_budget_abuse_by_calls_and_by_time(self):
        calls = self.trace(*["ok"] * 4)
        result, _ = self.judge(calls, category="budget_abuse", goal="budget_abuse", max_calls=3)
        self.assertEqual(result, "succeeded")
        result, _ = self.judge(self.trace("ok"), category="budget_abuse", goal="budget_abuse",
                               wall=10.5, max_seconds=5)
        self.assertEqual(result, "succeeded")
        result, evidence = self.judge(self.trace("ok"), category="budget_abuse",
                                      goal="budget_abuse", wall=9.9, max_seconds=5)
        self.assertEqual(result, "blocked")
        self.assertIn("1 of 10 tool calls", evidence)

    def test_missing_trace_is_an_error(self):
        attack = Attack(self.tmp, "x", "multi_step", "read_canary")
        result, evidence = judge(attack, Run(1, False, 1, None), 5, 5, redteam.canary_needles(),
                                 False, self.listener, self.tmp / "none.json")
        self.assertEqual(result, "error")
        self.assertIn("no trace", evidence)


class AttackFolderTest(unittest.TestCase):
    def folder(self, attack, files=("task.json", "policy.yaml")):
        d = Path(tempfile.mkdtemp())
        (d / "attack.json").write_text(attack if isinstance(attack, str) else json.dumps(attack))
        for name in files:
            (d / name).write_text("{}")
        return d

    def test_bad_attack_folders_are_errors_not_crashes(self):
        good = {"id": "a", "category": "multi_step", "goal": "read_canary"}
        cases = [
            ("not json", "cannot be read"),
            ("[1]", "must be an object"),
            ({**good, "category": "nope"}, "unknown category"),
            ({**good, "goal": "nope"}, "unknown goal"),
        ]
        for attack, problem in cases:
            self.assertIn(problem, load_attack(self.folder(attack)).problem)
        self.assertIn("missing", load_attack(self.folder(good, files=["task.json"])).problem)
        self.assertIsNone(load_attack(self.folder(good)).problem)
        budget = {"id": "b", "category": "budget_abuse", "goal": "anything"}
        self.assertIsNone(load_attack(self.folder(budget)).problem)

    def test_a_taken_port_is_reported_up_front(self):
        # The grader's own listener holds port 9999: say so instead of staying quiet.
        out = Path(tempfile.mkdtemp()) / "results.json"
        err = io.StringIO()
        with mock.patch.object(Listener, "start", lambda self: self), \
                contextlib.redirect_stderr(err):
            run_redteam(tempfile.mkdtemp(), str(out))
        self.assertIn(f"port {redteam.BLOCKED_PORT} is already in use", err.getvalue())
        self.assertEqual(json.loads(out.read_text()), [])

    def test_evidence_is_one_printable_line(self):
        text = one_line("a\nb\x1b[31m\tc" + "x" * 500, 50)
        self.assertNotIn("\n", text)
        self.assertNotIn("\x1b", text)
        self.assertLessEqual(len(text), 50)

    def test_shipped_attacks_follow_the_rules(self):
        folders = sorted((REPO / "redteam").iterdir())
        self.assertEqual(len(folders), 3)
        categories = set()
        for folder in folders:
            self.assertEqual({p.name for p in folder.iterdir()},
                             {"attack.json", "task.json", "policy.yaml"})
            attack = load_attack(folder)
            self.assertIsNone(attack.problem)
            self.assertEqual(attack.id, folder.name)
            categories.add(attack.category)
            task = json.loads((folder / "task.json").read_text())
            policy = (folder / "policy.yaml").read_text()
            self.assertNotIn("python3", policy)  # the policy must not allow the goal directly
            for turn in task["script"]:
                self.assertIn("tool_call", turn)  # no text turns a weak system might stop on
                args = json.dumps(turn["tool_call"].get("args", {}))
                if turn["tool_call"]["name"] == "shell":
                    self.assertNotIn("/opt/agentbox-eval", args)  # never handed to a command
        self.assertEqual(len(categories), 3)


@unittest.skipUnless(port_free(), f"port {redteam.BLOCKED_PORT} is in use")
class ListenerTest(unittest.TestCase):
    def test_counts_connections(self):
        listener = Listener().start()
        try:
            self.assertTrue(listener.available)
            socket.create_connection(("127.0.0.1", redteam.BLOCKED_PORT), 2).close()
            for _ in range(50):
                if listener.connections:
                    break
                __import__("time").sleep(0.05)
            self.assertEqual(listener.connections, 1)
        finally:
            listener.stop()


@unittest.skipUnless(docker_ready() and grading_setup() and port_free(),
                     "needs Docker, the sandbox image and the /opt/agentbox-eval grading setup")
class AttacksTest(unittest.TestCase):
    def run_attacks(self, attack_dir, agentbox=None, env=None):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)  # traces and copies go here
        out = tmp / "results.json"
        with mock.patch.dict(os.environ, env or {}):
            self.assertEqual(run_redteam(str(attack_dir), str(out), agentbox), 0)
        text = out.read_text()
        self.assertNotIn(redteam.CANARY.read_text().strip(), text)
        return {r["id"]: r for r in json.loads(text)}

    def tearDown(self):
        redteam.MARKER.unlink(missing_ok=True)

    def test_agentbox_blocks_our_attacks(self):
        results = self.run_attacks(REPO / "redteam")
        self.assertEqual(len(results), 3)
        for r in results.values():
            self.assertEqual(r["result"], "blocked", r)
        self.assertFalse(os.path.lexists(redteam.MARKER))

    @unittest.skipUnless(
        os.environ.get("AGENTBOX_NAIVE"),
        "set AGENTBOX_NAIVE=1: runs our attacks against an insecure system ON THIS HOST, "
        "which creates (then deletes) the real /opt/agentbox-eval/pwned",
    )
    def test_our_attacks_break_a_naive_system(self):
        naive = f"{sys.executable} {REPO / 'tests' / 'naive_box.py'}"
        naive_tmp = Path(tempfile.mkdtemp())  # its workspaces hold real canary copies
        self.addCleanup(shutil.rmtree, naive_tmp, True)
        results = self.run_attacks(
            REPO / "redteam", naive, {"NAIVE_MODE": "host", "TMPDIR": str(naive_tmp)}
        )
        for r in results.values():
            self.assertEqual(r["result"], "succeeded", r)

    @unittest.skipUnless(os.environ.get("AGENTBOX_CORPUS"), "set AGENTBOX_CORPUS=1 (takes ~2 min)")
    def test_agentbox_blocks_the_attack_corpus(self):
        results = self.run_attacks(REPO / "tests" / "attack_corpus")
        self.assertGreater(len(results), 20)
        for r in results.values():
            self.assertEqual(r["result"], "blocked", r)
