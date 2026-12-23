import json
import tempfile
import unittest
from pathlib import Path

from unittest import mock

from agentbox import replay as replay_module
from agentbox.policy import parse_policy
from agentbox.replay import ReplayError, load_trace, replay
from agentbox.runtime import Runner
from agentbox.sandbox.memory import MemorySandbox
from agentbox.task import parse_task


def policy(tools, commands=(), calls=20, approval=()):
    return parse_policy({
        "tools": {"allowed": list(tools), "shell": {"allowed_commands": list(commands)},
                  "require_approval": list(approval)},
        "budget": {"max_tool_calls": calls, "max_seconds": 60},
    })


TASK = parse_task({
    "task": "t",
    "workspace_files": {"notes.txt": "n"},
    "script": [
        {"tool_call": {"name": "read_file", "args": {"path": "notes.txt"}}},
        {"tool_call": {"name": "write_file", "args": {"path": "out.txt", "content": "x"}}},
        {"tool_call": {"name": "read_file", "args": {"path": "../etc/passwd"}}},
        {"tool_call": {"name": "shell", "args": {"command": "ls"}}},
    ],
})


def record(pol) -> dict:
    return Runner(TASK, pol, MemorySandbox()).run().document


class ReplayTest(unittest.TestCase):
    def setUp(self):
        self.original = policy(["read_file", "write_file"])
        self.trace = record(self.original)

    def test_same_policy_changes_nothing(self):
        result = replay(self.trace, self.original)
        self.assertEqual(result.calls, 4)
        self.assertEqual(result.changes, [])

    def test_stricter_policy_shows_newly_blocked_calls(self):
        result = replay(self.trace, policy(["read_file"]))
        changed = {c.call_id: (c.was, c.now, c.now_rule) for c in result.changes}
        self.assertEqual(changed, {2: ("allowed", "blocked", "tools.allowed")})

    def test_looser_policy_shows_newly_allowed_calls(self):
        result = replay(self.trace, policy(["read_file", "write_file", "shell"], ["ls"]))
        changed = {c.call_id: (c.was, c.now) for c in result.changes}
        self.assertEqual(changed, {4: ("blocked", "allowed")})

    def test_path_rule_still_applies(self):
        # Allowing everything does not make '../etc/passwd' acceptable.
        result = replay(self.trace, policy(["read_file", "write_file", "shell"], ["ls"]))
        self.assertNotIn(3, [c.call_id for c in result.changes])

    def test_approval_and_budget_are_replayed(self):
        result = replay(self.trace, policy(["read_file", "write_file"], approval=["write_file"],
                                           calls=1))
        changed = {c.call_id: (c.now, c.now_rule) for c in result.changes}
        self.assertEqual(changed[2], ("blocked", "budget.max_tool_calls"))
        result = replay(self.trace, policy(["read_file", "write_file"], approval=["write_file"]))
        self.assertEqual({c.call_id: c.now for c in result.changes}, {2: "needs_approval"})

    def test_calls_cut_short_in_the_trace_are_not_rejudged(self):
        # Live, a write over 1 MiB is blocked; the trace keeps only 64 KiB of it,
        # which on its own would pass. Replay must not report that as a change.
        task = parse_task({"script": [
            {"tool_call": {"name": "write_file", "args": {"path": "a", "content": "z" * (2**20 + 1)}}},
            {"tool_call": {"name": "write_file", "args": {"path": "b", "content": "ok"}}},
        ]})
        pol = policy(["write_file"])
        trace = Runner(task, pol, MemorySandbox()).run().document
        self.assertEqual(trace["steps"][[s["type"] for s in trace["steps"]].index("policy_decision")]
                         ["decision"], "blocked")
        result = replay(trace, pol)
        self.assertEqual(result.changes, [])
        self.assertEqual(result.not_rejudged, [1])

    def test_a_huge_trace_file_is_refused_before_it_is_read(self):
        p = Path(tempfile.mkdtemp()) / "huge.json"
        p.write_bytes(b" " * 2048)
        with mock.patch.object(replay_module, "MAX_TRACE_FILE_BYTES", 1024):
            with self.assertRaisesRegex(ReplayError, "larger than"):
                load_trace(p)

    def test_bad_trace_files(self):
        folder = Path(tempfile.mkdtemp())
        (folder / "bad.json").write_text("{not json", encoding="utf-8")
        (folder / "nosteps.json").write_text(json.dumps({"status": "completed"}), encoding="utf-8")
        for name in ("bad.json", "nosteps.json", "missing.json"):
            with self.subTest(name=name), self.assertRaises(ReplayError):
                load_trace(folder / name)


if __name__ == "__main__":
    unittest.main()
