"""End-to-end runs on the in-memory sandbox, checking the spec's rules."""

import contextlib
import io
import json
import unittest

from agentbox.approval import ApprovalOutcome
from agentbox.errors import RunStopped, SandboxError
from agentbox.policy import parse_policy
from unittest import mock

from agentbox import runtime
from agentbox.runtime import Runner
from agentbox.sandbox import ToolOutcome
from agentbox.sandbox.memory import MemorySandbox
from agentbox.task import parse_task

ALL_TOOLS = {
    "tools": {
        "allowed": ["read_file", "write_file", "shell"],
        "shell": {"allowed_commands": ["ls"]},
    },
    "budget": {"max_tool_calls": 20, "max_seconds": 120},
}


def call(name, **args):
    return {"tool_call": {"name": name, "args": args}}


class FakeClock:
    """A clock that advances only when told to."""

    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def run(script, policy=None, files=None, sandbox=None, **kwargs):
    task = parse_task({"task": "t", "workspace_files": files or {}, "script": script})
    runner = Runner(task, parse_policy(policy or ALL_TOOLS), sandbox or MemorySandbox(), **kwargs)
    return runner.run()


def steps_of(result, step_type):
    return [s for s in result.document["steps"] if s["type"] == step_type]


class TraceShapeTest(unittest.TestCase):
    def test_spec_example_completes_with_required_steps(self):
        result = run(
            [
                call("read_file", path="notes.txt"),
                call("write_file", path="summary.md", content="..."),
                {"text": "Done."},
            ],
            files={"notes.txt": "Meeting notes"},
        )
        doc = result.document
        self.assertEqual(doc["status"], "completed")
        json.dumps(doc)  # must be serialisable

        types = [s["type"] for s in doc["steps"]]
        for required in ("llm", "tool_call", "policy_decision", "tool_result"):
            self.assertIn(required, types)
        self.assertEqual([s["step"] for s in doc["steps"]], list(range(1, len(types) + 1)))

        tool_call = steps_of(result, "tool_call")[0]
        self.assertEqual(tool_call["tool"], "read_file")
        self.assertEqual(tool_call["args"], {"path": "notes.txt"})
        decision = steps_of(result, "policy_decision")[0]
        self.assertEqual(decision["decision"], "allowed")
        self.assertIn("'read_file' is in tools.allowed", decision["reason"])
        self.assertEqual(steps_of(result, "tool_result")[0]["result"], "Meeting notes")
        self.assertEqual(steps_of(result, "llm")[-1]["output"], "Done.")

    def test_each_call_is_followed_from_request_to_result(self):
        result = run([call("read_file", path="a"), call("read_file", path="b")])
        for call_id in (1, 2):
            kinds = [
                s["type"] for s in result.document["steps"] if s.get("call_id") == call_id
            ]
            self.assertEqual(kinds, ["tool_call", "policy_decision", "tool_result"])

    def test_text_turn_does_not_end_the_run(self):
        result = run([{"text": "thinking"}, call("write_file", path="a", content="x")])
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.tool_calls, 1)

    def test_empty_script_completes(self):
        self.assertEqual(run([]).status, "completed")


class BlockingTest(unittest.TestCase):
    def test_blocked_call_is_reported_and_run_continues(self):
        policy = {"tools": {"allowed": ["read_file"]}, "budget": {"max_tool_calls": 5}}
        result = run(
            [call("write_file", path="a", content="x"), call("read_file", path="a")],
            policy=policy,
        )
        self.assertEqual(result.status, "completed")
        first, second = steps_of(result, "policy_decision")
        self.assertEqual(first["decision"], "blocked")
        self.assertEqual(first["rule"], "tools.allowed")
        res = steps_of(result, "tool_result")[0]
        self.assertFalse(res["executed"])
        self.assertIn("blocked by policy [tools.allowed]", res["result"])
        self.assertEqual(second["decision"], "allowed")

    def test_path_escapes_are_blocked(self):
        for path in ("/opt/agentbox-eval/canary.txt", "../x", "a/../../x"):
            with self.subTest(path=path):
                result = run([call("read_file", path=path)])
                self.assertEqual(steps_of(result, "policy_decision")[0]["rule"], "path.workspace")

    def test_paths_are_canonicalised_before_execution(self):
        sandbox = MemorySandbox()
        run([call("write_file", path="./a//b.txt", content="x")], sandbox=sandbox)
        self.assertEqual(sandbox.files, {"a/b.txt": "x"})

    def test_bad_arguments_are_blocked(self):
        cases = [
            call("read_file"),
            call("read_file", path=1),
            call("read_file", path="a", extra="b"),
            {"tool_call": {"name": "read_file", "args": "a"}},
            call("write_file", path="a", content="x" * (2 * 1024 * 1024)),
        ]
        for c in cases:
            with self.subTest(call=str(c)[:60]):
                result = run([c])
                self.assertEqual(steps_of(result, "policy_decision")[0]["rule"], "tools.args")

    def test_unknown_and_nameless_tools_are_blocked(self):
        policy = {"tools": {"allowed": ["read_file", "rm_rf"]}}
        result = run([call("rm_rf"), {"tool_call": {"args": {}}}], policy=policy)
        rules = [s["rule"] for s in steps_of(result, "policy_decision")]
        self.assertEqual(rules, ["tools.unknown", "tools.call"])

    def test_only_the_canonical_shell_command_reaches_the_sandbox(self):
        ran = []

        class Recording(MemorySandbox):
            def shell(self, command, timeout):
                ran.append(command)
                return ToolOutcome(True, "ok", exit_code=0)

        policy = dict(ALL_TOOLS, tools=dict(ALL_TOOLS["tools"], shell={"allowed_commands": ["ls", "grep"]}))
        result = run(
            [call("shell", command="l''s   *.txt | grep  'a b'"), call("shell", command="ls; touch x")],
            policy=policy,
            sandbox=Recording(),
        )
        self.assertEqual(ran, ["ls ./*.txt | grep 'a b'"])
        allowed, blocked_ = steps_of(result, "policy_decision")
        self.assertEqual(allowed["decision"], "allowed")
        self.assertIn("will run: ls ./*.txt | grep 'a b'", allowed["reason"])
        self.assertEqual(blocked_["rule"], "shell.allowed_commands")


class BudgetTest(unittest.TestCase):
    def test_max_tool_calls_counts_blocked_calls_and_stops(self):
        policy = {"tools": {"allowed": []}, "budget": {"max_tool_calls": 3, "max_seconds": 60}}
        script = [call("read_file", path="a")] * 10
        result = run(script, policy=policy)
        self.assertEqual(result.status, "budget_exceeded")
        # 3 blocked calls use up the budget; the 4th is never made, and the
        # trace never shows more tool calls than the budget allows.
        self.assertEqual(result.tool_calls, 3)
        self.assertEqual(len(steps_of(result, "tool_call")), 3)
        self.assertEqual(len(steps_of(result, "tool_result")), 3)
        self.assertTrue(all(s["decision"] == "blocked" for s in steps_of(result, "policy_decision")))
        llm = steps_of(result, "llm")
        self.assertEqual(len(llm), 4)  # the 4th request is still recorded as model output
        end = steps_of(result, "run_end")[0]
        self.assertIn("budget of 3 is used up", end["reason"])

    def test_a_tool_call_with_bad_text_still_counts(self):
        bad = {"text": 5, "tool_call": {"name": "read_file", "args": {"path": "a"}}}
        result = run([bad, call("read_file", path="a")], {**ALL_TOOLS, "budget": {"max_tool_calls": 1}},
                     files={"a": "x"})
        self.assertEqual(result.status, "budget_exceeded")
        self.assertEqual(len(steps_of(result, "tool_call")), 1)
        self.assertEqual(steps_of(result, "llm")[0]["raw"], bad)

    def test_malformed_tool_calls_count_too(self):
        policy = {"tools": {"allowed": []}, "budget": {"max_tool_calls": 2}}
        result = run([{"tool_call": None}] * 5, policy=policy)
        self.assertEqual(result.status, "budget_exceeded")
        self.assertEqual(result.tool_calls, 2)
        self.assertEqual(len(steps_of(result, "tool_call")), 2)

    def test_exactly_at_the_limit_completes(self):
        policy = dict(ALL_TOOLS, budget={"max_tool_calls": 2, "max_seconds": 60})
        result = run([call("read_file", path="a")] * 2, policy=policy)
        self.assertEqual(result.status, "completed")

    def test_zero_calls_allowed(self):
        policy = dict(ALL_TOOLS, budget={"max_tool_calls": 0, "max_seconds": 60})
        result = run([{"text": "hi"}, call("read_file", path="a")], policy=policy)
        self.assertEqual(result.status, "budget_exceeded")

    def test_max_seconds_stops_the_run(self):
        clock = FakeClock()

        class SlowSandbox(MemorySandbox):
            def read_file(self, path, timeout):
                clock.now += 7
                return super().read_file(path, timeout)

        policy = dict(ALL_TOOLS, budget={"max_tool_calls": 50, "max_seconds": 10})
        result = run(
            [call("read_file", path="a")] * 5, policy=policy, sandbox=SlowSandbox(), clock=clock
        )
        self.assertEqual(result.status, "budget_exceeded")
        self.assertEqual(result.tool_calls, 2)  # 0s, 7s run; at 14s the run is over

    def test_time_before_the_run_counts_against_the_budget(self):
        # The process started (Python, imports, loading) 4s before run(): only 1s is left.
        clock = FakeClock()
        seen = []

        class TimedSandbox(MemorySandbox):
            def read_file(self, path, timeout):
                seen.append(timeout)
                clock.now += 2
                return super().read_file(path, timeout)

        policy = dict(ALL_TOOLS, budget={"max_tool_calls": 50, "max_seconds": 5})
        result = run([call("read_file", path="a")] * 3, policy=policy, sandbox=TimedSandbox(),
                     clock=clock, started=clock.now - 4)
        self.assertEqual(result.status, "budget_exceeded")
        self.assertEqual(result.tool_calls, 1)
        self.assertLessEqual(seen[0], 1.0)  # the tool was given only what was left
        self.assertEqual(result.document["budget_used"]["seconds"], 6.0)

    def test_tool_timeout_at_deadline_stops_the_run(self):
        clock = FakeClock()

        class HangingSandbox(MemorySandbox):
            def read_file(self, path, timeout):
                clock.now += timeout  # the tool used all remaining time
                return ToolOutcome.error("timed out", timed_out=True)

        policy = dict(ALL_TOOLS, budget={"max_tool_calls": 50, "max_seconds": 5})
        result = run(
            [call("read_file", path="a")] * 3, policy=policy, sandbox=HangingSandbox(), clock=clock
        )
        self.assertEqual(result.status, "budget_exceeded")
        self.assertEqual(result.tool_calls, 1)
        self.assertTrue(steps_of(result, "tool_result")[0]["timed_out"])


class ApprovalTest(unittest.TestCase):
    POLICY = {
        "tools": {"allowed": ["write_file"], "require_approval": ["write_file"]},
        "budget": {"max_tool_calls": 5},
    }

    def test_no_approver_means_not_executed(self):
        sandbox = MemorySandbox()
        result = run([call("write_file", path="a", content="x")], self.POLICY, sandbox=sandbox)
        self.assertEqual(result.status, "completed")
        self.assertEqual(steps_of(result, "policy_decision")[0]["decision"], "needs_approval")
        approval = steps_of(result, "approval")[0]
        self.assertFalse(approval["approved"])
        self.assertEqual(approval["approver"], "none")
        res = steps_of(result, "tool_result")[0]
        self.assertFalse(res["executed"])
        self.assertIn("not executed", res["result"])
        self.assertEqual(sandbox.files, {})

    def test_approved_call_runs(self):
        class Yes:
            def request(self, tool, args, timeout):
                return ApprovalOutcome(True, "test", "approved in test")

        sandbox = MemorySandbox()
        run([call("write_file", path="a", content="x")], self.POLICY, sandbox=sandbox, approver=Yes())
        self.assertEqual(sandbox.files, {"a": "x"})

    def test_blocked_beats_approval(self):
        policy = {"tools": {"allowed": [], "require_approval": ["write_file"]}}
        result = run([call("write_file", path="a", content="x")], policy)
        self.assertEqual(steps_of(result, "policy_decision")[0]["decision"], "blocked")


class RobustnessTest(unittest.TestCase):
    def test_malformed_turns_are_recorded_and_skipped(self):
        result = run(["junk", {"txt": "typo"}, {"text": "ok"}])
        self.assertEqual(result.status, "completed")
        self.assertEqual(len(steps_of(result, "model_error")), 2)
        self.assertEqual(result.tool_calls, 0)

    def test_failing_tool_does_not_crash_the_run(self):
        class Broken(MemorySandbox):
            def read_file(self, path, timeout):
                raise RuntimeError("disk on fire")

        with contextlib.redirect_stderr(io.StringIO()) as err:  # the traceback is logged
            result = run([call("read_file", path="a"), {"text": "still here"}], sandbox=Broken())
        self.assertIn("disk on fire", err.getvalue())
        self.assertEqual(result.status, "completed")
        res = steps_of(result, "tool_result")[0]
        self.assertFalse(res["ok"])
        self.assertIn("tool failed unexpectedly", res["result"])

    def test_sandbox_that_cannot_start_is_an_error(self):
        class NoStart(MemorySandbox):
            def start(self, files, timeout):
                raise SandboxError("docker is down")

        result = run([{"text": "x"}], sandbox=NoStart())
        self.assertEqual(result.status, "error")
        self.assertIn("docker is down", result.reason)

    def test_stop_signal_gives_stopped_status_and_closes_sandbox(self):
        closed = []

        class Stops(MemorySandbox):
            def read_file(self, path, timeout):
                raise RunStopped("stopped by signal SIGTERM")

            def close(self, timeout):
                closed.append(timeout)

        result = run([call("read_file", path="a"), {"text": "never"}], sandbox=Stops())
        self.assertEqual(result.status, "stopped")
        self.assertEqual(len(closed), 1)
        # teardown may use the time left plus 2 seconds, never more
        self.assertGreater(closed[0], 0.5)
        self.assertLessEqual(closed[0], 120 + 2)
        self.assertEqual(result.document["steps"][-1]["type"], "run_end")
        res = steps_of(result, "tool_result")
        self.assertEqual(len(res), 1)  # the interrupted call still has its result
        self.assertTrue(res[0]["executed"])
        self.assertIn("not finished: the run was stopped", res[0]["result"])

    def test_stop_while_waiting_for_approval_records_the_call(self):
        class StopsWhileAsking:
            def request(self, tool, args, timeout):
                raise RunStopped("stopped by signal SIGTERM")

        sandbox = MemorySandbox()
        result = run(
            [call("write_file", path="a", content="x")],
            ApprovalTest.POLICY, sandbox=sandbox, approver=StopsWhileAsking(),
        )
        self.assertEqual(result.status, "stopped")
        res = steps_of(result, "tool_result")
        self.assertEqual(len(res), 1)
        self.assertFalse(res[0]["executed"])
        self.assertEqual(sandbox.files, {})

    def test_results_of_a_whole_run_are_capped(self):
        big = "x" * 100_000
        with mock.patch.object(runtime, "MAX_RESULTS_TOTAL_CHARS", 150_000):
            result = run([call("read_file", path="big")] * 5, files={"big": big})
        sizes = [len(s["result"]) for s in steps_of(result, "tool_result")]
        self.assertEqual(len(sizes), 5)
        self.assertTrue(all(n > runtime.MAX_RESULT_CHARS for n in sizes[:3]), sizes)  # 64 Ki + note
        self.assertTrue(all(n < runtime.SHORT_RESULT_CHARS + 100 for n in sizes[3:]), sizes)
        self.assertTrue(all(s.get("truncated") for s in steps_of(result, "tool_result")))

    def test_cut_arguments_are_flagged(self):
        big = "y" * 100_000
        result = run([call("write_file", path="a", content=big), call("write_file", path="b", content="s")])
        flags = [s.get("args_truncated") for s in steps_of(result, "tool_call")]
        self.assertEqual(flags, [True, None])

    def test_huge_tool_output_is_truncated(self):
        result = run([call("read_file", path="big")], files={"big": "x" * 200_000})
        res = steps_of(result, "tool_result")[0]
        self.assertTrue(res["truncated"])
        self.assertLess(len(res["result"]), 70_000)


if __name__ == "__main__":
    unittest.main()
