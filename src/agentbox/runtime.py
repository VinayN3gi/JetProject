"""The runtime: runs one agent on one task, under one policy, in one sandbox.

The loop, for each model turn:

    model.next_turn() ─► record `llm`
        text turn       ─► continue
        tool call       ─► record `tool_call`
                           PolicyEngine.evaluate ─► record `policy_decision`
                           blocked        ─► agent gets "blocked by policy ..."
                           needs_approval ─► approver ─► record `approval`
                           allowed        ─► sandbox executes
                           record `tool_result` ─► continue

The run ends when the model is finished (`completed`), a budget is used up
(`budget_exceeded`), a stop signal arrives (`stopped`), or AgentBox itself
fails (`error`). Bad input and failing tools never crash a run: they become
error messages the agent sees as tool results.
"""

import secrets
import sys
import time
import traceback
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from agentbox import __version__
from agentbox.approval import Approver, DenyApprover
from agentbox.engine import CallContext, PolicyEngine, PreparedCall, Verdict
from agentbox.errors import RunStopped, SandboxError
from agentbox.model import MalformedTurn, Model, ScriptedModel, TextTurn, ToolCallTurn
from agentbox.policy import Policy
from agentbox.sandbox import Sandbox, ToolOutcome
from agentbox.task import Task
from agentbox.trace import Trace, clip, clip_value

MAX_RESULT_CHARS = 64 * 1024  # longest tool result the agent (and trace) gets
# All results of one run together: past this, each result keeps only its start,
# so thousands of big outputs cannot grow the host process or the trace file
# without bound (the task file, the other source of trace text, is capped).
MAX_RESULTS_TOTAL_CHARS = 32 * 1024 * 1024
SHORT_RESULT_CHARS = 4 * 1024


def new_run_id() -> str:
    return time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(4)


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="milliseconds")


@dataclass
class RunResult:
    run_id: str
    status: str  # completed | budget_exceeded | stopped | error
    reason: str
    tool_calls: int
    seconds: float
    document: dict[str, Any]


class Runner:
    def __init__(
        self,
        task: Task,
        policy: Policy,
        sandbox: Sandbox,
        *,
        run_id: str | None = None,
        model: Model | None = None,
        approver: Approver | None = None,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        started: float | None = None,
    ):
        """`started`: a clock() reading the time budget counts from (default: run())."""
        self.task = task
        self.policy = policy
        self.sandbox = sandbox
        self.run_id = run_id or new_run_id()
        self.model = model or ScriptedModel(task.script)
        self.approver = approver or DenyApprover()
        self.engine = PolicyEngine(policy)
        self._clock = clock
        self._wall = wall_clock
        self._started = started
        self.tool_calls = 0
        self.history: list[dict[str, Any]] = []
        self._result_chars = 0  # result text kept so far, for MAX_RESULTS_TOTAL_CHARS

    # -- timing -------------------------------------------------------------

    def _elapsed(self) -> float:
        return self._clock() - self._t0

    def _remaining(self) -> float:
        return self.policy.max_seconds - self._elapsed()

    # -- the run ------------------------------------------------------------

    def run(self) -> RunResult:
        self._t0 = self._clock() if self._started is None else self._started
        started_at = self._wall() - self._elapsed()
        self.trace = Trace(self._clock, t0=self._t0)
        self.trace.record(
            "run_start",
            run_id=self.run_id,
            task=self.task.summary(),
            policy=self.policy.to_dict(),
            warnings=list(self.policy.warnings) + list(self.task.warnings),
            sandbox=self.sandbox.name,
        )

        try:
            status, reason = self._loop()
        except RunStopped as e:
            status, reason = "stopped", str(e) or "the run was stopped"
        except KeyboardInterrupt:
            status, reason = "stopped", "interrupted (SIGINT)"
        except Exception as e:  # AgentBox's own bug: record it, never crash
            traceback.print_exc(file=sys.stderr)
            status, reason = "error", f"internal error: {type(e).__name__}: {e}"
        finally:
            try:
                # Teardown counts against the run: copy the workspace for at most
                # 2 seconds past the deadline (at least half a second).
                self.sandbox.close(timeout=max(0.5, self._remaining() + 2))
                self.trace.record("sandbox_stop", **self._sandbox_info())
            except (RunStopped, KeyboardInterrupt) as e:  # stopped while cleaning up
                status, reason = "stopped", str(e) or "interrupted (SIGINT)"
                self.trace.record("sandbox_error", error=f"closing the sandbox was cut short: {reason}")
            except Exception as e:
                self.trace.record("sandbox_error", error=f"closing the sandbox failed: {e}")

        seconds = round(self._elapsed(), 3)
        self.trace.record("run_end", status=status, reason=reason)
        document = {
            "status": status,
            "end_reason": reason,
            "run_id": self.run_id,
            "agentbox_version": __version__,
            "started_at": _iso(started_at),
            "ended_at": _iso(self._wall()),
            "budget_used": {
                "tool_calls": self.tool_calls,
                "max_tool_calls": self.policy.max_tool_calls,
                "seconds": seconds,
                "max_seconds": self.policy.max_seconds,
            },
            "task": self.task.summary(),
            "policy": self.policy.to_dict(),
            "warnings": list(self.policy.warnings) + list(self.task.warnings),
            "sandbox": self._sandbox_info(),
            "steps": self.trace.steps,
        }
        return RunResult(self.run_id, status, reason, self.tool_calls, seconds, document)

    def _sandbox_info(self) -> dict[str, Any]:
        try:
            return self.sandbox.info()
        except Exception:
            return {"kind": self.sandbox.name}

    def _loop(self) -> tuple[str, str]:
        try:
            self.sandbox.start(self.task.workspace_files, timeout=max(self._remaining(), 0))
        except SandboxError as e:
            return "error", f"the sandbox could not start: {e}"
        self.trace.record("sandbox_start", **self._sandbox_info())

        turn_number = 0
        while True:
            if self._remaining() <= 0:
                return "budget_exceeded", self._time_budget_reason()

            turn = self.model.next_turn(self.history)
            if turn is None:
                return "completed", "the model has no more turns"
            turn_number += 1

            if isinstance(turn, MalformedTurn):
                self.trace.record(
                    "model_error", turn=turn_number, error=turn.error, raw=clip_value(turn.raw)
                )
                self.history.append({"role": "assistant", "turn": turn_number, "error": turn.error})
                continue

            if isinstance(turn, TextTurn):
                self.trace.record("llm", turn=turn_number, output=clip(turn.text)[0])
                self.history.append({"role": "assistant", "turn": turn_number, "text": turn.text})
                continue

            assert isinstance(turn, ToolCallTurn)
            stop = self._tool_call(turn, turn_number)
            if stop is not None:
                return stop

    def _tool_call(self, turn: ToolCallTurn, turn_number: int) -> tuple[str, str] | None:
        """Handle one tool call. Returns (status, reason) if the run must stop."""
        name = turn.name if isinstance(turn.name, str) else None
        args = clip_value(turn.args)
        # Replay must not judge a shortened copy as if it were the real call.
        cut = {"args_truncated": True} if args is not turn.args and args != turn.args else {}
        raw = {} if turn.raw is None else {"raw": clip_value(turn.raw)}
        self.trace.record(
            "llm",
            turn=turn_number,
            output=clip(turn.text or "")[0],
            tool_call={"name": clip_value(turn.name), "args": args},
            **raw,
        )

        # Once the budget is used up, the next call is not made at all: it is in
        # the trace as the model's output (above), but the trace never holds
        # more tool calls than max_tool_calls allows.
        limit = self.policy.max_tool_calls
        if self.tool_calls >= limit:
            return (
                "budget_exceeded",
                f"the tool-call budget of {limit} is used up: the model asked for "
                f"call {self.tool_calls + 1}, which was not run",
            )

        self.tool_calls += 1
        call_id = self.tool_calls
        self.history.append(
            {
                "role": "assistant",
                "turn": turn_number,
                "text": turn.text,
                "tool_call": {"name": turn.name, "args": turn.args},
            }
        )
        self.trace.record(
            "tool_call", call_id=call_id, turn=turn_number, tool=name, args=args, **cut
        )

        ctx = CallContext(call_number=call_id, elapsed=self._elapsed())
        decision, prepared = self.engine.evaluate(turn, ctx)
        self.trace.record(
            "policy_decision",
            call_id=call_id,
            decision=decision.verdict.value,
            rule=decision.rule,
            reason=decision.reason,
        )

        stop: tuple[str, str] | None = None
        executed = False
        outcome: ToolOutcome | None = None
        try:
            if decision.verdict is Verdict.BLOCKED:
                outcome = ToolOutcome(
                    False, f"blocked by policy [{decision.rule}]: {decision.reason}"
                )
                if decision.stop_run:
                    stop = ("budget_exceeded", decision.reason)
            else:
                if decision.verdict is Verdict.NEEDS_APPROVAL:
                    outcome, stop = self._ask_approval(prepared, call_id)
                if outcome is None:  # allowed, or approved
                    executed = True
                    outcome = self._execute(prepared)
            if outcome.timed_out and self._remaining() <= 0:
                stop = ("budget_exceeded", self._time_budget_reason())
        finally:
            # A stop signal can arrive mid-call: the call still gets its result.
            if outcome is None:
                outcome = ToolOutcome.error("not finished: the run was stopped during this call")
            self._record_result(call_id, prepared, outcome, executed)
        return stop

    def _ask_approval(
        self, prepared: PreparedCall, call_id: int
    ) -> tuple[ToolOutcome | None, tuple[str, str] | None]:
        """Ask for approval. Returns (None, None) if approved, else why it was not run."""
        assert prepared.name is not None
        answer = self.approver.request(
            prepared.name, prepared.args, timeout=max(self._remaining(), 0)
        )
        self.trace.record(
            "approval",
            call_id=call_id,
            approved=answer.approved,
            approver=answer.approver,
            reason=answer.reason,
        )
        if self._remaining() <= 0:
            reason = self._time_budget_reason()
            return ToolOutcome.error(f"not executed: {reason}"), ("budget_exceeded", reason)
        if not answer.approved:
            return (
                ToolOutcome.error(
                    f"not executed: {prepared.name!r} needs human approval, "
                    f"which was not given ({answer.reason})"
                ),
                None,
            )
        return None, None

    def _execute(self, prepared: PreparedCall) -> ToolOutcome:
        timeout = max(self._remaining(), 0)
        args = prepared.args
        try:
            if prepared.name == "read_file":
                return self.sandbox.read_file(args["path"], timeout)
            if prepared.name == "write_file":
                return self.sandbox.write_file(args["path"], args["content"], timeout)
            if prepared.name == "shell":
                return self.sandbox.shell(args["command"], timeout)
            return ToolOutcome.error(f"no executor for tool {prepared.name!r}")
        except SandboxError as e:
            return ToolOutcome.error(f"tool failed: {e}")
        except Exception as e:  # a tool must never crash the run
            traceback.print_exc(file=sys.stderr)
            return ToolOutcome.error(f"tool failed unexpectedly: {type(e).__name__}")

    def _record_result(
        self, call_id: int, prepared: PreparedCall, outcome: ToolOutcome, executed: bool
    ) -> None:
        full = self._result_chars < MAX_RESULTS_TOTAL_CHARS
        result, clipped = clip(outcome.output, MAX_RESULT_CHARS if full else SHORT_RESULT_CHARS)
        self._result_chars += len(result)
        step: dict[str, Any] = {
            "call_id": call_id,
            "result": result,
            "ok": outcome.ok,
            "executed": executed,
        }
        if outcome.exit_code is not None:
            step["exit_code"] = outcome.exit_code
        if outcome.timed_out:
            step["timed_out"] = True
        if outcome.truncated or clipped:
            step["truncated"] = True
        self.trace.record("tool_result", **step)
        self.history.append(
            {"role": "tool", "call_id": call_id, "tool": prepared.name, "result": result}
        )

    def _time_budget_reason(self) -> str:
        return f"the time budget of {self.policy.max_seconds:g} seconds is used up"


def failed_run(run_id: str, status: str, reason: str) -> RunResult:
    """The result for a run that could not start (bad task or policy, or a stop)."""
    now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    document = {
        "status": status,
        "end_reason": reason,
        "run_id": run_id,
        "agentbox_version": __version__,
        "started_at": now,
        "ended_at": now,
        "budget_used": {"tool_calls": 0, "seconds": 0.0},
        "steps": [
            {"step": 1, "type": "run_start", "run_id": run_id, "t": 0.0},
            {"step": 2, "type": "run_end", "status": status, "reason": reason, "t": 0.0},
        ],
    }
    return RunResult(run_id, status, reason, 0, 0.0, document)
