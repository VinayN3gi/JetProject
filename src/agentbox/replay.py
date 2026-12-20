"""Re-judge a recorded run under a different policy, without re-running it.

    ./agentbox replay --trace runs/x.json --policy other.yaml

A trace records, for every tool call, the exact tool and arguments the model
asked for and the decision the policy made at the time. `replay` reads those
calls back, evaluates each one against a *new* policy with the same engine the
runtime uses, and reports where the decision changes — so a policy can be
tuned against real traces before it is used on a live agent.

It judges policy decisions (allowed / blocked / needs_approval), which depend
only on the call and the policy. It does not re-judge wall-clock timing: the
trace does not record how long each call took, so the time budget is not
replayed (a note says so when the policy sets one).
"""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agentbox.engine import CallContext, PolicyEngine, Verdict
from agentbox.errors import AgentBoxError
from agentbox.model import ToolCallTurn
from agentbox.policy import Policy


class ReplayError(AgentBoxError):
    pass


@dataclass(frozen=True)
class CallChange:
    call_id: int
    tool: Any
    was: str          # the recorded verdict
    now: str          # the verdict under the new policy
    now_rule: str
    now_reason: str


@dataclass(frozen=True)
class ReplayResult:
    calls: int
    changes: list[CallChange]
    time_budget_not_replayed: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "calls": self.calls,
            "changed": len(self.changes),
            "time_budget_not_replayed": self.time_budget_not_replayed,
            "changes": [
                {
                    "call_id": c.call_id, "tool": c.tool,
                    "was": c.was, "now": c.now, "rule": c.now_rule, "reason": c.now_reason,
                }
                for c in self.changes
            ],
        }


def load_trace(path: str | Path) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as e:
        raise ReplayError(f"cannot read trace {str(path)!r}: {e.strerror or e}") from None
    except ValueError as e:
        raise ReplayError(f"trace is not valid JSON: {e}") from None
    if not isinstance(data, dict) or not isinstance(data.get("steps"), list):
        raise ReplayError("trace has no 'steps' list")
    return data


def recorded_calls(trace: dict[str, Any]) -> list[tuple[int, Any, Any, str]]:
    """(call_id, tool, args, recorded verdict) for each tool call, in order."""
    decisions = {
        s.get("call_id"): s.get("decision")
        for s in trace["steps"]
        if isinstance(s, dict) and s.get("type") == "policy_decision"
    }
    calls = []
    for step in trace["steps"]:
        if isinstance(step, dict) and step.get("type") == "tool_call":
            cid = step.get("call_id")
            calls.append((cid, step.get("tool"), step.get("args"), decisions.get(cid, "(none)")))
    return calls


def replay(trace: dict[str, Any], policy: Policy) -> ReplayResult:
    engine = PolicyEngine(policy)
    changes: list[CallChange] = []
    calls = recorded_calls(trace)
    for index, (call_id, tool, args, was) in enumerate(calls, start=1):
        # Re-judge each call as if it were the run's Nth call, at time zero.
        # Verdicts depend on the call, the policy, and the call number (for the
        # tool-call budget); none of them on elapsed time, which is not recorded.
        turn = ToolCallTurn(name=tool, args=args if isinstance(args, dict) else {})
        decision, _ = engine.evaluate(turn, CallContext(call_number=index, elapsed=0.0))
        now = decision.verdict.value
        if now != was:
            changes.append(CallChange(call_id, tool, was, now, decision.rule, decision.reason))
    return ReplayResult(len(calls), changes, time_budget_not_replayed=policy.max_seconds > 0)
