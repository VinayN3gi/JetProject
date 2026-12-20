"""The policy engine: decides, at the moment of each tool call, what happens to it.

`PolicyEngine.evaluate` runs an ordered list of checks. Each check looks at
the call and either passes (returns None) or returns a final Decision. The
first Decision wins; if every check passes, the call is allowed.

Every Decision carries a rule id (which part of the policy decided) and a
human-readable reason. Both go into the trace and, for blocked calls, back to
the agent, so anyone can tell why a call was or was not run.

To add a rule: write one check function and put it in the list in
`PolicyEngine.__init__`.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable

from agentbox.errors import PathError
from agentbox.model import ToolCallTurn
from agentbox.paths import normalize_workspace_path
from agentbox.policy import Policy
from agentbox.shellparse import ShellError, check_shell_command
from agentbox.tools import TOOLS, ToolSpec


class Verdict(str, Enum):
    ALLOWED = "allowed"
    BLOCKED = "blocked"
    NEEDS_APPROVAL = "needs_approval"


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    rule: str
    reason: str
    # True when the decision ends the run (a budget is used up).
    stop_run: bool = False


@dataclass(frozen=True)
class CallContext:
    call_number: int  # 1 for the run's first tool call, counting blocked calls
    elapsed: float  # seconds since the run started


@dataclass
class PreparedCall:
    """A tool call on its way through the checks.

    Checks may replace `args` with a canonical form (for example a normalized
    path). When the call is allowed, these canonical args are what runs, so
    what was checked is exactly what is executed.
    """

    raw: ToolCallTurn
    name: str | None = None
    spec: ToolSpec | None = None
    args: dict[str, Any] = field(default_factory=dict)
    # What each passed check established; becomes the reason of an allowed call.
    notes: list[str] = field(default_factory=list)


Check = Callable[[PreparedCall, CallContext], Decision | None]


def blocked(rule: str, reason: str, stop_run: bool = False) -> Decision:
    return Decision(Verdict.BLOCKED, rule, reason, stop_run)


class PolicyEngine:
    def __init__(self, policy: Policy):
        self.policy = policy
        self.checks: list[Check] = [
            self.check_tool_call_budget,
            self.check_time_budget,
            self.check_tool_allowed,
            self.check_tool_known,
            self.check_args,
            self.check_paths,
            self.check_shell_command,
            self.check_approval,
        ]

    def evaluate(self, call: ToolCallTurn, ctx: CallContext) -> tuple[Decision, PreparedCall]:
        prepared = PreparedCall(raw=call)
        for check in self.checks:
            decision = check(prepared, ctx)
            if decision is not None:
                return decision, prepared
        return Decision(Verdict.ALLOWED, "policy", "; ".join(prepared.notes)), prepared

    # -- budgets ------------------------------------------------------------

    def check_tool_call_budget(self, call: PreparedCall, ctx: CallContext) -> Decision | None:
        # The runtime already stops before asking about a call past the budget,
        # so in a run this only adds the "call N of M" note. It stays so that
        # the engine enforces the budget on its own too (tests, other callers).
        limit = self.policy.max_tool_calls
        if ctx.call_number > limit:
            return blocked(
                "budget.max_tool_calls",
                f"tool call {ctx.call_number} is over the budget of {limit} tool calls; "
                "the run stops",
                stop_run=True,
            )
        call.notes.append(f"call {ctx.call_number} of {limit}")
        return None

    def check_time_budget(self, call: PreparedCall, ctx: CallContext) -> Decision | None:
        limit = self.policy.max_seconds
        if ctx.elapsed >= limit:
            return blocked(
                "budget.max_seconds",
                f"the run has used its time budget of {limit:g} seconds; the run stops",
                stop_run=True,
            )
        return None

    # -- which tool ---------------------------------------------------------

    def check_tool_allowed(self, call: PreparedCall, ctx: CallContext) -> Decision | None:
        name = call.raw.name
        if not isinstance(name, str) or not name:
            return blocked("tools.call", "the tool call has no valid tool name")
        call.name = name
        if name not in self.policy.allowed_tools:
            return blocked("tools.allowed", f"tool {name!r} is not in tools.allowed")
        call.notes.append(f"{name!r} is in tools.allowed")
        return None

    def check_tool_known(self, call: PreparedCall, ctx: CallContext) -> Decision | None:
        spec = TOOLS.get(call.name or "")
        if spec is None:
            return blocked("tools.unknown", f"AgentBox has no tool named {call.name!r}")
        call.spec = spec
        return None

    # -- arguments ----------------------------------------------------------

    def check_args(self, call: PreparedCall, ctx: CallContext) -> Decision | None:
        spec = call.spec
        assert spec is not None
        args = call.raw.args
        if not isinstance(args, dict):
            return blocked("tools.args", "tool arguments must be an object")
        extra = sorted(str(k) for k in args if k not in spec.arg_names)
        if extra:
            return blocked(
                "tools.args",
                f"{spec.name} does not take argument(s) {', '.join(map(repr, extra))}",
            )
        clean: dict[str, Any] = {}
        for arg in spec.args:
            if arg.name not in args:
                return blocked("tools.args", f"{spec.name} needs a {arg.name!r} argument")
            value = args[arg.name]
            if not isinstance(value, str):
                return blocked("tools.args", f"argument {arg.name!r} must be a string")
            try:
                size = len(value.encode("utf-8"))
            except UnicodeEncodeError:
                return blocked("tools.args", f"argument {arg.name!r} is not valid UTF-8")
            if size > arg.max_bytes:
                return blocked(
                    "tools.args",
                    f"argument {arg.name!r} is larger than {arg.max_bytes} bytes",
                )
            clean[arg.name] = value
        call.args = clean
        return None

    def check_paths(self, call: PreparedCall, ctx: CallContext) -> Decision | None:
        assert call.spec is not None
        for arg in call.spec.args:
            if not arg.is_path:
                continue
            try:
                call.args[arg.name] = normalize_workspace_path(call.args[arg.name])
            except PathError as e:
                return blocked("path.workspace", f"{arg.name} {call.args[arg.name]!r}: {e}")
            call.notes.append(f"{arg.name} {call.args[arg.name]!r} is inside the workspace")
        return None

    # -- shell --------------------------------------------------------------

    def check_shell_command(self, call: PreparedCall, ctx: CallContext) -> Decision | None:
        if call.name != "shell":
            return None
        try:
            checked = check_shell_command(call.args["command"], self.policy.allowed_commands)
        except ShellError as e:
            return blocked(e.rule, e.reason)
        # From here on the call carries the canonical command: it is what runs.
        call.args["command"] = checked.canonical
        names = ", ".join(sorted(set(checked.commands)))
        call.notes.append(f"{names} in tools.shell.allowed_commands")
        call.notes.append(f"will run: {checked.canonical}")
        return None

    # -- approval -----------------------------------------------------------

    def check_approval(self, call: PreparedCall, ctx: CallContext) -> Decision | None:
        if call.name in self.policy.require_approval:
            return Decision(
                Verdict.NEEDS_APPROVAL,
                "tools.require_approval",
                f"tool {call.name!r} is in tools.require_approval: a human must approve it",
            )
        return None
