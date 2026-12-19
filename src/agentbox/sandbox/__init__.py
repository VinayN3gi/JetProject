"""Sandboxes: where tool calls actually execute.

The runtime talks to a sandbox only through the `Sandbox` interface below,
and only *after* the policy engine has allowed a call. A sandbox is the
second line of defence: even an allowed call must not be able to reach
anything outside its own workspace.

- `memory`: an in-memory workspace. Touches no disk and runs no processes.
  Used by tests and for dry runs of a policy.
- `docker`: one hardened container per run. The default.
"""

from dataclasses import dataclass
from typing import Mapping, Protocol

from agentbox.errors import SandboxError


@dataclass(frozen=True)
class ToolOutcome:
    ok: bool
    output: str
    exit_code: int | None = None
    timed_out: bool = False
    truncated: bool = False

    @classmethod
    def error(cls, message: str, **kwargs) -> "ToolOutcome":
        return cls(False, f"error: {message}", **kwargs)


class Sandbox(Protocol):
    name: str

    def start(self, workspace_files: Mapping[str, str], timeout: float) -> None:
        """Create the workspace with its starting files. Raises SandboxError."""

    def read_file(self, path: str, timeout: float) -> ToolOutcome: ...

    def write_file(self, path: str, content: str, timeout: float) -> ToolOutcome: ...

    def shell(self, command: str, timeout: float) -> ToolOutcome: ...

    def info(self) -> dict:
        """Facts about the sandbox for the trace (kind, workspace, container id...)."""

    def close(self, timeout: float) -> None:
        """Release everything the sandbox holds, within about `timeout` seconds.

        Must be safe to call twice. The time counts against the run (the spec
        measures the whole run against max_seconds), so it must be bounded.
        """


SANDBOX_KINDS = ("docker", "memory")


def make_sandbox(kind: str, run_id: str) -> Sandbox:
    if kind == "memory":
        from agentbox.sandbox.memory import MemorySandbox

        return MemorySandbox()
    if kind == "docker":
        from agentbox.sandbox.docker import DockerSandbox

        return DockerSandbox(run_id)
    raise SandboxError(f"unknown sandbox kind {kind!r}")
