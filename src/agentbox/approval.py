"""Approvers: who answers when a tool call needs human approval.

The policy engine decides *that* a call needs approval; an approver decides
*whether* it gets it. When nobody can answer, the answer is no: a call that
needs approval is never executed by default.
"""

from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True)
class ApprovalOutcome:
    approved: bool
    approver: str  # who decided, e.g. "none" or "tty"
    reason: str


class Approver(Protocol):
    def request(self, tool: str, args: dict[str, Any], timeout: float) -> ApprovalOutcome:
        ...


class DenyApprover:
    """Used when no human is available (a non-interactive run)."""

    def request(self, tool: str, args: dict[str, Any], timeout: float) -> ApprovalOutcome:
        return ApprovalOutcome(
            approved=False,
            approver="none",
            reason="no human approver is available (non-interactive run)",
        )
