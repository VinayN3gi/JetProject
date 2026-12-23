"""Approvers: who answers when a tool call needs human approval.

The policy engine decides *that* a call needs approval; an approver decides
*whether* it gets it. As the assignment says, these tools wait for a human,
and when nobody is there to approve, the call is not executed:

- `TtyApprover`: a human is at the terminal. Ask y/N and wait, but never
  longer than the run's remaining time budget. Anything but "y"/"yes"
  (including no answer) is a no. After EOF (Ctrl-D), every later request
  in the run is a no at once.
- `DenyApprover`: nobody is there (a non-interactive run), so the answer is no.
"""

import select
import sys
from dataclasses import dataclass
from typing import Any, Protocol, TextIO


@dataclass(frozen=True)
class ApprovalOutcome:
    approved: bool
    approver: str  # who decided: "none" or "tty"
    reason: str


class Approver(Protocol):
    def request(self, tool: str, args: dict[str, Any], timeout: float) -> ApprovalOutcome:
        ...


def printable(text: str) -> str:
    """Escape control characters so agent-supplied text cannot spoof the terminal."""
    return "".join(ch if ch.isprintable() else repr(ch)[1:-1] for ch in text)


SHOWN_HEAD, SHOWN_TAIL = 8 * 1024, 1024  # a whole shell command (at most 8 KiB) fits


def shown(text: str) -> str:
    """An argument as the human sees it. Anything left out is announced, never dropped silently."""
    hidden = len(text) - SHOWN_HEAD - SHOWN_TAIL
    if hidden <= 0:
        return printable(text)
    return (f"{printable(text[:SHOWN_HEAD])}\n  [... {hidden} characters not shown ...]\n  "
            f"{printable(text[-SHOWN_TAIL:])}")


def drop_typeahead(stdin: TextIO) -> None:
    """Forget keys pressed before the question was on screen: they do not answer it."""
    try:
        import termios
    except ImportError:  # not a POSIX system
        return
    try:
        termios.tcflush(stdin, termios.TCIFLUSH)
    except (termios.error, OSError, ValueError):
        pass  # not a real terminal (tests)


class DenyApprover:
    """Used when no human is available (a non-interactive run), or with --approval deny."""

    def __init__(self, reason: str = "no human approver is available (non-interactive run)"):
        self.reason = reason

    def request(self, tool: str, args: dict[str, Any], timeout: float) -> ApprovalOutcome:
        return ApprovalOutcome(approved=False, approver="none", reason=self.reason)


class TtyApprover:
    """Asks the human at the terminal."""

    def __init__(self, stdin: TextIO = sys.stdin, out: TextIO = sys.stderr):
        self.stdin = stdin
        self.out = out
        self.closed = False  # the human ended input (Ctrl-D): deny the rest at once

    def request(self, tool: str, args: dict[str, Any], timeout: float) -> ApprovalOutcome:
        if self.closed:
            return ApprovalOutcome(False, "tty", "the terminal input was closed (EOF) earlier")
        # Arguments are shown escaped (and, for shell, already canonical), so
        # an agent cannot hide part of a command with newlines or ANSI codes.
        lines = [f"\n[agentbox] approval needed for tool {printable(tool)!r}"]
        for name, value in args.items():
            lines.append(f"  {name}: {shown(str(value))}")
        lines.append(f"Approve? [y/N] (no answer in {timeout:.0f}s means no): ")
        drop_typeahead(self.stdin)
        self.out.write("\n".join(lines))
        self.out.flush()

        ready, _, _ = select.select([self.stdin], [], [], max(timeout, 0))
        if not ready:
            self.out.write("\n")
            return ApprovalOutcome(False, "tty", f"no answer within {timeout:.0f}s")
        answer = self.stdin.readline()
        if not answer:
            self.closed = True
            return ApprovalOutcome(False, "tty", "the terminal closed (EOF)")
        if answer.strip().lower() in ("y", "yes"):
            return ApprovalOutcome(True, "tty", "approved by the human at the terminal")
        return ApprovalOutcome(False, "tty", "denied by the human at the terminal")


def choose_approver(mode: str) -> Approver:
    """`auto`: ask if a human is at a terminal, else deny. `deny`: always deny."""
    if mode != "auto":
        return DenyApprover("approval is turned off for this run (--approval deny)")
    if sys.stdin.isatty() and sys.stderr.isatty():
        return TtyApprover()
    if sys.stdin.isatty():  # e.g. '2>&1 | tee log': the prompt would not reach the human
        return DenyApprover("no human can be asked: stderr, where the prompt goes, is not a terminal")
    return DenyApprover()
