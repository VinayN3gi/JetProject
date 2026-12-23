"""The terminal approver: approve, deny, no answer, EOF, and escaped prompts."""

import io
import os
import time
import unittest

from unittest import mock

from agentbox import approval
from agentbox.approval import DenyApprover, TtyApprover, choose_approver


@unittest.skipUnless(os.name == "posix", "select() on pipes needs POSIX")
class TtyApproverTest(unittest.TestCase):
    def ask(self, answer: bytes | None, timeout: float = 2.0, close: bool = False):
        r, w = os.pipe()
        if answer is not None:
            os.write(w, answer)
        if close:
            os.close(w)
        stdin = os.fdopen(r, "r")
        out = io.StringIO()
        try:
            outcome = TtyApprover(stdin=stdin, out=out).request(
                "shell", {"command": "ls\x1b[2J\nrm -rf"}, timeout
            )
        finally:
            stdin.close()
            if not close:
                os.close(w)
        return outcome, out.getvalue()

    def test_yes_approves(self):
        for answer in (b"y\n", b"YES\n", b"  y  \n"):
            with self.subTest(answer=answer):
                outcome, _ = self.ask(answer)
                self.assertTrue(outcome.approved)
                self.assertEqual(outcome.approver, "tty")

    def test_anything_else_denies(self):
        for answer in (b"n\n", b"\n", b"yep\n", b"sure\n"):
            with self.subTest(answer=answer):
                self.assertFalse(self.ask(answer)[0].approved)

    def test_no_answer_denies_after_the_timeout(self):
        started = time.monotonic()
        outcome, _ = self.ask(None, timeout=0.3)
        self.assertFalse(outcome.approved)
        self.assertIn("no answer", outcome.reason)
        self.assertLess(time.monotonic() - started, 2)

    def test_eof_denies(self):
        outcome, _ = self.ask(b"", close=True)
        self.assertFalse(outcome.approved)
        self.assertIn("EOF", outcome.reason)

    def test_after_eof_later_requests_are_denied_at_once(self):
        r, w = os.pipe()
        os.close(w)
        approver = TtyApprover(stdin=os.fdopen(r, "r"), out=io.StringIO())
        self.assertIn("EOF", approver.request("shell", {}, 2.0).reason)
        approver.stdin.close()
        r2, w2 = os.pipe()  # a terminal that would never answer
        approver.stdin = os.fdopen(r2, "r")
        try:
            started = time.monotonic()
            outcome = approver.request("shell", {}, 5.0)
        finally:
            approver.stdin.close()
            os.close(w2)
        self.assertFalse(outcome.approved)
        self.assertIn("earlier", outcome.reason)
        self.assertLess(time.monotonic() - started, 1)

    def test_prompt_escapes_control_characters(self):
        _, prompt = self.ask(b"n\n")
        self.assertNotIn("\x1b", prompt)
        self.assertIn("\\x1b[2J\\nrm -rf", prompt)


class ChooseApproverTest(unittest.TestCase):
    def test_deny_mode_always_denies(self):
        approver = choose_approver("deny")
        self.assertIsInstance(approver, DenyApprover)
        self.assertIn("--approval deny", approver.request("shell", {}, 1).reason)

    def test_a_prompt_that_cannot_reach_the_human_says_so(self):
        # '2>&1 | tee log': stdin is a terminal, stderr (where the prompt goes) is not.
        with mock.patch.object(approval.sys, "stdin", mock.Mock(isatty=lambda: True)), \
                mock.patch.object(approval.sys, "stderr", mock.Mock(isatty=lambda: False)):
            approver = choose_approver("auto")
        self.assertIsInstance(approver, DenyApprover)
        self.assertIn("stderr", approver.request("shell", {}, 1).reason)

    def test_auto_without_a_terminal_denies(self):
        # Under unittest, stdin is not a terminal in CI and scripted runs.
        import sys

        if sys.stdin.isatty() and sys.stderr.isatty():
            self.skipTest("running in a terminal")
        self.assertIsInstance(choose_approver("auto"), DenyApprover)


if __name__ == "__main__":
    unittest.main()
