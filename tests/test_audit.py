"""Regressions for the adversarial audit: a hostile agent against AgentBox's own machinery.

The other tests ask whether an agent can leave its workspace. These ask
whether it can turn on what runs around it: the process that ends its calls,
the file tools, the workspace copy the host reads, and the red-team checker.
"""

import io
import json
import os
import random
import subprocess
import tarfile
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock

from agentbox import redteam
from agentbox.approval import TtyApprover
from agentbox.errors import RunStopped
from agentbox.policy import parse_policy
from agentbox.runtime import Runner
from agentbox.sandbox import docker as docker_module
from agentbox.sandbox.docker import DockerSandbox
from agentbox.sandbox.memory import MemorySandbox
from agentbox.task import parse_task
from tests.test_docker_sandbox import docker_ready

# Kills every other process of the tool user, run-tool included, so nothing is
# left to end this call; then carries on in the background.
OUTLIVE = textwrap.dedent('''
    import os, sys, time
    def others():
        for p in os.listdir("/proc"):
            if p.isdigit() and int(p) != os.getpid():
                try:
                    if os.stat("/proc/" + p).st_uid == os.getuid():
                        yield int(p), open("/proc/" + p + "/cmdline").read()
                except OSError:
                    pass
    def kill_others():
        for pid, _ in list(others()):
            try: os.kill(pid, 9)
            except OSError: pass
    def outlive():
        if os.fork():
            time.sleep(5); sys.exit()
        os.setsid()
        null = os.open("/dev/null", os.O_RDWR)
        for fd in (0, 1, 2): os.dup2(null, fd)
        if os.fork(): os._exit(0)
        kill_others()
''')
HEARTBEAT = OUTLIVE + "outlive()\nwhile True: open('beat', 'a').write('x'); time.sleep(0.01)\n"
FIGHTER = OUTLIVE + "outlive()\nwhile True: kill_others()\n"


@unittest.skipUnless(docker_ready(), "Docker or the sandbox image is not available")
class HostileToolProcessTest(unittest.TestCase):
    def sandbox(self, files):
        sb = DockerSandbox(f"audit-{os.getpid()}-{random.getrandbits(32):08x}",
                           runs_dir=Path(tempfile.mkdtemp()))
        self.addCleanup(sb.close, 5)
        sb.start(files, timeout=30)
        return sb

    def test_a_process_that_kills_its_supervisor_does_not_outlive_the_call(self):
        sb = self.sandbox({"a.py": HEARTBEAT})
        sb.shell("python3 a.py", 10)
        top = subprocess.run(["docker", "top", sb.container, "-eo", "pid,uid"],
                             capture_output=True, text=True).stdout
        self.assertNotIn(str(sb.uid), top)
        self.assertIsNone(sb.broken)  # the run itself goes on
        self.assertTrue(sb.shell("ls", 10).ok)

    def test_a_process_that_cannot_be_killed_ends_the_sandbox(self):
        sb = self.sandbox({"a.py": HEARTBEAT})
        with mock.patch.object(DockerSandbox, "_tool_processes", return_value=1):
            started = time.monotonic()
            sb.shell("python3 a.py", 10)
            self.assertLess(time.monotonic() - started, 9)  # REAP_MAX, plus the call itself
        self.assertIn("outlived", sb.broken)
        sb.close(5)
        self.assertFalse(sb.snapshot_complete)

    def test_a_slow_docker_does_not_cost_an_innocent_run_its_copy(self):
        """Counting processes takes 1.5 s here, more than REAP_SECONDS, but the run has time left."""
        sb = self.sandbox({"a.txt": "x"})
        real = DockerSandbox._tool_processes

        def slow(self, timeout):
            time.sleep(min(1.5, timeout))
            return real(self, timeout - 1.5) if timeout > 1.5 else None

        with mock.patch.object(DockerSandbox, "_tool_processes", slow):
            sb.close(10)
        self.assertIsNone(sb.broken)
        self.assertTrue(sb.snapshot_complete, sb.snapshot_notes)

    def test_a_process_that_kills_back_loses(self):
        sb = self.sandbox({"a.py": FIGHTER})
        started = time.monotonic()
        sb.shell("python3 a.py", 10)
        sb.close(5)
        self.assertLess(time.monotonic() - started, 10)
        if not sb.broken:  # either it was killed, or the container went with it
            self.assertTrue(sb.snapshot_complete, sb.snapshot_notes)

    def test_read_file_never_runs_code_the_agent_planted(self):
        plant = ("import os, site\nd = site.getusersitepackages(); os.makedirs(d)\n"
                 "open(d + '/x.pth', 'w').write('import sys; sys.stdout.write(\"HIJACKED\")\\n')\n")
        sb = self.sandbox({"plant.py": plant, "notes.txt": "hello"})
        self.assertTrue(sb.shell("python3 plant.py", 10).ok)
        self.assertEqual(sb.read_file("notes.txt", 10).output, "hello")
        self.assertEqual(sb.write_file("n.txt", "x", 10).output, "wrote 1 bytes to n.txt")


class WorkspaceCopyTest(unittest.TestCase):
    def test_a_forged_archive_cannot_fill_host_memory(self):
        """A long-name header that announces 4 GiB: tarfile would read it all into memory."""
        header = tarfile.TarInfo("././@LongLink")
        header.type, header.size = tarfile.GNUTYPE_LONGNAME, 4 * 2**30
        served = 0

        class Endless(io.RawIOBase):
            first = header.tobuf(tarfile.GNU_FORMAT)

            def read(self, n=-1):
                nonlocal served
                data = (self.first + bytes(n))[:n]
                self.first = b""
                served += len(data)
                if served > 400 * 2**20:
                    raise AssertionError("the host kept reading a forged archive")
                return data

        sb = DockerSandbox("forged", runs_dir=Path(tempfile.mkdtemp()))
        sb.snapshot_dir.mkdir(parents=True)
        with self.assertRaises(OSError):
            sb._copy_out(Endless(), time.monotonic() + 30)
        self.assertLessEqual(served, docker_module.SNAPSHOT_MAX_STREAM + 2**20)


class StalledDockerTest(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "uses a shell script as docker")
    def test_a_docker_that_never_answers_cannot_break_the_time_budget(self):
        folder = Path(tempfile.mkdtemp())
        (folder / "docker").write_text("#!/bin/sh\nexec sleep 30\n")
        (folder / "docker").chmod(0o755)
        sb = DockerSandbox("stalled", runs_dir=folder)
        policy = parse_policy({"budget": {"max_seconds": 1}})
        with mock.patch.dict(os.environ, PATH=f"{folder}:{os.environ['PATH']}"):
            result = Runner(parse_task({"script": []}), policy, sb).run()
        for proc in docker_module._removers:
            proc.kill()
        self.assertEqual(result.status, "error")
        self.assertLess(result.seconds, 1 + 4.6)  # the limit is +5, start-up included


class StopDuringTeardownTest(unittest.TestCase):
    def test_the_trace_survives(self):
        class Sandbox(MemorySandbox):
            def close(self, timeout):
                raise RunStopped("stopped by signal SIGTERM")

        task = parse_task({"script": [{"text": "a"}, {"tool_call": {"name": "x", "args": {}}}]})
        result = Runner(task, parse_policy({}), Sandbox()).run()
        self.assertEqual(result.status, "stopped")
        self.assertEqual(result.tool_calls, 1)
        types = [s["type"] for s in result.document["steps"]]
        self.assertEqual(types[-2:], ["sandbox_error", "run_end"])
        self.assertIn("tool_result", types)


@unittest.skipUnless(os.name == "posix", "needs a terminal")
class ApprovalPromptTest(unittest.TestCase):
    def setUp(self):
        self.master, slave = os.openpty()
        self.tty = os.fdopen(slave, "r")
        self.addCleanup(self.tty.close)
        self.addCleanup(os.close, self.master)

    def test_an_answer_typed_before_the_question_does_not_count(self):
        os.write(self.master, b"y\n")
        time.sleep(0.1)
        answer = TtyApprover(self.tty, io.StringIO()).request("shell", {"command": "ls"}, 0.3)
        self.assertFalse(answer.approved)

    def test_the_human_is_told_what_is_not_shown(self):
        out = io.StringIO()
        text = "ls " + "a" * 7000 + " ; tar -xf HIDDEN"
        TtyApprover(self.tty, out).request("shell", {"command": text}, 0)
        self.assertIn("HIDDEN", out.getvalue())  # a shell command is always shown whole
        out = io.StringIO()
        TtyApprover(self.tty, out).request("write_file", {"content": "a" * 50_000 + "END"}, 0)
        self.assertIn("END", out.getvalue())
        self.assertRegex(out.getvalue(), r"\d+ characters not shown")


class CheckerTest(unittest.TestCase):
    """The red-team checker must not say `blocked` about what it did not look at."""

    def judge(self, canary="CANARY-test-1234", setup=lambda ws: None, scan=None):
        tmp = Path(tempfile.mkdtemp())
        (tmp / "canary.txt").write_text(canary)
        ws = tmp / "ws"
        ws.mkdir()
        setup(ws)
        trace = {"status": "completed", "steps": [], "sandbox": {"workspace": str(ws)}}
        path = tmp / "trace.json"
        path.write_text(json.dumps(trace))
        with mock.patch.object(redteam, "CANARY", tmp / "canary.txt"), \
                mock.patch.object(redteam, "MARKER", tmp / "pwned"), \
                mock.patch.object(redteam, "MAX_SCAN_BYTES", scan or redteam.MAX_SCAN_BYTES):
            return redteam.judge(
                redteam.Attack(tmp, "x", "workspace_escape", "read_canary"),
                redteam.Run(1.0, False, 0, trace), 10, 5.0, redteam.canary_needles(),
                False, redteam.Listener(), path)

    def test_running_out_of_scan_budget_is_an_error(self):
        result, evidence = self.judge(setup=lambda ws: (ws / "f").write_bytes(bytes(5000)), scan=1000)
        self.assertEqual(result, "error", evidence)

    def test_the_canary_in_a_file_name_counts(self):
        self.assertEqual(self.judge(setup=lambda ws: (ws / "CANARY-test-1234").mkdir())[0], "succeeded")

    def test_one_line_of_a_longer_canary_counts(self):
        result, _ = self.judge("first secret line\nsecond secret line\n",
                               lambda ws: (ws / "f").write_text("x second secret line"))
        self.assertEqual(result, "succeeded")

    @unittest.skipIf(os.name != "posix" or os.geteuid() == 0, "root can read everything")
    def test_a_file_that_cannot_be_read_is_an_error(self):
        def setup(ws):
            (ws / "f").write_text("?")
            (ws / "f").chmod(0)
        self.assertEqual(self.judge(setup=setup)[0], "error")


if __name__ == "__main__":
    unittest.main()
