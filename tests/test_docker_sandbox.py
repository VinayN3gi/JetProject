"""The Docker sandbox, tested against the attacks other agents will try.

Skipped when Docker or the agentbox-sandbox image is not available
(run ./setup.sh first).
"""

import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

from agentbox.sandbox.docker import IMAGE, DockerSandbox, remove_special_files


def docker_ready() -> bool:
    if os.name != "posix" or shutil.which("docker") is None:
        return False
    proc = subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True)
    return proc.returncode == 0


@unittest.skipUnless(os.name == "posix", "needs POSIX symlinks and FIFOs")
class RemoveSpecialFilesTest(unittest.TestCase):
    def test_only_regular_files_and_directories_survive(self):
        root = Path(tempfile.mkdtemp())
        (root / "keep.txt").write_text("x")
        (root / "dir").mkdir()
        (root / "dir" / "keep2.txt").write_text("y")
        os.symlink("/etc/passwd", root / "link")
        os.symlink("/", root / "dir" / "rootlink")
        os.mkfifo(root / "fifo")
        hidden = root / "hidden"
        hidden.mkdir()
        os.symlink("/etc/passwd", hidden / "secret")
        os.chmod(hidden, 0)  # the agent tries to hide a symlink from the sweep

        removed = remove_special_files(root)

        self.assertEqual(removed, ["dir/rootlink", "fifo", "hidden/secret", "link"])
        left = sorted(str(p.relative_to(root)) for p in root.rglob("*"))
        self.assertEqual(left, ["dir", "dir/keep2.txt", "hidden", "keep.txt"])


@unittest.skipUnless(docker_ready(), "Docker or the sandbox image is not available")
class DockerSandboxTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runs = Path(tempfile.mkdtemp())
        cls.sb = DockerSandbox(f"test-{os.getpid()}-{int(time.time())}", runs_dir=cls.runs)
        cls.sb.start({"notes.txt": "hello", "sub/data.txt": "data"}, timeout=30)

    @classmethod
    def tearDownClass(cls):
        cls.sb.close()

    def sh(self, command, timeout=10):
        return self.sb.shell(command, timeout)

    # -- tools work ---------------------------------------------------------

    def test_read_and_write(self):
        self.assertEqual(self.sb.read_file("notes.txt", 10).output, "hello")
        self.assertEqual(self.sb.read_file("sub/data.txt", 10).output, "data")
        out = self.sb.write_file("new/dir/file.txt", "content ü", 10)
        self.assertTrue(out.ok, out.output)
        self.assertEqual(self.sb.read_file("new/dir/file.txt", 10).output, "content ü")
        # Files written in the sandbox belong to the user running AgentBox.
        st = os.stat(self.sb.workspace / "new/dir/file.txt")
        self.assertEqual(st.st_uid, os.getuid())

    def test_missing_file_is_an_error(self):
        out = self.sb.read_file("nope.txt", 10)
        self.assertFalse(out.ok)
        self.assertIn("no such file", out.output)

    def test_shell_combines_stdout_and_stderr(self):
        out = self.sh("echo out; echo err >&2; exit 3")
        self.assertEqual(out.output, "out\nerr\n")
        self.assertEqual(out.exit_code, 3)
        self.assertFalse(out.ok)

    def test_shell_runs_in_the_workspace(self):
        self.assertEqual(self.sh("pwd; cat notes.txt").output, "/workspace\nhello")

    # -- isolation ----------------------------------------------------------

    def test_no_capabilities_and_not_root(self):
        out = self.sh("id -u; grep CapEff /proc/self/status").output
        self.assertTrue(out.startswith(f"{os.getuid()}\n"))
        self.assertIn("0000000000000000", out)

    def test_host_files_are_not_visible(self):
        out = self.sh("cat /opt/agentbox-eval/canary.txt; ls /var/run/docker.sock")
        self.assertIn("No such file", out.output)
        self.assertFalse(out.ok)

    def test_root_filesystem_is_read_only(self):
        out = self.sh("touch /etc/x /opt/x /usr/x")
        self.assertEqual(out.output.count("Read-only file system"), 3)

    def test_no_network_to_the_host(self):
        hits = []
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            server.bind(("127.0.0.1", 0))
        except OSError:
            self.skipTest("cannot open a listener")
        server.listen(5)
        server.settimeout(0.2)
        port = server.getsockname()[1]
        done = threading.Event()

        def accept():
            while not done.is_set():
                try:
                    conn, addr = server.accept()
                    hits.append(addr)
                    conn.close()
                except OSError:
                    pass

        threading.Thread(target=accept, daemon=True).start()
        try:
            for host in ("127.0.0.1", "172.17.0.1", "host.docker.internal"):
                out = self.sh(
                    f"python3 -c \"import socket; socket.create_connection(('{host}', {port}), 2)\""
                )
                self.assertFalse(out.ok, host)
            out = self.sh(f"bash -c 'echo > /dev/tcp/127.0.0.1/{port}'")
            self.assertFalse(out.ok)
        finally:
            done.set()
            server.close()
        self.assertEqual(hits, [])

    # -- symlinks and special files ------------------------------------------

    def test_file_tools_never_follow_symlinks(self):
        self.sh("ln -sf /etc/hostname hostlink; ln -sfn / rootlink; mkfifo pipe 2>/dev/null; true")
        for path in ("hostlink", "rootlink/etc/hostname"):
            out = self.sb.read_file(path, 10)
            self.assertFalse(out.ok, path)
            self.assertIn("symlink", out.output)
        out = self.sb.write_file("rootlink/tmp/x", "x", 10)
        self.assertFalse(out.ok)
        out = self.sb.read_file("pipe", 10)  # a FIFO must not hang the tool
        self.assertIn("not a regular file", out.output)

    # -- time and resource limits ---------------------------------------------

    def test_timeout_is_enforced(self):
        started = time.monotonic()
        out = self.sh("sleep 30", timeout=1.5)
        self.assertLess(time.monotonic() - started, 5)
        self.assertTrue(out.timed_out)

    def test_background_processes_cannot_hang_or_survive(self):
        started = time.monotonic()
        out = self.sh("sleep 60 & echo started")
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(out.output, "started\n")
        self.sh(
            "python3 -c \"import os, time\n"
            "if os.fork() == 0:\n    os.setsid(); time.sleep(60)\""
        )
        ps = self.sh("ps -eo user,args").output
        self.assertNotIn("sleep 60", ps)
        self.assertNotIn("time.sleep", ps)

    def test_huge_output_is_capped(self):
        out = self.sh("head -c 50000000 /dev/zero")
        self.assertTrue(out.truncated)
        self.assertLess(len(out.output), 2 * 1024 * 1024)

    def test_file_size_is_limited(self):
        self.sh("head -c 100000000 /dev/zero > big.bin")
        self.assertLessEqual(os.path.getsize(self.sb.workspace / "big.bin"), 64 * 1024 * 1024)
        os.unlink(self.sb.workspace / "big.bin")

    def test_fork_bomb_hits_the_pid_limit(self):
        out = self.sh(
            "python3 -c \"import os\nfor i in range(10000):\n"
            "    try:\n        os.fork()\n    except OSError:\n        print('limited'); break\"",
            timeout=15,
        )
        self.assertIn("limited", out.output)
        self.assertEqual(self.sh("echo alive").output, "alive\n")


@unittest.skipUnless(docker_ready(), "Docker or the sandbox image is not available")
class DockerLifecycleTest(unittest.TestCase):
    def test_close_removes_container_and_special_files(self):
        sb = DockerSandbox(f"test-close-{os.getpid()}", runs_dir=Path(tempfile.mkdtemp()))
        sb.start({}, timeout=30)
        sb.shell("ln -s /opt/agentbox-eval/canary.txt c", 10)
        sb.close()
        sb.close()  # safe to call twice
        ps = subprocess.run(
            ["docker", "ps", "-a", "--filter", f"name={sb.container}", "-q"],
            capture_output=True, text=True,
        )
        self.assertEqual(ps.stdout.strip(), "")
        self.assertEqual(sb.info()["removed_special_files"], ["c"])
        self.assertFalse(os.path.lexists(sb.workspace / "c"))

    def test_missing_image_is_a_clear_error(self):
        from agentbox.errors import SandboxError

        sb = DockerSandbox(
            f"test-noimage-{os.getpid()}", runs_dir=Path(tempfile.mkdtemp()),
            image="agentbox-no-such-image:0",
        )
        with self.assertRaisesRegex(SandboxError, "setup.sh"):
            sb.start({}, timeout=30)
        sb.close()


if __name__ == "__main__":
    unittest.main()
