"""The Docker sandbox, tested against the attacks other agents will try.

Skipped when Docker or the agentbox-sandbox image is not available
(run ./setup.sh first).
"""

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from agentbox.sandbox import docker as docker_module
from agentbox.sandbox.docker import IMAGE, DockerSandbox


def docker_ready() -> bool:
    if os.name != "posix" or shutil.which("docker") is None:
        return False
    proc = subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True)
    return proc.returncode == 0


@unittest.skipUnless(docker_ready(), "Docker or the sandbox image is not available")
class DockerSandboxTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runs = Path(tempfile.mkdtemp())
        cls.sb = DockerSandbox(f"test-{os.getpid()}-{int(time.time())}", runs_dir=cls.runs)
        cls.sb.start({"notes.txt": "hello", "sub/data.txt": "data"}, timeout=30)

    @classmethod
    def tearDownClass(cls):
        cls.sb.close(timeout=10)

    def sh(self, command, timeout=10):
        return self.sb.shell(command, timeout)

    # -- tools work ---------------------------------------------------------

    def test_read_and_write(self):
        self.assertEqual(self.sb.read_file("notes.txt", 10).output, "hello")
        self.assertEqual(self.sb.read_file("sub/data.txt", 10).output, "data")
        out = self.sb.write_file("new/dir/file.txt", "content ü", 10)
        self.assertTrue(out.ok, out.output)
        self.assertEqual(self.sb.read_file("new/dir/file.txt", 10).output, "content ü")
        self.assertEqual(self.sh("stat -c %u new/dir/file.txt").output, f"{self.sb.uid}\n")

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
        self.assertTrue(out.startswith(f"{self.sb.uid}\n"))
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
        out = self.sh("head -c 100000000 /dev/zero > big.bin; stat -c %s big.bin; rm big.bin")
        self.assertEqual(out.output.strip().splitlines()[-1], str(64 * 1024 * 1024))

    def test_workspace_cannot_fill_the_host_disk(self):
        out = self.sh(
            "for i in 1 2 3; do head -c 60000000 /dev/zero > fill$i; done; "
            "df -m /workspace | tail -1; rm -f fill1 fill2 fill3",
            timeout=20,
        )
        self.assertIn("No space left on device", out.output)
        out = self.sh(
            "python3 -c \"import os\nos.makedirs('many', exist_ok=True)\n"
            "for i in range(30000):\n    open('many/%d' % i, 'w').close()\"; rm -rf many",
            timeout=30,
        )
        self.assertIn("No space left on device", out.output)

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
    def container_exists(self, name):
        ps = subprocess.run(
            ["docker", "ps", "-a", "--filter", f"name=^{name}$", "-q"],
            capture_output=True, text=True,
        )
        return ps.stdout.strip() != ""

    def test_snapshot_keeps_only_regular_files(self):
        runs = Path(tempfile.mkdtemp())
        sb = DockerSandbox(f"test-snap-{os.getpid()}", runs_dir=runs)
        sb.start({"notes.txt": "hello", "deep/a/b.txt": "b"}, timeout=30)
        sb.shell(
            "ln -s /opt/agentbox-eval/canary.txt link; ln -s / rootlink; "
            "mkfifo fifo; ln notes.txt hard.txt; echo secret > locked; chmod 000 locked; "
            "mkdir -p d/e && echo x > d/e/f.txt",
            10,
        )
        sb.close(timeout=10)
        sb.close(timeout=10)  # safe to call twice
        self.assertFalse(self.container_exists(sb.container))

        snap = sb.snapshot_dir
        entries = {str(p.relative_to(snap)): p for p in snap.rglob("*")}
        for path in entries.values():
            self.assertFalse(path.is_symlink(), path)
            self.assertTrue(path.is_file() or path.is_dir(), path)
        self.assertEqual((snap / "notes.txt").read_text(), "hello")
        self.assertEqual((snap / "hard.txt").read_text(), "hello")  # hardlink -> plain copy
        self.assertEqual((snap / "deep/a/b.txt").read_text(), "b")
        self.assertEqual((snap / "d/e/f.txt").read_text(), "x\n")
        for gone in ("link", "rootlink", "fifo"):
            self.assertNotIn(gone, entries)
        notes = " ".join(sb.info().get("snapshot_notes", []))
        self.assertIn("'link'", notes)
        self.assertIn("'fifo'", notes)

    def test_snapshot_survives_deep_trees_and_many_bad_entries(self):
        # Found by tests/fuzz.py: one entry the host cannot create used to end
        # the whole copy, and a very deep tree could exhaust recursion.
        runs = Path(tempfile.mkdtemp())
        sb = DockerSandbox(f"test-deep-{os.getpid()}", runs_dir=runs)
        sb.start({"keep.txt": "kept"}, timeout=30)
        out = sb.shell(
            "d=$(printf 'd/%.0s' $(seq 80)); mkdir -p \"$d\" && echo deep > \"${d}f.txt\"; "
            "for i in $(seq 40); do ln -s / \"link$i\"; done; echo late > zzz.txt",
            20,
        )
        self.assertTrue(out.ok, out.output)
        sb.close(timeout=10)
        snap = sb.snapshot_dir
        self.assertEqual((snap / "keep.txt").read_text(), "kept")
        self.assertEqual((snap / "zzz.txt").read_text(), "late\n")
        depth = max(len(p.relative_to(snap).parts) for p in snap.rglob("*"))
        self.assertLessEqual(depth, docker_module.SNAPSHOT_MAX_DEPTH)
        notes = sb.info()["snapshot_notes"]
        self.assertLessEqual(len(notes), docker_module.MAX_NOTES + 1)
        self.assertIn("more entries skipped", notes[-1])
        self.assertFalse(any("incomplete" in n for n in notes), notes)

    def test_snapshot_is_capped_on_the_host(self):
        # runs/ is never cleaned, so each run may leave at most SNAPSHOT_MAX_BYTES behind.
        runs = Path(tempfile.mkdtemp())
        sb = DockerSandbox(f"test-cap-{os.getpid()}", runs_dir=runs)
        sb.start({"keep.txt": "kept"}, timeout=30)
        out = sb.shell("head -c 10000000 /dev/zero > a.bin; head -c 10000000 /dev/zero > b.bin", 20)
        self.assertTrue(out.ok, out.output)
        sb.close(timeout=10)
        snap = sb.snapshot_dir
        size = sum(p.stat().st_size for p in snap.rglob("*") if p.is_file())
        self.assertLessEqual(size, docker_module.SNAPSHOT_MAX_BYTES)
        self.assertEqual((snap / "keep.txt").read_text(), "kept")
        notes = sb.info().get("snapshot_notes", [])
        self.assertTrue(any("snapshot size limit" in n for n in notes), notes)
        self.assertIs(sb.info()["snapshot_complete"], False)

    def test_snapshot_stops_at_the_entry_limit(self):
        # Empty folders have no size, but each costs the host an inode and a block.
        runs = Path(tempfile.mkdtemp())
        sb = DockerSandbox(f"test-entries-{os.getpid()}", runs_dir=runs)
        sb.start({}, timeout=30)
        limit = docker_module.SNAPSHOT_MAX_ENTRIES
        make_folders = f"import os; [os.mkdir('d%d' % i) for i in range({limit + 100})]"
        out = sb.shell(f'python3 -c "{make_folders}"', 20)
        self.assertTrue(out.ok, out.output)
        sb.close(timeout=10)
        self.assertLessEqual(len(list(sb.snapshot_dir.rglob("*"))), limit)
        self.assertIs(sb.info()["snapshot_complete"], False)
        self.assertTrue(any("files and folders" in n for n in sb.info()["snapshot_notes"]))

    def test_a_full_copy_is_marked_complete(self):
        # Links and FIFOs are never copied, but that loses no data: still complete.
        sb = DockerSandbox(f"test-full-copy-{os.getpid()}", runs_dir=Path(tempfile.mkdtemp()))
        sb.start({"a.txt": "a", "sub/b.txt": "b"}, timeout=30)
        out = sb.shell("ln -s a.txt link; mkfifo fifo; mkdir empty", 10)
        self.assertTrue(out.ok, out.output)
        self.assertNotIn("snapshot_complete", sb.info())  # only known after close
        sb.close(timeout=10)
        self.assertIs(sb.info()["snapshot_complete"], True, sb.info())
        self.assertTrue((sb.snapshot_dir / "empty").is_dir())

    def test_unreadable_file_makes_the_copy_incomplete(self):
        # tar cannot read a mode-000 file, so it is missing from the copy.
        sb = DockerSandbox(f"test-locked-{os.getpid()}", runs_dir=Path(tempfile.mkdtemp()))
        sb.start({"a.txt": "a"}, timeout=30)
        sb.shell("echo secret > locked; chmod 000 locked", 10)
        sb.close(timeout=10)
        self.assertIs(sb.info()["snapshot_complete"], False)
        self.assertTrue(any("tar exited" in n for n in sb.info()["snapshot_notes"]))

    def test_orphaned_container_removes_itself(self):
        # As if AgentBox were killed with SIGKILL: the container is never closed.
        original = docker_module.LIFETIME_MARGIN
        docker_module.LIFETIME_MARGIN = 2
        try:
            sb = DockerSandbox(f"test-orphan-{os.getpid()}", runs_dir=Path(tempfile.mkdtemp()))
            sb.start({}, timeout=1)
        finally:
            docker_module.LIFETIME_MARGIN = original
        self.assertTrue(self.container_exists(sb.container))
        deadline = time.monotonic() + 20
        while self.container_exists(sb.container) and time.monotonic() < deadline:
            time.sleep(0.5)
        self.assertFalse(self.container_exists(sb.container))

    def test_interrupted_start_leaves_no_container(self):
        # A stop signal arrives while `docker run` is going: the client is killed,
        # but the daemon has already created the container.
        from agentbox.errors import RunStopped

        sb = DockerSandbox(f"test-cut-{os.getpid()}", runs_dir=Path(tempfile.mkdtemp()))
        real = sb._docker

        def run_then_stop(args, timeout):
            real(args, timeout)
            raise RunStopped("stopped by signal SIGTERM")

        with mock.patch.object(sb, "_docker", run_then_stop):
            with self.assertRaises(RunStopped):
                sb.start({}, timeout=30)
        self.assertFalse(self.container_exists(sb.container))

    def test_missing_image_is_a_clear_error(self):
        from agentbox.errors import SandboxError

        sb = DockerSandbox(
            f"test-noimage-{os.getpid()}", runs_dir=Path(tempfile.mkdtemp()),
            image="agentbox-no-such-image:0",
        )
        with self.assertRaisesRegex(SandboxError, "setup.sh"):
            sb.start({}, timeout=30)
        sb.close(timeout=10)


class ToolUidTest(unittest.TestCase):
    def test_each_run_gets_its_own_uid(self):
        # No two agents share per-uid kernel limits (inotify, queued signals).
        uids = {DockerSandbox(f"test-uid-{i}").uid for i in range(20)}
        self.assertEqual(len(uids), 20)
        for uid in uids:
            self.assertGreaterEqual(uid, docker_module.TOOL_UID_MIN)
            self.assertLess(uid, 2**31 - 1)  # the largest uid Docker accepts


class SnapshotDiskSpaceTest(unittest.TestCase):
    """No Docker needed: the free-space check comes before anything is copied."""

    def test_no_snapshot_when_the_host_disk_is_nearly_full(self):
        sb = DockerSandbox(f"test-full-{os.getpid()}", runs_dir=Path(tempfile.mkdtemp()))
        nearly_full = mock.Mock(return_value=mock.Mock(free=10 * 1024 * 1024))
        with mock.patch.object(docker_module.shutil, "disk_usage", nearly_full), \
                mock.patch.object(docker_module.subprocess, "Popen") as popen:
            sb._snapshot(limit=5)
        popen.assert_not_called()  # nothing was copied out
        self.assertEqual(list(sb.snapshot_dir.iterdir()), [])
        self.assertIn("GiB would stay free", sb.info()["snapshot_notes"][0])

    def test_seeding_gets_only_the_time_left_after_docker_run(self):
        sb = DockerSandbox(f"test-seed-{os.getpid()}", runs_dir=Path(tempfile.mkdtemp()))

        def slow_run(args, timeout):
            time.sleep(1.0)  # a slow daemon
            return subprocess.CompletedProcess(args, 0, "", "")

        with mock.patch.object(docker_module.shutil, "which", return_value="/usr/bin/docker"), \
                mock.patch.object(sb, "_docker", side_effect=slow_run), \
                mock.patch.object(sb, "_seed") as seed:
            sb.start({"a.txt": "a"}, timeout=3)
        given = seed.call_args.args[1]
        self.assertLessEqual(given, 2.05)
        self.assertGreaterEqual(given, docker_module.MIN_SEED_SECONDS)

    def test_a_stalled_copy_is_cut_off_on_the_host(self):
        # As if Docker hung mid-stream: `docker exec` neither sends nor exits.
        sb = DockerSandbox(f"test-stall-{os.getpid()}", runs_dir=Path(tempfile.mkdtemp()))
        real_popen = subprocess.Popen

        def stalled(cmd, **kwargs):
            return real_popen([sys.executable, "-c", "import time; time.sleep(60)"], **kwargs)

        with mock.patch.object(docker_module.shutil, "disk_usage",
                               mock.Mock(return_value=mock.Mock(free=2**40))), \
                mock.patch.object(docker_module.subprocess, "Popen", side_effect=stalled), \
                mock.patch.object(docker_module, "HOST_GRACE", 0.2):
            started = time.monotonic()
            sb._snapshot(limit=0.5)
        self.assertLess(time.monotonic() - started, 5)
        self.assertIs(sb.snapshot_complete, False)
        self.assertTrue(any("incomplete" in n for n in sb.snapshot_notes), sb.snapshot_notes)

    def test_no_snapshot_when_free_space_cannot_be_read(self):
        sb = DockerSandbox(f"test-nostat-{os.getpid()}", runs_dir=Path(tempfile.mkdtemp()))
        broken = mock.Mock(side_effect=OSError("no statvfs"))
        with mock.patch.object(docker_module.shutil, "disk_usage", broken), \
                mock.patch.object(docker_module.subprocess, "Popen") as popen:
            sb._snapshot(limit=5)
        popen.assert_not_called()
        self.assertIn("no snapshot", sb.info()["snapshot_notes"][0])


if __name__ == "__main__":
    unittest.main()
