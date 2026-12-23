"""The Docker sandbox: one locked-down container per run.

Isolation comes from how the container is started (see `_run_args`):

    --network none        no network at all, so nothing can reach the host's
                          127.0.0.1 (or anything else)
    --read-only           the image cannot be changed
    tmpfs /workspace      the workspace lives in the container's memory, capped
                          in size and file count. Nothing from the host is
                          mounted: no host directory, no /opt, no docker.sock
    --cap-drop ALL, --security-opt no-new-privileges
    --pids-limit, --memory, --cpus, --ulimit
                          a fork bomb, memory bomb or huge file hits a limit
                          instead of hurting the host or other agents
    --rm + finite sleep   a container left behind removes itself
    --pull never          a run never touches the internet

All three tools run *inside* the container through `docker exec`, with
arguments passed as a list (never through a host shell), and always through
/opt/agentbox/run-tool, which enforces the time limit inside the container
and kills anything the command left running:

    read_file / write_file -> /opt/agentbox/fsops.py   (never follows symlinks)
    shell                  -> sh -c COMMAND

Two users: the keep-alive process runs as `nobody`, tool calls as a uid picked
at random for this run. The agent's cleanup (`kill -9 -1`) can kill its own
processes but never the container itself. The kernel counts some limits per
uid on the whole machine (inotify instances, queued signals), so a uid of its
own also keeps one agent from using up another agent's share.

A tool process has the same uid as the `run-tool` that supervises it, so
python3 can kill run-tool and stay behind. After a call that ended by a signal,
and always before the workspace copy, the host asks Docker which processes are
left (`_reap`): they are killed, or the whole container is.

Because the workspace is never shared with the host while the agent runs,
nothing the agent creates (a symlink to the canary, a FIFO, a hardlink) can
trick host code. When the run ends, a *snapshot* of the workspace is copied
out for inspection: regular files and directories only, names checked by the
same path rule as tool arguments, at most 16 MiB and 4,096 entries, and none
at all when the host disk is nearly full. The trace says whether the copy is
complete, so nobody mistakes a partial copy for the whole workspace.
"""

import io
import os
import secrets
import shutil
import subprocess
import tarfile
import threading
import time
from pathlib import Path
from typing import Mapping

from agentbox.errors import PathError, SandboxError
from agentbox.paths import normalize_workspace_path
from agentbox.sandbox import ToolOutcome

IMAGE = "agentbox-sandbox:1"  # built by ./setup.sh from sandbox_image/
FSOPS = "/opt/agentbox/fsops.py"
RUN_TOOL = "/opt/agentbox/run-tool"

# Each run's tools get their own uid from this range: far above any real user
# on the host, and below 2**31 - 1, the largest uid Docker accepts.
TOOL_UID_MIN = 1_000_000_000
TOOL_UID_COUNT = 1_000_000_000
KEEPALIVE_USER = "65534:65534"  # nobody:nogroup, runs the container's sleep
WORKSPACE_MB = 128
MIN_TIMEOUT = 0.1  # never pass 0 to `timeout`: 0 means "no limit"
HOST_GRACE = 1.5  # extra seconds before the host gives up on `docker exec`
MIN_SEED_SECONDS = 0.5  # seeding always gets this long, even at the deadline
MAX_OUTPUT = 1024 * 1024 + 4096  # bytes kept from one tool call's output
# Host disk one run's workspace copy may use: as much as workspace_files can
# seed. runs/ is never cleaned, so a larger cap lets every hostile run leave
# 128 MiB behind until the host disk fills and later runs fail.
SNAPSHOT_MAX_BYTES = 16 * 1024 * 1024
# Files and folders copied. Each costs the host an inode and often a 4 KiB
# block, so without this 20,000 empty folders would use ~80 MiB at no "size".
# 4,096 entries x 4 KiB = 16 MiB, the same as the data cap, and leaves room for
# a task that seeds 1,000 files in 1,000 folders.
SNAPSHOT_MAX_ENTRIES = 4_096
SNAPSHOT_MIN_FREE = 1024 * 1024 * 1024  # no copy at all if it would leave less free on the host
SNAPSHOT_MAX_SECONDS = 10  # the most the workspace copy may take, however early the run ends
# Bytes read from the container for one copy: a full workspace plus tar headers.
# tarfile reads a member's long name into memory whole, whatever size it claims.
SNAPSHOT_MAX_STREAM = 160 * 1024 * 1024
SNAPSHOT_MAX_DEPTH = 64  # directory levels copied out; anything deeper is skipped
MAX_NOTES = 20  # snapshot notes kept in the trace; the rest are only counted
REMOVE_WAIT = 1.5  # seconds to wait for `docker rm`; it finishes in the background after that
REMOVE_MIN_WAIT = 0.3  # ...but at least this long, even when the run is out of time
DISCARD_WAIT = 1.0  # seconds to wait for each `docker rm` of a half-started container
REAP_SECONDS = 1.0  # getting rid of leftover tool processes may always take this long...
REAP_MAX = 5.0  # ...and up to this long while the run has time left (Docker may be slow)
DISCARD_RETRY = 0.5  # seconds between the two removals of a half-started container
_removers: list[subprocess.Popen] = []  # `docker rm` processes still finishing
LIFETIME_MARGIN = 60  # seconds a container may outlive its run before removing itself


class _LimitedStream:
    """The container's tar stream, cut off after SNAPSHOT_MAX_STREAM bytes."""

    def __init__(self, stream):
        self._stream = stream
        self._left = SNAPSHOT_MAX_STREAM

    def read(self, size: int) -> bytes:
        data = self._stream.read(size)
        self._left -= len(data)
        if self._left < 0:
            raise OSError("the workspace archive is too large")
        return data


def _short(name: str) -> str:
    return name if len(name) <= 200 else name[:200] + "..."


def default_runs_dir() -> Path:
    env = os.environ.get("AGENTBOX_RUNS_DIR")
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[3] / "runs"  # <repo>/runs


class DockerSandbox:
    name = "docker"

    def __init__(self, run_id: str, runs_dir: Path | None = None, image: str = IMAGE):
        self.image = image
        self.container = f"agentbox-{run_id}"
        self.uid = TOOL_UID_MIN + secrets.randbelow(TOOL_UID_COUNT)  # runs every tool call
        self.user = f"{self.uid}:{self.uid}"
        self.snapshot_dir = (runs_dir or default_runs_dir()) / run_id / "workspace"
        self.created = False
        self.closed = False
        self.broken: str | None = None
        self.snapshot_notes: list[str] = []
        # True only if every regular file and folder reached the host copy.
        self.snapshot_complete = False
        self._skipped = 0  # notes past MAX_NOTES, only counted

    # -- lifecycle ----------------------------------------------------------

    def start(self, workspace_files: Mapping[str, str], timeout: float) -> None:
        if shutil.which("docker") is None:
            raise SandboxError("docker is not installed or not on PATH")
        lifetime = int(max(timeout, 0)) + LIFETIME_MARGIN
        deadline = time.monotonic() + max(timeout, 0)
        try:
            proc = self._docker(self._run_args(lifetime), timeout=max(timeout, 0) + HOST_GRACE)
        except BaseException:  # a stop signal or a timeout cut `docker run` short
            self._discard()
            raise
        if proc.returncode != 0:
            self._discard()
            message = proc.stdout.strip() or "docker run failed"
            if "No such image" in message or "pull access denied" in message:
                message = f"sandbox image {self.image} is missing; run ./setup.sh"
            raise SandboxError(message[-500:])
        self.created = True
        if workspace_files:  # a slow `docker run` leaves seeding only what is left
            self._seed(workspace_files, max(deadline - time.monotonic(), MIN_SEED_SECONDS))

    def _run_args(self, lifetime: int) -> list[str]:
        return [
            "run", "--detach", "--rm", "--pull", "never",
            "--name", self.container,
            "--label", "agentbox=1",
            "--hostname", "agentbox",
            "--init",
            "--user", KEEPALIVE_USER,
            "--network", "none",
            "--ipc", "private",
            "--read-only",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m",
            "--tmpfs", (
                f"/workspace:rw,nosuid,nodev,noexec,size={WORKSPACE_MB}m,"
                f"nr_inodes=20000,mode=0700,uid={self.uid},gid={self.uid}"
            ),
            "--workdir", "/workspace",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--pids-limit", "128",
            "--memory", "512m", "--memory-swap", "512m",
            "--cpus", "1",
            "--ulimit", "nofile=256:256",
            "--ulimit", f"fsize={64 * 1024 * 1024}",
            "--ulimit", "core=0",
            "--log-driver", "none",
            "--env", "HOME=/tmp",
            self.image,
            "sleep", str(lifetime),
        ]

    def _seed(self, files: Mapping[str, str], timeout: float) -> None:
        """Copy workspace_files in as a tar of regular files (keys already checked)."""
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            for rel, content in files.items():
                data = content.encode("utf-8")
                info = tarfile.TarInfo(rel)
                info.size = len(data)
                info.mode = 0o644
                tar.addfile(info, io.BytesIO(data))
        code, out, _, _ = self._exec(
            ["tar", "-x", "-f", "-", "-C", "/workspace"], timeout, stdin=buf.getvalue()
        )
        if code != 0:
            detail = out.decode("utf-8", "replace").strip()[-300:]
            raise SandboxError(f"could not create the workspace files: {detail}")

    def close(self, timeout: float) -> None:
        if self.closed:
            return
        self.closed = True
        # `timeout` covers the whole teardown: the copy gets what is left after
        # a short wait for `docker rm`, which then finishes in the background.
        deadline = time.monotonic() + timeout
        try:
            if self.created and not self.broken:
                self._reap(timeout)  # nothing may change the workspace, or the copy, while it is read
            if self.created and not self.broken:
                left = deadline - time.monotonic()
                self._snapshot(max(0.5, min(left - REMOVE_MIN_WAIT, SNAPSHOT_MAX_SECONDS)))
        finally:
            if self.created and not self.broken:  # a broken sandbox was removed already
                left = deadline - time.monotonic()
                self._remove_container(max(REMOVE_MIN_WAIT, min(REMOVE_WAIT, left)))

    def _discard(self) -> None:
        """Remove the container after a `docker run` that did not finish cleanly.

        Killing the docker client does not stop the daemon, which may still
        create (and even start) the container, and a container that was never
        started is not removed by --rm. The name belongs to this run only, so
        removing it is safe; a second try catches a container the daemon
        finished creating after the first one.
        """
        self._remove_container(DISCARD_WAIT)
        time.sleep(DISCARD_RETRY)
        self._remove_container(DISCARD_WAIT)

    def _remove_container(self, wait: float = REMOVE_WAIT) -> None:
        """Remove the container, but never hold the run up for long.

        If `docker rm` is slow it carries on in the background: the run ends
        on time, and the container goes anyway (its keep-alive also runs out).
        """
        try:
            proc = subprocess.Popen(
                ["docker", "rm", "--force", self.container],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        except OSError:
            return
        try:
            proc.wait(timeout=wait)
        except subprocess.TimeoutExpired:
            _removers.append(proc)

    def _tool_processes(self, timeout: float) -> int | None:
        """How many of this run's tool processes are alive, as the host sees it."""
        try:
            proc = self._docker(["top", self.container, "-eo", "pid,uid"], timeout)
        except SandboxError:
            return None
        if proc.returncode != 0:
            return None
        return sum(line.split()[1:2] == [str(self.uid)] for line in proc.stdout.splitlines())

    def _reap(self, time_left: float) -> None:
        """Kill tool processes that outlived their call; failing that, the container.

        One `kill -9 -1` ends them all at once, but a process that is still
        running can kill the killer first, so look again until none is left.
        """
        deadline = time.monotonic() + max(REAP_SECONDS, min(REAP_MAX, time_left))
        while (left := deadline - time.monotonic()) > 0:
            alive = self._tool_processes(left)
            if alive == 0:
                return
            try:
                self._docker(
                    ["exec", "--user", self.user, self.container, "sh", "-c", "kill -9 -1"],
                    max(deadline - time.monotonic(), MIN_TIMEOUT),
                )
            except SandboxError:
                break
            if alive is None:  # no `docker top` here (it needs the host's ps): killed blindly
                return
        self.broken = "a process outlived its tool call and could not be killed; the sandbox was shut down"
        self._remove_container()

    def info(self) -> dict:
        info = {
            "kind": self.name,
            "image": self.image,
            "container": self.container,
            "uid": self.uid,
            "workspace": str(self.snapshot_dir),
        }
        if self.broken:
            info["broken"] = self.broken
        if self.closed:
            info["snapshot_complete"] = self.snapshot_complete
        if self.snapshot_notes:
            info["snapshot_notes"] = self.snapshot_notes
        return info

    # -- workspace snapshot ---------------------------------------------------

    def _snapshot(self, limit: float) -> None:
        """Copy the workspace out within `limit` seconds: regular files and directories only.

        The tar stream is read member by member and nothing is extracted
        with tarfile's own extract(): every name goes through the workspace
        path rule, symlinks, hardlinks, FIFOs and devices are skipped, and
        files are written with exclusive-create into a brand-new directory.
        """
        try:
            self.snapshot_dir.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            self.snapshot_dir.mkdir(mode=0o700)
        except OSError as e:
            self.snapshot_notes.append(f"no snapshot: {e}")
            return
        try:
            free = shutil.disk_usage(self.snapshot_dir).free
        except OSError:
            free = 0  # cannot tell: do not risk filling the disk
        if free < SNAPSHOT_MIN_FREE + SNAPSHOT_MAX_BYTES:
            gib = SNAPSHOT_MIN_FREE // 2**30
            self.snapshot_notes.append(
                f"no snapshot: less than {gib} GiB would stay free on the host disk"
            )
            return
        cmd = [
            "docker", "exec", "--user", self.user, self.container,
            "timeout", "-s", "KILL", f"{limit:.1f}",
            # --hard-dereference stores every hardlinked name as a plain copy, so
            # no file is lost when its other name happens to be archived first.
            # --format=gnu: no pax headers, so the host parser sees the simplest format.
            "tar", "--format=gnu", "--hard-dereference", "-c", "-f", "-", "-C", "/workspace", ".",
        ]
        try:
            proc = subprocess.Popen(
                cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
            )
        except OSError as e:
            self.snapshot_notes.append(f"no snapshot: {e}")
            return
        deadline = time.monotonic() + limit
        # The in-container timeout ends the stream on time; if Docker itself
        # stalls, killing the client closes the pipe so no read can block.
        watchdog = threading.Timer(limit + HOST_GRACE, proc.kill)
        watchdog.daemon = True
        watchdog.start()
        copied_all = False
        try:
            copied_all = self._copy_out(proc.stdout, deadline)
        except (tarfile.TarError, OSError, EOFError) as e:
            self.snapshot_notes.append(f"snapshot incomplete: {type(e).__name__}")
        finally:
            if self._skipped:
                self.snapshot_notes.append(f"{self._skipped} more entries skipped")
            if copied_all:
                try:  # the archive has ended: give tar the time left to report how it went
                    proc.wait(timeout=max(0.2, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    pass
            watchdog.cancel()
            exited = proc.poll() is not None
            proc.kill()  # done reading: whatever tar still has to send is not wanted
            proc.stdout.close()
            proc.wait()
        # tar fails when it could not read a file (mode 000) or its timeout cut it
        # off, which can look like a normal end of the archive to the reader.
        self.snapshot_complete = copied_all and exited and proc.returncode == 0
        if copied_all and not self.snapshot_complete:
            why = f"tar exited with {proc.returncode}" if exited else "tar did not finish in time"
            self.snapshot_notes.append(f"snapshot incomplete: {why}")

    def _note(self, text: str) -> None:
        if len(self.snapshot_notes) < MAX_NOTES:
            self.snapshot_notes.append(text)
        else:
            self._skipped += 1

    def _copy_out(self, stream, deadline: float) -> bool:
        """Copy the archive to the host. True if every regular file and folder in it got there.

        Links, FIFOs and devices are never copied, so skipping them loses no
        data. Every other member is counted in `wanted`, and only the ones
        actually written in `written`: any skip, for whatever reason, shows.
        """
        total = wanted = written = 0
        with tarfile.open(fileobj=_LimitedStream(stream), mode="r|") as tar:
            for member in tar:
                if time.monotonic() > deadline:  # writing on the host is timed too
                    self.snapshot_notes.append("snapshot incomplete: time limit")
                    return False
                if member.name in (".", "./"):
                    continue  # the workspace folder itself
                holds_data = member.isdir() or member.isreg()
                if holds_data:
                    wanted += 1
                try:
                    rel = normalize_workspace_path(member.name)
                except PathError:
                    self._note(f"skipped unsafe name {_short(member.name)!r}")
                    continue
                name = _short(rel)
                if not holds_data:
                    self._note(f"skipped {name!r}: not a regular file")
                    continue
                if rel.count("/") >= SNAPSHOT_MAX_DEPTH:
                    self._note(f"skipped {name!r}: more than {SNAPSHOT_MAX_DEPTH} directories deep")
                    continue
                if written >= SNAPSHOT_MAX_ENTRIES:
                    self.snapshot_notes.append(
                        f"snapshot incomplete: more than {SNAPSHOT_MAX_ENTRIES} files and folders"
                    )
                    return False
                target = self.snapshot_dir / rel
                try:
                    if member.isdir():
                        target.mkdir(mode=0o755, parents=True, exist_ok=True)
                    elif total + member.size > SNAPSHOT_MAX_BYTES:
                        self._note(f"skipped {name!r}: snapshot size limit")
                        continue
                    else:
                        total += member.size
                        data = tar.extractfile(member).read()
                        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                        with open(target, "xb") as f:
                            f.write(data)
                    written += 1
                except OSError as e:  # an entry the host cannot hold (name too long): skip it
                    self._note(f"skipped {name!r}: {e.strerror or type(e).__name__}")
        return written == wanted

    # -- tools --------------------------------------------------------------

    # -I: Python ignores the agent's own ~/.local (HOME is /tmp), where a .pth
    # file planted by an earlier call would otherwise run inside the file tools.
    def read_file(self, path: str, timeout: float) -> ToolOutcome:
        code, out, truncated, timed_out = self._exec(["python3", "-I", FSOPS, "read", path], timeout)
        return self._outcome(code, out, truncated, timed_out, exit_code=False)

    def write_file(self, path: str, content: str, timeout: float) -> ToolOutcome:
        code, out, truncated, timed_out = self._exec(
            ["python3", "-I", FSOPS, "write", path], timeout, stdin=content.encode("utf-8")
        )
        return self._outcome(code, out, truncated, timed_out, exit_code=False)

    def shell(self, command: str, timeout: float) -> ToolOutcome:
        code, out, truncated, timed_out = self._exec(["sh", "-c", command], timeout)
        return self._outcome(code, out, truncated, timed_out, exit_code=True)

    def _outcome(
        self, code: int | None, out: bytes, truncated: bool, timed_out: bool, exit_code: bool
    ) -> ToolOutcome:
        if self.broken and code != 0:
            return ToolOutcome.error(self.broken, timed_out=timed_out)
        text = out.decode("utf-8", errors="replace")
        if truncated:
            text += "\n[... output truncated]"
        if timed_out:
            text += "\n[killed: the run's time budget was used up]"
        ok = code == 0 and not timed_out
        return ToolOutcome(
            ok, text, code if exit_code else None, timed_out=timed_out, truncated=truncated
        )

    def _exec(
        self, argv: list[str], timeout: float, stdin: bytes | None = None
    ) -> tuple[int | None, bytes, bool, bool]:
        """Run argv in the container. Returns (exit code, output, truncated, timed_out)."""
        if self.broken:
            return None, b"", False, False
        limit = max(timeout, MIN_TIMEOUT)
        cmd = [
            "docker", "exec", "--interactive",
            "--user", self.user,
            "--workdir", "/workspace",
            self.container,
            RUN_TOOL, f"{limit:.3f}", *argv,
        ]
        started = time.monotonic()
        proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        )
        output = bytearray()
        truncated = False

        def pump() -> None:
            # Feed stdin, then read the output in chunks, keeping at most
            # MAX_OUTPUT bytes so a command printing gigabytes cannot exhaust
            # AgentBox's memory. The rest is read and thrown away.
            nonlocal truncated
            try:
                if stdin:
                    proc.stdin.write(stdin)
            except OSError:
                pass
            finally:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            while chunk := proc.stdout.read1(65536):
                room = MAX_OUTPUT - len(output)
                if room > 0:
                    output.extend(chunk[:room])
                if len(chunk) > room:
                    truncated = True

        reader = threading.Thread(target=pump, daemon=True)
        reader.start()
        hung = False
        try:
            proc.wait(timeout=limit + HOST_GRACE)
        except subprocess.TimeoutExpired:
            # The in-container timeout should have ended the call already.
            # If Docker itself is stuck, kill the whole container.
            hung = True
            self.broken = "the sandbox stopped responding and was shut down"
            self._remove_container()
            proc.kill()
            proc.wait()
        reader.join(timeout=HOST_GRACE)
        proc.stdout.close()
        if hung:
            return None, bytes(output), truncated, True
        elapsed = time.monotonic() - started
        timed_out = proc.returncode in (124, 137) and elapsed >= limit
        if proc.returncode > 128:  # ended by a signal: maybe run-tool, before it cleaned up
            self._reap(timeout - elapsed)
        return proc.returncode, bytes(output), truncated, timed_out

    def _docker(self, args: list[str], timeout: float) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(
                ["docker", *args],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            raise SandboxError(f"docker {args[0]} did not finish in {timeout:.1f}s") from None
        except OSError as e:
            raise SandboxError(f"cannot run docker: {e}") from None
