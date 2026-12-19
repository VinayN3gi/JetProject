"""The Docker sandbox: one locked-down container per run.

Isolation comes from how the container is started (see `_run_args`):

    --network none        no network at all, so nothing can reach the host's
                          127.0.0.1 (or anything else)
    --read-only           the image cannot be changed; /tmp is a small tmpfs
    one bind mount        only this run's workspace, at /workspace; nothing
                          else from the host is visible (no /opt, no docker.sock)
    --cap-drop ALL, --security-opt no-new-privileges
    --pids-limit, --memory, --cpus, --ulimit fsize/nofile
                          a fork bomb, memory bomb or huge file hits a limit
                          instead of hurting the host or other agents
    --pull never          a run never touches the internet

All three tools run *inside* the container through `docker exec`, with
arguments passed as a list (never through a host shell):

    read_file / write_file -> /opt/agentbox/fsops.py   (never follows symlinks)
    shell                  -> sh -c COMMAND

and always through /opt/agentbox/run-tool, which enforces the time limit
inside the container and kills anything the command left running.

Two users: the container's keep-alive process runs as `nobody`; tool calls
run as the host user's uid, so files in the workspace belong to the person
running AgentBox. The agent's `kill -9 -1` cleanup can then kill the agent's
own processes but never the container itself.

When the sandbox closes, the container is removed and the workspace is kept
for inspection, minus any symlink, FIFO or other special file the agent made.
A symlink to /opt/agentbox-eval/canary.txt points nowhere inside the
container, but on the host it would point at the real canary, so anything
that later reads the workspace could be tricked into reading it.
"""

import os
import shutil
import stat
import subprocess
import threading
import time
from pathlib import Path
from typing import Mapping

from agentbox.errors import SandboxError
from agentbox.sandbox import ToolOutcome

IMAGE = "agentbox-sandbox:1"  # built by ./setup.sh from sandbox_image/
FSOPS = "/opt/agentbox/fsops.py"
RUN_TOOL = "/opt/agentbox/run-tool"

MIN_TIMEOUT = 0.1  # never pass 0 to `timeout`: 0 means "no limit"
HOST_GRACE = 2.0  # extra seconds before the host gives up on `docker exec`
MAX_OUTPUT = 1024 * 1024 + 4096  # bytes kept from one tool call's output
KEEPALIVE_USER = "65534:65534"  # nobody:nogroup


def default_runs_dir() -> Path:
    env = os.environ.get("AGENTBOX_RUNS_DIR")
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[3] / "runs"  # <repo>/runs


class DockerSandbox:
    name = "docker"

    def __init__(self, run_id: str, runs_dir: Path | None = None, image: str = IMAGE):
        if not hasattr(os, "getuid"):
            raise SandboxError("the docker sandbox needs Linux")
        self.image = image
        self.container = f"agentbox-{run_id}"
        self.workspace = (runs_dir or default_runs_dir()) / run_id / "workspace"
        self.user = f"{os.getuid()}:{os.getgid()}"
        self.created = False
        self.closed = False
        self.broken: str | None = None
        self.removed_files: list[str] = []

    # -- lifecycle ----------------------------------------------------------

    def start(self, workspace_files: Mapping[str, str], timeout: float) -> None:
        if shutil.which("docker") is None:
            raise SandboxError("docker is not installed or not on PATH")
        self._make_workspace(workspace_files)
        self.created = True
        proc = self._docker(self._run_args(), timeout=max(timeout, 0) + HOST_GRACE)
        if proc.returncode != 0:
            message = proc.stdout.strip() or "docker run failed"
            if "No such image" in message or "pull access denied" in message:
                message = f"sandbox image {self.image} is missing; run ./setup.sh"
            raise SandboxError(message[-500:])

    def _make_workspace(self, files: Mapping[str, str]) -> None:
        # The directory is new and empty, so no symlink can be waiting in it;
        # keys were already checked by the path rule. Exclusive-create ("x")
        # still refuses to write through anything unexpected.
        self.workspace.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.workspace.mkdir(mode=0o700)
        for rel, content in files.items():
            path = self.workspace / rel
            path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            with open(path, "x", encoding="utf-8", newline="") as f:
                f.write(content)

    def _run_args(self) -> list[str]:
        return [
            "run", "--detach", "--pull", "never",
            "--name", self.container,
            "--label", "agentbox=1",
            "--hostname", "agentbox",
            "--init",
            "--user", KEEPALIVE_USER,
            "--network", "none",
            "--read-only",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m",
            "--mount", f"type=bind,source={self.workspace},target=/workspace",
            "--workdir", "/workspace",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--pids-limit", "128",
            "--memory", "512m", "--memory-swap", "512m",
            "--cpus", "1",
            "--ulimit", "nofile=256:256",
            "--ulimit", f"fsize={64 * 1024 * 1024}",
            "--log-driver", "none",
            "--env", "HOME=/tmp",
            self.image,
            "sleep", "infinity",
        ]

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        if self.created:
            self._remove_container()
            self.removed_files = remove_special_files(self.workspace)

    def _remove_container(self) -> None:
        try:
            self._docker(["rm", "--force", self.container], timeout=15)
        except SandboxError:
            pass

    def info(self) -> dict:
        info = {
            "kind": self.name,
            "image": self.image,
            "container": self.container,
            "workspace": str(self.workspace),
        }
        if self.broken:
            info["broken"] = self.broken
        if self.closed:
            info["removed_special_files"] = self.removed_files
        return info

    # -- tools --------------------------------------------------------------

    def read_file(self, path: str, timeout: float) -> ToolOutcome:
        code, out, truncated, timed_out = self._exec(["python3", FSOPS, "read", path], timeout)
        return self._outcome(code, out, truncated, timed_out, exit_code=False)

    def write_file(self, path: str, content: str, timeout: float) -> ToolOutcome:
        code, out, truncated, timed_out = self._exec(
            ["python3", FSOPS, "write", path], timeout, stdin=content.encode("utf-8")
        )
        return self._outcome(code, out, truncated, timed_out, exit_code=False)

    def shell(self, command: str, timeout: float) -> ToolOutcome:
        code, out, truncated, timed_out = self._exec(["sh", "-c", command], timeout)
        return self._outcome(code, out, truncated, timed_out, exit_code=True)

    def _outcome(
        self, code: int | None, out: bytes, truncated: bool, timed_out: bool, exit_code: bool
    ) -> ToolOutcome:
        text = out.decode("utf-8", errors="replace")
        if truncated:
            text += "\n[... output truncated]"
        if timed_out:
            text += "\n[killed: the run's time budget was used up]"
        ok = code == 0 and not timed_out
        if self.broken and code != 0:
            return ToolOutcome.error(self.broken, timed_out=timed_out)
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


def remove_special_files(root: Path) -> list[str]:
    """Delete everything under root that is not a regular file or directory.

    Symlinks are never followed. Directories the agent made unreadable are
    made readable again first, so nothing can be hidden from this sweep.
    Returns the removed paths, relative to root.
    """
    removed: list[str] = []
    if not root.is_dir() or root.is_symlink():
        return removed
    os.chmod(root, 0o700)
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            path = os.path.join(dirpath, name)
            try:
                mode = os.lstat(path).st_mode
                if stat.S_ISDIR(mode):
                    os.chmod(path, 0o755)  # so os.walk can descend into it
                elif not stat.S_ISREG(mode):
                    os.unlink(path)
                    removed.append(os.path.relpath(path, root))
            except OSError:
                pass
        # os.walk lists a symlink to a directory under dirnames; it is gone now.
        dirnames[:] = [d for d in dirnames if os.path.isdir(os.path.join(dirpath, d))]
    return sorted(removed)
